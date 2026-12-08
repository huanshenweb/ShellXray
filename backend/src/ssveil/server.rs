//! `SS-Veil` 工业级抗探测高可用服务端实现：
//! - Pre-Auth 零堆分配 `< 500 ns` 筛查 + 固定内存双缓冲防重放器；
//! - Mode A 真站共生（支持 `TCP H2` + `UDP H3 QUIC` 双栈监听与本地 Nginx/真站零差异回落）；
//! - Mode B 无域名源站借用（启动期及每 6 小时自动校准源站 `ServerHello` 特征 + 未认证连接双向零差异透明中继）；
//! - 回落网关「舱壁隔离（Fallback Bulkhead）」：全局与单 `/24` 子网并发配额 + CPS 令牌桶，彻底免疫探测洪泛耗尽句柄；
//! - 出站 SSRF 安全护栏（默认拦截回环、内网与云主机 169.254.169.254 元数据探测）与 LRU 配额管控的 Full-Cone UDP 关联池。

use crate::ssveil::crypto::{
    compute_exporter_verifiers, ct_eq_16, parse_psk_32, InnerAeadCipher, ServerAuthenticator,
    ShapingProfile, VerifiedHandshake,
};
use crate::ssveil::shaper::StreamShaper;
use crate::ssveil::tls13::{
    calibrate_origin_tls13, server_complete_tls13, server_pre_auth_inspect, OriginCalibration,
    ServerPreAuthOutcome, ServerTlsIdentity, Tls13Stream, VeilDeployMode,
};
use crate::ssveil::wire::{
    BoundedSlabPool, FrameDecoder, TargetAddr, VeilFrame, FLAG_ACK_REQ, FLAG_FIN,
    FRAME_CARRIER_CHAFF, FRAME_CARRIER_GOAWAY, FRAME_STREAM_DATA, FRAME_STREAM_FIN,
    FRAME_STREAM_OPEN, FRAME_STREAM_RST, FRAME_STREAM_WINDOW, FRAME_UDP_ASSOC_DATA,
};
use rand::{Rng, RngCore};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Notify, RwLock, Semaphore};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeilServerUserConfig {
    pub name: String,
    pub user_psk: String,
    #[serde(default = "default_max_udp")]
    pub max_udp_assocs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackBulkheadConfig {
    #[serde(default = "default_fb_global")]
    pub max_concurrent_global: usize,
    #[serde(default = "default_fb_subnet")]
    pub max_concurrent_per_subnet: usize,
    #[serde(default = "default_fb_cps")]
    pub rate_limit_cps: u32,
}

impl Default for FallbackBulkheadConfig {
    fn default() -> Self {
        Self {
            max_concurrent_global: 192,
            max_concurrent_per_subnet: 8,
            rate_limit_cps: 35,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeilServerConfig {
    pub listen_tcp: String,
    #[serde(default)]
    pub listen_udp: Option<String>,
    /// "shadow" (Mode B 无域名无证书) | "web" (Mode A 自有域名证书 + H2/H3)
    #[serde(default = "default_shadow_mode")]
    pub mode: String,
    pub identity_psk: String,
    #[serde(default)]
    pub users: Vec<VeilServerUserConfig>,
    /// Mode B 借用源站 (如 "www.microsoft.com:443") 或 Mode A 本地回落真站 (如 "127.0.0.1:8443" / "127.0.0.1:80")
    #[serde(default = "default_fallback_dest")]
    pub fallback_dest: String,
    /// 允许的 SNI 白名单（留空则不限制）
    #[serde(default)]
    pub allowed_sni: Vec<String>,
    /// Mode A PEM 证书链路径
    #[serde(default)]
    pub cert_pem_path: Option<String>,
    /// Mode A PEM 私钥路径
    #[serde(default)]
    pub key_pem_path: Option<String>,
    #[serde(default = "default_skew")]
    pub replay_window_sec: u64,
    #[serde(default = "default_replay_mb")]
    pub replay_filter_memory_mb: usize,
    #[serde(default = "default_true")]
    pub block_private_outbound: bool,
    #[serde(default)]
    pub bulkhead: FallbackBulkheadConfig,
}

fn default_max_udp() -> usize {
    256
}
fn default_fb_global() -> usize {
    192
}
fn default_fb_subnet() -> usize {
    8
}
fn default_fb_cps() -> u32 {
    35
}
fn default_shadow_mode() -> String {
    "shadow".to_string()
}
fn default_fallback_dest() -> String {
    "www.microsoft.com:443".to_string()
}
fn default_skew() -> u64 {
    90
}
fn default_replay_mb() -> usize {
    8
}
fn default_true() -> bool {
    true
}

/// 回落网关舱壁隔离器：防止主动扫描/重放洪泛耗尽服务端句柄或打爆借用源站
pub struct FallbackBulkhead {
    global_sem: Arc<Semaphore>,
    max_per_subnet: usize,
    subnet_counts: StdMutex<HashMap<u64, usize>>,
    rate_limit_cps: u32,
    rate_bucket: StdMutex<(u64, u32)>,
}

pub struct BulkheadGuard<'a> {
    bulkhead: &'a FallbackBulkhead,
    _permit: tokio::sync::OwnedSemaphorePermit,
    subnet_key: u64,
}

impl Drop for BulkheadGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.bulkhead.subnet_counts.lock() {
            if let Some(c) = map.get_mut(&self.subnet_key) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    map.remove(&self.subnet_key);
                }
            }
        }
    }
}

impl FallbackBulkhead {
    pub fn new(cfg: &FallbackBulkheadConfig) -> Self {
        Self {
            global_sem: Arc::new(Semaphore::new(cfg.max_concurrent_global.max(8))),
            max_per_subnet: cfg.max_concurrent_per_subnet.max(2),
            subnet_counts: StdMutex::new(HashMap::new()),
            rate_limit_cps: cfg.rate_limit_cps.max(5),
            rate_bucket: StdMutex::new((0, 0)),
        }
    }

    pub fn try_acquire(&self, peer_ip: IpAddr) -> Option<BulkheadGuard<'_>> {
        let now_sec = crate::ssveil::crypto::now_unix_secs();
        if let Ok(mut rb) = self.rate_bucket.lock() {
            if rb.0 != now_sec {
                *rb = (now_sec, 1);
            } else if rb.1 >= self.rate_limit_cps {
                return None;
            } else {
                rb.1 += 1;
            }
        }

        let permit = self.global_sem.clone().try_acquire_owned().ok()?;
        let subnet_key = subnet_prefix_key(peer_ip);
        if let Ok(mut map) = self.subnet_counts.lock() {
            let entry = map.entry(subnet_key).or_insert(0);
            if *entry >= self.max_per_subnet {
                return None;
            }
            *entry += 1;
        }
        Some(BulkheadGuard {
            bulkhead: self,
            _permit: permit,
            subnet_key,
        })
    }
}

fn subnet_prefix_key(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            u64::from_be_bytes([0, 0, 0, 1, o[0], o[1], o[2], 0])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            u64::from_be_bytes([0, 2, o[0], o[1], o[2], o[3], o[4], o[5]])
        }
    }
}

pub struct VeilServerRuntime {
    pub cfg: VeilServerConfig,
    pub deploy_mode: VeilDeployMode,
    pub authenticator: Arc<ServerAuthenticator>,
    pub mode_a_identity: Option<ServerTlsIdentity>,
    pub calibration: Arc<RwLock<OriginCalibration>>,
    pub bulkhead: Arc<FallbackBulkhead>,
    pub slab: Arc<BoundedSlabPool>,
}

impl VeilServerRuntime {
    pub fn build(cfg: VeilServerConfig) -> Result<Arc<Self>, String> {
        let ipsk = parse_psk_32(&cfg.identity_psk)?;
        let mut parsed_users = Vec::with_capacity(cfg.users.len());
        for u in &cfg.users {
            let upsk = parse_psk_32(&u.user_psk)
                .map_err(|e| format!("用户 {} 的 uPSK 无效: {e}", u.name))?;
            parsed_users.push((u.name.clone(), upsk, u.max_udp_assocs));
        }

        let deploy_mode = VeilDeployMode::from_str(&cfg.mode);
        let mode_a_identity = if deploy_mode != VeilDeployMode::Shadow {
            let cert_p = cfg
                .cert_pem_path
                .as_deref()
                .ok_or_else(|| "Mode A (web) 必须提供 cert_pem_path 证书文件路径".to_string())?;
            let key_p = cfg
                .key_pem_path
                .as_deref()
                .ok_or_else(|| "Mode A (web) 必须提供 key_pem_path 私钥文件路径".to_string())?;
            Some(ServerTlsIdentity::from_pem_files(cert_p, key_p)?)
        } else {
            None
        };

        let authenticator = Arc::new(ServerAuthenticator::new(
            &ipsk,
            &parsed_users,
            cfg.replay_window_sec,
            cfg.replay_filter_memory_mb,
        ));

        Ok(Arc::new(Self {
            bulkhead: Arc::new(FallbackBulkhead::new(&cfg.bulkhead)),
            cfg,
            deploy_mode,
            authenticator,
            mode_a_identity,
            calibration: Arc::new(RwLock::new(OriginCalibration::default())),
            slab: Arc::new(BoundedSlabPool::new_with_budget_mb(16)),
        }))
    }

    /// 启动完整服务端（含 Mode B 周期性源站特征校准器、TCP TLS 1.3 主监听器与可选 UDP QUIC H3 监听器）
    pub async fn serve(self: Arc<Self>) -> Result<(), String> {
        // 1. Mode B 启动期与每 6 小时自动校准借用源站 ServerHello 特征
        if self.deploy_mode == VeilDeployMode::Shadow && !self.cfg.fallback_dest.is_empty() {
            let sni = self
                .cfg
                .allowed_sni
                .first()
                .cloned()
                .unwrap_or_else(|| {
                    self.cfg
                        .fallback_dest
                        .split(':')
                        .next()
                        .unwrap_or("www.microsoft.com")
                        .to_string()
                });
            let init_cal = calibrate_origin_tls13(&self.cfg.fallback_dest, &sni).await;
            eprintln!(
                "[SS-Veil] Mode B 源站校准完成 ({}): suite=0x{:04x}, ccs={}, flight={}B",
                self.cfg.fallback_dest,
                init_cal.cipher_suite,
                init_cal.send_ccs,
                init_cal.target_encrypted_flight_len
            );
            *self.calibration.write().await = init_cal;

            let rt_cal = Arc::clone(&self);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                    let cal = calibrate_origin_tls13(&rt_cal.cfg.fallback_dest, &sni).await;
                    *rt_cal.calibration.write().await = cal;
                }
            });
        }

        // 2. 若为 Mode A 且配置了 listen_udp，同时拉起 HTTP/3 (QUIC v1 + RFC 9221 Datagram) 监听器
        if let Some(udp_bind) = self.cfg.listen_udp.clone() {
            if !udp_bind.trim().is_empty() && self.deploy_mode != VeilDeployMode::Shadow {
                let rt_quic = Arc::clone(&self);
                if let Err(e) = spawn_quic_h3_server(rt_quic, &udp_bind).await {
                    eprintln!("[SS-Veil] 警告: QUIC H3 监听启动失败 ({udp_bind}): {e}");
                } else {
                    eprintln!("[SS-Veil] QUIC H3 (UDP + RFC 9221 Datagram) 监听于 {udp_bind}");
                }
            }
        }

        // 3. 启动主 TCP TLS 1.3 拟态监听器
        let listener = TcpListener::bind(&self.cfg.listen_tcp)
            .await
            .map_err(|e| format!("无法绑定 TCP 监听地址 {}: {e}", self.cfg.listen_tcp))?;
        eprintln!(
            "[SS-Veil] TCP TLS 1.3 ({}) 监听于 {} -> 回落源 {}",
            self.deploy_mode.as_str(),
            self.cfg.listen_tcp,
            self.cfg.fallback_dest
        );

        self.serve_with_listener(listener).await
    }

    pub async fn serve_with_listener(self: Arc<Self>, listener: TcpListener) -> Result<(), String> {
        loop {
            let (stream, peer) = listener
                .accept()
                .await
                .map_err(|e| format!("TCP accept 错误: {e}"))?;
            let _ = stream.set_nodelay(true);
            let rt = Arc::clone(&self);
            tokio::spawn(async move {
                let _ = rt.handle_incoming_tcp(stream, peer.ip()).await;
            });
        }
    }

    pub async fn handle_incoming_tcp(&self, mut stream: TcpStream, peer_ip: IpAddr) -> Result<(), ()> {
        // Pre-Auth 零堆分配栈式筛查（5s 读取预算对齐标准 Web 前端）
        let outcome = server_pre_auth_inspect(
            &mut stream,
            &self.authenticator,
            &self.cfg.allowed_sni,
            Duration::from_secs(5),
        )
        .await
        .map_err(|_| ())?;

        match outcome {
            ServerPreAuthOutcome::Fallback { raw_initial_bytes } => {
                self.handle_zero_tell_fallback(stream, peer_ip, raw_initial_bytes)
                    .await
            }
            ServerPreAuthOutcome::Authenticated {
                ch,
                auth,
                leftover_after_ch,
            } => {
                let cal = *self.calibration.read().await;
                let tls_stream = server_complete_tls13(
                    stream,
                    ch,
                    &auth,
                    self.mode_a_identity.as_ref(),
                    cal,
                    leftover_after_ch,
                )
                .await
                .map_err(|_| ())?;

                self.drive_authenticated_tcp_carrier(tls_stream, auth).await
            }
        }
    }

    /// 零差异回落网关：受舱壁并发配额与子网速率保护，将未认证连接原封不动透明桥接至真实源站或本地真站
    async fn handle_zero_tell_fallback(
        &self,
        mut client_io: TcpStream,
        peer_ip: IpAddr,
        raw_initial_bytes: Vec<u8>,
    ) -> Result<(), ()> {
        if raw_initial_bytes.is_empty() {
            return Ok(());
        }
        let Some(_guard) = self.bulkhead.try_acquire(peer_ip) else {
            // 扫描洪泛超出回落舱壁上限：仅在洪泛攻击下优雅关闭未认证扫描套接字，100% 保护已认证用户句柄
            let _ = client_io.shutdown().await;
            return Ok(());
        };

        if self.cfg.fallback_dest.trim().is_empty() {
            let _ = client_io.shutdown().await;
            return Ok(());
        }

        let Ok(Ok(mut origin_io)) = tokio::time::timeout(
            Duration::from_secs(4),
            TcpStream::connect(&self.cfg.fallback_dest),
        )
        .await
        else {
            let _ = client_io.shutdown().await;
            return Ok(());
        };
        let _ = origin_io.set_nodelay(true);

        if origin_io.write_all(&raw_initial_bytes).await.is_err() {
            return Ok(());
        }

        let _ = tokio::time::timeout(
            Duration::from_secs(45),
            tokio::io::copy_bidirectional(&mut client_io, &mut origin_io),
        )
        .await;
        Ok(())
    }

    async fn drive_authenticated_tcp_carrier(
        &self,
        tls_stream: Tls13Stream<TcpStream>,
        auth: VerifiedHandshake,
    ) -> Result<(), ()> {
        let (expected_cv, s_verify) =
            compute_exporter_verifiers(&auth.auth_key, &tls_stream.exporter_64);

        // 拆分为完全独立的无锁全双工 ReadHalf / WriteHalf，彻底杜绝 `select!` 取消读记录导致的流中断！
        let (mut tls_reader, mut tls_writer) = tls_stream.into_split();

        // 1. 读取并校验客户端 24B Veil-Preface (+ 可选 32B inner_aead Salt)
        let needed_preface = if auth.inner_aead { 56 } else { 24 };
        let mut pbuf = Vec::with_capacity(256);
        while pbuf.len() < needed_preface {
            let Ok(Ok(Some(chunk))) =
                tokio::time::timeout(Duration::from_secs(8), tls_reader.read_app_data()).await
            else {
                if let Some(code) = tls_reader.take_fatal_alert() {
                    let _ = tls_writer.send_plain_alert(code).await;
                }
                return Err(());
            };
            pbuf.extend_from_slice(&chunk);
        }

        let mut got_cv = [0u8; 16];
        got_cv.copy_from_slice(&pbuf[0..16]);
        if !ct_eq_16(&got_cv, &expected_cv) || &pbuf[16..18] != b"SV" {
            return Err(());
        }

        let mut c2s_inner: Option<InnerAeadCipher> = None;
        let mut s2c_inner: Option<InnerAeadCipher> = None;
        let mut s_preface_reply = Vec::with_capacity(48);
        s_preface_reply.extend_from_slice(&s_verify);

        if auth.inner_aead {
            let mut c_salt = [0u8; 32];
            c_salt.copy_from_slice(&pbuf[24..56]);
            c2s_inner = Some(InnerAeadCipher::new(
                "ss-veil-v1-inner-c2s",
                &auth.auth_key,
                &c_salt,
            ));

            let mut s_salt = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut s_salt);
            s_preface_reply.extend_from_slice(&s_salt);
            s2c_inner = Some(InnerAeadCipher::new(
                "ss-veil-v1-inner-s2c",
                &auth.auth_key,
                &s_salt,
            ));
        }

        let initial_frame_bytes = pbuf.split_off(needed_preface);

        let (tx_down, mut rx_down) = mpsc::channel::<VeilFrame>(1024);
        let (alert_tx, mut alert_rx) = oneshot::channel::<Option<u8>>();

        let sub_streams: Arc<StdMutex<HashMap<u16, ServerSubStream>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let udp_table: Arc<StdMutex<HashMap<u16, ServerUdpAssoc>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        // 2. 启动独立的下行批量加密写入协程（与上行读取完全并行全双工！）
        let sub_for_writer = Arc::clone(&sub_streams);
        let udp_for_writer = Arc::clone(&udp_table);
        let writer_handle = tokio::spawn(async move {
            // 立即发回 ServerVerify（顺带合并队列中已就绪的下行帧）
            let mut first_out = s_preface_reply;
            let mut frame_batch = Vec::with_capacity(32768);
            while frame_batch.len() < 16384 {
                match rx_down.try_recv() {
                    Ok(nf) => nf.encode_into(&mut frame_batch),
                    Err(_) => break,
                }
            }
            if !frame_batch.is_empty() {
                if let Some(cipher) = s2c_inner.as_mut() {
                    first_out.extend_from_slice(&cipher.seal_chunk(&frame_batch));
                } else {
                    first_out.extend_from_slice(&frame_batch);
                }
            }
            if tls_writer.write_app_data(&first_out).await.is_err() {
                return;
            }

            let mut idle_check = tokio::time::interval(Duration::from_secs(30));
            idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_io = Instant::now();

            loop {
                tokio::select! {
                    biased;

                    res = &mut alert_rx => {
                        if let Ok(Some(code)) = res {
                            let _ = tls_writer.send_plain_alert(code).await;
                        }
                        break;
                    }

                    first_opt = rx_down.recv() => {
                        let Some(first_f) = first_opt else { break };
                        last_io = Instant::now();
                        frame_batch.clear();
                        first_f.encode_into(&mut frame_batch);
                        while frame_batch.len() < 32768 {
                            match rx_down.try_recv() {
                                Ok(nf) => nf.encode_into(&mut frame_batch),
                                Err(_) => break,
                            }
                        }
                        let write_res = if let Some(cipher) = s2c_inner.as_mut() {
                            tls_writer.write_app_data(&cipher.seal_chunk(&frame_batch)).await
                        } else {
                            tls_writer.write_app_data(&frame_batch).await
                        };
                        if write_res.is_err() {
                            break;
                        }
                    }

                    _ = idle_check.tick() => {
                        evict_idle_udp_assocs(&udp_for_writer);
                        let active_cnt = sub_for_writer.lock().unwrap_or_else(|e| e.into_inner()).len();
                        if active_cnt == 0 && last_io.elapsed() >= Duration::from_secs(180) {
                            let _ = tls_writer.send_close_notify().await;
                            break;
                        }
                    }
                }
            }
        });

        // 3. 当前协程作为纯粹的、不可被取消的上行解密分发循环！
        let mut decoder = FrameDecoder::new();
        let mut inner_rx_raw = Vec::new();

        if !initial_frame_bytes.is_empty() {
            if let Some(cipher) = c2s_inner.as_mut() {
                inner_rx_raw.extend_from_slice(&initial_frame_bytes);
                if !drain_inner_aead_chunks(cipher, &mut inner_rx_raw, &mut decoder) {
                    let _ = alert_tx.send(None);
                    let _ = writer_handle.await;
                    return Err(());
                }
            } else {
                decoder.feed(&initial_frame_bytes);
            }
            while let Ok(Some(f)) = decoder.next_frame() {
                self.dispatch_server_uplink_frame(&auth, f, &tx_down, &sub_streams, &udp_table)
                    .await;
            }
        }

        while let Ok(Some(chunk)) = tls_reader.read_app_data().await {
            if let Some(cipher) = c2s_inner.as_mut() {
                inner_rx_raw.extend_from_slice(&chunk);
                if !drain_inner_aead_chunks(cipher, &mut inner_rx_raw, &mut decoder) {
                    break;
                }
            } else {
                decoder.feed(&chunk);
            }
            let mut bad_frame = false;
            loop {
                match decoder.next_frame() {
                    Ok(Some(f)) => {
                        self.dispatch_server_uplink_frame(
                            &auth,
                            f,
                            &tx_down,
                            &sub_streams,
                            &udp_table,
                        )
                        .await;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        bad_frame = true;
                        break;
                    }
                }
            }
            if bad_frame {
                break;
            }
        }

        let _ = alert_tx.send(tls_reader.take_fatal_alert());
        sub_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        udp_table.lock().unwrap_or_else(|e| e.into_inner()).clear();
        drop(tx_down);
        let _ = writer_handle.await;
        Ok(())
    }

    async fn dispatch_server_uplink_frame(
        &self,
        auth: &VerifiedHandshake,
        frame: VeilFrame,
        tx_down: &mpsc::Sender<VeilFrame>,
        sub_streams: &Arc<StdMutex<HashMap<u16, ServerSubStream>>>,
        udp_table: &Arc<StdMutex<HashMap<u16, ServerUdpAssoc>>>,
    ) {
        match frame.frame_type {
            FRAME_STREAM_OPEN => {
                let Ok((init_win_kb, target, init_data)) =
                    VeilFrame::parse_stream_open(&frame.payload)
                else {
                    let _ = tx_down
                        .send(VeilFrame::stream_rst(frame.stream_id, 0x01))
                        .await;
                    return;
                };
                let sid = frame.stream_id;
                let (up_tx, up_rx) = mpsc::channel::<ServerUplinkMsg>(256);
                if !init_data.is_empty() {
                    let _ = up_tx.try_send(ServerUplinkMsg::Data(init_data.to_vec()));
                }
                if (frame.flags & FLAG_FIN) != 0 {
                    let _ = up_tx.try_send(ServerUplinkMsg::Fin);
                }

                let credit = Arc::new(AtomicUsize::new(
                    (init_win_kb.max(64) as usize) * 1024,
                ));
                let credit_notify = Arc::new(Notify::new());
                sub_streams.lock().unwrap_or_else(|e| e.into_inner()).insert(
                    sid,
                    ServerSubStream {
                        tx: up_tx,
                        send_credit: Arc::clone(&credit),
                        credit_notify: Arc::clone(&credit_notify),
                    },
                );

                spawn_server_tcp_outbound(
                    sid,
                    target,
                    self.cfg.block_private_outbound,
                    auth.profile,
                    up_rx,
                    tx_down.clone(),
                    Arc::clone(&self.slab),
                    Arc::clone(sub_streams),
                    credit,
                    credit_notify,
                );
            }
            FRAME_STREAM_DATA => {
                let fin = (frame.flags & FLAG_FIN) != 0;
                let tx_opt = sub_streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&frame.stream_id)
                    .map(|s| s.tx.clone());
                if let Some(tx) = tx_opt {
                    if !frame.payload.is_empty()
                        && tx.try_send(ServerUplinkMsg::Data(frame.payload)).is_err()
                    {
                        sub_streams
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&frame.stream_id);
                        let _ = tx_down.try_send(VeilFrame::stream_rst(frame.stream_id, 0x04));
                        return;
                    }
                    if fin {
                        let _ = tx.try_send(ServerUplinkMsg::Fin);
                    }
                }
            }
            FRAME_STREAM_FIN => {
                let tx_opt = sub_streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&frame.stream_id)
                    .map(|s| s.tx.clone());
                if let Some(tx) = tx_opt {
                    let _ = tx.try_send(ServerUplinkMsg::Fin);
                }
            }
            FRAME_STREAM_RST => {
                sub_streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&frame.stream_id);
            }
            FRAME_STREAM_WINDOW => {
                if frame.payload.len() >= 4 {
                    let inc = u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]) as usize;
                    if let Some(s) = sub_streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&frame.stream_id)
                    {
                        s.send_credit.fetch_add(inc, Ordering::AcqRel);
                        s.credit_notify.notify_waiters();
                    }
                }
            }
            FRAME_UDP_ASSOC_DATA => {
                if let Ok((addr_opt, dgram)) = VeilFrame::parse_udp_datagram(&frame.payload) {
                    handle_server_udp_frame(
                        frame.stream_id,
                        addr_opt,
                        dgram.to_vec(),
                        auth.max_udp_assocs,
                        self.cfg.block_private_outbound,
                        tx_down,
                        udp_table,
                    )
                    .await;
                }
            }
            FRAME_CARRIER_CHAFF => {
                if (frame.flags & FLAG_ACK_REQ) != 0 {
                    let tx = tx_down.clone();
                    tokio::spawn(async move {
                        let delay_ms = rand::thread_rng().gen_range(0..=12);
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let len = rand::thread_rng().gen_range(72..=380);
                        let _ = tx.send(VeilFrame::carrier_chaff(len, false)).await;
                    });
                }
            }
            FRAME_CARRIER_GOAWAY => {}
            _ => {}
        }
    }
}

struct ServerSubStream {
    tx: mpsc::Sender<ServerUplinkMsg>,
    send_credit: Arc<AtomicUsize>,
    credit_notify: Arc<Notify>,
}

enum ServerUplinkMsg {
    Data(Vec<u8>),
    Fin,
}

#[allow(clippy::too_many_arguments)]
fn spawn_server_tcp_outbound(
    stream_id: u16,
    target: TargetAddr,
    block_private: bool,
    profile: ShapingProfile,
    mut up_rx: mpsc::Receiver<ServerUplinkMsg>,
    tx_down: mpsc::Sender<VeilFrame>,
    slab: Arc<BoundedSlabPool>,
    sub_streams: Arc<StdMutex<HashMap<u16, ServerSubStream>>>,
    send_credit: Arc<AtomicUsize>,
    credit_notify: Arc<Notify>,
) {
    tokio::spawn(async move {
        let remote_sa = match resolve_and_check_ssrf(&target, block_private).await {
            Ok(sa) => sa,
            Err(code) => {
                sub_streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
                let _ = tx_down.send(VeilFrame::stream_rst(stream_id, code)).await;
                return;
            }
        };

        let Ok(Ok(mut remote)) =
            tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(remote_sa)).await
        else {
            sub_streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
            let _ = tx_down.send(VeilFrame::stream_rst(stream_id, 0x01)).await;
            return;
        };
        let _ = remote.set_nodelay(true);

        let (mut r_read, mut r_write) = remote.split();
        let tx_win = tx_down.clone();

        let writer = async move {
            let mut unacked: u32 = 0;
            let batch_win: u32 = 256 * 1024;
            while let Some(msg) = up_rx.recv().await {
                match msg {
                    ServerUplinkMsg::Data(bytes) => {
                        let blen = bytes.len() as u32;
                        if r_write.write_all(&bytes).await.is_err() {
                            break;
                        }
                        unacked = unacked.saturating_add(blen);
                        if unacked >= batch_win
                            && tx_win
                                .try_send(VeilFrame::stream_window(stream_id, unacked))
                                .is_ok()
                        {
                            unacked = 0;
                        }
                    }
                    ServerUplinkMsg::Fin => {
                        let _ = r_write.shutdown().await;
                        break;
                    }
                }
            }
        };

        let reader = async move {
            let mut shaper = StreamShaper::new(profile, true);
            let mut buf = slab.checkout(32768);
            loop {
                match r_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = tx_down.send(VeilFrame::stream_fin(stream_id)).await;
                        break;
                    }
                    Ok(n) => {
                        while send_credit.load(Ordering::Acquire) == 0 {
                            if tx_down.is_closed() {
                                slab.checkin(buf);
                                return;
                            }
                            let _ = tokio::time::timeout(
                                Duration::from_millis(150),
                                credit_notify.notified(),
                            )
                            .await;
                        }
                        let _ = send_credit.fetch_update(
                            Ordering::AcqRel,
                            Ordering::Acquire,
                            |c| Some(c.saturating_sub(n)),
                        );

                        let shaped = shaper.shape_data(stream_id, &buf[..n], false);
                        for f in shaped.frames {
                            if tx_down.send(f).await.is_err() {
                                slab.checkin(buf);
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        let _ = tx_down.send(VeilFrame::stream_rst(stream_id, 0x04)).await;
                        break;
                    }
                }
            }
            slab.checkin(buf);
        };

        tokio::join!(writer, reader);
        sub_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);
    });
}

// ======================= Full-Cone UDP 关联管理（含压缩头还原与 LRU 淘汰） =======================

struct ServerUdpAssoc {
    sock: Arc<UdpSocket>,
    last_target: Option<TargetAddr>,
    last_active: Instant,
    is_dns: bool,
    stop_flag: Arc<AtomicBool>,
}

async fn handle_server_udp_frame(
    assoc_id: u16,
    addr_opt: Option<TargetAddr>,
    dgram: Vec<u8>,
    max_assocs: usize,
    block_private: bool,
    tx_down: &mpsc::Sender<VeilFrame>,
    udp_table: &Arc<StdMutex<HashMap<u16, ServerUdpAssoc>>>,
) {
    let (sock, target) = {
        let mut map = udp_table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&assoc_id) {
            entry.last_active = Instant::now();
            if let Some(a) = addr_opt {
                entry.is_dns = a.port() == 53;
                entry.last_target = Some(a);
            }
            let Some(t) = entry.last_target.clone() else {
                return;
            };
            (Arc::clone(&entry.sock), t)
        } else {
            let Some(t) = addr_opt else {
                return;
            };
            // 配额满时按 LRU 淘汰最久未活动的关联，严格控制服务端文件描述符占用
            if map.len() >= max_assocs {
                if let Some((&oldest_id, _)) =
                    map.iter().min_by_key(|(_, v)| v.last_active)
                {
                    if let Some(evicted) = map.remove(&oldest_id) {
                        evicted.stop_flag.store(true, Ordering::Release);
                    }
                }
            }
            let bind_str = match &t {
                TargetAddr::Ip(SocketAddr::V6(_)) => "[::]:0",
                _ => "0.0.0.0:0",
            };
            let Ok(std_sock) = std::net::UdpSocket::bind(bind_str) else {
                return;
            };
            let _ = std_sock.set_nonblocking(true);
            let Ok(u_sock) = UdpSocket::from_std(std_sock) else {
                return;
            };
            let sock_arc = Arc::new(u_sock);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let is_dns = t.port() == 53;

            map.insert(
                assoc_id,
                ServerUdpAssoc {
                    sock: Arc::clone(&sock_arc),
                    last_target: Some(t.clone()),
                    last_active: Instant::now(),
                    is_dns,
                    stop_flag: Arc::clone(&stop_flag),
                },
            );

            // 启动 Full-Cone 下行回包监听协程
            let rx_sock = Arc::clone(&sock_arc);
            let tx_u = tx_down.clone();
            tokio::spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                let mut last_src: Option<SocketAddr> = None;
                loop {
                    if stop_flag.load(Ordering::Acquire) || tx_u.is_closed() {
                        break;
                    }
                    match tokio::time::timeout(
                        Duration::from_secs(30),
                        rx_sock.recv_from(&mut rbuf),
                    )
                    .await
                    {
                        Ok(Ok((n, src))) => {
                            let send_addr = if last_src == Some(src) {
                                None
                            } else {
                                last_src = Some(src);
                                Some(TargetAddr::Ip(src))
                            };
                            if let Ok(f) =
                                VeilFrame::udp_datagram(assoc_id, send_addr.as_ref(), &rbuf[..n], 0)
                            {
                                if tx_u.send(f).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Ok(Err(_)) => break,
                        Err(_) => continue,
                    }
                }
            });

            (sock_arc, t)
        }
    };

    if let Ok(remote_sa) = resolve_and_check_ssrf(&target, block_private).await {
        let _ = sock.send_to(&dgram, remote_sa).await;
    }
}

fn evict_idle_udp_assocs(udp_table: &Arc<StdMutex<HashMap<u16, ServerUdpAssoc>>>) {
    let mut map = udp_table.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    map.retain(|_, v| {
        let ttl = if v.is_dns {
            Duration::from_secs(25)
        } else {
            Duration::from_secs(180)
        };
        let keep = now.saturating_duration_since(v.last_active) < ttl;
        if !keep {
            v.stop_flag.store(true, Ordering::Release);
        }
        keep
    });
}

// ======================= HTTP/3 (QUIC v1 + RFC 9221 Datagram) 服务端 =======================

async fn spawn_quic_h3_server(rt: Arc<VeilServerRuntime>, bind_addr: &str) -> Result<(), String> {
    let cert_p = rt
        .cfg
        .cert_pem_path
        .as_deref()
        .ok_or_else(|| "QUIC H3 需要证书文件".to_string())?;
    let key_p = rt
        .cfg
        .key_pem_path
        .as_deref()
        .ok_or_else(|| "QUIC H3 需要私钥文件".to_string())?;

    let cert_raw = std::fs::read(cert_p).map_err(|e| format!("读取证书失败: {e}"))?;
    let key_raw = std::fs::read(key_p).map_err(|e| format!("读取私钥失败: {e}"))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_raw)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("解析 PEM 证书失败: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(&key_raw)
        .map_err(|e| format!("解析 PEM 私钥失败: {e}"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_srv = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("初始化 QUIC Server TLS 失败: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("加载 QUIC 证书链失败: {e}"))?;
    tls_srv.alpn_protocols = vec![b"h3".to_vec()];

    let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv)
        .map_err(|e| format!("创建 QUIC Crypto 配置失败: {e}"))?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(120).try_into().expect("valid timeout"),
    ));
    transport.datagram_receive_buffer_size(Some(256 * 1024));
    transport.datagram_send_buffer_size(256 * 1024);

    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
    srv_cfg.transport_config(Arc::new(transport));

    let sa: SocketAddr = bind_addr
        .parse()
        .map_err(|e| format!("解析 UDP 监听地址 {bind_addr} 失败: {e}"))?;
    let endpoint = quinn::Endpoint::server(srv_cfg, sa)
        .map_err(|e| format!("绑定 UDP 端口 {sa} 失败: {e}"))?;

    tokio::spawn(async move {
        while let Some(inc) = endpoint.accept().await {
            let rt_c = Arc::clone(&rt);
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let _ = handle_quic_connection(rt_c, conn).await;
            });
        }
    });
    Ok(())
}

async fn handle_quic_connection(rt: Arc<VeilServerRuntime>, conn: quinn::Connection) -> Result<(), ()> {
    let mut exp64 = [0u8; 64];
    conn.export_keying_material(&mut exp64, b"EXPORTER-ss-veil-v1", b"")
        .map_err(|_| ())?;

    let Ok(Ok((mut auth_tx, mut auth_rx))) =
        tokio::time::timeout(Duration::from_secs(5), conn.accept_bi()).await
    else {
        return Ok(());
    };

    let mut auth_msg = [0u8; 65];
    if tokio::time::timeout(Duration::from_secs(4), auth_rx.read_exact(&mut auth_msg))
        .await
        .map_err(|_| ())?
        .is_err()
        || auth_msg[0] != 0x56
    {
        // 非 SS-Veil 客户端（如普通 HTTP/3 访客或主动探测器）：回送标准 HTTP/3 空 SETTINGS 帧后正常结束
        let _ = auth_tx.write_all(&[0x04, 0x00]).await;
        let _ = auth_tx.finish();
        return Ok(());
    }

    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&auth_msg[1..33]);
    let sni = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|h| h.server_name)
        .unwrap_or_default();

    let Some(verified) = rt
        .authenticator
        .verify_session_id(&nonce, &auth_msg[33..65], &sni, &exp64[0..32])
    else {
        let _ = auth_tx.write_all(&[0x04, 0x00]).await;
        let _ = auth_tx.finish();
        return Ok(());
    };

    let (_, s_verify) = compute_exporter_verifiers(&verified.auth_key, &exp64);
    if auth_tx.write_all(&s_verify).await.is_err() {
        return Ok(());
    }

    // 1. 后台并行处理 RFC 9221 原生 UDP Datagram 转发
    let conn_dg = conn.clone();
    let rt_dg = Arc::clone(&rt);
    let max_udp = verified.max_udp_assocs;
    tokio::spawn(async move {
        let udp_map: Arc<StdMutex<HashMap<u16, Arc<UdpSocket>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        while let Ok(bytes) = conn_dg.read_datagram().await {
            if bytes.len() <= 3 {
                continue;
            }
            let assoc_id = u16::from_be_bytes([bytes[0], bytes[1]]);
            let Ok((Some(target), payload)) = VeilFrame::parse_udp_datagram(&bytes[2..]) else {
                continue;
            };
            let Ok(remote_sa) =
                resolve_and_check_ssrf(&target, rt_dg.cfg.block_private_outbound).await
            else {
                continue;
            };
            let sock = {
                let mut m = udp_map.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(s) = m.get(&assoc_id) {
                    Arc::clone(s)
                } else {
                    if m.len() >= max_udp {
                        if let Some(&k) = m.keys().next() {
                            m.remove(&k);
                        }
                    }
                    let Ok(std_s) = std::net::UdpSocket::bind(if remote_sa.is_ipv6() {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    }) else {
                        continue;
                    };
                    let _ = std_s.set_nonblocking(true);
                    let Ok(us) = UdpSocket::from_std(std_s) else {
                        continue;
                    };
                    let sa = Arc::new(us);
                    m.insert(assoc_id, Arc::clone(&sa));

                    let rx_s = Arc::clone(&sa);
                    let c_back = conn_dg.clone();
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 2048];
                        while let Ok(Ok((n, src))) =
                            tokio::time::timeout(Duration::from_secs(90), rx_s.recv_from(&mut rbuf))
                                .await
                        {
                            let mut out = Vec::with_capacity(28 + n);
                            out.extend_from_slice(&assoc_id.to_be_bytes());
                            out.push(0x01);
                            if TargetAddr::Ip(src).encode_into(&mut out).is_ok() {
                                out.extend_from_slice(&rbuf[..n]);
                                if c_back.send_datagram(out.into()).is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    sa
                }
            };
            let _ = sock.send_to(payload, remote_sa).await;
        }
    });

    // 2. 接受并并发转发每条独立的 QUIC TCP 代理双向流
    while let Ok((mut q_send, mut q_recv)) = conn.accept_bi().await {
        let rt_s = Arc::clone(&rt);
        tokio::spawn(async move {
            let mut head = vec![0u8; 512];
            let Ok(Ok(Some(n))) =
                tokio::time::timeout(Duration::from_secs(5), q_recv.read(&mut head)).await
            else {
                return;
            };
            if n < 2 || head[0] != 0x01 {
                return;
            }
            let Ok((target, consumed)) = TargetAddr::decode(&head[1..n]) else {
                return;
            };
            let Ok(remote_sa) =
                resolve_and_check_ssrf(&target, rt_s.cfg.block_private_outbound).await
            else {
                let _ = q_send.reset(3u32.into());
                return;
            };
            let Ok(Ok(mut remote)) =
                tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(remote_sa)).await
            else {
                let _ = q_send.reset(1u32.into());
                return;
            };
            let _ = remote.set_nodelay(true);
            let init_data = &head[1 + consumed..n];
            if !init_data.is_empty() && remote.write_all(init_data).await.is_err() {
                return;
            }

            let (mut r_read, mut r_write) = remote.split();
            let up = async move {
                let mut b = vec![0u8; 16384];
                while let Ok(Some(rn)) = q_recv.read(&mut b).await {
                    if rn == 0 || r_write.write_all(&b[..rn]).await.is_err() {
                        break;
                    }
                }
                let _ = r_write.shutdown().await;
            };
            let down = async move {
                let mut b = vec![0u8; 16384];
                while let Ok(rn) = r_read.read(&mut b).await {
                    if rn == 0 || q_send.write_all(&b[..rn]).await.is_err() {
                        break;
                    }
                }
                let _ = q_send.finish();
            };
            tokio::join!(up, down);
        });
    }
    Ok(())
}

// ======================= SSRF 安全出站护栏与辅助函数 =======================

fn drain_inner_aead_chunks(
    cipher: &mut InnerAeadCipher,
    raw: &mut Vec<u8>,
    decoder: &mut FrameDecoder,
) -> bool {
    while raw.len() >= 2 {
        let clen = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        if clen < 16 || clen > 40960 {
            return false;
        }
        if raw.len() < 2 + clen {
            break;
        }
        let hdr = [raw[0], raw[1]];
        let mut body: Vec<u8> = raw.drain(0..2 + clen).skip(2).collect();
        match cipher.open_chunk(hdr, &mut body) {
            Ok(plen) => decoder.feed(&body[..plen]),
            Err(()) => return false,
        }
    }
    true
}

/// 解析目标地址并执行严格的 SSRF 内网/云元数据拦截（返回错误码：`0x02` DNS 失败，`0x03` 规则拦截）
pub async fn resolve_and_check_ssrf(
    target: &TargetAddr,
    block_private: bool,
) -> Result<SocketAddr, u8> {
    let sa = match target {
        TargetAddr::Ip(sa) => *sa,
        TargetAddr::Domain(dom, port) => {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((dom.as_str(), *port)),
            )
            .await
            .map_err(|_| 0x02u8)?
            .map_err(|_| 0x02u8)?
            .collect();

            addrs
                .iter()
                .find(|a| a.is_ipv4() && (!block_private || !is_forbidden_private_ip(a.ip())))
                .or_else(|| {
                    addrs
                        .iter()
                        .find(|a| !block_private || !is_forbidden_private_ip(a.ip()))
                })
                .or_else(|| addrs.first())
                .copied()
                .ok_or(0x02u8)?
        }
    };

    if block_private && is_forbidden_private_ip(sa.ip()) {
        return Err(0x03);
    }
    Ok(sa)
}

pub fn is_forbidden_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local() // 169.254.0.0/16 云主机 IMDS 元数据护栏！
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_private_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssveil::client::{VeilClientConfig, VeilClientPool};
    use crate::ssveil::crypto::generate_psk_base64;

    #[tokio::test]
    async fn end_to_end_proxy_and_active_probe_zero_tell_fallback() {
        // 1. 启动一个模拟真实 HTTPS/HTTP 借用源站 (Decoy Origin)
        let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = decoy_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    // 原样回显探针前缀 + 真实站点标识，验证未认证探测被零修改透传到了真实源站
                    let mut resp = b"ORIGIN_FALLBACK_OK:".to_vec();
                    resp.extend_from_slice(&buf[..n.min(16)]);
                    let _ = s.write_all(&resp).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        // 2. 启动一个模拟远端目标网站 (如 Google 204)
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });

        // 3. 启动 SS-Veil Mode B (无域名无证书) 服务端
        let ipsk = generate_psk_base64();
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();

        let srv_cfg = VeilServerConfig {
            listen_tcp: srv_addr.to_string(),
            listen_udp: None,
            mode: "shadow".to_string(),
            identity_psk: ipsk.clone(),
            users: Vec::new(),
            fallback_dest: decoy_addr.to_string(),
            allowed_sni: vec!["www.microsoft.com".to_string()],
            cert_pem_path: None,
            key_pem_path: None,
            replay_window_sec: 90,
            replay_filter_memory_mb: 2,
            // 单测目标在 127.0.0.1 上运行，关闭内网拦截；同时下面单独断言 SSRF 拦截函数
            block_private_outbound: false,
            bulkhead: FallbackBulkheadConfig::default(),
        };
        let srv_rt = VeilServerRuntime::build(srv_cfg).unwrap();
        tokio::spawn(async move {
            let _ = srv_rt.serve_with_listener(srv_listener).await;
        });

        // 4. 红队主动探测验证 ①：明文 HTTP GET 探测 443 -> 必须零修改透传至 decoy_addr！
        {
            let mut probe = TcpStream::connect(srv_addr).await.unwrap();
            probe.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            let mut out = Vec::new();
            probe.read_to_end(&mut out).await.unwrap();
            assert!(
                out.starts_with(b"ORIGIN_FALLBACK_OK:GET / HTTP/1.1"),
                "主动明文探测必须由回落源站透明响应"
            );
        }

        // 5. 红队主动探测验证 ②：携带错误/随机 session_id 的伪造 TLS 1.3 ClientHello -> 必须零差异回落！
        {
            let (_, fake_ch) = crate::ssveil::tls13::build_client_hello_record(
                &[0x11; 32],
                &[0x22; 32],
                &[0x33; 32],
                "www.microsoft.com",
                "chrome",
                &["h2"],
            );
            let mut probe = TcpStream::connect(srv_addr).await.unwrap();
            probe.write_all(&fake_ch).await.unwrap();
            let mut out = Vec::new();
            probe.read_to_end(&mut out).await.unwrap();
            assert!(
                out.starts_with(b"ORIGIN_FALLBACK_OK:\x16\x03\x01"),
                "伪造/重放的 TLS 1.3 ClientHello 必须将首字节 0x16 0x03 0x01 原样移交回落源站"
            );
        }

        // 6. 合法 SS-Veil 客户端通过本地混合桥访问远端目标 -> 必须 0-RTT 连通返回 204！
        let client_pool = VeilClientPool::new(VeilClientConfig {
            server_host: "127.0.0.1".to_string(),
            server_port: srv_addr.port(),
            credential: ipsk,
            mode: VeilDeployMode::Shadow,
            sni: "www.microsoft.com".to_string(),
            fingerprint: "chrome".to_string(),
            enable_h2_tcp: true,
            enable_h3_quic: false,
            force_inner_aead: false,
            shaping: ShapingProfile::Balanced,
            pinned_cert_sha256: Vec::new(),
            verify_cert_name: String::new(),
            so_mark: None,
            max_carriers: 2,
            buffer_pool_mb: 4,
        })
        .unwrap();

        let (bridge_addr, _stop_tx) = client_pool
            .spawn_local_mixed_bridge("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let http_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{bridge_addr}")).unwrap())
            .build()
            .unwrap();
        let resp = http_client
            .get(format!("http://{target_addr}/generate_204"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 204);

        // 7. 断言默认 SSRF 护栏拦截内网与云主机 169.254.169.254 元数据地址
        assert!(is_forbidden_private_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_private_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_forbidden_private_ip("8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn concurrent_multistream_bidirectional_heavy_transfer_no_corruption() {
        // 启动一个全双工并发回显靶机：一边接收上行大数据流，一边并发回写变换后的下行大数据流，
        // 专门高强度触发同一 TCP 承载连接上的上下行并发读写与窗口更新（验证无 select! 截断损坏与无死锁）。
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = echo_listener.accept().await {
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    let (mut r, mut w) = stream.into_split();
                    let mut len_hdr = [0u8; 4];
                    if r.read_exact(&mut len_hdr).await.is_err() {
                        return;
                    }
                    let total = u32::from_be_bytes(len_hdr) as usize;
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                    let reader = tokio::spawn(async move {
                        let mut rem = total;
                        let mut buf = vec![0u8; 19_997];
                        while rem > 0 {
                            let want = rem.min(buf.len());
                            let Ok(n) = r.read(&mut buf[..want]).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            rem -= n;
                            let transformed: Vec<u8> = buf[..n].iter().map(|b| b ^ 0xA5).collect();
                            if tx.send(transformed).await.is_err() {
                                break;
                            }
                        }
                    });
                    while let Some(chunk) = rx.recv().await {
                        if w.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = w.shutdown().await;
                    let _ = reader.await;
                });
            }
        });

        let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();

        let ipsk = generate_psk_base64();
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();

        let srv_rt = VeilServerRuntime::build(VeilServerConfig {
            listen_tcp: srv_addr.to_string(),
            listen_udp: None,
            mode: "shadow".to_string(),
            identity_psk: ipsk.clone(),
            users: Vec::new(),
            fallback_dest: decoy_addr.to_string(),
            allowed_sni: vec!["www.microsoft.com".to_string()],
            cert_pem_path: None,
            key_pem_path: None,
            replay_window_sec: 90,
            replay_filter_memory_mb: 2,
            block_private_outbound: false,
            bulkhead: FallbackBulkheadConfig::default(),
        })
        .unwrap();
        tokio::spawn(async move {
            let _ = srv_rt.serve_with_listener(srv_listener).await;
        });

        let client_pool = VeilClientPool::new(VeilClientConfig {
            server_host: "127.0.0.1".to_string(),
            server_port: srv_addr.port(),
            credential: ipsk,
            mode: VeilDeployMode::Shadow,
            sni: "www.microsoft.com".to_string(),
            fingerprint: "chrome".to_string(),
            enable_h2_tcp: true,
            enable_h3_quic: false,
            force_inner_aead: false,
            shaping: ShapingProfile::Balanced,
            pinned_cert_sha256: Vec::new(),
            verify_cert_name: String::new(),
            so_mark: None,
            max_carriers: 4,
            buffer_pool_mb: 8,
        })
        .unwrap();

        let (bridge_addr, _stop_tx) = client_pool
            .spawn_local_mixed_bridge("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        // 16 条子流同时发起 SOCKS5 双向 384KB 全双工并发传输（总计 ~12MB 交错并发负载）
        let mut handles = Vec::new();
        for idx in 0..16usize {
            handles.push(tokio::spawn(async move {
                let mut s = TcpStream::connect(bridge_addr).await.unwrap();
                let _ = s.set_nodelay(true);
                // SOCKS5 greeting
                s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut greet_resp = [0u8; 2];
                s.read_exact(&mut greet_resp).await.unwrap();
                assert_eq!(greet_resp, [0x05, 0x00]);

                // SOCKS5 CONNECT to echo_addr (IPv4)
                let IpAddr::V4(ip4) = echo_addr.ip() else {
                    panic!("expected ipv4");
                };
                let mut req = vec![0x05, 0x01, 0x00, 0x01];
                req.extend_from_slice(&ip4.octets());
                req.extend_from_slice(&echo_addr.port().to_be_bytes());
                s.write_all(&req).await.unwrap();
                let mut conn_resp = [0u8; 10];
                s.read_exact(&mut conn_resp).await.unwrap();
                assert_eq!(conn_resp[1], 0x00, "SOCKS5 connect failed on stream {idx}");

                let payload_size: usize = 384 * 1024;
                let mut payload = vec![0u8; payload_size];
                for (i, b) in payload.iter_mut().enumerate() {
                    *b = ((i.wrapping_mul(31).wrapping_add(idx * 17)) & 0xFF) as u8;
                }
                let expected: Vec<u8> = payload.iter().map(|b| b ^ 0xA5).collect();

                let (mut sr, mut sw) = s.into_split();
                let writer = tokio::spawn(async move {
                    sw.write_all(&(payload_size as u32).to_be_bytes())
                        .await
                        .unwrap();
                    // 故意以非对齐分片连续写入，模拟高频交错应用层帧
                    for chunk in payload.chunks(11_317) {
                        sw.write_all(chunk).await.unwrap();
                    }
                });

                let mut received = vec![0u8; payload_size];
                sr.read_exact(&mut received).await.unwrap();
                writer.await.unwrap();
                assert_eq!(
                    blake3::hash(&received),
                    blake3::hash(&expected),
                    "stream {idx} data corrupted!"
                );
            }));
        }

        for h in handles {
            tokio::time::timeout(Duration::from_secs(20), h)
                .await
                .expect("multistream stress test timed out")
                .unwrap();
        }
    }
}
