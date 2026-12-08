//! `SS-Veil` 客户端核心引擎：
//! - 拟态浏览器连接池（`2 ~ 4` 动态承载连接 + 随机流量/寿命 `CARRIER_GOAWAY` 无损软轮转）；
//! - 「大象流 / 老鼠流」双车道自动分舱隔离（防大文件下载队头阻塞网页/SSH/DNS）；
//! - `H2-TCP` + `H3-QUIC`（含 RFC 9221 原生不可靠 UDP Datagram）智能竞速与 UDP 阻断毫秒级熔断回退；
//! - 零空闲心跳特征的「按需死链检测（On-Demand DPD）」与秒级故障自愈；
//! - 本地 `127.0.0.1` 混合接入桥（同时支持 SOCKS5 `CONNECT`、SOCKS5 `UDP ASSOCIATE` 与 HTTP `CONNECT`）。

use crate::ssveil::crypto::{
    compute_exporter_verifiers, ct_eq_16, parse_credential_pair, ClientKeyMaterial,
    InnerAeadCipher, ShapingProfile,
};
use crate::ssveil::shaper::{sample_preface_target_len, StreamShaper};
use crate::ssveil::tls13::{
    client_handshake_tls13, ClientTls13Config, Tls13Stream, VeilDeployMode,
};
use crate::ssveil::wire::{
    BoundedSlabPool, FrameDecoder, TargetAddr, VeilFrame, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6,
    DEFAULT_INIT_WINDOW_KB, FLAG_ACK_REQ, FLAG_FIN, FRAME_CARRIER_CHAFF, FRAME_CARRIER_GOAWAY,
    FRAME_STREAM_DATA, FRAME_STREAM_FIN, FRAME_STREAM_RST, FRAME_STREAM_WINDOW,
    FRAME_UDP_ASSOC_DATA,
};
use rand::{Rng, RngCore};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Mutex, Notify, RwLock};

/// 大象流判定阈值：单子流累计下行+上行超过 512 KB 后将该承载连接标记为大流量车道
const ELEPHANT_FLOW_BYTES: usize = 512 * 1024;
/// 单条承载连接最大并发子流上限（对齐真实浏览器 H2 并发习惯）
const MAX_STREAMS_PER_CARRIER: usize = 24;

#[derive(Debug, Clone)]
pub struct VeilClientConfig {
    pub server_host: String,
    pub server_port: u16,
    pub credential: String,
    pub mode: VeilDeployMode,
    pub sni: String,
    pub fingerprint: String,
    pub enable_h2_tcp: bool,
    pub enable_h3_quic: bool,
    pub force_inner_aead: bool,
    pub shaping: ShapingProfile,
    pub pinned_cert_sha256: Vec<String>,
    pub verify_cert_name: String,
    pub so_mark: Option<u32>,
    pub max_carriers: usize,
    pub buffer_pool_mb: usize,
}

impl VeilClientConfig {
    pub fn effective_sni(&self) -> String {
        let s = self.sni.trim();
        if !s.is_empty() {
            s.to_string()
        } else {
            self.server_host.trim().trim_matches(['[', ']']).to_string()
        }
    }

    pub fn needs_inner_aead(&self) -> bool {
        self.force_inner_aead || self.mode == VeilDeployMode::Cdn
    }
}

enum DownlinkEvent {
    Data(Vec<u8>),
    Fin,
    Rst(u8),
    Window(u32),
}

/// 单条活跃 `H2-TCP` 承载连接句柄
struct TcpCarrierHandle {
    id: u64,
    tx: mpsc::Sender<VeilFrame>,
    streams: Arc<StdMutex<HashMap<u16, mpsc::Sender<DownlinkEvent>>>>,
    udp_assocs: Arc<StdMutex<HashMap<u16, mpsc::Sender<(Option<TargetAddr>, Vec<u8>)>>>>,
    next_stream_id: AtomicU16,
    next_udp_id: AtomicU16,
    active_streams: Arc<AtomicUsize>,
    inflight_waiting: Arc<AtomicUsize>,
    total_bytes: Arc<AtomicU64>,
    soft_quota_bytes: u64,
    created_at: Instant,
    soft_lifetime: Duration,
    last_rx_ms: Arc<AtomicU64>,
    is_bulk_lane: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    dead: Arc<AtomicBool>,
    boot_epoch: Instant,
}

impl TcpCarrierHandle {
    fn is_usable_for_new_stream(&self, prefer_fast_lane: bool) -> bool {
        if self.dead.load(Ordering::Acquire) || self.draining.load(Ordering::Acquire) {
            return false;
        }
        if self.created_at.elapsed() >= self.soft_lifetime
            || self.total_bytes.load(Ordering::Relaxed) >= self.soft_quota_bytes
        {
            self.draining.store(true, Ordering::Release);
            return false;
        }
        if self.active_streams.load(Ordering::Relaxed) >= MAX_STREAMS_PER_CARRIER {
            return false;
        }
        if prefer_fast_lane
            && self.is_bulk_lane.load(Ordering::Relaxed)
            && self.active_streams.load(Ordering::Relaxed) > 0
        {
            return false;
        }
        true
    }

    fn alloc_odd_stream_id(&self) -> Option<u16> {
        let id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        if id >= 65000 {
            self.draining.store(true, Ordering::Release);
            if id == u16::MAX {
                return None;
            }
        }
        Some(id)
    }

    fn now_rel_ms(&self) -> u64 {
        self.boot_epoch.elapsed().as_millis() as u64
    }
}

/// 单条活跃 `H3-QUIC` 承载连接句柄
struct QuicCarrierHandle {
    conn: quinn::Connection,
    created_at: Instant,
    soft_lifetime: Duration,
    dead: AtomicBool,
}

impl QuicCarrierHandle {
    fn is_usable(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
            && self.conn.close_reason().is_none()
            && self.created_at.elapsed() < self.soft_lifetime
    }
}

struct QuicBreakerState {
    consec_failures: u32,
    open_until: Option<Instant>,
}

/// `SS-Veil` 客户端连接池与双栈调度核心
pub struct VeilClientPool {
    cfg: VeilClientConfig,
    keys: ClientKeyMaterial,
    slab: Arc<BoundedSlabPool>,
    tcp_carriers: RwLock<Vec<Arc<TcpCarrierHandle>>>,
    tcp_dial_lock: Mutex<()>,
    quic_carrier: RwLock<Option<Arc<QuicCarrierHandle>>>,
    quic_dial_lock: Mutex<()>,
    quic_breaker: StdMutex<QuicBreakerState>,
    carrier_seq: AtomicU64,
    last_error: StdMutex<Option<String>>,
}

impl VeilClientPool {
    pub fn new(cfg: VeilClientConfig) -> Result<Arc<Self>, String> {
        let (ipsk, upsk) = parse_credential_pair(&cfg.credential)?;
        let keys = ClientKeyMaterial::new(&ipsk, upsk.as_ref());
        let slab = Arc::new(BoundedSlabPool::new_with_budget_mb(cfg.buffer_pool_mb));
        Ok(Arc::new(Self {
            cfg,
            keys,
            slab,
            tcp_carriers: RwLock::new(Vec::new()),
            tcp_dial_lock: Mutex::new(()),
            quic_carrier: RwLock::new(None),
            quic_dial_lock: Mutex::new(()),
            quic_breaker: StdMutex::new(QuicBreakerState {
                consec_failures: 0,
                open_until: None,
            }),
            carrier_seq: AtomicU64::new(1),
            last_error: StdMutex::new(None),
        }))
    }

    pub fn last_diagnostic_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    fn record_err(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(msg.into());
        }
    }

    fn should_try_quic(&self) -> bool {
        if !self.cfg.enable_h3_quic || self.cfg.mode == VeilDeployMode::Shadow {
            return false;
        }
        if let Ok(st) = self.quic_breaker.lock() {
            if let Some(until) = st.open_until {
                if Instant::now() < until {
                    return false;
                }
            }
        }
        true
    }

    fn on_quic_success(&self) {
        if let Ok(mut st) = self.quic_breaker.lock() {
            st.consec_failures = 0;
            st.open_until = None;
        }
    }

    fn on_quic_failure(&self) {
        if let Ok(mut st) = self.quic_breaker.lock() {
            st.consec_failures = st.consec_failures.saturating_add(1);
            if st.consec_failures >= 2 || !self.cfg.enable_h2_tcp {
                let shift = (st.consec_failures.saturating_sub(2)).min(4);
                let secs = (30u64 << shift).min(300);
                st.open_until = Some(Instant::now() + Duration::from_secs(secs));
            }
        }
    }

    /// 代理一条本地入站 TCP 字节流至远端 `target`（支持 0-RTT 首包应用数据捎带）
    pub async fn proxy_tcp_stream(
        self: &Arc<Self>,
        local_io: TcpStream,
        target: TargetAddr,
        initial_payload: &[u8],
    ) -> Result<(), String> {
        let _ = local_io.set_nodelay(true);

        // 1. 若 H3-QUIC 可用且熔断器闭合，优先走流间零队头阻塞的 QUIC 双向流；失败毫秒级无感切回 H2-TCP
        if self.should_try_quic() {
            match self.obtain_quic_carrier().await {
                Ok(qc) => {
                    if let Ok((send, recv)) = qc.conn.open_bi().await {
                        self.on_quic_success();
                        return self
                            .drive_quic_tcp_stream(local_io, send, recv, target, initial_payload)
                            .await;
                    } else {
                        qc.dead.store(true, Ordering::Release);
                        self.on_quic_failure();
                    }
                }
                Err(e) => {
                    self.on_quic_failure();
                    if !self.cfg.enable_h2_tcp {
                        self.record_err(&e);
                        return Err(e);
                    }
                }
            }
        }

        // 2. 主稳态 H2-TCP 拟态浏览器连接池路径（支持 0-RTT 首飞合并）
        self.proxy_via_tcp_pool(local_io, target, initial_payload)
            .await
    }

    async fn drive_quic_tcp_stream(
        &self,
        mut local_io: TcpStream,
        mut q_send: quinn::SendStream,
        mut q_recv: quinn::RecvStream,
        target: TargetAddr,
        initial_payload: &[u8],
    ) -> Result<(), String> {
        // 首包帧: [0x01][TargetAddr][InitialPayload]
        let mut open_hdr = Vec::with_capacity(32 + initial_payload.len());
        open_hdr.push(0x01);
        target.encode_into(&mut open_hdr)?;
        open_hdr.extend_from_slice(initial_payload);
        q_send
            .write_all(&open_hdr)
            .await
            .map_err(|e| format!("QUIC 写入 STREAM_OPEN 失败: {e}"))?;

        let (mut l_read, mut l_write) = local_io.split();
        let slab_up = Arc::clone(&self.slab);
        let slab_down = Arc::clone(&self.slab);

        let up = async move {
            let mut buf = slab_up.checkout(16384);
            loop {
                match l_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = q_send.finish();
                        break;
                    }
                    Ok(n) => {
                        if q_send.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = q_send.reset(0u32.into());
                        break;
                    }
                }
            }
            slab_up.checkin(buf);
        };

        let down = async move {
            let mut buf = slab_down.checkout(16384);
            loop {
                match q_recv.read(&mut buf).await {
                    Ok(Some(0)) | Ok(None) => {
                        let _ = l_write.shutdown().await;
                        break;
                    }
                    Ok(Some(n)) => {
                        if l_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            slab_down.checkin(buf);
        };

        tokio::join!(up, down);
        Ok(())
    }

    async fn proxy_via_tcp_pool(
        self: &Arc<Self>,
        mut local_io: TcpStream,
        target: TargetAddr,
        initial_payload: &[u8],
    ) -> Result<(), String> {
        let mut shaper = StreamShaper::new(self.cfg.shaping, false);

        // 先尝试从池中选取一条低队列交互车道承载连接；若池为空则在新建 TLS 1.3 握手时直接 0-RTT 捎带首帧！
        let (carrier, stream_id, rx_ev, opened_in_0rtt) =
            match self.pick_existing_tcp_carrier(true).await {
                Some(c) => {
                    let Some(sid) = c.alloc_odd_stream_id() else {
                        c.draining.store(true, Ordering::Release);
                        return Box::pin(self.proxy_via_tcp_pool(local_io, target, initial_payload))
                            .await;
                    };
                    let (ev_tx, ev_rx) = mpsc::channel(64);
                    c.streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(sid, ev_tx);
                    c.active_streams.fetch_add(1, Ordering::Relaxed);
                    c.inflight_waiting.fetch_add(1, Ordering::Relaxed);
                    (c, sid, ev_rx, false)
                }
                None => {
                    let _dial_guard = self.tcp_dial_lock.lock().await;
                    if let Some(c) = self.pick_existing_tcp_carrier(false).await {
                        drop(_dial_guard);
                        let sid = c.alloc_odd_stream_id().unwrap_or(1);
                        let (ev_tx, ev_rx) = mpsc::channel(64);
                        c.streams
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(sid, ev_tx);
                        c.active_streams.fetch_add(1, Ordering::Relaxed);
                        c.inflight_waiting.fetch_add(1, Ordering::Relaxed);
                        (c, sid, ev_rx, false)
                    } else {
                        // 冷启动 0-RTT：构造首条 STREAM_OPEN (StreamID = 1)，随 ClientFinished 同一个 TCP 包发出！
                        let sid = 1u16;
                        let mut tmp_addr = Vec::with_capacity(32);
                        target.encode_into(&mut tmp_addr)?;
                        let raw_open_len = 6 + 2 + tmp_addr.len() + initial_payload.len();
                        let (pad_len, nodelay) =
                            shaper.plan_open_padding(raw_open_len, initial_payload);
                        let open_frame = VeilFrame::stream_open(
                            sid,
                            DEFAULT_INIT_WINDOW_KB,
                            &target,
                            initial_payload,
                            pad_len,
                            nodelay,
                        )?;
                        let (ev_tx, ev_rx) = mpsc::channel(64);
                        let c = match self
                            .dial_new_tcp_carrier(Some((sid, open_frame, ev_tx)))
                            .await
                        {
                            Ok(c) => c,
                            Err(e) => {
                                self.record_err(&e);
                                return Err(e);
                            }
                        };
                        self.tcp_carriers.write().await.push(Arc::clone(&c));
                        drop(_dial_guard);
                        (c, sid, ev_rx, true)
                    }
                }
            };

        if !opened_in_0rtt {
            let mut tmp_addr = Vec::with_capacity(32);
            target.encode_into(&mut tmp_addr)?;
            let raw_open_len = 6 + 2 + tmp_addr.len() + initial_payload.len();
            let (pad_len, nodelay) = shaper.plan_open_padding(raw_open_len, initial_payload);
            let open_frame = VeilFrame::stream_open(
                stream_id,
                DEFAULT_INIT_WINDOW_KB,
                &target,
                initial_payload,
                pad_len,
                nodelay,
            )?;
            if carrier.tx.send(open_frame).await.is_err() {
                self.cleanup_stream_slot(&carrier, stream_id, true);
                return Err("承载连接发送队列已关闭".to_string());
            }
        }

        // 双向转发 + 流级信用窗口背压 + 大象流自动识别分舱
        let send_credit = Arc::new(AtomicUsize::new((DEFAULT_INIT_WINDOW_KB as usize) * 1024));
        let credit_notify = Arc::new(Notify::new());
        let waiting_first_rx = Arc::new(AtomicBool::new(true));
        let stream_bytes = Arc::new(AtomicUsize::new(initial_payload.len()));

        let (mut l_read, mut l_write) = local_io.split();
        let tx_up = carrier.tx.clone();
        let tx_win = carrier.tx.clone();
        let slab_up = Arc::clone(&self.slab);
        let send_credit_up = Arc::clone(&send_credit);
        let credit_notify_up = Arc::clone(&credit_notify);
        let stream_bytes_up = Arc::clone(&stream_bytes);
        let is_bulk_up = Arc::clone(&carrier.is_bulk_lane);
        let total_carrier_up = Arc::clone(&carrier.total_bytes);
        let dead_flag = Arc::clone(&carrier.dead);

        let uplink = async move {
            let mut buf = slab_up.checkout(16384);
            loop {
                match l_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = tx_up.send(VeilFrame::stream_fin(stream_id)).await;
                        break;
                    }
                    Ok(n) => {
                        // 流级背压等待：若对端接收信用耗尽则暂停读取本地套接字，防止内存堆积
                        while send_credit_up.load(Ordering::Acquire) == 0 {
                            if dead_flag.load(Ordering::Acquire) {
                                slab_up.checkin(buf);
                                return;
                            }
                            let _ = tokio::time::timeout(
                                Duration::from_millis(200),
                                credit_notify_up.notified(),
                            )
                            .await;
                        }
                        let _ = send_credit_up.fetch_update(
                            Ordering::AcqRel,
                            Ordering::Acquire,
                            |cur| Some(cur.saturating_sub(n)),
                        );

                        let cum = stream_bytes_up.fetch_add(n, Ordering::Relaxed) + n;
                        if cum >= ELEPHANT_FLOW_BYTES {
                            is_bulk_up.store(true, Ordering::Relaxed);
                        }
                        total_carrier_up.fetch_add(n as u64, Ordering::Relaxed);

                        let shaped = shaper.shape_data(stream_id, &buf[..n], false);
                        for f in shaped.frames {
                            if tx_up.send(f).await.is_err() {
                                slab_up.checkin(buf);
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        let _ = tx_up.send(VeilFrame::stream_rst(stream_id, 0x00)).await;
                        break;
                    }
                }
            }
            slab_up.checkin(buf);
        };

        let send_credit_down = Arc::clone(&send_credit);
        let credit_notify_down = Arc::clone(&credit_notify);
        let waiting_flag_down = Arc::clone(&waiting_first_rx);
        let inflight_counter = Arc::clone(&carrier.inflight_waiting);
        let stream_bytes_down = Arc::clone(&stream_bytes);
        let is_bulk_down = Arc::clone(&carrier.is_bulk_lane);
        let total_carrier_down = Arc::clone(&carrier.total_bytes);

        let downlink = async move {
            let mut rx_ev = rx_ev;
            let mut unacked_win: u32 = 0;
            let win_batch_threshold: u32 = ((DEFAULT_INIT_WINDOW_KB as u32) * 1024) / 2;

            while let Some(ev) = rx_ev.recv().await {
                if waiting_flag_down.swap(false, Ordering::AcqRel) {
                    inflight_counter.fetch_sub(1, Ordering::Relaxed);
                }
                match ev {
                    DownlinkEvent::Data(chunk) => {
                        let clen = chunk.len();
                        let cum = stream_bytes_down.fetch_add(clen, Ordering::Relaxed) + clen;
                        if cum >= ELEPHANT_FLOW_BYTES {
                            is_bulk_down.store(true, Ordering::Relaxed);
                        }
                        total_carrier_down.fetch_add(clen as u64, Ordering::Relaxed);

                        if l_write.write_all(&chunk).await.is_err() {
                            let _ = tx_win.send(VeilFrame::stream_rst(stream_id, 0x00)).await;
                            break;
                        }
                        unacked_win = unacked_win.saturating_add(clen as u32);
                        if unacked_win >= win_batch_threshold {
                            let _ = tx_win
                                .send(VeilFrame::stream_window(stream_id, unacked_win))
                                .await;
                            unacked_win = 0;
                        }
                    }
                    DownlinkEvent::Window(inc) => {
                        send_credit_down.fetch_add(inc as usize, Ordering::AcqRel);
                        credit_notify_down.notify_waiters();
                    }
                    DownlinkEvent::Fin => {
                        let _ = l_write.shutdown().await;
                        break;
                    }
                    DownlinkEvent::Rst(_) => {
                        break;
                    }
                }
            }
            // 确保唤醒可能阻塞在背压上的 uplink
            send_credit_down.fetch_add(1024 * 1024, Ordering::AcqRel);
            credit_notify_down.notify_waiters();
        };

        tokio::join!(uplink, downlink);
        let still_waiting = waiting_first_rx.swap(false, Ordering::AcqRel);
        self.cleanup_stream_slot(&carrier, stream_id, still_waiting);
        Ok(())
    }

    fn cleanup_stream_slot(
        &self,
        carrier: &Arc<TcpCarrierHandle>,
        stream_id: u16,
        decrement_waiting: bool,
    ) {
        carrier
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream_id);
        carrier.active_streams.fetch_sub(1, Ordering::Relaxed);
        if decrement_waiting {
            carrier.inflight_waiting.fetch_sub(1, Ordering::Relaxed);
        }
    }

    async fn pick_existing_tcp_carrier(
        &self,
        prefer_fast_lane: bool,
    ) -> Option<Arc<TcpCarrierHandle>> {
        let mut guard = self.tcp_carriers.write().await;
        // 顺手清理已完全排空退役或死掉的承载连接
        guard.retain(|c| {
            !c.dead.load(Ordering::Acquire)
                && !(c.draining.load(Ordering::Acquire)
                    && c.active_streams.load(Ordering::Relaxed) == 0)
        });

        let pick = guard
            .iter()
            .filter(|c| c.is_usable_for_new_stream(prefer_fast_lane))
            .min_by_key(|c| c.active_streams.load(Ordering::Relaxed))
            .cloned();

        if pick.is_some() {
            return pick;
        }

        // 若已达到连接池最大连接数上限，则放宽大象流分舱约束复用负载最低的连接
        if prefer_fast_lane && guard.len() >= self.cfg.max_carriers.max(1) {
            return guard
                .iter()
                .filter(|c| c.is_usable_for_new_stream(false))
                .min_by_key(|c| c.active_streams.load(Ordering::Relaxed))
                .cloned();
        }
        None
    }

    /// 新建一条 `H2-TCP` 拟态浏览器 TLS 1.3 承载连接（支持在 `ClientFinished` 同包捎带首个 `STREAM_OPEN`）
    async fn dial_new_tcp_carrier(
        &self,
        initial_open: Option<(u16, VeilFrame, mpsc::Sender<DownlinkEvent>)>,
    ) -> Result<Arc<TcpCarrierHandle>, String> {
        let remote_addr = resolve_host_port(&self.cfg.server_host, self.cfg.server_port).await?;
        let tcp = connect_marked_tcp(remote_addr, self.cfg.so_mark, Duration::from_secs(6)).await?;

        let inner_aead = self.cfg.needs_inner_aead();
        let tls_cfg = ClientTls13Config {
            sni: self.cfg.effective_sni(),
            fingerprint: self.cfg.fingerprint.clone(),
            mode: self.cfg.mode,
            pinned_cert_sha256: self.cfg.pinned_cert_sha256.clone(),
            verify_cert_name: self.cfg.verify_cert_name.clone(),
            inner_aead,
            profile: self.cfg.shaping,
            keys: self.keys.clone(),
        };

        // 先构造待在 ClientFinished 后紧随发出的应用层首包（因为 TLS Exporter 需在收到 ServerFinished 后才能算出，
        // 为兼顾 TLS Exporter 绑定与 0-RTT 首飞，我们先完成 TLS 握手拿到 Exporter，再在单次 write_app_data 发出
        // Veil-Preface + Initial STREAM_OPEN，依然保持 0 额外应用层握手 RTT！）
        let mut tls_stream = tokio::time::timeout(
            Duration::from_secs(8),
            client_handshake_tls13(tcp, &tls_cfg, &[]),
        )
        .await
        .map_err(|_| "SS-Veil TLS 1.3 握手超时".to_string())??;

        let (c_verify, expected_s_verify) =
            compute_exporter_verifiers(&self.keys.auth_key, &tls_stream.exporter_64);

        let mut preface_and_open = Vec::with_capacity(512);
        preface_and_open.extend_from_slice(&c_verify);
        // CarrierMeta (8B): "SV" || max_streams(2B) || init_win_kb(2B) || flags(2B)
        preface_and_open.extend_from_slice(b"SV");
        preface_and_open.extend_from_slice(&(MAX_STREAMS_PER_CARRIER as u16).to_be_bytes());
        preface_and_open.extend_from_slice(&DEFAULT_INIT_WINDOW_KB.to_be_bytes());
        preface_and_open.extend_from_slice(&0u16.to_be_bytes());

        let mut c2s_inner: Option<InnerAeadCipher> = None;
        if inner_aead {
            let mut c_salt = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut c_salt);
            preface_and_open.extend_from_slice(&c_salt);
            c2s_inner = Some(InnerAeadCipher::new(
                "ss-veil-v1-inner-c2s",
                &self.keys.auth_key,
                &c_salt,
            ));
        }

        let streams_map: Arc<StdMutex<HashMap<u16, mpsc::Sender<DownlinkEvent>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let udp_map: Arc<StdMutex<HashMap<u16, mpsc::Sender<(Option<TargetAddr>, Vec<u8>)>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let active_streams = Arc::new(AtomicUsize::new(0));
        let inflight_waiting = Arc::new(AtomicUsize::new(0));
        let mut next_sid_start = 1u16;

        let mut first_inner_frames = Vec::with_capacity(512);
        if let Some((sid, open_frame, ev_tx)) = initial_open {
            streams_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(sid, ev_tx);
            active_streams.store(1, Ordering::Relaxed);
            inflight_waiting.store(1, Ordering::Relaxed);
            next_sid_start = sid + 2;
            open_frame.encode_into(&mut first_inner_frames);
        }

        // Phase 0 连接首飞长度对齐浏览器 H2 Preface + HEADERS 分布
        let target_preface = sample_preface_target_len(self.cfg.shaping);
        if preface_and_open.len() + first_inner_frames.len() < target_preface {
            let deficit = target_preface - (preface_and_open.len() + first_inner_frames.len());
            VeilFrame::carrier_chaff(deficit.saturating_sub(6), false)
                .encode_into(&mut first_inner_frames);
        }

        if let Some(cipher) = c2s_inner.as_mut() {
            let enc = cipher.seal_chunk(&first_inner_frames);
            preface_and_open.extend_from_slice(&enc);
        } else {
            preface_and_open.extend_from_slice(&first_inner_frames);
        }

        tls_stream
            .write_app_data(&preface_and_open)
            .await
            .map_err(|e| format!("发送 Veil-Preface 首飞数据失败: {e}"))?;

        let (tx, rx) = mpsc::channel::<VeilFrame>(256);
        let mut rng = rand::thread_rng();
        let soft_mb = rng.gen_range(24u64..=96u64);
        let soft_secs = rng.gen_range(240u64..=720u64);
        let boot_epoch = Instant::now();

        let handle = Arc::new(TcpCarrierHandle {
            id: self.carrier_seq.fetch_add(1, Ordering::Relaxed),
            tx: tx.clone(),
            streams: Arc::clone(&streams_map),
            udp_assocs: Arc::clone(&udp_map),
            next_stream_id: AtomicU16::new(next_sid_start),
            next_udp_id: AtomicU16::new(2),
            active_streams: Arc::clone(&active_streams),
            inflight_waiting: Arc::clone(&inflight_waiting),
            total_bytes: Arc::new(AtomicU64::new(preface_and_open.len() as u64)),
            soft_quota_bytes: soft_mb * 1024 * 1024,
            created_at: boot_epoch,
            soft_lifetime: Duration::from_secs(soft_secs),
            last_rx_ms: Arc::new(AtomicU64::new(0)),
            is_bulk_lane: Arc::new(AtomicBool::new(false)),
            draining: Arc::new(AtomicBool::new(false)),
            dead: Arc::new(AtomicBool::new(false)),
            boot_epoch,
        });

        spawn_tcp_carrier_worker(
            Arc::clone(&handle),
            tls_stream,
            rx,
            self.keys.auth_key,
            expected_s_verify,
            inner_aead,
            c2s_inner,
        );

        Ok(handle)
    }

    /// 获取或新建 `H3-QUIC` 承载连接（带 `EXPORTER-ss-veil-v1` + `BLAKE3` 隐式令牌双向认证）
    async fn obtain_quic_carrier(&self) -> Result<Arc<QuicCarrierHandle>, String> {
        if let Some(existing) = self.quic_carrier.read().await.as_ref().cloned() {
            if existing.is_usable() {
                return Ok(existing);
            }
        }
        let _guard = self.quic_dial_lock.lock().await;
        if let Some(existing) = self.quic_carrier.read().await.as_ref().cloned() {
            if existing.is_usable() {
                return Ok(existing);
            }
        }

        let remote_addr = resolve_host_port(&self.cfg.server_host, self.cfg.server_port).await?;
        let std_udp = bind_marked_std_udp(remote_addr.is_ipv6(), self.cfg.so_mark)?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = if !self.cfg.pinned_cert_sha256.is_empty() {
            let verifier = Arc::new(PinnedQuicVerifier {
                pins: self.cfg.pinned_cert_sha256.clone(),
            });
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| format!("QUIC 配置失败: {e}"))?;
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            Duration::from_secs(120)
                .try_into()
                .expect("valid idle timeout"),
        ));
        transport.datagram_receive_buffer_size(Some(256 * 1024));
        transport.datagram_send_buffer_size(256 * 1024);

        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(transport));

        let runtime = quinn::default_runtime().ok_or_else(|| "Tokio runtime 不可用".to_string())?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_udp,
            runtime,
        )
        .map_err(|e| format!("创建 QUIC Endpoint 失败: {e}"))?;
        endpoint.set_default_client_config(client_cfg);

        let sni = self.cfg.effective_sni();
        let connecting = endpoint
            .connect(remote_addr, &sni)
            .map_err(|e| format!("发起 QUIC 连接失败: {e}"))?;
        let conn = tokio::time::timeout(Duration::from_millis(1600), connecting)
            .await
            .map_err(|_| "QUIC H3 握手超时".to_string())?
            .map_err(|e| format!("QUIC H3 握手失败: {e}"))?;

        let mut exp64 = [0u8; 64];
        conn.export_keying_material(&mut exp64, b"EXPORTER-ss-veil-v1", b"")
            .map_err(|_| "导出 QUIC TLS Exporter 失败".to_string())?;

        // 打开首条控制流完成 BLAKE3 隐式令牌认证与 ServerVerify 双向确认
        let (mut auth_tx, mut auth_rx) = conn
            .open_bi()
            .await
            .map_err(|e| format!("打开 QUIC 认证流失败: {e}"))?;
        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        let token = self.keys.seal_session_id(
            &nonce,
            &sni,
            &exp64[0..32],
            false,
            self.cfg.shaping,
        );
        let mut auth_msg = [0u8; 65];
        auth_msg[0] = 0x56; // 'V' control preface magic
        auth_msg[1..33].copy_from_slice(&nonce);
        auth_msg[33..65].copy_from_slice(&token);
        auth_tx
            .write_all(&auth_msg)
            .await
            .map_err(|e| format!("发送 QUIC 认证令牌失败: {e}"))?;

        let mut s_reply = [0u8; 16];
        tokio::time::timeout(Duration::from_millis(1500), auth_rx.read_exact(&mut s_reply))
            .await
            .map_err(|_| "等待服务端 QUIC 认证确认超时".to_string())?
            .map_err(|e| format!("读取服务端 QUIC 认证确认失败: {e}"))?;

        let (_, expected_sv) = compute_exporter_verifiers(&self.keys.auth_key, &exp64);
        if !ct_eq_16(&s_reply, &expected_sv) {
            conn.close(0u32.into(), b"verify_mismatch");
            return Err("服务端 QUIC Exporter 双向校验不匹配".to_string());
        }

        let soft_secs = rand::thread_rng().gen_range(240u64..=720u64);
        let handle = Arc::new(QuicCarrierHandle {
            conn,
            created_at: Instant::now(),
            soft_lifetime: Duration::from_secs(soft_secs),
            dead: AtomicBool::new(false),
        });
        *self.quic_carrier.write().await = Some(Arc::clone(&handle));
        Ok(handle)
    }

    /// 绑定并运行本地 `127.0.0.1:<port>` SOCKS5 (TCP + UDP ASSOCIATE) + HTTP CONNECT 混合代理桥！
    /// 返回 `(实际绑定的本地 SocketAddr, 优雅停止触发器)`。
    pub async fn spawn_local_mixed_bridge(
        self: &Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, oneshot::Sender<()>), String> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("绑定本地 SS-Veil 桥接端口 {bind_addr} 失败: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("读取本地桥接地址失败: {e}"))?;

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let pool = Arc::clone(self);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let p = Arc::clone(&pool);
                        tokio::spawn(async move {
                            let _ = handle_local_bridge_conn(p, stream).await;
                        });
                    }
                }
            }
        });

        Ok((local_addr, stop_tx))
    }
}

/// 驱动单条 `H2-TCP` 承载连接的全双工读写循环 + 按需死链活性探测（On-Demand DPD，空闲零心跳）
fn spawn_tcp_carrier_worker(
    handle: Arc<TcpCarrierHandle>,
    mut tls_stream: Tls13Stream<TcpStream>,
    mut rx_out: mpsc::Receiver<VeilFrame>,
    auth_key: [u8; 32],
    expected_s_verify: [u8; 16],
    inner_aead: bool,
    mut c2s_inner: Option<InnerAeadCipher>,
) {
    tokio::spawn(async move {
        let mut decoder = FrameDecoder::new();
        let mut s2c_inner: Option<InnerAeadCipher> = None;
        let mut inner_rx_raw = Vec::new();
        let mut verified_server_preface = false;
        let mut preface_accum = Vec::with_capacity(64);

        let mut dpd_ticker = tokio::time::interval(Duration::from_millis(600));
        dpd_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut probe_sent_at: Option<Instant> = None;

        // 空闲关闭计时：完全无活跃流且闲置满随机 90..150s 时像真实浏览器一样优雅发 close_notify 关闭
        let idle_limit = Duration::from_secs(rand::thread_rng().gen_range(90..=150));
        let mut last_activity = Instant::now();

        loop {
            tokio::select! {
                biased;

                // 1. 下行读取与帧分发
                in_res = tls_stream.read_app_data() => {
                    let Ok(Some(mut chunk)) = in_res else {
                        break;
                    };
                    last_activity = Instant::now();
                    handle.last_rx_ms.store(handle.now_rel_ms(), Ordering::Release);
                    probe_sent_at = None;

                    if !verified_server_preface {
                        preface_accum.extend_from_slice(&chunk);
                        let needed = if inner_aead { 48 } else { 16 };
                        if preface_accum.len() < needed {
                            continue;
                        }
                        let mut sv = [0u8; 16];
                        sv.copy_from_slice(&preface_accum[0..16]);
                        if !ct_eq_16(&sv, &expected_s_verify) {
                            break;
                        }
                        if inner_aead {
                            let mut s_salt = [0u8; 32];
                            s_salt.copy_from_slice(&preface_accum[16..48]);
                            s2c_inner = Some(InnerAeadCipher::new(
                                "ss-veil-v1-inner-s2c",
                                &auth_key,
                                &s_salt,
                            ));
                        }
                        verified_server_preface = true;
                        chunk = preface_accum.split_off(needed);
                        preface_accum.clear();
                    }

                    if !chunk.is_empty() {
                        if let Some(cipher) = s2c_inner.as_mut() {
                            inner_rx_raw.extend_from_slice(&chunk);
                            let mut ok = true;
                            while inner_rx_raw.len() >= 2 {
                                let clen = u16::from_be_bytes([inner_rx_raw[0], inner_rx_raw[1]]) as usize;
                                if inner_rx_raw.len() < 2 + clen {
                                    break;
                                }
                                let hdr = [inner_rx_raw[0], inner_rx_raw[1]];
                                let mut body: Vec<u8> = inner_rx_raw.drain(0..2 + clen).skip(2).collect();
                                match cipher.open_chunk(hdr, &mut body) {
                                    Ok(plen) => decoder.feed(&body[..plen]),
                                    Err(()) => {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if !ok {
                                break;
                            }
                        } else {
                            decoder.feed(&chunk);
                        }
                    }

                    while let Ok(Some(frame)) = decoder.next_frame() {
                        dispatch_client_downlink_frame(&handle, frame).await;
                    }
                }

                // 2. 上行批量合并写入（减少系统调用与小 TLS 记录开销）
                Some(first_frame) = rx_out.recv() => {
                    last_activity = Instant::now();
                    let mut batch_bytes = Vec::with_capacity(4096);
                    first_frame.encode_into(&mut batch_bytes);
                    while batch_bytes.len() < 16384 {
                        match rx_out.try_recv() {
                            Ok(next_f) => next_f.encode_into(&mut batch_bytes),
                            Err(_) => break,
                        }
                    }
                    let wire_payload = if let Some(cipher) = c2s_inner.as_mut() {
                        cipher.seal_chunk(&batch_bytes)
                    } else {
                        batch_bytes
                    };
                    if tls_stream.write_app_data(&wire_payload).await.is_err() {
                        break;
                    }
                }

                // 3. 按需死链活性探测（仅当存在挂起待响应请求时触发，纯空闲期绝不发任何心跳！）
                _ = dpd_ticker.tick() => {
                    let active = handle.active_streams.load(Ordering::Relaxed);
                    let waiting = handle.inflight_waiting.load(Ordering::Relaxed);

                    if active == 0 && last_activity.elapsed() >= idle_limit {
                        handle.draining.store(true, Ordering::Release);
                        let _ = tls_stream.send_close_notify().await;
                        break;
                    }

                    if let Some(sent_t) = probe_sent_at {
                        if sent_t.elapsed() >= Duration::from_millis(1300) {
                            // 按需探测超时未获响应 -> 立即裁定死链并驱逐！
                            break;
                        }
                    } else if waiting > 0 {
                        let last_rx = handle.last_rx_ms.load(Ordering::Acquire);
                        let silent_ms = handle.now_rel_ms().saturating_sub(last_rx);
                        if silent_ms >= 1800 {
                            handle.draining.store(true, Ordering::Release);
                            probe_sent_at = Some(Instant::now());
                            let chaff_len = rand::thread_rng().gen_range(64..=240);
                            let probe = VeilFrame::carrier_chaff(chaff_len, true).to_bytes();
                            let out = if let Some(cipher) = c2s_inner.as_mut() {
                                cipher.seal_chunk(&probe)
                            } else {
                                probe
                            };
                            if tls_stream.write_app_data(&out).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // 退出清理：广播关闭所有残留子流通道，避免本地请求无限挂起
        handle.dead.store(true, Ordering::Release);
        handle.draining.store(true, Ordering::Release);
        handle
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        handle
            .udp_assocs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    });
}

async fn dispatch_client_downlink_frame(handle: &Arc<TcpCarrierHandle>, frame: VeilFrame) {
    match frame.frame_type {
        FRAME_STREAM_DATA => {
            let fin = (frame.flags & FLAG_FIN) != 0;
            let tx_opt = handle
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&frame.stream_id)
                .cloned();
            if let Some(tx) = tx_opt {
                if !frame.payload.is_empty() {
                    let _ = tx.send(DownlinkEvent::Data(frame.payload)).await;
                }
                if fin {
                    let _ = tx.send(DownlinkEvent::Fin).await;
                }
            }
        }
        FRAME_STREAM_FIN => {
            let tx_opt = handle
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&frame.stream_id)
                .cloned();
            if let Some(tx) = tx_opt {
                let _ = tx.send(DownlinkEvent::Fin).await;
            }
        }
        FRAME_STREAM_RST => {
            let code = frame.payload.first().copied().unwrap_or(0);
            let tx_opt = handle
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&frame.stream_id);
            if let Some(tx) = tx_opt {
                let _ = tx.send(DownlinkEvent::Rst(code)).await;
            }
        }
        FRAME_STREAM_WINDOW => {
            if frame.payload.len() >= 4 {
                let inc = u32::from_be_bytes([
                    frame.payload[0],
                    frame.payload[1],
                    frame.payload[2],
                    frame.payload[3],
                ]);
                let tx_opt = handle
                    .streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&frame.stream_id)
                    .cloned();
                if let Some(tx) = tx_opt {
                    let _ = tx.send(DownlinkEvent::Window(inc)).await;
                }
            }
        }
        FRAME_UDP_ASSOC_DATA => {
            if let Ok((addr_opt, dgram)) = VeilFrame::parse_udp_datagram(&frame.payload) {
                let tx_opt = handle
                    .udp_assocs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&frame.stream_id)
                    .cloned();
                if let Some(tx) = tx_opt {
                    let _ = tx.try_send((addr_opt, dgram.to_vec()));
                }
            }
        }
        FRAME_CARRIER_GOAWAY => {
            handle.draining.store(true, Ordering::Release);
        }
        FRAME_CARRIER_CHAFF => {
            if (frame.flags & FLAG_ACK_REQ) != 0 {
                let len = rand::thread_rng().gen_range(64..=320);
                let _ = handle.tx.try_send(VeilFrame::carrier_chaff(len, false));
            }
        }
        _ => {}
    }
}

// ======================= 本地混合 SOCKS5 (TCP + UDP) & HTTP CONNECT 桥 =======================

async fn handle_local_bridge_conn(pool: Arc<VeilClientPool>, stream: TcpStream) -> Result<(), String> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut first))
        .await
        .map_err(|_| "本地握手超时".to_string())?
        .map_err(|e| format!("读取本地首字节失败: {e}"))?;
    if n == 0 {
        return Ok(());
    }

    if first[0] == 0x05 {
        handle_socks5_inbound(pool, stream).await
    } else {
        handle_http_proxy_inbound(pool, stream).await
    }
}

async fn handle_socks5_inbound(pool: Arc<VeilClientPool>, mut stream: TcpStream) -> Result<(), String> {
    let mut hdr = [0u8; 2];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("SOCKS5 头错误: {e}"))?;
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| format!("SOCKS5 方法读取失败: {e}"))?;
    // 回复无需认证 (0x05 0x00)
    stream
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| format!("SOCKS5 响应失败: {e}"))?;

    let mut req_head = [0u8; 4];
    stream
        .read_exact(&mut req_head)
        .await
        .map_err(|e| format!("SOCKS5 请求头失败: {e}"))?;
    if req_head[0] != 0x05 {
        return Err("无效的 SOCKS5 版本".to_string());
    }
    let cmd = req_head[1];
    let atyp = req_head[3];
    let target = read_socks5_addr(&mut stream, atyp).await?;

    match cmd {
        0x01 => {
            // TCP CONNECT
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .map_err(|e| format!("SOCKS5 CONNECT 应答失败: {e}"))?;

            // 尝试非阻塞微等 1ms 嗅探首包应用数据（如浏览器 TLS ClientHello 或 HTTP 请求），以激活 0-RTT 捎带！
            let mut init_buf = [0u8; 4096];
            let init_len = match tokio::time::timeout(
                Duration::from_millis(2),
                stream.read(&mut init_buf),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => n,
                _ => 0,
            };

            pool.proxy_tcp_stream(stream, target, &init_buf[..init_len])
                .await
        }
        0x03 => {
            // SOCKS5 UDP ASSOCIATE（供 Xray-core 转发 DNS / QUIC / 游戏 Full-Cone UDP 流量！）
            handle_socks5_udp_associate(pool, stream).await
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(format!("不支持的 SOCKS5 命令: 0x{cmd:02x}"))
        }
    }
}

async fn handle_socks5_udp_associate(
    pool: Arc<VeilClientPool>,
    mut tcp_ctrl: TcpStream,
) -> Result<(), String> {
    let udp_sock = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("绑定本地 UDP Associate 失败: {e}"))?,
    );
    let local_udp_addr = udp_sock
        .local_addr()
        .map_err(|e| format!("读取本地 UDP 端口失败: {e}"))?;

    let mut reply = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
    reply.extend_from_slice(&local_udp_addr.port().to_be_bytes());
    tcp_ctrl
        .write_all(&reply)
        .await
        .map_err(|e| format!("回复 UDP Associate 失败: {e}"))?;

    // 若 H3-QUIC 可用则走 RFC 9221 零重传延迟原生 Datagram；否则无缝回退走 H2-TCP 压缩头部 UDP_ASSOC_DATA 帧！
    if pool.should_try_quic() {
        if let Ok(qc) = pool.obtain_quic_carrier().await {
            if qc.conn.max_datagram_size().is_some() {
                pool.on_quic_success();
                return drive_quic_udp_associate(tcp_ctrl, udp_sock, qc).await;
            }
        }
    }

    // H2-TCP 压缩头部 UDP 封装回退路径
    let carrier = match pool.pick_existing_tcp_carrier(true).await {
        Some(c) => c,
        None => {
            let _g = pool.tcp_dial_lock.lock().await;
            let c = pool.dial_new_tcp_carrier(None).await?;
            pool.tcp_carriers.write().await.push(Arc::clone(&c));
            c
        }
    };
    let assoc_id = carrier.next_udp_id.fetch_add(2, Ordering::Relaxed);
    let (u_tx, mut u_rx) = mpsc::channel::<(Option<TargetAddr>, Vec<u8>)>(128);
    carrier
        .udp_assocs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(assoc_id, u_tx);

    let mut client_udp_peer: Option<SocketAddr> = None;
    let mut last_up_target: Option<TargetAddr> = None;
    let mut last_down_target: Option<TargetAddr> = None;
    let mut ubuf = vec![0u8; 4096];
    let mut ctrl_buf = [0u8; 16];

    loop {
        tokio::select! {
            // SOCKS5 规范：控制 TCP 连接一旦断开，立即回收 UDP 关联
            n = tcp_ctrl.read(&mut ctrl_buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = udp_sock.recv_from(&mut ubuf) => {
                let Ok((n, src)) = res else { break };
                client_udp_peer = Some(src);
                if let Ok((dst, payload)) = parse_socks5_udp_packet(&ubuf[..n]) {
                    // 压缩头部优化：连续发往同一目标的后续 UDP 包自动省略目标地址头！
                    let send_addr = if last_up_target.as_ref() == Some(&dst) {
                        None
                    } else {
                        last_up_target = Some(dst.clone());
                        Some(&dst)
                    };
                    let pad = if payload.len() < 64 {
                        rand::thread_rng().gen_range(16..=64)
                    } else {
                        0
                    };
                    if let Ok(frame) = VeilFrame::udp_datagram(assoc_id, send_addr, payload, pad) {
                        if carrier.tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            Some((src_addr_opt, dgram)) = u_rx.recv() => {
                if let Some(a) = src_addr_opt {
                    last_down_target = Some(a);
                }
                if let (Some(peer), Some(from_target)) = (client_udp_peer, last_down_target.as_ref().or(last_up_target.as_ref())) {
                    if let Ok(pkt) = build_socks5_udp_packet(from_target, &dgram) {
                        let _ = udp_sock.send_to(&pkt, peer).await;
                    }
                }
            }
        }
    }

    carrier
        .udp_assocs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&assoc_id);
    Ok(())
}

async fn drive_quic_udp_associate(
    mut tcp_ctrl: TcpStream,
    udp_sock: Arc<UdpSocket>,
    qc: Arc<QuicCarrierHandle>,
) -> Result<(), String> {
    let assoc_id: u16 = rand::thread_rng().gen_range(1..=65000);
    let mut client_udp_peer: Option<SocketAddr> = None;
    let mut last_target: Option<TargetAddr> = None;
    let mut ubuf = vec![0u8; 2048];
    let mut ctrl_buf = [0u8; 16];

    loop {
        tokio::select! {
            n = tcp_ctrl.read(&mut ctrl_buf) => {
                if matches!(n, Ok(0) | Err(_)) {
                    break;
                }
            }
            res = udp_sock.recv_from(&mut ubuf) => {
                let Ok((n, src)) = res else { break };
                client_udp_peer = Some(src);
                if let Ok((dst, payload)) = parse_socks5_udp_packet(&ubuf[..n]) {
                    let mut dg = Vec::with_capacity(28 + payload.len());
                    dg.extend_from_slice(&assoc_id.to_be_bytes());
                    dg.push(0x01); // QUIC 不可靠数据报无序到达，每包显式携带紧凑目标地址确保乱序安全
                    if dst.encode_into(&mut dg).is_ok() {
                        last_target = Some(dst);
                        dg.extend_from_slice(payload);
                        let _ = qc.conn.send_datagram(dg.into());
                    }
                }
            }
            dgram = qc.conn.read_datagram() => {
                let Ok(bytes) = dgram else { break };
                if bytes.len() > 3 {
                    let r_id = u16::from_be_bytes([bytes[0], bytes[1]]);
                    if r_id == assoc_id {
                        if let Ok((addr_opt, body)) = VeilFrame::parse_udp_datagram(&bytes[2..]) {
                            let from = addr_opt.as_ref().or(last_target.as_ref());
                            if let (Some(peer), Some(f)) = (client_udp_peer, from) {
                                if let Ok(pkt) = build_socks5_udp_packet(f, body) {
                                    let _ = udp_sock.send_to(&pkt, peer).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_http_proxy_inbound(pool: Arc<VeilClientPool>, mut stream: TcpStream) -> Result<(), String> {
    let mut req_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .map_err(|_| "HTTP 代理读取请求头超时".to_string())?
            .map_err(|e| format!("HTTP 代理读取失败: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        req_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if req_buf.len() > 16384 {
            return Err("HTTP 代理请求头过长".to_string());
        }
    };

    let head_str = std::str::from_utf8(&req_buf[..hdr_end])
        .map_err(|_| "HTTP 请求头编码无效".to_string())?;
    let first_line = head_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri_part = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_host_port_target(uri_part, 443)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("回复 HTTP 200 CONNECT 失败: {e}"))?;

        let mut leftover = req_buf[hdr_end..].to_vec();
        if leftover.is_empty() {
            let mut peek_init = [0u8; 4096];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(2), stream.read(&mut peek_init)).await
            {
                if n > 0 {
                    leftover.extend_from_slice(&peek_init[..n]);
                }
            }
        }
        if let Err(e) = pool.proxy_tcp_stream(stream, target, &leftover).await {
            return Err(e);
        }
        Ok(())
    } else {
        // 标准明文 HTTP 代理请求 (如 GET http://www.gstatic.com/generate_204 HTTP/1.1)
        let parsed = url::Url::parse(uri_part)
            .map_err(|e| format!("无效的 HTTP 代理 URL: {e}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "HTTP URL 缺少主机名".to_string())?
            .trim_matches(['[', ']']);
        let port = parsed.port_or_known_default().unwrap_or(80);
        let target = if let Ok(ip) = host.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(host.to_string(), port)
        };

        let path_and_q = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        let mut rebuilt = format!("{method} {path_and_q} HTTP/1.1\r\n");
        for line in head_str.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            if !line.to_ascii_lowercase().starts_with("proxy-") {
                rebuilt.push_str(line);
                rebuilt.push_str("\r\n");
            }
        }
        rebuilt.push_str("\r\n");
        let mut init_payload = rebuilt.into_bytes();
        init_payload.extend_from_slice(&req_buf[hdr_end..]);

        if let Err(e) = pool.proxy_tcp_stream(stream, target, &init_payload).await {
            return Err(e);
        }
        Ok(())
    }
}

fn parse_host_port_target(s: &str, default_port: u16) -> Result<TargetAddr, String> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    let (h, p) = if let Some(rest) = s.strip_prefix('[') {
        let (v6, after) = rest
            .split_once(']')
            .ok_or_else(|| "IPv6 地址括号不匹配".to_string())?;
        let port = after
            .strip_prefix(':')
            .and_then(|ps| ps.parse::<u16>().ok())
            .unwrap_or(default_port);
        (v6, port)
    } else if let Some((host, ps)) = s.rsplit_once(':') {
        let port = ps
            .parse::<u16>()
            .map_err(|_| "目标端口号无效".to_string())?;
        (host, port)
    } else {
        (s, default_port)
    };
    if let Ok(ip) = h.parse::<IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, p)))
    } else {
        Ok(TargetAddr::Domain(h.to_string(), p))
    }
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr, String> {
    match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 6];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| format!("读取 SOCKS5 IPv4 失败: {e}"))?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 18];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| format!("读取 SOCKS5 IPv6 失败: {e}"))?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[0..16]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        ATYP_DOMAIN => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .await
                .map_err(|e| format!("读取 SOCKS5 域名长度失败: {e}"))?;
            let dlen = l[0] as usize;
            let mut b = vec![0u8; dlen + 2];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| format!("读取 SOCKS5 域名失败: {e}"))?;
            let dom = String::from_utf8_lossy(&b[..dlen]).to_string();
            let port = u16::from_be_bytes([b[dlen], b[dlen + 1]]);
            Ok(TargetAddr::Domain(dom, port))
        }
        other => Err(format!("不支持的 SOCKS5 ATYP: 0x{other:02x}")),
    }
}

fn parse_socks5_udp_packet(pkt: &[u8]) -> Result<(TargetAddr, &[u8]), String> {
    // SOCKS5 UDP 头: [RSV(2B)=0x0000][FRAG(1B)=0x00][ATYP][DST.ADDR][DST.PORT][DATA]
    if pkt.len() < 4 || pkt[2] != 0x00 {
        return Err("不支持分片或过短的 SOCKS5 UDP 包".to_string());
    }
    let (addr, consumed) = TargetAddr::decode(&pkt[3..])?;
    Ok((addr, &pkt[3 + consumed..]))
}

fn build_socks5_udp_packet(from: &TargetAddr, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(24 + data.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    from.encode_into(&mut out)?;
    out.extend_from_slice(data);
    Ok(out)
}

// ======================= 跨平台 SO_MARK 防回环套接字辅助 =======================

pub async fn resolve_host_port(host: &str, port: u16) -> Result<SocketAddr, String> {
    let clean = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((clean, port)),
    )
    .await
    .map_err(|_| format!("解析节点域名 {clean} 超时"))?
    .map_err(|e| format!("解析节点域名 {clean} 失败: {e}"))?
    .collect();

    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| format!("节点域名 {clean} 未返回可用 IP"))
}

pub async fn connect_marked_tcp(
    remote: SocketAddr,
    so_mark: Option<u32>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let sock = if remote.is_ipv4() {
        tokio::net::TcpSocket::new_v4().map_err(|e| format!("创建 TCPv4 Socket 失败: {e}"))?
    } else {
        tokio::net::TcpSocket::new_v6().map_err(|e| format!("创建 TCPv6 Socket 失败: {e}"))?
    };

    #[cfg(target_os = "linux")]
    if let Some(mark) = so_mark {
        use std::os::unix::io::AsRawFd;
        let m = mark as libc::c_uint;
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &m as *const _ as *const libc::c_void,
                std::mem::size_of_val(&m) as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = so_mark;

    let stream = tokio::time::timeout(timeout, sock.connect(remote))
        .await
        .map_err(|_| format!("连接服务器 {remote} 超时"))?
        .map_err(|e| format!("连接服务器 {remote} 失败: {e}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn bind_marked_std_udp(is_v6: bool, so_mark: Option<u32>) -> Result<std::net::UdpSocket, String> {
    let bind_addr = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
    let sock = std::net::UdpSocket::bind(bind_addr)
        .map_err(|e| format!("绑定本地 QUIC UDP 失败: {e}"))?;
    let _ = sock.set_nonblocking(true);

    #[cfg(target_os = "linux")]
    if let Some(mark) = so_mark {
        use std::os::unix::io::AsRawFd;
        let m = mark as libc::c_uint;
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &m as *const _ as *const libc::c_void,
                std::mem::size_of_val(&m) as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = so_mark;

    Ok(sock)
}

#[derive(Debug)]
struct PinnedQuicVerifier {
    pins: Vec<String>,
}

impl ServerCertVerifier for PinnedQuicVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let hex_fp = hex::encode(Sha256::digest(end_entity.as_ref()));
        if self.pins.iter().any(|p| p.eq_ignore_ascii_case(&hex_fp)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "QUIC 服务端证书指纹不匹配: {hex_fp}"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
