//! `SS-Veil` 高吞吐低延迟全双工客户端核心引擎：
//! - 读写物理分离（`Tls13ReadHalf` / `Tls13WriteHalf` 独立双协程 + 64KB 批量预读），彻底消除 `select!` 取消断流；
//! - 8 帧浅数据队列 + 独立高优控制帧通道，彻底消除大流下载期间的应用层队列堆积（队头阻塞），同时由套接字显式配置
//!   Linux `TCP_CONGESTION="bbr"`、`TCP_NOTSENT_LOWAT=128KB`、`TCP_USER_TIMEOUT=18s` 与 `SO_KEEPALIVE`；
//! - 抗拨号风暴连接池（`SOFT_STREAMS_PER_CARRIER = 16` + 冷启动握手合并 + 后台异步单路扩容），并发突发 `0` 额外握手风暴；
//! - 真正的 `1-RTT` 握手捎带首飞（`ClientFinished + Veil-Preface + STREAM_OPEN` 单次系统调用合并发出）；
//! - 零误判可恢复按需 DPD（基于最新请求等待锚点 + 可自动恢复的 `suspect` 标记，绝不误毒化 `draining`）与异常断流本地连接秒关；
//! - 按字节窗口约束的无界子流事件通道（彻底兼容小包慢消费者）+ `2 MB -> 16 MB` 自适应 BDP 动态窗口扩容。

use crate::ssveil::crypto::{
    compute_exporter_verifiers, ct_eq_16, parse_credential_pair, ClientKeyMaterial,
    InnerAeadCipher, ShapingProfile,
};
use crate::ssveil::shaper::{sample_preface_target_len, StreamShaper};
use crate::ssveil::tls13::{
    client_handshake_tls13_with_exporter, ClientTls13Config, Tls13Stream, VeilDeployMode,
};
use crate::ssveil::wire::{
    configure_carrier_tcp_socket, is_transient_accept_error, BoundedSlabPool, FrameDecoder,
    TargetAddr, VeilFrame, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, CARRIER_DATA_QUEUE_CAP,
    DEFAULT_INIT_WINDOW_KB, FLAG_ACK_REQ, FLAG_FIN, FRAME_CARRIER_CHAFF, FRAME_CARRIER_GOAWAY,
    FRAME_STREAM_DATA, FRAME_STREAM_FIN, FRAME_STREAM_RST, FRAME_STREAM_WINDOW,
    FRAME_UDP_ASSOC_DATA, MAX_AUTO_WINDOW_BYTES,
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

/// 大象流判定阈值：单子流累计超过 512 KB 后将该承载连接标记为大流量车道
const ELEPHANT_FLOW_BYTES: usize = 512 * 1024;
/// 软并发扩池阈值：单承载连接并发 < 16 条流时直接 0-RTT 复用，避免并发突发触发拨号风暴
const SOFT_STREAMS_PER_CARRIER: usize = 16;
/// 单条承载连接最大并发子流上限
const MAX_STREAMS_PER_CARRIER: usize = 64;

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
    Rst,
    Window(u32),
}

enum CarrierCtrlCmd {
    Frame(VeilFrame),
    FatalAlert(u8),
    CloseReaderEof,
}

#[derive(Clone)]
struct ClientStreamSlot {
    tx: mpsc::UnboundedSender<DownlinkEvent>,
    queued_bytes: Arc<AtomicUsize>,
    hard_cap_bytes: usize,
}

/// 单条活跃 `H2-TCP` 承载连接句柄
struct TcpCarrierHandle {
    /// 8 帧浅数据队列：承载 `STREAM_OPEN` / `STREAM_DATA` / `STREAM_FIN` / `UDP_ASSOC_DATA`，严格保序并抑制应用层队头阻塞
    data_tx: mpsc::Sender<VeilFrame>,
    /// 高优控制帧无界通道：承载 `STREAM_WINDOW` / `STREAM_RST` / `CARRIER_CHAFF` / `CARRIER_GOAWAY` / `Alert`，零排队直通
    ctrl_tx: mpsc::UnboundedSender<CarrierCtrlCmd>,
    streams: Arc<StdMutex<HashMap<u16, ClientStreamSlot>>>,
    udp_assocs: Arc<StdMutex<HashMap<u16, mpsc::Sender<(Option<TargetAddr>, Vec<u8>)>>>>,
    next_stream_id: AtomicU16,
    next_udp_id: AtomicU16,
    active_streams: Arc<AtomicUsize>,
    inflight_waiting: Arc<AtomicUsize>,
    first_wait_ms: Arc<AtomicU64>,
    total_bytes: Arc<AtomicU64>,
    soft_quota_bytes: u64,
    created_at: Instant,
    soft_lifetime: Duration,
    last_rx_ms: Arc<AtomicU64>,
    last_tx_ms: Arc<AtomicU64>,
    is_bulk_lane: Arc<AtomicBool>,
    /// DPD 探测在途标记（收到任意下行字节立即自动恢复为 `false`，绝不永久毒化承载连接）
    suspect: Arc<AtomicBool>,
    /// 闲置 >= 25s 后首次复用唤醒快速探针请求标记（1s 快速裁决，不等常规 2.2s 静默期）
    wake_probe_pending: AtomicBool,
    draining: Arc<AtomicBool>,
    goaway_sent: AtomicBool,
    dead: Arc<AtomicBool>,
    boot_epoch: Instant,
}

impl TcpCarrierHandle {
    fn is_usable(&self, prefer_fast_lane: bool, max_streams: usize) -> bool {
        if self.dead.load(Ordering::Acquire) || self.draining.load(Ordering::Acquire) {
            return false;
        }
        if self.created_at.elapsed() >= self.soft_lifetime
            || self.total_bytes.load(Ordering::Relaxed) >= self.soft_quota_bytes
        {
            self.mark_draining_with_goaway(0x00);
            return false;
        }
        let active = self.active_streams.load(Ordering::Relaxed);
        if active >= max_streams {
            return false;
        }
        if prefer_fast_lane && self.is_bulk_lane.load(Ordering::Relaxed) && active > 0 {
            return false;
        }
        true
    }

    fn alloc_odd_stream_id(&self) -> Option<u16> {
        let id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        if id >= 64000 {
            self.mark_draining_with_goaway(0x00);
            if id >= 65533 {
                return None;
            }
        }
        Some(id)
    }

    fn mark_draining_with_goaway(&self, reason: u8) {
        self.draining.store(true, Ordering::Release);
        if !self.goaway_sent.swap(true, Ordering::AcqRel) {
            let next_sid = self.next_stream_id.load(Ordering::Acquire);
            let last_sid = next_sid.saturating_sub(2);
            let _ = self
                .ctrl_tx
                .send(CarrierCtrlCmd::Frame(VeilFrame::carrier_goaway(
                    last_sid, reason,
                )));
        }
    }

    fn note_stream_waiting_start(&self) {
        if self.inflight_waiting.fetch_add(1, Ordering::AcqRel) == 0 {
            self.first_wait_ms
                .store(self.now_rel_ms(), Ordering::Release);
        }
    }

    fn idle_silent_ms(&self) -> u64 {
        let last_io = self
            .last_rx_ms
            .load(Ordering::Acquire)
            .max(self.last_tx_ms.load(Ordering::Acquire));
        self.now_rel_ms().saturating_sub(last_io)
    }

    #[inline]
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
    cached_remote: RwLock<Option<(SocketAddr, Instant)>>,
    tcp_carriers: RwLock<Vec<Arc<TcpCarrierHandle>>>,
    tcp_dialing: AtomicUsize,
    tcp_dial_notify: Notify,
    quic_carrier: RwLock<Option<Arc<QuicCarrierHandle>>>,
    quic_dial_lock: Mutex<()>,
    quic_dialing: AtomicBool,
    quic_breaker: StdMutex<QuicBreakerState>,
    last_error: StdMutex<Option<String>>,
}

struct DialingGuard<'a> {
    counter: &'a AtomicUsize,
    notify: &'a Notify,
}
impl Drop for DialingGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }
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
            cached_remote: RwLock::new(None),
            tcp_carriers: RwLock::new(Vec::new()),
            tcp_dialing: AtomicUsize::new(0),
            tcp_dial_notify: Notify::new(),
            quic_carrier: RwLock::new(None),
            quic_dial_lock: Mutex::new(()),
            quic_dialing: AtomicBool::new(false),
            quic_breaker: StdMutex::new(QuicBreakerState {
                consec_failures: 0,
                open_until: None,
            }),
            last_error: StdMutex::new(None),
        }))
    }

    fn max_stream_auto_window_bytes(&self) -> usize {
        let budget = self.cfg.buffer_pool_mb.max(4) * 1024 * 1024;
        budget.clamp(4 * 1024 * 1024, MAX_AUTO_WINDOW_BYTES)
    }

    pub fn last_diagnostic_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    pub async fn active_tcp_carrier_count(&self) -> usize {
        self.tcp_carriers
            .read()
            .await
            .iter()
            .filter(|c| !c.dead.load(Ordering::Acquire) && !c.draining.load(Ordering::Acquire))
            .count()
    }

    pub async fn total_active_streams(&self) -> usize {
        self.tcp_carriers
            .read()
            .await
            .iter()
            .filter(|c| !c.dead.load(Ordering::Acquire))
            .map(|c| c.active_streams.load(Ordering::Acquire))
            .sum()
    }

    fn record_err(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(msg.into());
        }
    }

    async fn resolve_cached_server(&self) -> Result<SocketAddr, String> {
        if let Some((sa, ts)) = *self.cached_remote.read().await {
            if ts.elapsed() < Duration::from_secs(60) {
                return Ok(sa);
            }
        }
        let sa = resolve_host_port(&self.cfg.server_host, self.cfg.server_port).await?;
        *self.cached_remote.write().await = Some((sa, Instant::now()));
        Ok(sa)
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
            let shift = (st.consec_failures.saturating_sub(1)).min(4);
            let secs = (30u64 << shift).min(300);
            st.open_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    async fn get_warm_quic(&self) -> Option<Arc<QuicCarrierHandle>> {
        self.quic_carrier
            .read()
            .await
            .as_ref()
            .filter(|q| q.is_usable())
            .cloned()
    }

    /// 异步后台无阻塞尝试升级 QUIC H3（绝不在前台卡住用户 TCP 请求等待 UDP 超时！）
    fn trigger_background_quic_probe(self: &Arc<Self>) {
        if !self.should_try_quic() {
            return;
        }
        if self
            .quic_dialing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            match pool.obtain_quic_carrier().await {
                Ok(_) => pool.on_quic_success(),
                Err(_) => pool.on_quic_failure(),
            }
            pool.quic_dialing.store(false, Ordering::Release);
        });
    }

    /// 预热一条热连接驻留连接池，使首个用户请求享受 `0 ms` 握手延迟
    pub fn trigger_prewarm_tcp(self: &Arc<Self>) {
        if !self.cfg.enable_h2_tcp {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            if pool
                .tcp_carriers
                .read()
                .await
                .iter()
                .any(|c| !c.dead.load(Ordering::Acquire))
            {
                return;
            }
            if pool
                .tcp_dialing
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
            let _dg = DialingGuard {
                counter: &pool.tcp_dialing,
                notify: &pool.tcp_dial_notify,
            };
            if let Ok(c) = pool.dial_new_tcp_carrier(None).await {
                pool.tcp_carriers.write().await.push(c);
            }
        });
    }

    /// 后台单路异步扩容：当存量连接进入大象流车道或超过软并发阈值（16）时，后台静默补充 1 条新连接，
    /// 既避免前台请求阻塞等待 TCP+TLS 握手，又严格限制并发拨号数为 1 彻底杜绝拨号风暴。
    fn trigger_background_scale_tcp(self: &Arc<Self>) {
        let max_pool = self.cfg.max_carriers.max(1);
        if self
            .tcp_dialing
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            let _dg = DialingGuard {
                counter: &pool.tcp_dialing,
                notify: &pool.tcp_dial_notify,
            };
            let alive = pool
                .tcp_carriers
                .read()
                .await
                .iter()
                .filter(|c| !c.dead.load(Ordering::Acquire) && !c.draining.load(Ordering::Acquire))
                .count();
            if alive >= max_pool {
                return;
            }
            if let Ok(c) = pool.dial_new_tcp_carrier(None).await {
                pool.tcp_carriers.write().await.push(c);
            }
        });
    }

    /// 代理一条本地入站 TCP 字节流至远端 `target`
    pub async fn proxy_tcp_stream(
        self: &Arc<Self>,
        local_io: TcpStream,
        target: TargetAddr,
        initial_payload: &[u8],
    ) -> Result<(), String> {
        let _ = local_io.set_nodelay(true);

        // 1. Happy-Eyeballs H3-QUIC：若后台已建好热 QUIC 连接则 0ms 直接走 QUIC；
        //    若尚未建好且同时开启了 H2-TCP，则异步触发后台 QUIC 探测，当前请求 0ms 直走 H2-TCP！
        if self.should_try_quic() {
            if let Some(qc) = self.get_warm_quic().await {
                if let Ok((send, recv)) = qc.conn.open_bi().await {
                    return self
                        .drive_quic_tcp_stream(local_io, send, recv, target, initial_payload)
                        .await;
                } else {
                    qc.dead.store(true, Ordering::Release);
                    self.on_quic_failure();
                }
            } else if !self.cfg.enable_h2_tcp {
                // 用户显式指定了纯 H3-QUIC 单栈模式
                match self.obtain_quic_carrier().await {
                    Ok(qc) => {
                        self.on_quic_success();
                        let (send, recv) = qc
                            .conn
                            .open_bi()
                            .await
                            .map_err(|e| format!("打开 QUIC 流失败: {e}"))?;
                        return self
                            .drive_quic_tcp_stream(local_io, send, recv, target, initial_payload)
                            .await;
                    }
                    Err(e) => {
                        self.on_quic_failure();
                        self.record_err(&e);
                        return Err(e);
                    }
                }
            } else {
                self.trigger_background_quic_probe();
            }
        }

        // 2. 高并发并行 H2-TCP 连接池路径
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
        let abort_up = Arc::new(Notify::new());
        let aborted_flag = Arc::new(AtomicBool::new(false));
        let abort_up_rx = Arc::clone(&abort_up);
        let aborted_up_rx = Arc::clone(&aborted_flag);

        let up = async move {
            let mut buf = slab_up.checkout(32768);
            loop {
                let notified = abort_up_rx.notified();
                if aborted_up_rx.load(Ordering::Acquire) {
                    break;
                }
                let read_res = tokio::select! {
                    biased;
                    _ = notified => break,
                    r = l_read.read(&mut buf) => r,
                };
                match read_res {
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
            let mut buf = slab_down.checkout(32768);
            let mut clean_eof = false;
            loop {
                match q_recv.read(&mut buf).await {
                    Ok(Some(0)) | Ok(None) => {
                        clean_eof = true;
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
            if !clean_eof {
                let _ = l_write.shutdown().await;
                aborted_flag.store(true, Ordering::Release);
                abort_up.notify_waiters();
            }
            slab_down.checkin(buf);
        };

        tokio::join!(up, down);
        Ok(())
    }

    /// 抗拨号风暴连接池调度：
    /// - 若存在健康轻载热连接 (`< 16` 条流且非 `suspect` / 非 `bulk_lane`) -> `0ms` 直接复用；
    /// - 若存量健康连接已 `>= 16` 条流或处于 `bulk_lane` -> 前台请求仍 `0ms` 直接复用该热连接（不承担握手 RTT），
    ///   同时后台单路静默扩容 1 条新连接；
    /// - 冷启动（`alive == 0`）时若已有 1 条连接正在握手，并发请求等待其握手完成后直接复用（12 并发冷启动仅建 1 条连接！）。
    async fn acquire_carrier_or_dial(
        self: &Arc<Self>,
        mut open_builder: impl FnMut(u16) -> Result<VeilFrame, String>,
    ) -> Result<
        (
            Arc<TcpCarrierHandle>,
            u16,
            mpsc::UnboundedReceiver<DownlinkEvent>,
            Arc<AtomicUsize>,
            bool,
        ),
        String,
    > {
        let max_pool = self.cfg.max_carriers.max(1);
        let hard_cap_bytes = self.max_stream_auto_window_bytes() + 512 * 1024;

        for attempt in 0..2 {
            let notified = self.tcp_dial_notify.notified();
            let (healthy_light, healthy_any, suspect_any, alive_count) = {
                let mut guard = self.tcp_carriers.write().await;
                guard.retain(|c| {
                    !c.dead.load(Ordering::Acquire)
                        && !(c.draining.load(Ordering::Acquire)
                            && c.active_streams.load(Ordering::Relaxed) == 0)
                });
                let alive = guard.len();
                let h_light = guard
                    .iter()
                    .filter(|c| {
                        !c.suspect.load(Ordering::Acquire)
                            && c.is_usable(true, SOFT_STREAMS_PER_CARRIER)
                    })
                    .min_by_key(|c| c.active_streams.load(Ordering::Relaxed))
                    .cloned();
                let h_any = guard
                    .iter()
                    .filter(|c| {
                        !c.suspect.load(Ordering::Acquire)
                            && c.is_usable(true, MAX_STREAMS_PER_CARRIER)
                    })
                    .min_by_key(|c| c.active_streams.load(Ordering::Relaxed))
                    .or_else(|| {
                        guard
                            .iter()
                            .filter(|c| {
                                !c.suspect.load(Ordering::Acquire)
                                    && c.is_usable(false, MAX_STREAMS_PER_CARRIER)
                            })
                            .min_by_key(|c| c.active_streams.load(Ordering::Relaxed))
                    })
                    .cloned();
                let s_any = guard
                    .iter()
                    .filter(|c| {
                        c.suspect.load(Ordering::Acquire)
                            && c.is_usable(false, MAX_STREAMS_PER_CARRIER)
                    })
                    .min_by_key(|c| c.active_streams.load(Ordering::Relaxed))
                    .cloned();
                (h_light, h_any, s_any, alive)
            };

            if let Some(c) = healthy_light {
                if let Some(sid) = c.alloc_odd_stream_id() {
                    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                    let queued_bytes = Arc::new(AtomicUsize::new(0));
                    c.streams.lock().unwrap_or_else(|e| e.into_inner()).insert(
                        sid,
                        ClientStreamSlot {
                            tx: ev_tx,
                            queued_bytes: Arc::clone(&queued_bytes),
                            hard_cap_bytes,
                        },
                    );
                    c.active_streams.fetch_add(1, Ordering::Relaxed);
                    c.note_stream_waiting_start();
                    return Ok((c, sid, ev_rx, queued_bytes, false));
                }
            }

            if let Some(c) = healthy_any {
                if alive_count < max_pool {
                    self.trigger_background_scale_tcp();
                }
                if let Some(sid) = c.alloc_odd_stream_id() {
                    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                    let queued_bytes = Arc::new(AtomicUsize::new(0));
                    c.streams.lock().unwrap_or_else(|e| e.into_inner()).insert(
                        sid,
                        ClientStreamSlot {
                            tx: ev_tx,
                            queued_bytes: Arc::clone(&queued_bytes),
                            hard_cap_bytes,
                        },
                    );
                    c.active_streams.fetch_add(1, Ordering::Relaxed);
                    c.note_stream_waiting_start();
                    return Ok((c, sid, ev_rx, queued_bytes, false));
                }
            }

            // 冷启动合并：尚无任何可用连接，但已有首条连接正在握手 -> 等待其完成直接 0-RTT 复用，避免并发拨号风暴
            if attempt == 0
                && suspect_any.is_none()
                && self.tcp_dialing.load(Ordering::Acquire) > 0
            {
                let _ = tokio::time::timeout(Duration::from_secs(4), notified).await;
                continue;
            }

            // 若仅有 suspect 承载且连接池已达上限，复用该 suspect 承载；否则新建一条干净承载对冲
            if alive_count + self.tcp_dialing.load(Ordering::Acquire) >= max_pool {
                if let Some(c) = suspect_any {
                    if let Some(sid) = c.alloc_odd_stream_id() {
                        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                        let queued_bytes = Arc::new(AtomicUsize::new(0));
                        c.streams.lock().unwrap_or_else(|e| e.into_inner()).insert(
                            sid,
                            ClientStreamSlot {
                                tx: ev_tx,
                                queued_bytes: Arc::clone(&queued_bytes),
                                hard_cap_bytes,
                            },
                        );
                        c.active_streams.fetch_add(1, Ordering::Relaxed);
                        c.note_stream_waiting_start();
                        return Ok((c, sid, ev_rx, queued_bytes, false));
                    }
                }
            }

            break;
        }

        // 前台新建承载（1-RTT 捎带首包）
        self.tcp_dialing.fetch_add(1, Ordering::AcqRel);
        let _dg = DialingGuard {
            counter: &self.tcp_dialing,
            notify: &self.tcp_dial_notify,
        };
        let sid = 1u16;
        let open_frame = open_builder(sid)?;
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let init_slot = ClientStreamSlot {
            tx: ev_tx,
            queued_bytes: Arc::clone(&queued_bytes),
            hard_cap_bytes,
        };
        let c = self
            .dial_new_tcp_carrier(Some((sid, open_frame, init_slot)))
            .await
            .map_err(|e| {
                self.record_err(&e);
                e
            })?;
        self.tcp_carriers.write().await.push(Arc::clone(&c));
        Ok((c, sid, ev_rx, queued_bytes, true))
    }

    async fn proxy_via_tcp_pool(
        self: &Arc<Self>,
        mut local_io: TcpStream,
        target: TargetAddr,
        initial_payload: &[u8],
    ) -> Result<(), String> {
        for try_idx in 0..2usize {
            let mut shaper = StreamShaper::new(self.cfg.shaping, false);
            let mut tmp_addr = Vec::with_capacity(32);
            target.encode_into(&mut tmp_addr)?;
            let raw_open_len = 6 + 2 + tmp_addr.len() + initial_payload.len();
            let (pad_len, nodelay) = shaper.plan_open_padding(raw_open_len, initial_payload);

            let target_cl = target.clone();
            let acq_fut = self.acquire_carrier_or_dial(|sid| {
                VeilFrame::stream_open(
                    sid,
                    DEFAULT_INIT_WINDOW_KB,
                    &target_cl,
                    initial_payload,
                    pad_len,
                    nodelay,
                )
            });
            let (carrier, stream_id, rx_ev, queued_bytes, opened_in_1rtt) = if try_idx == 0 {
                acq_fut.await?
            } else {
                // 死链无损重放拨号采用 1.8s 快速超时：若仅旧连接死于 NAT 则 ~150ms 秒恢复；若整网断网则快速失败返回 EOF
                match tokio::time::timeout(Duration::from_millis(1800), acq_fut).await {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Err("重放新建承载握手超时".to_string()),
                }
            };

            if !opened_in_1rtt {
                // 若复用的热连接已静默闲置 >= 25 秒（可能跨越光猫/运营商 NAT 老化边界），同包顺带捎带快速活性探针（1s 内快速裁决）
                if carrier.idle_silent_ms() >= 25_000
                    && !carrier.wake_probe_pending.swap(true, Ordering::AcqRel)
                {
                    let chaff_len = rand::thread_rng().gen_range(64..=160);
                    let _ = carrier.ctrl_tx.send(CarrierCtrlCmd::Frame(
                        VeilFrame::carrier_chaff(chaff_len, true),
                    ));
                }

                let open_frame = VeilFrame::stream_open(
                    stream_id,
                    DEFAULT_INIT_WINDOW_KB,
                    &target,
                    initial_payload,
                    pad_len,
                    nodelay,
                )?;
                if carrier.data_tx.send(open_frame).await.is_err() {
                    self.cleanup_stream_slot(&carrier, stream_id, true);
                    if try_idx == 0 {
                        continue;
                    }
                    return Err("承载连接发送队列已关闭".to_string());
                }
            }

            let init_win_bytes = (DEFAULT_INIT_WINDOW_KB as usize) * 1024;
            let max_auto_win = self.max_stream_auto_window_bytes().max(init_win_bytes);
            let send_credit = Arc::new(AtomicUsize::new(init_win_bytes));
            let credit_notify = Arc::new(Notify::new());
            let waiting_first_rx = Arc::new(AtomicBool::new(true));
            let stream_bytes = Arc::new(AtomicUsize::new(initial_payload.len()));
            let uplink_extra_read = Arc::new(AtomicUsize::new(0));
            let should_replay = Arc::new(AtomicBool::new(false));

            // 异常断流双向联动：当承载死亡、收到 RST 或写本地失败时，立即唤醒并终止读本地 socket 的上行协程
            let abort_uplink = Arc::new(Notify::new());
            let uplink_aborted = Arc::new(AtomicBool::new(false));

            let (mut l_read, mut l_write) = local_io.split();
            let data_tx_up = carrier.data_tx.clone();
            let ctrl_tx_up = carrier.ctrl_tx.clone();
            let ctrl_tx_win = carrier.ctrl_tx.clone();
            let slab_up = Arc::clone(&self.slab);
            let send_credit_up = Arc::clone(&send_credit);
            let credit_notify_up = Arc::clone(&credit_notify);
            let stream_bytes_up = Arc::clone(&stream_bytes);
            let uplink_extra_up = Arc::clone(&uplink_extra_read);
            let is_bulk_up = Arc::clone(&carrier.is_bulk_lane);
            let total_carrier_up = Arc::clone(&carrier.total_bytes);
            let dead_flag = Arc::clone(&carrier.dead);
            let carrier_for_down = Arc::clone(&carrier);
            let abort_uplink_rx = Arc::clone(&abort_uplink);
            let uplink_aborted_rx = Arc::clone(&uplink_aborted);
            let pool_for_up = Arc::clone(self);

            let uplink = async move {
                let mut buf = slab_up.checkout(32768);
                loop {
                    let abort_fut = abort_uplink_rx.notified();
                    if uplink_aborted_rx.load(Ordering::Acquire) {
                        break;
                    }
                    let read_res = tokio::select! {
                        biased;
                        _ = abort_fut => break,
                        r = l_read.read(&mut buf) => r,
                    };
                    match read_res {
                        Ok(0) => {
                            let _ = data_tx_up.send(VeilFrame::stream_fin(stream_id)).await;
                            break;
                        }
                        Ok(n) => {
                            uplink_extra_up.fetch_add(n, Ordering::AcqRel);
                            while send_credit_up.load(Ordering::Acquire) == 0 {
                                if dead_flag.load(Ordering::Acquire)
                                    || uplink_aborted_rx.load(Ordering::Acquire)
                                {
                                    slab_up.checkin(buf);
                                    return;
                                }
                                let a_fut = abort_uplink_rx.notified();
                                let c_fut = credit_notify_up.notified();
                                if uplink_aborted_rx.load(Ordering::Acquire) {
                                    slab_up.checkin(buf);
                                    return;
                                }
                                tokio::select! {
                                    biased;
                                    _ = a_fut => {
                                        slab_up.checkin(buf);
                                        return;
                                    }
                                    _ = tokio::time::timeout(Duration::from_millis(150), c_fut) => {}
                                }
                            }
                            let _ = send_credit_up.fetch_update(
                                Ordering::AcqRel,
                                Ordering::Acquire,
                                |cur| Some(cur.saturating_sub(n)),
                            );

                            let cum = stream_bytes_up.fetch_add(n, Ordering::Relaxed) + n;
                            if cum >= ELEPHANT_FLOW_BYTES
                                && !is_bulk_up.swap(true, Ordering::Relaxed)
                            {
                                pool_for_up.trigger_background_scale_tcp();
                            }
                            total_carrier_up.fetch_add(n as u64, Ordering::Relaxed);

                            let shaped = shaper.shape_data(stream_id, &buf[..n], false);
                            for f in shaped.frames {
                                let a_fut = abort_uplink_rx.notified();
                                if uplink_aborted_rx.load(Ordering::Acquire) {
                                    slab_up.checkin(buf);
                                    return;
                                }
                                tokio::select! {
                                    biased;
                                    _ = a_fut => {
                                        slab_up.checkin(buf);
                                        return;
                                    }
                                    s_res = data_tx_up.send(f) => {
                                        if s_res.is_err() {
                                            slab_up.checkin(buf);
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            let _ = ctrl_tx_up.send(CarrierCtrlCmd::Frame(VeilFrame::stream_rst(
                                stream_id, 0x00,
                            )));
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
            let should_replay_down = Arc::clone(&should_replay);
            let pool_for_down = Arc::clone(self);

            let downlink = async move {
                let mut rx_ev = rx_ev;
                let mut unacked_win: u32 = 0;
                let mut cur_win: usize = init_win_bytes;
                let mut fast_consumed: usize = 0;
                let win_batch_threshold: u32 = 256 * 1024;
                let mut clean_fin = false;
                let mut got_any_ev = false;

                while let Some(ev) = rx_ev.recv().await {
                    got_any_ev = true;
                    if waiting_flag_down.swap(false, Ordering::AcqRel) {
                        inflight_counter.fetch_sub(1, Ordering::AcqRel);
                    }
                    match ev {
                        DownlinkEvent::Data(chunk) => {
                            let clen = chunk.len();
                            let cum = stream_bytes_down.fetch_add(clen, Ordering::Relaxed) + clen;
                            if cum >= ELEPHANT_FLOW_BYTES
                                && !is_bulk_down.swap(true, Ordering::Relaxed)
                            {
                                pool_for_down.trigger_background_scale_tcp();
                            }
                            total_carrier_down.fetch_add(clen as u64, Ordering::Relaxed);

                            if l_write.write_all(&chunk).await.is_err() {
                                let _ = ctrl_tx_win.send(CarrierCtrlCmd::Frame(
                                    VeilFrame::stream_rst(stream_id, 0x00),
                                ));
                                break;
                            }
                            let rem_queued = queued_bytes
                                .fetch_sub(clen, Ordering::AcqRel)
                                .saturating_sub(clen);
                            unacked_win = unacked_win.saturating_add(clen as u32);

                            // BDP 自适应窗口扩容：仅当本地消费者持续快速排空（通道积压 <= 128KB，非慢消费者）时自动倍增窗口
                            if cur_win < max_auto_win {
                                if rem_queued <= 128 * 1024 {
                                    fast_consumed = fast_consumed.saturating_add(clen);
                                    if fast_consumed >= cur_win / 2 {
                                        let grow = cur_win.min(max_auto_win - cur_win);
                                        cur_win += grow;
                                        fast_consumed = 0;
                                        unacked_win = unacked_win.saturating_add(grow as u32);
                                    }
                                } else {
                                    fast_consumed = 0;
                                }
                            }

                            if unacked_win >= win_batch_threshold {
                                if ctrl_tx_win
                                    .send(CarrierCtrlCmd::Frame(VeilFrame::stream_window(
                                        stream_id,
                                        unacked_win,
                                    )))
                                    .is_ok()
                                {
                                    unacked_win = 0;
                                }
                            }
                        }
                        DownlinkEvent::Window(inc) => {
                            send_credit_down.fetch_add(inc as usize, Ordering::AcqRel);
                            credit_notify_down.notify_waiters();
                        }
                        DownlinkEvent::Fin => {
                            clean_fin = true;
                            let _ = l_write.shutdown().await;
                            break;
                        }
                        DownlinkEvent::Rst => {
                            break;
                        }
                    }
                }

                // 若复用的旧承载连接在返回任何字节前死于 NAT 黑洞，且本地上行尚未消费额外字节（仅发送了幂等 STREAM_OPEN）：
                // 不关闭本地套接字，直接无损迁移至新建承载重放 STREAM_OPEN，浏览器与 Xray DNS 零报错无感恢复！
                let can_replay = try_idx == 0
                    && !opened_in_1rtt
                    && !clean_fin
                    && !got_any_ev
                    && uplink_extra_read.load(Ordering::Acquire) == 0
                    && carrier_for_down.dead.load(Ordering::Acquire);

                if can_replay {
                    should_replay_down.store(true, Ordering::Release);
                    uplink_aborted.store(true, Ordering::Release);
                    abort_uplink.notify_waiters();
                } else if !clean_fin {
                    let _ = l_write.shutdown().await;
                    uplink_aborted.store(true, Ordering::Release);
                    abort_uplink.notify_waiters();
                }
                send_credit_down.fetch_add(MAX_AUTO_WINDOW_BYTES, Ordering::AcqRel);
                credit_notify_down.notify_waiters();
            };

            tokio::join!(uplink, downlink);
            let still_waiting = waiting_first_rx.swap(false, Ordering::AcqRel);
            self.cleanup_stream_slot(&carrier, stream_id, still_waiting);
            if should_replay.load(Ordering::Acquire) {
                continue;
            }
            break;
        }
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

    /// 新建一条 `H2-TCP` 拟态浏览器 TLS 1.3 承载连接（真正的 `1-RTT`：`ClientFinished + Veil-Preface + STREAM_OPEN` 同包合并发出！）
    async fn dial_new_tcp_carrier(
        &self,
        initial_open: Option<(u16, VeilFrame, ClientStreamSlot)>,
    ) -> Result<Arc<TcpCarrierHandle>, String> {
        let remote_addr = self.resolve_cached_server().await?;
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

        let streams_map: Arc<StdMutex<HashMap<u16, ClientStreamSlot>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let udp_map: Arc<StdMutex<HashMap<u16, mpsc::Sender<(Option<TargetAddr>, Vec<u8>)>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let active_streams = Arc::new(AtomicUsize::new(0));
        let inflight_waiting = Arc::new(AtomicUsize::new(0));
        let mut next_sid_start = 1u16;

        let mut first_inner_frames = Vec::with_capacity(512);
        if let Some((sid, open_frame, init_slot)) = initial_open {
            streams_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(sid, init_slot);
            active_streams.store(1, Ordering::Relaxed);
            inflight_waiting.store(1, Ordering::Relaxed);
            next_sid_start = sid + 2;
            open_frame.encode_into(&mut first_inner_frames);
        }

        let auth_key = self.keys.auth_key;
        let shaping_prof = self.cfg.shaping;
        let mut c2s_inner_holder: Option<InnerAeadCipher> = None;
        let mut first_flight_len = 0usize;

        let tls_stream = tokio::time::timeout(
            Duration::from_secs(8),
            client_handshake_tls13_with_exporter(tcp, &tls_cfg, |exp64| {
                let (c_verify, _) = compute_exporter_verifiers(&auth_key, exp64);
                let mut preface_and_open = Vec::with_capacity(512 + first_inner_frames.len());
                preface_and_open.extend_from_slice(&c_verify);
                preface_and_open.extend_from_slice(b"SV");
                preface_and_open.extend_from_slice(&(MAX_STREAMS_PER_CARRIER as u16).to_be_bytes());
                preface_and_open.extend_from_slice(&DEFAULT_INIT_WINDOW_KB.to_be_bytes());
                preface_and_open.extend_from_slice(&0u16.to_be_bytes());

                if inner_aead {
                    let mut c_salt = [0u8; 32];
                    rand::thread_rng().fill_bytes(&mut c_salt);
                    preface_and_open.extend_from_slice(&c_salt);
                    c2s_inner_holder = Some(InnerAeadCipher::new(
                        "ss-veil-v1-inner-c2s",
                        &auth_key,
                        &c_salt,
                    ));
                }

                let target_preface = sample_preface_target_len(shaping_prof);
                if preface_and_open.len() + first_inner_frames.len() < target_preface {
                    let deficit =
                        target_preface - (preface_and_open.len() + first_inner_frames.len());
                    VeilFrame::carrier_chaff(deficit.saturating_sub(6), false)
                        .encode_into(&mut first_inner_frames);
                }

                if let Some(cipher) = c2s_inner_holder.as_mut() {
                    let enc = cipher.seal_chunk(&first_inner_frames);
                    preface_and_open.extend_from_slice(&enc);
                } else {
                    preface_and_open.extend_from_slice(&first_inner_frames);
                }
                first_flight_len = preface_and_open.len();
                preface_and_open
            }),
        )
        .await
        .map_err(|_| "SS-Veil TLS 1.3 握手超时".to_string())??;

        let (_, expected_s_verify) =
            compute_exporter_verifiers(&self.keys.auth_key, &tls_stream.exporter_64);

        // 8 帧浅数据队列（消除应用层队头阻塞） + 独立高优控制通道（保障窗口更新、RST 与 DPD 零排队）
        let (data_tx, data_rx) = mpsc::channel::<VeilFrame>(CARRIER_DATA_QUEUE_CAP);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<CarrierCtrlCmd>();
        let mut rng = rand::thread_rng();
        let soft_mb = rng.gen_range(32u64..=128u64);
        let soft_secs = rng.gen_range(240u64..=720u64);
        let boot_epoch = Instant::now();

        let handle = Arc::new(TcpCarrierHandle {
            data_tx,
            ctrl_tx,
            streams: Arc::clone(&streams_map),
            udp_assocs: Arc::clone(&udp_map),
            next_stream_id: AtomicU16::new(next_sid_start),
            next_udp_id: AtomicU16::new(2),
            active_streams: Arc::clone(&active_streams),
            inflight_waiting: Arc::clone(&inflight_waiting),
            first_wait_ms: Arc::new(AtomicU64::new(0)),
            total_bytes: Arc::new(AtomicU64::new(first_flight_len as u64)),
            soft_quota_bytes: soft_mb * 1024 * 1024,
            created_at: boot_epoch,
            soft_lifetime: Duration::from_secs(soft_secs),
            last_rx_ms: Arc::new(AtomicU64::new(0)),
            last_tx_ms: Arc::new(AtomicU64::new(0)),
            is_bulk_lane: Arc::new(AtomicBool::new(false)),
            suspect: Arc::new(AtomicBool::new(false)),
            wake_probe_pending: AtomicBool::new(false),
            draining: Arc::new(AtomicBool::new(false)),
            goaway_sent: AtomicBool::new(false),
            dead: Arc::new(AtomicBool::new(false)),
            boot_epoch,
        });

        spawn_tcp_carrier_workers(
            Arc::clone(&handle),
            tls_stream,
            data_rx,
            ctrl_rx,
            self.keys.auth_key,
            expected_s_verify,
            inner_aead,
            c2s_inner_holder,
        );

        Ok(handle)
    }

    async fn obtain_quic_carrier(&self) -> Result<Arc<QuicCarrierHandle>, String> {
        if let Some(existing) = self.get_warm_quic().await {
            return Ok(existing);
        }
        let _guard = self.quic_dial_lock.lock().await;
        if let Some(existing) = self.get_warm_quic().await {
            return Ok(existing);
        }

        let remote_addr = self.resolve_cached_server().await?;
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
        // 每 20 秒发送轻量 QUIC PING，防止家用光猫 / 运营商 NAT (30~60s) 静默回收 UDP 映射导致闲置后首请求黑洞
        transport.keep_alive_interval(Some(Duration::from_secs(20)));
        transport.datagram_receive_buffer_size(Some(512 * 1024));
        transport.datagram_send_buffer_size(512 * 1024);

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
        let conn = tokio::time::timeout(Duration::from_millis(1200), connecting)
            .await
            .map_err(|_| "QUIC H3 握手超时".to_string())?
            .map_err(|e| format!("QUIC H3 握手失败: {e}"))?;

        let mut exp64 = [0u8; 64];
        conn.export_keying_material(&mut exp64, b"EXPORTER-ss-veil-v1", b"")
            .map_err(|_| "导出 QUIC TLS Exporter 失败".to_string())?;

        let (mut auth_tx, mut auth_rx) = conn
            .open_bi()
            .await
            .map_err(|e| format!("打开 QUIC 认证流失败: {e}"))?;
        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        let token = self
            .keys
            .seal_session_id(&nonce, &sni, &exp64[0..32], false, self.cfg.shaping);
        let mut auth_msg = [0u8; 65];
        auth_msg[0] = 0x56;
        auth_msg[1..33].copy_from_slice(&nonce);
        auth_msg[33..65].copy_from_slice(&token);
        auth_tx
            .write_all(&auth_msg)
            .await
            .map_err(|e| format!("发送 QUIC 认证令牌失败: {e}"))?;

        let mut s_reply = [0u8; 16];
        tokio::time::timeout(Duration::from_millis(1200), auth_rx.read_exact(&mut s_reply))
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

    /// 绑定并运行本地 `127.0.0.1:<port>` SOCKS5 (TCP + UDP ASSOCIATE) + HTTP CONNECT 混合代理桥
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

        // 启动时异步预热 1 条连接（以及可选后台 QUIC 探测），让用户首次打开网页零握手等待！
        self.trigger_prewarm_tcp();
        if self.should_try_quic() {
            self.trigger_background_quic_probe();
        }

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let pool = Arc::clone(self);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        for c in pool.tcp_carriers.read().await.iter() {
                            c.mark_draining_with_goaway(0x00);
                        }
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let _ = stream.set_nodelay(true);
                                let p = Arc::clone(&pool);
                                tokio::spawn(async move {
                                    let _ = handle_local_bridge_conn(p, stream).await;
                                });
                            }
                            Err(e) => {
                                if !is_transient_accept_error(&e) {
                                    // EMFILE / ENFILE 等文件描述符耗尽错误：退避 100ms 避免单核 100% 忙等
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok((local_addr, stop_tx))
    }
}

/// 彻底物理分离的全双工双协程承载架构：
/// - **Reader 专属协程**：绝不进入 `tokio::select!`，零取消安全隐患，批量 64KB 解密无阻塞派发；
/// - **Writer + DPD 专属协程**：优先排空高优控制帧 + 8 帧浅数据队列批量合并写出，并执行零误判可恢复按需死链探测。
#[allow(clippy::too_many_arguments)]
fn spawn_tcp_carrier_workers(
    handle: Arc<TcpCarrierHandle>,
    tls_stream: Tls13Stream<TcpStream>,
    mut rx_data: mpsc::Receiver<VeilFrame>,
    mut rx_ctrl: mpsc::UnboundedReceiver<CarrierCtrlCmd>,
    auth_key: [u8; 32],
    expected_s_verify: [u8; 16],
    inner_aead: bool,
    mut c2s_inner: Option<InnerAeadCipher>,
) {
    let (mut tls_reader, mut tls_writer) = tls_stream.into_split();

    // 1. 专属无取消下行读取协程
    let h_read = Arc::clone(&handle);
    tokio::spawn(async move {
        let mut decoder = FrameDecoder::new();
        let mut s2c_inner: Option<InnerAeadCipher> = None;
        let mut inner_rx_raw = Vec::new();
        let mut verified_server_preface = false;
        let mut preface_accum = Vec::with_capacity(64);

        while let Ok(Some(mut chunk)) = tls_reader.read_app_data().await {
            h_read
                .last_rx_ms
                .store(h_read.now_rel_ms(), Ordering::Release);
            // 收到任意对端数据即证明承载链路存活，立即恢复 suspect 状态
            h_read.suspect.store(false, Ordering::Release);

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
                        let clen =
                            u16::from_be_bytes([inner_rx_raw[0], inner_rx_raw[1]]) as usize;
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

            let mut bad_frame = false;
            loop {
                match decoder.next_frame() {
                    Ok(Some(frame)) => dispatch_client_downlink_frame(&h_read, frame),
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

        if let Some(code) = tls_reader.take_fatal_alert() {
            let _ = h_read.ctrl_tx.send(CarrierCtrlCmd::FatalAlert(code));
        } else {
            let _ = h_read.ctrl_tx.send(CarrierCtrlCmd::CloseReaderEof);
        }
        teardown_carrier_state(&h_read);
    });

    // 2. 专属上行批量写入 + 零误判按需死链探测协程
    let h_write = Arc::clone(&handle);
    tokio::spawn(async move {
        let mut dpd_ticker = tokio::time::interval(Duration::from_millis(400));
        dpd_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut probe_sent_at: Option<(Instant, u64, Duration)> = None;

        let idle_limit = Duration::from_secs(rand::thread_rng().gen_range(180..=240));
        let mut last_activity = Instant::now();
        let mut batch_bytes = Vec::with_capacity(32768);

        loop {
            batch_bytes.clear();
            let mut fatal_alert: Option<u8> = None;
            let mut force_close = false;

            tokio::select! {
                biased;

                ctrl_opt = rx_ctrl.recv() => {
                    let Some(cmd) = ctrl_opt else { break };
                    match cmd {
                        CarrierCtrlCmd::FatalAlert(code) => {
                            fatal_alert = Some(code);
                            force_close = true;
                        }
                        CarrierCtrlCmd::CloseReaderEof => {
                            force_close = true;
                        }
                        CarrierCtrlCmd::Frame(f) => {
                            f.encode_into(&mut batch_bytes);
                        }
                    }
                }

                data_opt = rx_data.recv() => {
                    let Some(first_frame) = data_opt else { break };
                    last_activity = Instant::now();
                    first_frame.encode_into(&mut batch_bytes);
                }

                _ = dpd_ticker.tick() => {
                    if h_write.dead.load(Ordering::Acquire) {
                        break;
                    }
                    let active = h_write.active_streams.load(Ordering::Relaxed);
                    let waiting = h_write.inflight_waiting.load(Ordering::Relaxed);

                    if active == 0 && last_activity.elapsed() >= idle_limit {
                        h_write.mark_draining_with_goaway(0x00);
                        let next_sid = h_write.next_stream_id.load(Ordering::Acquire);
                        let goaway = VeilFrame::carrier_goaway(next_sid.saturating_sub(2), 0x00).to_bytes();
                        let _ = if let Some(cipher) = c2s_inner.as_mut() {
                            tls_writer.write_app_data(&cipher.seal_chunk(&goaway)).await
                        } else {
                            tls_writer.write_app_data(&goaway).await
                        };
                        let _ = tls_writer.send_close_notify().await;
                        break;
                    }

                    let cur_last_rx = h_write.last_rx_ms.load(Ordering::Acquire);
                    let wait_anchor = h_write.first_wait_ms.load(Ordering::Acquire);
                    // 以「最近收到下行时刻」与「当前挂起流开始等待时刻」的较新值为基准，杜绝空闲后首个慢源站请求误触发 DPD！
                    let silence_baseline = cur_last_rx.max(wait_anchor);

                    if h_write.wake_probe_pending.swap(false, Ordering::AcqRel)
                        && probe_sent_at.is_none()
                    {
                        // 闲置 >=25s 唤醒已随 STREAM_OPEN 捎带发出 CHAFF 探针，启用 1000ms 快速裁决窗口
                        probe_sent_at = Some((Instant::now(), cur_last_rx, Duration::from_millis(1000)));
                    }

                    if let Some((sent_t, rx_before_probe, probe_timeout)) = probe_sent_at {
                        if cur_last_rx > rx_before_probe || waiting == 0 {
                            probe_sent_at = None;
                            h_write.suspect.store(false, Ordering::Release);
                            if waiting > 0 {
                                h_write.first_wait_ms.store(h_write.now_rel_ms(), Ordering::Release);
                            }
                        } else if sent_t.elapsed() >= probe_timeout {
                            // 探测超时仍无任何响应 -> 确认为死链黑洞，退出循环执行 teardown（触发无损重放）
                            break;
                        }
                    } else if waiting > 0 {
                        let silent_ms = h_write.now_rel_ms().saturating_sub(silence_baseline);
                        if silent_ms >= 2200 {
                            // 仅置可恢复的 suspect（绝不置永久 draining！收到探测回包后自动清除 suspect）
                            h_write.suspect.store(true, Ordering::Release);
                            probe_sent_at =
                                Some((Instant::now(), cur_last_rx, Duration::from_millis(1600)));
                            let chaff_len = rand::thread_rng().gen_range(64..=200);
                            let probe = VeilFrame::carrier_chaff(chaff_len, true).to_bytes();
                            let res = if let Some(cipher) = c2s_inner.as_mut() {
                                tls_writer.write_app_data(&cipher.seal_chunk(&probe)).await
                            } else {
                                tls_writer.write_app_data(&probe).await
                            };
                            if res.is_err() {
                                break;
                            }
                        }
                    }
                    continue;
                }
            }

            // 优先排空所有已就绪控制帧（窗口更新 / DPD 应答 / RST），再合并最多 32KB 数据帧
            if !force_close {
                while batch_bytes.len() < 32768 {
                    match rx_ctrl.try_recv() {
                        Ok(CarrierCtrlCmd::Frame(cf)) => cf.encode_into(&mut batch_bytes),
                        Ok(CarrierCtrlCmd::FatalAlert(code)) => {
                            fatal_alert = Some(code);
                            force_close = true;
                            break;
                        }
                        Ok(CarrierCtrlCmd::CloseReaderEof) => {
                            force_close = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
            if !force_close {
                while batch_bytes.len() < 32768 {
                    match rx_data.try_recv() {
                        Ok(df) => {
                            last_activity = Instant::now();
                            df.encode_into(&mut batch_bytes);
                        }
                        Err(_) => break,
                    }
                }
            }

            if !batch_bytes.is_empty() {
                h_write
                    .last_tx_ms
                    .store(h_write.now_rel_ms(), Ordering::Release);
                let out_res = if let Some(cipher) = c2s_inner.as_mut() {
                    let enc = cipher.seal_chunk(&batch_bytes);
                    tls_writer.write_app_data(&enc).await
                } else {
                    tls_writer.write_app_data(&batch_bytes).await
                };
                if out_res.is_err() {
                    break;
                }
            }

            if let Some(code) = fatal_alert {
                let _ = tls_writer.send_plain_alert(code).await;
            }
            if force_close {
                break;
            }
        }
        teardown_carrier_state(&h_write);
    });
}

fn teardown_carrier_state(handle: &Arc<TcpCarrierHandle>) {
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
}

/// 按字节窗口约束的无阻塞下行帧派发（完美兼容小帧慢消费者，且永不阻塞其他子流）
fn dispatch_client_downlink_frame(handle: &Arc<TcpCarrierHandle>, frame: VeilFrame) {
    match frame.frame_type {
        FRAME_STREAM_DATA => {
            let fin = (frame.flags & FLAG_FIN) != 0;
            let slot_opt = handle
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&frame.stream_id)
                .cloned();
            if let Some(slot) = slot_opt {
                if !frame.payload.is_empty() {
                    let plen = frame.payload.len();
                    let prev = slot.queued_bytes.fetch_add(plen, Ordering::AcqRel);
                    if prev + plen > slot.hard_cap_bytes
                        || slot.tx.send(DownlinkEvent::Data(frame.payload)).is_err()
                    {
                        handle
                            .streams
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&frame.stream_id);
                        let _ = handle.ctrl_tx.send(CarrierCtrlCmd::Frame(
                            VeilFrame::stream_rst(frame.stream_id, 0x00),
                        ));
                        let _ = slot.tx.send(DownlinkEvent::Rst);
                        return;
                    }
                }
                if fin {
                    let _ = slot.tx.send(DownlinkEvent::Fin);
                }
            }
        }
        FRAME_STREAM_FIN => {
            let slot_opt = handle
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&frame.stream_id)
                .cloned();
            if let Some(slot) = slot_opt {
                let _ = slot.tx.send(DownlinkEvent::Fin);
            }
        }
        FRAME_STREAM_RST => {
            let slot_opt = handle
                .streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&frame.stream_id);
            if let Some(slot) = slot_opt {
                let _ = slot.tx.send(DownlinkEvent::Rst);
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
                let slot_opt = handle
                    .streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&frame.stream_id)
                    .cloned();
                if let Some(slot) = slot_opt {
                    let _ = slot.tx.send(DownlinkEvent::Window(inc));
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
            let _ = VeilFrame::parse_carrier_goaway(&frame.payload);
            handle.draining.store(true, Ordering::Release);
            handle.goaway_sent.store(true, Ordering::Release);
        }
        FRAME_CARRIER_CHAFF => {
            if (frame.flags & FLAG_ACK_REQ) != 0 {
                let len = rand::thread_rng().gen_range(64..=256);
                let _ = handle
                    .ctrl_tx
                    .send(CarrierCtrlCmd::Frame(VeilFrame::carrier_chaff(len, false)));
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
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .map_err(|e| format!("SOCKS5 CONNECT 应答失败: {e}"))?;

            // 微等本机回环首包应用数据（数据一到立即返回，通常 <0.1ms），保证内层 ClientHello 随 STREAM_OPEN 0-RTT 同包发出！
            let mut init_buf = [0u8; 8192];
            let init_len = match tokio::time::timeout(
                Duration::from_millis(4),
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
        0x03 => handle_socks5_udp_associate(pool, stream).await,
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

    if let Some(qc) = pool.get_warm_quic().await {
        if qc.conn.max_datagram_size().is_some() {
            return drive_quic_udp_associate(tcp_ctrl, udp_sock, qc).await;
        }
    }

    let carrier = {
        let existing = pool
            .tcp_carriers
            .read()
            .await
            .iter()
            .filter(|c| c.is_usable(false, MAX_STREAMS_PER_CARRIER))
            .min_by_key(|c| c.active_streams.load(Ordering::Relaxed))
            .cloned();
        match existing {
            Some(c) => c,
            None => {
                pool.tcp_dialing.fetch_add(1, Ordering::AcqRel);
                let _dg = DialingGuard {
                    counter: &pool.tcp_dialing,
                    notify: &pool.tcp_dial_notify,
                };
                let c = pool.dial_new_tcp_carrier(None).await?;
                pool.tcp_carriers.write().await.push(Arc::clone(&c));
                c
            }
        }
    };
    let assoc_id = carrier.next_udp_id.fetch_add(2, Ordering::Relaxed);
    let (u_tx, mut u_rx) = mpsc::channel::<(Option<TargetAddr>, Vec<u8>)>(256);
    carrier
        .udp_assocs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(assoc_id, u_tx);

    let mut client_udp_peer: Option<SocketAddr> = None;
    let mut last_up_target: Option<TargetAddr> = None;
    let mut last_up_sent_at: Option<Instant> = None;
    let mut compressed_streak: u32 = 0;
    let mut last_down_target: Option<TargetAddr> = None;
    let mut ubuf = vec![0u8; 4096];
    let mut ctrl_buf = [0u8; 16];

    loop {
        tokio::select! {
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
                    // 距上次发包 >= 12 秒（早于服务端 25s/180s 空闲淘汰阈值）或每满 32 包强制重带一次完整目标地址，
                    // 彻底根治闲置后服务端淘汰 UDP 关联导致的压缩头 addr_opt==None 静默吞包黑洞！
                    let need_full_addr = last_up_target.as_ref() != Some(&dst)
                        || last_up_sent_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(12))
                        || compressed_streak >= 32;
                    let send_addr = if need_full_addr {
                        last_up_target = Some(dst.clone());
                        last_up_sent_at = Some(Instant::now());
                        compressed_streak = 0;
                        Some(&dst)
                    } else {
                        last_up_sent_at = Some(Instant::now());
                        compressed_streak += 1;
                        None
                    };
                    let pad = if payload.len() < 64 {
                        rand::thread_rng().gen_range(16..=64)
                    } else {
                        0
                    };
                    if let Ok(frame) = VeilFrame::udp_datagram(assoc_id, send_addr, payload, pad) {
                        if carrier.data_tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            ev_opt = u_rx.recv() => {
                let Some((src_addr_opt, dgram)) = ev_opt else {
                    // 底层承载连接已关闭：立即退出并断开本地 SOCKS5 tcp_ctrl，拒绝残留僵尸 UDP 会话！
                    break;
                };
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
                    dg.push(0x01);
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
            let mut peek_init = [0u8; 8192];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(4), stream.read(&mut peek_init)).await
            {
                if n > 0 {
                    leftover.extend_from_slice(&peek_init[..n]);
                }
            }
        }
        pool.proxy_tcp_stream(stream, target, &leftover).await
    } else {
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

        pool.proxy_tcp_stream(stream, target, &init_payload).await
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
    configure_carrier_tcp_socket(&stream);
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
