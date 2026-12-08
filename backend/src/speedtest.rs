//! 测速引擎。
//!
//! 设计参考 v2rayN 的「真连接延迟测试 (Real delay)」与「Tcping」，并针对路由器低算力做了加固：
//!
//! * **并发限流**：实测同一台服务器(真实 RTT≈2ms)在 0.5 核算力下，并发 >=16 就会出现 ~1s 的
//!   TCP 重传级尖峰，延迟中位数被排队污染到 1000ms 以上。因此用信号量把同时进行的真连接请求
//!   限制在 `speedtest_concurrency`(默认 6)。
//! * **预热取最小**：同一个 HTTP 客户端连续请求两次取较小值(与 v2rayN 一致)。对 HTTPS 目标，
//!   第二次请求复用 CONNECT 隧道与 TLS 会话，得到的是排除握手开销后的端到端 RTT；同时抗瞬时抖动。
//! * **TCP 预筛**：真延迟前先做 TCP 探测，端口不通的节点秒级出结果并给出明确原因，且不占用 Xray 并发名额。
//! * **失败原因可见**：以 info 级别读取测速 Xray 的日志，按连接 ID 关联出站失败原因(证书/REALITY/拒绝/超时…)，
//!   不再把所有失败都笼统显示为「超时」。
//! * **互斥与取消**：同一时刻只允许一个测速任务(并发两次会互相覆盖端口/配置，实测会让 40% 好节点误判)；
//!   可随时取消，临时 Xray 一定会被回收。
//! * **预检精准剔除**：整批 `xray run -test` 失败时，从报错里的 `tag out-<port>` 定位坏节点并剔除后重试，
//!   而不是对每个节点逐个启动一次 xray。
//! * **首轮失败重测**：对「超时/未知」类失败用一半并发重测一次，消除并发造成的误判(同 v2rayN)。

use crate::models::{ProxyNode, SpeedtestMode, SpeedtestStatus};
use crate::process::{ProcessManager, SsePayload};
use crate::xray_gen::generate_speedtest_config;
use std::collections::{HashMap, VecDeque};
use std::error::Error as StdError;
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{watch, RwLock, Semaphore};
use tokio::task::JoinSet;

/// 单个临时 Xray 同时承载的节点数
const BATCH_SIZE: usize = 40;
/// TCP 探测并发(轻量，不经过 Xray)
const TCP_CONCURRENCY: usize = 32;
/// 真延迟前的 TCP 预筛超时
const PREFILTER_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_TIMEOUT: Duration = Duration::from_secs(4);
/// 等待测速核心全部入站端口就绪的上限(路由器 CPU 弱，不能写死 1 秒)
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
/// 请求失败后等一小会儿，让日志读取任务追上 Xray 刚写出的失败原因
const DIAG_SETTLE: Duration = Duration::from_millis(150);
/// 首轮可重测失败占比达到该值时，认为是测速环境整体有问题，不再重测
const RETRY_SKIP_RATIO: f64 = 0.9;

// ============================== 对外类型 ==============================

#[derive(Debug, Clone)]
pub struct SpeedtestOptions {
    pub mode: SpeedtestMode,
    pub url: String,
    pub concurrency: usize,
    pub timeout: Duration,
}

#[derive(Debug)]
pub enum SpeedtestStartError {
    /// 已有测速任务在运行
    Busy,
    Other(String),
}

pub struct SpeedtestControl {
    pub(crate) status: RwLock<SpeedtestStatus>,
    cancel_tx: watch::Sender<bool>,
    /// 本次任务已确定的结果(节点 ID -> 延迟)，用于完成时统计，避免把取消后残留的旧结果算进去
    run_results: StdMutex<HashMap<String, i64>>,
    /// 本次任务中因「不适用当前测速方式」而被跳过的节点数(例如 TCPing 遇到 UDP 协议)
    skipped: AtomicUsize,
    batch_seq: AtomicUsize,
}

impl SpeedtestControl {
    pub fn new() -> Self {
        let (cancel_tx, _) = watch::channel(false);
        Self {
            status: RwLock::new(SpeedtestStatus::default()),
            cancel_tx,
            run_results: StdMutex::new(HashMap::new()),
            skipped: AtomicUsize::new(0),
            batch_seq: AtomicUsize::new(0),
        }
    }
}

impl Default for SpeedtestControl {
    fn default() -> Self {
        Self::new()
    }
}

// ============================== ProcessManager 接口 ==============================

impl ProcessManager {
    pub async fn speedtest_status(&self) -> SpeedtestStatus {
        self.speedtest.status.read().await.clone()
    }

    /// 请求取消当前测速。返回是否真的有任务在运行
    pub async fn cancel_speedtest(&self) -> bool {
        let running = self.speedtest.status.read().await.running;
        if running {
            self.speedtest.cancel_tx.send_replace(true);
        }
        running
    }

    /// 启动异步测速任务并立即返回(进度通过 SSE 推送)。返回参与测速的节点数
    pub async fn start_speedtest(
        self: &Arc<Self>,
        nodes: Vec<ProxyNode>,
        opts: SpeedtestOptions,
    ) -> Result<usize, SpeedtestStartError> {
        if nodes.is_empty() {
            return Err(SpeedtestStartError::Other("没有可测试的节点".into()));
        }

        // 真延迟：非 SS-Veil 节点依赖 Xray 核心；纯 SS-Veil 节点由内置原生引擎直接完成真连接测速
        let needs_xray = nodes
            .iter()
            .any(|n| !n.is_ssveil() || n.raw_outbound.is_some());
        if opts.mode == SpeedtestMode::Real && needs_xray {
            let bin = self.xray_bin_path();
            let runnable = Command::new(&bin)
                .arg("version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !runnable {
                return Err(SpeedtestStartError::Other(
                    "未找到可运行的 Xray 核心，无法进行真延迟测速。请先在「设置/核心」上传 xray，或改用 TCPing 测试".into(),
                ));
            }
        }

        let total = nodes.len();
        let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let names: HashMap<String, String> = nodes
            .iter()
            .map(|n| (n.id.clone(), n.name.clone()))
            .collect();

        {
            let mut st = self.speedtest.status.write().await;
            if st.running {
                return Err(SpeedtestStartError::Busy);
            }
            *st = SpeedtestStatus {
                running: true,
                mode: opts.mode.as_str().to_string(),
                total,
                done: 0,
                testing: ids.clone(),
            };
        }
        self.speedtest
            .run_results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.speedtest.skipped.store(0, Ordering::Relaxed);
        self.speedtest.cancel_tx.send_replace(false);

        let _ = self.sse_tx.send(SsePayload::SpeedtestStart {
            mode: opts.mode.as_str().to_string(),
            ids: ids.clone(),
        });
        let mode_label = match opts.mode {
            SpeedtestMode::Real => "真延迟",
            SpeedtestMode::Tcp => "TCPing",
        };
        self.push_log(
            "system",
            match opts.mode {
                SpeedtestMode::Real => format!(
                    "开始{mode_label}测速: 共 {total} 个节点 (并发 {}, 超时 {}s, URL: {})",
                    opts.concurrency,
                    opts.timeout.as_secs(),
                    opts.url
                ),
                SpeedtestMode::Tcp => format!("开始{mode_label}测速: 共 {total} 个节点"),
            },
        )
        .await;

        let job_pm = Arc::clone(self);
        let handle = tokio::spawn(async move { run_job(job_pm, nodes, opts).await });
        let pm = Arc::clone(self);
        tokio::spawn(async move {
            // 即使任务 panic 也必须复位状态，否则测速会永远显示“进行中”
            let _ = handle.await;
            pm.finish_speedtest(&ids, &names).await;
        });
        Ok(total)
    }

    /// 记录单个节点的最终结果：写入内存、推进进度、通过 SSE 实时推送
    pub(crate) async fn record_delay(&self, node_id: &str, delay_ms: i64, error: Option<String>) {
        // 记下这条结果是用哪种方式测出来的(任务运行期间 status.mode 就是当前任务的模式)
        let mode = self.speedtest.status.read().await.mode.clone();
        self.delays
            .write()
            .await
            .insert(node_id.to_string(), delay_ms);
        self.delay_modes
            .write()
            .await
            .insert(node_id.to_string(), mode.clone());
        {
            let mut errs = self.delay_errors.write().await;
            match &error {
                Some(e) => {
                    errs.insert(node_id.to_string(), e.clone());
                }
                None => {
                    errs.remove(node_id);
                }
            }
        }
        self.speedtest
            .run_results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node_id.to_string(), delay_ms);
        {
            let mut st = self.speedtest.status.write().await;
            let before = st.testing.len();
            st.testing.retain(|i| i != node_id);
            if st.testing.len() < before {
                st.done += 1;
            }
        }
        let _ = self.sse_tx.send(SsePayload::Speedtest {
            node_id: node_id.to_string(),
            delay_ms,
            mode,
            error,
        });
    }

    /// 该节点不适用于当前测速方式：保留它已有的延迟/原因，只推进进度并结束「测试中…」。
    /// (若按失败处理，TCPing 会把真延迟很好的 Hysteria2 节点覆盖成「失败」，之后「清除失败节点」还会把它误删)
    pub(crate) async fn skip_node(&self, node_id: &str) {
        {
            let mut st = self.speedtest.status.write().await;
            let before = st.testing.len();
            st.testing.retain(|i| i != node_id);
            if st.testing.len() < before {
                st.done += 1;
            }
        }
        self.speedtest.skipped.fetch_add(1, Ordering::Relaxed);
        let _ = self.sse_tx.send(SsePayload::SpeedtestSkip {
            node_id: node_id.to_string(),
        });
    }

    async fn finish_speedtest(&self, ids: &[String], names: &HashMap<String, String>) {
        let cancelled = *self.speedtest.cancel_tx.borrow();
        let skipped = self.speedtest.skipped.load(Ordering::Relaxed);
        let results = self
            .speedtest
            .run_results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let mut ok = 0usize;
        let mut failed = 0usize;
        let mut fastest: Option<(String, i64)> = None;
        for (id, &d) in &results {
            if d > 0 {
                ok += 1;
                if fastest.as_ref().map_or(true, |(_, f)| d < *f) {
                    fastest = Some((id.clone(), d));
                }
            } else {
                failed += 1;
            }
        }

        // 汇总失败原因(取冒号前的分类词)，写入日志帮助排障
        let mut reason_count: HashMap<String, usize> = HashMap::new();
        let mut failure_lines: Vec<String> = Vec::new();
        {
            let errs = self.delay_errors.read().await;
            for (id, &d) in &results {
                if d > 0 {
                    continue;
                }
                let reason = errs.get(id).cloned().unwrap_or_else(|| "未知原因".into());
                let key = reason
                    .split(['：', ':'])
                    .next()
                    .unwrap_or("未知原因")
                    .trim()
                    .to_string();
                *reason_count.entry(key).or_insert(0) += 1;
                if failure_lines.len() < 6 {
                    let name = names.get(id).map(|s| s.as_str()).unwrap_or(id.as_str());
                    failure_lines.push(format!("  ✗ [{name}] {reason}"));
                }
            }
        }

        {
            let mut st = self.speedtest.status.write().await;
            st.running = false;
            st.testing.clear();
        }

        let _ = self.sse_tx.send(SsePayload::SpeedtestDone {
            total: ids.len(),
            ok,
            failed,
            skipped,
            cancelled,
            fastest_id: fastest.as_ref().map(|(id, _)| id.clone()),
            fastest_ms: fastest.as_ref().map(|(_, ms)| *ms),
        });

        let mut summary = format!("测速{}: {ok}/{} 个节点可用", if cancelled { "已取消" } else { "完成" }, ids.len());
        if let Some((id, ms)) = &fastest {
            let name = names.get(id).map(|s| s.as_str()).unwrap_or(id.as_str());
            summary.push_str(&format!("，最快 [{name}] {ms} ms"));
        }
        if skipped > 0 {
            summary.push_str(&format!(
                "；另有 {skipped} 个节点(UDP 类协议如 Hysteria2 / 自定义 JSON)不适用 TCPing，已跳过并保留原有结果"
            ));
        }
        self.push_log("system", summary).await;

        if !reason_count.is_empty() {
            let mut items: Vec<(String, usize)> = reason_count.into_iter().collect();
            items.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let text = items
                .iter()
                .map(|(k, c)| format!("{k}×{c}"))
                .collect::<Vec<_>>()
                .join("、");
            self.push_log("system", format!("失败原因统计: {text}")).await;
            for line in failure_lines {
                self.push_log("system", line).await;
            }
            if failed > 6 {
                self.push_log(
                    "system",
                    format!("  …其余 {} 个失败节点的原因请将鼠标悬停在延迟列查看", failed - 6),
                )
                .await;
            }
        }
    }

    /// 启动时清理上次异常退出遗留的临时配置与孤儿测速 Xray(被 kill -9 时子进程会成为孤儿)
    pub fn cleanup_stale_speedtest(&self) {
        if let Ok(rd) = std::fs::read_dir(&self.tmp_dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("speedtest.") && name.ends_with(".json") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let marker = format!("{}/speedtest.", self.tmp_dir.display());
            if let Ok(rd) = std::fs::read_dir("/proc") {
                for e in rd.flatten() {
                    let pid = e.file_name().to_string_lossy().to_string();
                    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    if let Ok(raw) = std::fs::read(e.path().join("cmdline")) {
                        let cmd = String::from_utf8_lossy(&raw).replace('\0', " ");
                        if cmd.contains(&marker) {
                            let _ = std::process::Command::new("kill")
                                .args(["-9", &pid])
                                .status();
                        }
                    }
                }
            }
        }
    }
}

// ============================== 任务调度 ==============================

async fn run_job(pm: Arc<ProcessManager>, nodes: Vec<ProxyNode>, opts: SpeedtestOptions) {
    let cancel = pm.speedtest.cancel_tx.subscribe();
    match opts.mode {
        SpeedtestMode::Tcp => run_tcp_mode(&pm, nodes, &opts, cancel).await,
        SpeedtestMode::Real => run_real_mode(&pm, nodes, &opts, cancel).await,
    }
}

async fn wait_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            futures_util::future::pending::<()>().await;
        }
    }
}

/// TCPing 模式：只测到服务器端口的 TCP 握手时间(取 3 次最小值)，不启动 Xray
async fn run_tcp_mode(
    pm: &Arc<ProcessManager>,
    nodes: Vec<ProxyNode>,
    opts: &SpeedtestOptions,
    cancel: watch::Receiver<bool>,
) {
    // UDP 类协议 / 自定义 JSON 无法用 TCP 握手测：直接跳过(保留原结果)，不能记成失败
    let (nodes, skipped): (Vec<ProxyNode>, Vec<ProxyNode>) =
        nodes.into_iter().partition(|n| !tcp_not_applicable(n));
    for n in &skipped {
        pm.skip_node(&n.id).await;
    }

    let sem = Arc::new(Semaphore::new(TCP_CONCURRENCY));
    let timeout = opts.timeout.min(Duration::from_secs(5));
    let mut set: JoinSet<()> = JoinSet::new();
    for node in nodes {
        let sem = Arc::clone(&sem);
        let pm = Arc::clone(pm);
        let mut cancel = cancel.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            if *cancel.borrow() {
                return;
            }
            let res = tokio::select! {
                r = tcp_probe_node(&node, timeout, 3) => r,
                _ = wait_cancel(&mut cancel) => return,
            };
            match res {
                Ok(ms) => pm.record_delay(&node.id, ms, None).await,
                Err(e) => pm.record_delay(&node.id, -1, Some(e)).await,
            }
        });
    }
    while set.join_next().await.is_some() {}
}

/// 真延迟模式：TCP 预筛 -> 分批启动临时 Xray 真连接 -> 重测可疑失败
async fn run_real_mode(
    pm: &Arc<ProcessManager>,
    nodes: Vec<ProxyNode>,
    opts: &SpeedtestOptions,
    cancel: watch::Receiver<bool>,
) {
    // 阶段 1：对适用的节点做 TCP 预筛，端口不通的直接给出明确原因
    let (probe, direct): (Vec<ProxyNode>, Vec<ProxyNode>) =
        nodes.into_iter().partition(|n| tcp_applicable(n).is_ok());
    let mut candidates = direct;
    candidates.extend(prefilter(pm, probe, &cancel).await);
    if *cancel.borrow() {
        return;
    }

    // 阶段 2：真连接，分批（SS-Veil 节点直接走内置原生拟态引擎测速，省去额外 Xray 子进程内存开销）
    let participated = candidates.len();
    let (veil_candidates, xray_candidates): (Vec<ProxyNode>, Vec<ProxyNode>) = candidates
        .into_iter()
        .partition(|n| n.is_ssveil() && n.raw_outbound.is_none());

    let mut retry: Vec<(ProxyNode, String)> = Vec::new();
    if !veil_candidates.is_empty() {
        retry.extend(
            run_veil_real_batch(pm, veil_candidates, opts, opts.concurrency, false, &cancel).await,
        );
    }
    for chunk in xray_candidates.chunks(BATCH_SIZE) {
        if *cancel.borrow() {
            return;
        }
        retry.extend(
            run_real_batch(pm, chunk.to_vec(), opts, opts.concurrency, false, &cancel).await,
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if retry.is_empty() || *cancel.borrow() {
        return;
    }

    // 阶段 3：重测。绝大多数节点都失败时说明是测速地址/网络整体有问题，重测只会让总耗时翻倍
    if participated >= 5 && (retry.len() as f64 / participated as f64) >= RETRY_SKIP_RATIO {
        pm.push_log(
            "system",
            "绝大多数节点真连接失败，已跳过重测。请检查测速 URL、路由器网络，以及(代理运行时)当前活动节点是否可用",
        )
        .await;
        for (n, reason) in retry {
            pm.record_delay(&n.id, -1, Some(reason)).await;
        }
        return;
    }
    let retry_conc = (opts.concurrency / 2).max(1);
    pm.push_log(
        "system",
        format!("重测 {} 个首轮失败的节点 (并发 {retry_conc})…", retry.len()),
    )
    .await;
    let retry_nodes: Vec<ProxyNode> = retry.into_iter().map(|(n, _)| n).collect();
    let (retry_veil, retry_xray): (Vec<ProxyNode>, Vec<ProxyNode>) = retry_nodes
        .into_iter()
        .partition(|n| n.is_ssveil() && n.raw_outbound.is_none());
    if !retry_veil.is_empty() && !*cancel.borrow() {
        let _ = run_veil_real_batch(pm, retry_veil, opts, retry_conc, true, &cancel).await;
    }
    for chunk in retry_xray.chunks(BATCH_SIZE) {
        if *cancel.borrow() {
            return;
        }
        let _ = run_real_batch(pm, chunk.to_vec(), opts, retry_conc, true, &cancel).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

enum PreRes {
    Alive,
    Dead(String),
    Cancelled,
}

/// 并发 TCP 预筛。失败节点已在内部记录结果，返回仍存活、需要进入真连接的节点
async fn prefilter(
    pm: &Arc<ProcessManager>,
    nodes: Vec<ProxyNode>,
    cancel: &watch::Receiver<bool>,
) -> Vec<ProxyNode> {
    let sem = Arc::new(Semaphore::new(TCP_CONCURRENCY));
    let mut set: JoinSet<(ProxyNode, PreRes)> = JoinSet::new();
    for node in nodes {
        let sem = Arc::clone(&sem);
        let mut cancel = cancel.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            if *cancel.borrow() {
                return (node, PreRes::Cancelled);
            }
            let res = tokio::select! {
                r = tcp_probe_node(&node, PREFILTER_TIMEOUT, 1) => r,
                _ = wait_cancel(&mut cancel) => return (node, PreRes::Cancelled),
            };
            match res {
                Ok(_) => (node, PreRes::Alive),
                Err(e) => (node, PreRes::Dead(e)),
            }
        });
    }
    let mut alive = Vec::new();
    while let Some(joined) = set.join_next().await {
        let Ok((node, res)) = joined else { continue };
        match res {
            PreRes::Alive => alive.push(node),
            PreRes::Dead(e) => pm.record_delay(&node.id, -1, Some(e)).await,
            PreRes::Cancelled => {}
        }
    }
    alive
}

// ============================== 真连接批次 ==============================

enum ProbeRaw {
    Ok(i64),
    /// 本地入站返回了非 2xx(Xray 出站失败时 http 入站会回 503)
    HttpStatus(u16),
    Timeout,
    Err(String),
    Cancelled,
}

enum ReadyErr {
    Cancelled,
    Failed(String),
}

/// 原生 `SS-Veil` 节点真连接延迟测速：直接在进程内拉起轻量临时混合桥并发起两次 HTTP(S) 预热取最小 RTT
async fn run_veil_real_batch(
    pm: &Arc<ProcessManager>,
    nodes: Vec<ProxyNode>,
    opts: &SpeedtestOptions,
    concurrency: usize,
    finalize: bool,
    cancel: &watch::Receiver<bool>,
) -> Vec<(ProxyNode, String)> {
    let mut retry_nodes = Vec::new();
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut set: JoinSet<(ProxyNode, Result<i64, (String, bool)>)> = JoinSet::new();

    for node in nodes {
        let sem = Arc::clone(&sem);
        let cancel = cancel.clone();
        let url = opts.url.clone();
        let timeout = opts.timeout;
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            if *cancel.borrow() {
                return (node, Err((String::new(), false)));
            }
            let pool = match crate::ssveil::client::VeilClientPool::new(
                node.to_veil_client_config(Some(255), 1, 2),
            ) {
                Ok(p) => p,
                Err(e) => return (node, Err((format!("SS-Veil 配置无效: {e}"), false))),
            };
            let (bridge_addr, stop_tx) = match pool
                .spawn_local_mixed_bridge("127.0.0.1:0".parse().unwrap())
                .await
            {
                Ok(b) => b,
                Err(e) => return (node, Err((e, true))),
            };

            let raw = probe_via_proxy(bridge_addr.port(), &url, timeout, cancel).await;
            let _ = stop_tx.send(());
            match raw {
                ProbeRaw::Ok(ms) => (node, Ok(ms)),
                ProbeRaw::Cancelled => (node, Err((String::new(), false))),
                other => {
                    if let Some(detail) = pool.last_diagnostic_error() {
                        let non_retry = detail.contains("密钥") || detail.contains("证书");
                        (node, Err((detail, !non_retry)))
                    } else {
                        let reason = match other {
                            ProbeRaw::Timeout => {
                                "请求超时: 节点无响应、SNI 被阻断或系统时间相差超过 90 秒".to_string()
                            }
                            ProbeRaw::HttpStatus(c) => format!("代理返回 HTTP {c}"),
                            ProbeRaw::Err(e) => format!("连接失败: {e}"),
                            _ => "未知错误".to_string(),
                        };
                        (node, Err((reason, true)))
                    }
                }
            }
        });
    }

    while let Some(joined) = set.join_next().await {
        let Ok((node, res)) = joined else { continue };
        match res {
            Ok(ms) => pm.record_delay(&node.id, ms, None).await,
            Err((reason, _)) if reason.is_empty() => {}
            Err((reason, retryable)) => {
                if retryable && !finalize {
                    retry_nodes.push((node, reason));
                } else {
                    pm.record_delay(&node.id, -1, Some(reason)).await;
                }
            }
        }
    }
    retry_nodes
}

/// 启动一个临时 Xray 承载 `batch` 内所有节点并完成测速。
/// 返回需要重测的(节点, 失败原因)；`finalize=true` 时所有结果直接落定、返回空。
async fn run_real_batch(
    pm: &Arc<ProcessManager>,
    batch: Vec<ProxyNode>,
    opts: &SpeedtestOptions,
    concurrency: usize,
    finalize: bool,
    cancel: &watch::Receiver<bool>,
) -> Vec<(ProxyNode, String)> {
    let mut retry_nodes: Vec<(ProxyNode, String)> = Vec::new();
    if batch.is_empty() {
        return retry_nodes;
    }

    // 1. 分配本地空闲端口(而不是写死 23100+，避免与其他进程冲突)
    let ports = alloc_ports(batch.len());
    let mut active: Vec<(u16, ProxyNode)> = Vec::new();
    for (i, node) in batch.into_iter().enumerate() {
        match ports.get(i) {
            Some(&p) => active.push((p, node)),
            None => {
                pm.record_delay(&node.id, -1, Some("无可用本地端口".into()))
                    .await
            }
        }
    }

    // 2. 预检：失败时按报错里的 outbound tag 精准剔除坏节点后重试
    let seq = pm.speedtest.batch_seq.fetch_add(1, Ordering::Relaxed);
    let cfg_path = pm.tmp_dir.join(format!("speedtest.{seq}.json"));
    loop {
        if active.is_empty() {
            let _ = tokio::fs::remove_file(&cfg_path).await;
            return retry_nodes;
        }
        let cfg = generate_speedtest_config(&active, "info");
        if let Err(e) =
            tokio::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap_or_default()).await
        {
            for (_, n) in active.drain(..) {
                pm.record_delay(&n.id, -1, Some(format!("写入测速配置失败: {e}")))
                    .await;
            }
            return retry_nodes;
        }
        match pm.validate_config_file(&cfg_path).await {
            Ok(()) => break,
            Err(msg) => {
                let bad = parse_bad_outbound_port(&msg)
                    .and_then(|p| active.iter().position(|(ap, _)| *ap == p));
                match bad {
                    Some(pos) => {
                        let (_, n) = active.remove(pos);
                        pm.record_delay(
                            &n.id,
                            -1,
                            Some(format!("节点配置无效: {}", short_cfg_error(&msg))),
                        )
                        .await;
                    }
                    None => {
                        for (_, n) in active.drain(..) {
                            pm.record_delay(
                                &n.id,
                                -1,
                                Some(format!("Xray 配置预检失败: {}", short_cfg_error(&msg))),
                            )
                            .await;
                        }
                        let _ = tokio::fs::remove_file(&cfg_path).await;
                        return retry_nodes;
                    }
                }
            }
        }
    }

    // 3. 启动临时 Xray，持续读取其日志用于诊断
    let bin = pm.xray_bin_path();
    let mut cmd = Command::new(&bin);
    cmd.args(["run", "-c"])
        .arg(&cfg_path)
        .env("GOMEMLIMIT", "48MiB")
        // 测速核心只用 2 个线程：路由器还要转发正在使用的流量，测速不该和它抢 CPU
        .env("GOMAXPROCS", "2")
        .env("XRAY_LOCATION_ASSET", pm.asset_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // 测速用的临时 Xray 是内存吃紧时最该先牺牲的进程(oom_score_adj=800)，并降低 CPU 优先级(nice 10)
    crate::process::harden_child(&mut cmd, 800, 10);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            for (_, n) in active.drain(..) {
                pm.record_delay(&n.id, -1, Some(format!("启动测速核心失败: {e}")))
                    .await;
            }
            let _ = tokio::fs::remove_file(&cfg_path).await;
            return retry_nodes;
        }
    };
    let diag = Arc::new(Diag::default());
    spawn_reader(child.stdout.take(), Arc::clone(&diag));
    spawn_reader(child.stderr.take(), Arc::clone(&diag));

    let port_list: Vec<u16> = active.iter().map(|(p, _)| *p).collect();
    let ready = wait_ready(&mut child, &port_list, STARTUP_TIMEOUT, &mut cancel.clone()).await;
    if let Err(err) = ready {
        if let ReadyErr::Failed(msg) = err {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let tail = diag.tail_text();
            let full = if tail.is_empty() {
                msg
            } else {
                format!("{msg}；核心输出: {tail}")
            };
            for (_, n) in active.drain(..) {
                pm.record_delay(&n.id, -1, Some(full.clone())).await;
            }
        }
        let _ = child.kill().await;
        let _ = tokio::fs::remove_file(&cfg_path).await;
        return retry_nodes;
    }

    // 4. 并发(受信号量限制)对每个节点发起真连接请求
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut set: JoinSet<(ProxyNode, Result<i64, (String, bool)>)> = JoinSet::new();
    for (port, node) in active {
        let sem = Arc::clone(&sem);
        let cancel = cancel.clone();
        let diag = Arc::clone(&diag);
        let url = opts.url.clone();
        let timeout = opts.timeout;
        set.spawn(async move {
            let permit = sem.acquire_owned().await;
            if *cancel.borrow() {
                return (node, Err((String::new(), false)));
            }
            let raw = probe_via_proxy(port, &url, timeout, cancel).await;
            // 诊断等待不应占用并发名额
            drop(permit);
            match raw {
                ProbeRaw::Ok(ms) => (node, Ok(ms)),
                ProbeRaw::Cancelled => (node, Err((String::new(), false))),
                other => {
                    let (reason, retryable) =
                        diagnose(other, &diag, &format!("out-{port}")).await;
                    let reason = with_protocol_hint(&node, reason);
                    (node, Err((reason, retryable)))
                }
            }
        });
    }
    while let Some(joined) = set.join_next().await {
        let Ok((node, res)) = joined else { continue };
        match res {
            Ok(ms) => pm.record_delay(&node.id, ms, None).await,
            // 空原因 = 被取消，不落定结果(保留旧值)
            Err((reason, _)) if reason.is_empty() => {}
            Err((reason, retryable)) => {
                if retryable && !finalize {
                    retry_nodes.push((node, reason));
                } else {
                    pm.record_delay(&node.id, -1, Some(reason)).await;
                }
            }
        }
    }

    // 5. 回收临时 Xray 与配置
    let _ = child.kill().await;
    let _ = tokio::fs::remove_file(&cfg_path).await;
    retry_nodes
}

/// 申请 n 个本地空闲端口(同时持有监听器保证互不重复，申请完统一释放)
fn alloc_ports(n: usize) -> Vec<u16> {
    let mut listeners = Vec::with_capacity(n);
    let mut ports = Vec::with_capacity(n);
    for _ in 0..n {
        if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", 0)) {
            if let Ok(addr) = l.local_addr() {
                ports.push(addr.port());
                listeners.push(l);
            }
        }
    }
    drop(listeners);
    ports
}

fn spawn_reader<R: AsyncRead + Unpin + Send + 'static>(r: Option<R>, diag: Arc<Diag>) {
    if let Some(r) = r {
        tokio::spawn(async move {
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                diag.feed(&line);
            }
        });
    }
}

/// 轮询直到所有入站端口都可连接；核心提前退出/超时/被取消则返回错误
async fn wait_ready(
    child: &mut Child,
    ports: &[u16],
    limit: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), ReadyErr> {
    let start = Instant::now();
    let mut pending: Vec<u16> = ports.to_vec();
    loop {
        if *cancel.borrow() {
            return Err(ReadyErr::Cancelled);
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(ReadyErr::Failed(format!("测速核心启动后立即退出 ({status})")));
        }
        let checks = pending.iter().map(|&p| async move {
            let ok = matches!(
                tokio::time::timeout(
                    Duration::from_millis(150),
                    TcpStream::connect(("127.0.0.1", p))
                )
                .await,
                Ok(Ok(_))
            );
            (p, ok)
        });
        pending = futures_util::future::join_all(checks)
            .await
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(p, _)| p)
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        if start.elapsed() > limit {
            return Err(ReadyErr::Failed(format!(
                "等待测速核心就绪超时 ({}s)",
                limit.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

/// 经本地 HTTP 入站发起「真连接」请求。
/// 同一个客户端连续请求两次取较小值(同 v2rayN)：第一次含隧道/TLS 握手，第二次复用连接。
async fn probe_via_proxy(
    port: u16,
    url: &str,
    timeout: Duration,
    mut cancel: watch::Receiver<bool>,
) -> ProbeRaw {
    let proxy = match reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) {
        Ok(p) => p,
        Err(e) => return ProbeRaw::Err(e.to_string()),
    };
    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(3))
        .pool_max_idle_per_host(2)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("ShellXray-speedtest")
        .build()
    {
        Ok(c) => c,
        Err(e) => return ProbeRaw::Err(e.to_string()),
    };

    let mut best: Option<i64> = None;
    for attempt in 0..2 {
        let t0 = Instant::now();
        let sent = tokio::select! {
            r = client.get(url).send() => r,
            _ = wait_cancel(&mut cancel) => return ProbeRaw::Cancelled,
        };
        match sent {
            Ok(resp) => {
                // 以响应头到达的时刻计时(与 v2rayN 一致)，不含读取 body
                let ms = elapsed_ms(t0);
                let status = resp.status();
                drain_body(resp).await;
                if status.is_success() {
                    best = Some(best.map_or(ms, |b| b.min(ms)));
                } else if attempt == 0 {
                    return ProbeRaw::HttpStatus(status.as_u16());
                }
            }
            Err(e) => {
                if attempt == 0 {
                    return if e.is_timeout() {
                        ProbeRaw::Timeout
                    } else {
                        ProbeRaw::Err(describe_error(&e))
                    };
                }
                // 第二次失败但第一次成功：沿用第一次结果
            }
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    match best {
        Some(ms) => ProbeRaw::Ok(ms),
        None => ProbeRaw::Err("没有得到有效响应".into()),
    }
}

async fn drain_body(resp: reqwest::Response) {
    if resp.content_length().map_or(false, |l| l > 256 * 1024) {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await;
}

fn describe_error(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(x) = src {
        s.push_str(" > ");
        s.push_str(&x.to_string());
        src = x.source();
    }
    s
}

/// 毫秒取整，最小 1ms(局域网内亚毫秒响应也要显示为有效结果)
fn elapsed_ms(t0: Instant) -> i64 {
    let us = t0.elapsed().as_micros() as i64;
    ((us + 500) / 1000).max(1)
}

/// 把失败的请求转成「用户能看懂的原因 + 是否值得重测」。优先使用 Xray 日志里的真实出站错误
async fn diagnose(raw: ProbeRaw, diag: &Diag, tag: &str) -> (String, bool) {
    tokio::time::sleep(DIAG_SETTLE).await;
    if let Some(text) = diag.error_for(tag) {
        return classify_failure(&text);
    }
    match raw {
        ProbeRaw::HttpStatus(c) if c >= 500 => (
            format!("节点连接失败: 代理出站不可用 (HTTP {c})"),
            true,
        ),
        ProbeRaw::HttpStatus(c) => (
            format!("测速地址返回 HTTP {c}: 可能被重定向或拦截"),
            false,
        ),
        ProbeRaw::Timeout => ("请求超时: 节点无响应或线路拥塞".into(), true),
        ProbeRaw::Err(e) => classify_failure(&e),
        ProbeRaw::Ok(_) | ProbeRaw::Cancelled => (String::new(), false),
    }
}

/// 部分协议在密码/UUID/加密方式错误时，服务端不会返回任何错误信息(静默丢弃)，客户端只能看到「超时」。
/// 对这类节点的超时原因追加提示，避免用户对着「线路拥塞」的结论反复折腾。
fn with_protocol_hint(node: &ProxyNode, reason: String) -> String {
    if !reason.starts_with("请求超时") {
        return reason;
    }
    let hint = match node.protocol.to_ascii_lowercase().as_str() {
        "shadowsocks" => {
            "Shadowsocks 服务端遇到错误的密码/加密方式时不会返回任何信息，同样表现为超时，请核对密码与加密方式"
        }
        "vmess" => {
            "VMess 的 UUID/加密方式不对，或路由器与服务器时间相差超过 90 秒时，服务端会静默断开，表现为超时"
        }
        _ => return reason,
    };
    format!("{reason}。{hint}")
}

// ============================== TCP 探测 ==============================

/// 该节点是否「根本不适用」TCP 探测(UDP 类协议 / 自定义 JSON)。
/// 与「节点本身无效(地址为空、端口为 0)」不同：前者应当被跳过并保留原结果，后者仍要报失败。
fn tcp_not_applicable(node: &ProxyNode) -> bool {
    node.raw_outbound.is_some() || node.is_udp_transport()
}

/// TCP 探测是否适用于该节点
pub fn tcp_applicable(node: &ProxyNode) -> Result<(), &'static str> {
    if node.raw_outbound.is_some() {
        return Err("自定义 JSON 节点无法确定服务器端点，请使用真延迟测试");
    }
    if node.is_udp_transport() {
        return Err("UDP 类协议 (Hysteria2/QUIC/KCP) 不支持 TCPing，请使用真延迟测试");
    }
    if node.address.trim().is_empty() || node.port == 0 {
        return Err("服务器地址或端口无效");
    }
    Ok(())
}

async fn resolve(address: &str, port: u16) -> Result<SocketAddr, String> {
    let host = address.trim().trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let lookup = tokio::net::lookup_host((host, port));
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(DNS_TIMEOUT, lookup).await {
        Ok(Ok(it)) => it.collect(),
        Ok(Err(e)) => return Err(format!("DNS 解析失败: 无法解析 {host} ({e})")),
        Err(_) => return Err(format!("DNS 解析失败: 解析 {host} 超时")),
    };
    // 路由器多数没有 IPv6 出口，优先 IPv4
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| format!("DNS 解析失败: {host} 没有返回任何地址"))
}

async fn connect_once(addr: SocketAddr, limit: Duration) -> Result<i64, String> {
    let t0 = Instant::now();
    match tokio::time::timeout(limit, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => Ok(elapsed_ms(t0)),
        Ok(Err(e)) => Err(classify_io_error(&e)),
        Err(_) => Err("连接超时: 服务器无响应".into()),
    }
}

/// TCP 握手探测：首次失败直接判失败(省时)；成功后再取 `samples-1` 次，返回最小值
async fn tcp_probe_node(node: &ProxyNode, limit: Duration, samples: usize) -> Result<i64, String> {
    tcp_applicable(node).map_err(|e| e.to_string())?;
    let addr = resolve(&node.address, node.port).await?;
    let mut best = connect_once(addr, limit).await?;
    for _ in 1..samples.max(1) {
        tokio::time::sleep(Duration::from_millis(60)).await;
        if let Ok(ms) = connect_once(addr, limit).await {
            best = best.min(ms);
        }
    }
    Ok(best)
}

fn classify_io_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionRefused => "连接被拒绝: 服务器端口未开放".into(),
        K::TimedOut => "连接超时: 服务器无响应".into(),
        K::HostUnreachable | K::NetworkUnreachable => {
            "网络不可达: 路由器无法到达该服务器".into()
        }
        K::ConnectionReset | K::ConnectionAborted => "连接被重置: 服务器主动断开".into(),
        _ => format!("连接失败: {e}"),
    }
}

// ============================== Xray 日志诊断 ==============================

#[derive(Default)]
struct DiagInner {
    /// 连接 ID -> 出站 tag(out-<port>)
    conn_tag: HashMap<String, String>,
    /// 出站 tag -> 最近一次出站失败的原文
    tag_err: HashMap<String, String>,
    /// 最近若干行输出(核心启动失败时展示)
    tail: VecDeque<String>,
}

#[derive(Default)]
struct Diag {
    inner: StdMutex<DiagInner>,
}

impl Diag {
    fn feed(&self, line: &str) {
        let line = line.trim_end();
        if line.is_empty() {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let inner: &mut DiagInner = &mut guard;
        if inner.tail.len() >= 20 {
            inner.tail.pop_front();
        }
        inner.tail.push_back(truncate_chars(line, 300));

        let Some((id, msg)) = split_conn_line(line) else {
            return;
        };
        if let Some(tag) = parse_detour_tag(msg) {
            inner.conn_tag.insert(id.to_string(), tag.to_string());
        } else if let Some(pos) = msg.find("failed to process outbound traffic") {
            if let Some(tag) = inner.conn_tag.get(id).cloned() {
                inner
                    .tag_err
                    .insert(tag, truncate_chars(&msg[pos..], 600));
            }
        }
    }

    fn error_for(&self, tag: &str) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tag_err
            .get(tag)
            .cloned()
    }

    fn tail_text(&self) -> String {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tail
            .iter()
            .rev()
            .take(3)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

/// 解析形如 `2026/12/03 17:06:04.103718 [Info] [3185195642] app/dispatcher: ...` 的日志行，
/// 返回 (连接 ID, ID 之后的消息)
fn split_conn_line(line: &str) -> Option<(&str, &str)> {
    let l1 = line.find('[')?;
    let r1 = line[l1..].find(']')? + l1;
    let rest = line[r1 + 1..].trim_start();
    if !rest.starts_with('[') {
        return None;
    }
    let r2 = rest.find(']')?;
    let id = &rest[1..r2];
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((id, rest[r2 + 1..].trim_start()))
}

/// 从 `app/dispatcher: taking detour [out-23100] for [tcp:...]` 中取出站 tag
fn parse_detour_tag(msg: &str) -> Option<&str> {
    const KEY: &str = "taking detour [";
    let i = msg.find(KEY)? + KEY.len();
    let j = msg[i..].find(']')? + i;
    Some(&msg[i..j])
}

/// 把 Xray 的原始错误链/Go 错误文本归类成中文原因，并判断是否值得重测(瞬时性失败)
pub fn classify_failure(raw: &str) -> (String, bool) {
    let l = raw.to_lowercase();
    let has_word = |w: &str| l.split(|c: char| !c.is_alphanumeric()).any(|x| x == w);

    if l.contains("pinnedpeercertsha256") || l.contains("peer cert is unrecognized") {
        // 用户已经固定了指纹，但服务器证书对不上(证书续期/更换，或指纹抄错)
        (
            "证书指纹不匹配: 服务器证书与节点里固定的指纹(pcs)不一致，证书可能已更换。请编辑节点，点「获取证书指纹」重新获取".into(),
            false,
        )
    } else if l.contains("x509") || l.contains("certificate") {
        if l.contains("expired") || l.contains("not yet valid") {
            (
                "TLS 证书已过期或尚未生效: 请检查服务器证书有效期，并确认路由器的系统时间是否准确".into(),
                false,
            )
        } else if l.contains("is valid for")
            || l.contains("cannot validate certificate for")
            || l.contains("any ip sans")
        {
            (
                "TLS 证书与 SNI 不匹配: 请核对节点的 SNI 是否与服务器证书上的域名一致".into(),
                false,
            )
        } else {
            (
                "TLS 证书校验失败: 服务器证书不受信任。自签证书请在节点编辑中点「获取证书指纹」固定后再测".into(),
                false,
            )
        }
    } else if l.contains("reality") {
        (
            "REALITY 握手失败: 请核对公钥(pbk)、ShortId、SNI 是否与服务端一致".into(),
            false,
        )
    } else if l.contains("auth failed") {
        // Hysteria2: `transport/internet/hysteria: auth failed code 404`
        (
            "认证失败: 服务器拒绝了该密码，请核对节点的密码/认证信息".into(),
            false,
        )
    } else if l.contains("psk must be at least") {
        // Hysteria2 salamander: `failed to dial to dest > PSK must be at least 4 bytes`
        (
            "混淆(obfs)密码无效: salamander 混淆密码至少需要 4 个字符".into(),
            false,
        )
    } else if l.contains("no recent network activity") {
        // QUIC 空闲超时：服务器没回包(UDP 端口未放行/被运营商屏蔽/混淆参数与服务端不一致)
        (
            "UDP 无响应: 请检查服务器 UDP 端口是否放行、混淆(obfs)参数是否与服务端一致，或运营商是否屏蔽了 UDP".into(),
            true,
        )
    } else if l.contains("connection refused") {
        ("连接被拒绝: 服务器端口未开放".into(), false)
    } else if l.contains("no such host") || l.contains("server misbehaving") {
        ("DNS 解析失败: 无法解析服务器域名".into(), true)
    } else if l.contains("network is unreachable") || l.contains("no route to host") {
        ("网络不可达: 路由器无法到达该服务器".into(), false)
    } else if l.contains("i/o timeout")
        || l.contains("deadline exceeded")
        || l.contains("timed out")
    {
        ("连接超时: 服务器无响应".into(), true)
    } else if l.contains("connection reset") || l.contains("broken pipe") || has_word("eof") {
        (
            "连接被服务端中断: 通常是 UUID/密码错误，或协议、传输层参数与服务端不匹配".into(),
            false,
        )
    } else {
        (root_cause(raw), true)
    }
}

/// 未识别的 Xray 错误：只展示最内层的根因。
/// Xray 的错误链用 ` > ` 连接，前面大多是 `failed to process outbound traffic > proxy/xxx: failed to find an available destination`
/// 这类没有信息量的调用路径；末尾常见的 `common/retry: all retry attempts failed` 也只是「重试耗尽」的结论。
fn root_cause(raw: &str) -> String {
    let flat = raw.replace(['\r', '\n'], " ");
    let mut parts: Vec<&str> = flat
        .split(" > ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    while parts.len() > 1
        && parts
            .last()
            .map(|p| p.contains("all retry attempts failed"))
            .unwrap_or(false)
    {
        parts.pop();
    }
    let last = parts.last().copied().unwrap_or("");
    let last = last.trim_start_matches("common/retry:").trim();
    let last = last
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(last);
    truncate_chars(last.trim(), 120)
}

/// 从 `xray run -test` 报错里取出被判定为配置错误的出站端口(`... with tag out-23105 > ...`)
pub fn parse_bad_outbound_port(msg: &str) -> Option<u16> {
    const KEY: &str = "with tag out-";
    let i = msg.find(KEY)? + KEY.len();
    let digits: String = msg[i..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// 取预检报错链最内层的一段，作为简短的配置错误说明
fn short_cfg_error(msg: &str) -> String {
    let flat = msg.replace(['\r', '\n'], " ");
    let last = flat.rsplit(" > ").next().unwrap_or(&flat).trim();
    truncate_chars(last, 160)
}

fn truncate_chars(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max).collect();
        format!("{head}…")
    }
}

// ============================== 单元测试 ==============================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_single_uri;
    use std::path::PathBuf;

    // 以下日志样本取自 Xray 26.11.9 真实运行输出(自签证书导致 VLESS+TLS 出站失败)
    const LOG_DETOUR: &str = "2026/12/03 17:06:04.103718 [Info] [3185195642] app/dispatcher: taking detour [out-23100] for [tcp:149.28.10.200:8080]";
    const LOG_FAIL: &str = "2026/12/03 17:06:06.131095 [Info] [3185195642] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination > common/retry: [tls: failed to verify certificate: x509: certificate signed by unknown authority] > common/retry: all retry attempts failed";
    const LOG_NOISE: &str = "2026/12/03 17:06:06.131121 [Warning] [3185195642] proxy/http: failed to read response from 149.28.10.200:8080 > io: read/write on closed pipe";

    fn ss_node(host: &str, port: u16) -> ProxyNode {
        parse_single_uri(
            &format!("ss://YWVzLTI1Ni1nY206cHc=@{host}:{port}#t-{port}"),
            None,
        )
        .unwrap()
    }

    fn temp_pm() -> (Arc<ProcessManager>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("sx-test-{}", uuid::Uuid::new_v4()));
        let pm = ProcessManager::new(dir.join("data"), dir.join("tmp"), "lo".into());
        (pm, dir)
    }

    #[test]
    fn split_conn_line_extracts_id_and_message() {
        let (id, msg) = split_conn_line(LOG_DETOUR).unwrap();
        assert_eq!(id, "3185195642");
        assert!(msg.starts_with("app/dispatcher: taking detour"));
        // 没有连接 ID 的行(如启动信息)不应被误解析
        assert!(split_conn_line("2026/12/03 17:06:02.609328 [Warning] core: Xray 26.11.9 started").is_none());
        assert!(split_conn_line("random text without brackets").is_none());
    }

    #[test]
    fn detour_tag_is_parsed() {
        let (_, msg) = split_conn_line(LOG_DETOUR).unwrap();
        assert_eq!(parse_detour_tag(msg), Some("out-23100"));
    }

    #[test]
    fn diag_links_failure_to_node_tag() {
        let d = Diag::default();
        d.feed(LOG_DETOUR);
        d.feed(LOG_NOISE);
        d.feed(LOG_FAIL);
        let err = d.error_for("out-23100").expect("应关联到 out-23100");
        assert!(err.contains("x509"));
        assert!(d.error_for("out-99999").is_none());
        let (reason, retry) = classify_failure(&err);
        assert!(reason.contains("证书"));
        assert!(!retry, "证书错误是确定性失败，不应重测");
    }

    #[test]
    fn diag_ignores_failure_without_known_connection() {
        let d = Diag::default();
        d.feed(LOG_FAIL); // 没见过 detour 行，无法归属
        assert!(d.error_for("out-23100").is_none());
    }

    #[test]
    fn classify_covers_common_failures() {
        let c = |s: &str| classify_failure(s);
        assert!(c("dial tcp 1.2.3.4:443: connect: connection refused").0.contains("拒绝"));
        assert!(!c("connection refused").1);
        assert!(c("dial tcp: lookup foo.bar: no such host").0.contains("DNS"));
        assert!(c("lookup foo.bar: no such host").1);
        assert!(c("read tcp: i/o timeout").0.contains("超时"));
        assert!(c("context deadline exceeded").1);
        assert!(c("proxy/vless/outbound: EOF").0.contains("中断"));
        assert!(c("REALITY: processed invalid connection").0.contains("REALITY"));
        assert!(c("connect: network is unreachable").0.contains("不可达"));
        // 证书类：区分 自签/指纹不匹配/过期/域名不符(以下均为 Xray 26.11.9 与 Go 标准库的真实报错)
        assert!(c("tls: failed to verify certificate: x509: certificate signed by unknown authority")
            .0
            .contains("自签证书"));
        let pinned = c("common/retry: [transport/internet/tls: peer cert is unrecognized (against pinnedPeerCertSha256)]");
        assert!(pinned.0.contains("指纹不匹配"), "{}", pinned.0);
        assert!(!pinned.1);
        assert!(c("x509: certificate has expired or is not yet valid: current time 2020-01-01 is before 2026-01-01")
            .0
            .contains("系统时间"));
        assert!(c("x509: certificate is valid for www.a.com, not www.b.com")
            .0
            .contains("SNI"));
        assert!(c("x509: cannot validate certificate for 1.2.3.4 because it doesn't contain any IP SANs")
            .0
            .contains("SNI"));
        // Hysteria2 的三种典型失败(Xray 26.11.9 真实报错原文)
        let auth = c("failed to process outbound traffic > proxy/hysteria: failed to find an available destination > transport/internet/hysteria: auth failed code 404");
        assert!(auth.0.contains("认证失败") && !auth.1, "{}", auth.0);
        let psk = c("proxy/hysteria: failed to find an available destination > transport/internet/hysteria: failed to dial to dest > PSK must be at least 4 bytes");
        assert!(psk.0.contains("至少需要 4 个字符") && !psk.1, "{}", psk.0);
        let udp = c("proxy/hysteria: failed to find an available destination > timeout: no recent network activity");
        assert!(udp.0.contains("UDP 无响应") && udp.1, "{}", udp.0);
        // 未知错误：只展示最内层根因，去掉无信息的调用链与「重试耗尽」结论
        assert_eq!(
            root_cause("failed to process outbound traffic > proxy/x: failed to find an available destination > common/retry: [transport/foo: weird thing happened] > common/retry: all retry attempts failed"),
            "transport/foo: weird thing happened"
        );
        assert_eq!(root_cause("a > b > deepest cause"), "deepest cause");
        // 未知错误：原样截断展示，并允许重测
        let (r, retry) = c("some brand new xray error");
        assert_eq!(r, "some brand new xray error");
        assert!(retry);
        // "thereof" 这类单词不应被当作 EOF
        assert!(!c("thereof").0.contains("中断"));
    }

    #[test]
    fn bad_outbound_port_is_extracted_from_precheck_error() {
        let msg = "Xray 配置预检未通过:\nFailed to start: main: failed to load config files: [/tmp/x.json] > infra/conf: failed to build outbound config with tag out-23105 > infra/conf: Failed to build TLS config. > common/errors: The feature \"allowInsecure\" has been removed";
        assert_eq!(parse_bad_outbound_port(msg), Some(23105));
        assert_eq!(parse_bad_outbound_port("all good"), None);
        assert!(short_cfg_error(msg).contains("allowInsecure"));
    }

    #[test]
    fn elapsed_ms_has_floor_of_one() {
        assert_eq!(elapsed_ms(Instant::now()), 1);
    }

    #[test]
    fn truncate_is_char_safe() {
        assert_eq!(truncate_chars("你好世界", 2), "你好…");
        assert_eq!(truncate_chars("abc", 5), "abc");
    }

    #[test]
    fn tcp_applicability_rules() {
        assert!(tcp_applicable(&ss_node("1.2.3.4", 1000)).is_ok());
        let hy2 = parse_single_uri("hy2://pw@1.2.3.4:443?sni=a.com#x", None).unwrap();
        assert!(tcp_applicable(&hy2).is_err());
        let mut raw = ss_node("1.2.3.4", 1000);
        raw.raw_outbound = Some(serde_json::json!({"protocol": "vless"}));
        assert!(tcp_applicable(&raw).is_err());
        let mut bad = ss_node("1.2.3.4", 1000);
        bad.port = 0;
        assert!(tcp_applicable(&bad).is_err());
    }

    #[test]
    fn alloc_ports_are_unique() {
        let ports = alloc_ports(30);
        assert_eq!(ports.len(), 30);
        let set: std::collections::HashSet<_> = ports.iter().collect();
        assert_eq!(set.len(), 30);
    }

    #[tokio::test]
    async fn resolve_accepts_ip_literals_and_brackets() {
        let a = resolve("1.2.3.4", 80).await.unwrap();
        assert_eq!(a, "1.2.3.4:80".parse().unwrap());
        let b = resolve("[::1]", 80).await.unwrap();
        assert!(b.is_ipv6());
    }

    #[tokio::test]
    async fn tcp_probe_succeeds_on_open_port_and_refuses_closed_one() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let ms = tcp_probe_node(&ss_node("127.0.0.1", open_port), Duration::from_secs(4), 3)
            .await
            .unwrap();
        assert!(ms >= 1);

        let closed_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let err = tcp_probe_node(&ss_node("127.0.0.1", closed_port), Duration::from_secs(4), 1)
            .await
            .unwrap_err();
        assert!(err.contains("拒绝") || err.contains("超时") || err.contains("失败"), "{err}");
    }

    /// 端到端(不依赖 Xray)：TCPing 模式的启动/记录/完成/互斥
    #[tokio::test]
    async fn tcping_job_records_results_and_rejects_concurrent_start() {
        let (pm, dir) = temp_pm();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let closed_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let good = ss_node("127.0.0.1", open_port);
        let dead = ss_node("127.0.0.1", closed_port);
        let (good_id, dead_id) = (good.id.clone(), dead.id.clone());

        let opts = SpeedtestOptions {
            mode: SpeedtestMode::Tcp,
            url: String::new(),
            concurrency: 6,
            timeout: Duration::from_secs(4),
        };
        let total = pm
            .start_speedtest(vec![good.clone(), dead.clone()], opts.clone())
            .await
            .map_err(|_| "start failed")
            .unwrap();
        assert_eq!(total, 2);
        assert!(pm.speedtest_status().await.running);
        // 任务运行期间再次启动必须被拒绝(并发两次测速会互相覆盖，实测会让 40% 好节点误判)
        assert!(matches!(
            pm.start_speedtest(vec![good.clone()], opts.clone()).await,
            Err(SpeedtestStartError::Busy)
        ));

        // 等待完成
        for _ in 0..100 {
            if !pm.speedtest_status().await.running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let st = pm.speedtest_status().await;
        assert!(!st.running, "任务应已结束并复位");
        assert!(st.testing.is_empty());
        assert_eq!(st.done, 2);

        let delays = pm.delays.read().await;
        assert!(delays[&good_id] > 0, "开放端口应得到正延迟");
        assert_eq!(delays[&dead_id], -1);
        let errs = pm.delay_errors.read().await;
        assert!(errs.get(&good_id).is_none());
        assert!(errs.contains_key(&dead_id), "失败节点必须带原因");
        // 结果要记下测试方式：TCPing 的「1ms」只代表端口可达，前端据此区别于真延迟
        let modes = pm.delay_modes.read().await;
        assert_eq!(modes[&good_id], "tcp");
        assert_eq!(modes[&dead_id], "tcp");
        drop((modes, errs, delays));

        // 结束后可以再次启动
        assert!(pm.start_speedtest(vec![good], opts).await.is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn timeout_gets_protocol_hint_only_for_silent_drop_protocols() {
        let timeout = "请求超时: 节点无响应或线路拥塞";
        let ss = ss_node("1.2.3.4", 1000);
        let r = with_protocol_hint(&ss, timeout.into());
        assert!(r.starts_with(timeout) && r.contains("Shadowsocks") && r.contains("密码"), "{r}");
        // 非超时原因保持原样
        assert_eq!(with_protocol_hint(&ss, "连接被拒绝: x".into()), "连接被拒绝: x");
        assert_eq!(with_protocol_hint(&ss, String::new()), "");
        // 服务端会明确返回错误的协议(如 vless)不追加
        let vless = parse_single_uri(
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&security=tls&sni=a.com&type=tcp#v",
            None,
        )
        .unwrap();
        assert_eq!(with_protocol_hint(&vless, timeout.into()), timeout);
    }

    /// TCPing 遇到 UDP 类节点：必须「跳过并保留原结果」，而不是记成失败(否则会覆盖真延迟，
    /// 还会被「清除失败节点」误删)；进度仍要走完；端口无效的节点依然算失败
    #[tokio::test]
    async fn tcping_skips_udp_nodes_and_keeps_previous_result() {
        let (pm, dir) = temp_pm();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let good = ss_node("127.0.0.1", open_port);
        let hy2 = parse_single_uri("hy2://pw@127.0.0.1:8443?sni=a.com#hy2", None).unwrap();
        let mut invalid = ss_node("127.0.0.1", 1000);
        invalid.port = 0;
        let (good_id, hy2_id, invalid_id) = (good.id.clone(), hy2.id.clone(), invalid.id.clone());

        // 之前真延迟测过：hy2 为 42ms
        pm.delays.write().await.insert(hy2_id.clone(), 42);
        let mut rx = pm.sse_tx.subscribe();

        let opts = SpeedtestOptions {
            mode: SpeedtestMode::Tcp,
            url: String::new(),
            concurrency: 6,
            timeout: Duration::from_secs(4),
        };
        assert_eq!(
            pm.start_speedtest(vec![good, hy2, invalid], opts).await.ok(),
            Some(3)
        );
        for _ in 0..100 {
            if !pm.speedtest_status().await.running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let st = pm.speedtest_status().await;
        assert!(!st.running);
        assert_eq!(st.done, 3, "被跳过的节点也要推进进度，否则进度条走不到头");
        assert!(st.testing.is_empty());

        let delays = pm.delays.read().await;
        assert_eq!(delays[&hy2_id], 42, "UDP 节点的既有结果必须保留");
        assert!(delays[&good_id] > 0);
        assert_eq!(delays[&invalid_id], -1, "端口无效仍应算失败");
        assert!(pm.delay_errors.read().await.get(&hy2_id).is_none());

        // SSE：跳过事件 + 完成事件里带 skipped 统计
        let (mut got_skip, mut done_skipped) = (false, None);
        while let Ok(ev) = rx.try_recv() {
            match ev {
                SsePayload::SpeedtestSkip { node_id } => got_skip |= node_id == hy2_id,
                SsePayload::SpeedtestDone { skipped, ok, failed, .. } => {
                    done_skipped = Some((skipped, ok, failed))
                }
                _ => {}
            }
        }
        assert!(got_skip, "应推送 speedtest_skip");
        assert_eq!(done_skipped, Some((1, 1, 1)));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 当前进程的匿名内存(KB)。只在 Linux 上有意义
    #[cfg(target_os = "linux")]
    fn rss_anon_kb() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("RssAnon:"))
                    .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
            })
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    /// 内存回归：反复测速不能让面板的内存持续上涨。
    /// 背景：musl 自带的 malloc 在「A 线程分配、B 线程释放」时内存只增不减，每轮 400 个节点的测速就会永久多占 ~0.4 MB
    /// (跑几十轮涨到几十 MB，路由器上面板要常驻几个月)；已改用 dlmalloc，这里守住。
    /// 它度量的是整个进程的匿名内存，并行跑别的测试会引入噪声，所以默认忽略：
    /// `cargo test --release memory_stays_flat -- --ignored --test-threads=1`(需在 Linux/musl 上)
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn memory_stays_flat_across_repeated_speedtests() {
        let (pm, dir) = temp_pm();
        // 全是必然被拒绝的本地端口：每轮瞬间结束，但会走完整的 克隆节点 -> 并发探测 -> 记录结果 -> SSE 推送 路径
        let nodes: Vec<ProxyNode> = (0..400u16).map(|i| ss_node("127.0.0.1", 21001 + i)).collect();
        let opts = SpeedtestOptions {
            mode: SpeedtestMode::Tcp,
            url: String::new(),
            concurrency: 6,
            timeout: Duration::from_secs(4),
        };
        let mut rx = pm.sse_tx.subscribe();
        tokio::spawn(async move { while rx.recv().await.is_ok() {} });

        let mut at_10 = 0;
        let mut at_40 = 0;
        for round in 1..=40 {
            pm.start_speedtest(nodes.clone(), opts.clone()).await.ok().unwrap();
            for _ in 0..400 {
                if !pm.speedtest_status().await.running {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if round == 10 {
                at_10 = rss_anon_kb();
            }
            if round == 40 {
                at_40 = rss_anon_kb();
            }
        }
        println!("第 10 轮 {at_10} KB -> 第 40 轮 {at_40} KB");
        // dlmalloc 下两者相差不到 0.2 MB；musl 自带 malloc 下会多出 ~12 MB
        assert!(
            at_40.saturating_sub(at_10) < 3 * 1024,
            "测速 30 轮后内存涨了 {} KB，疑似内存只增不减",
            at_40.saturating_sub(at_10)
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    #[tokio::test]
    async fn real_mode_without_core_fails_fast_with_clear_error() {
        let (pm, dir) = temp_pm();
        let opts = SpeedtestOptions {
            mode: SpeedtestMode::Real,
            url: "http://x/generate_204".into(),
            concurrency: 6,
            timeout: Duration::from_secs(4),
        };
        // 临时目录里没有 xray，且 PATH 中通常也没有
        if let Err(SpeedtestStartError::Other(msg)) =
            pm.start_speedtest(vec![ss_node("127.0.0.1", 1)], opts).await
        {
            assert!(msg.contains("Xray"));
            assert!(!pm.speedtest_status().await.running, "失败不能占坑");
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
