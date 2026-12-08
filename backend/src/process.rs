use crate::firewall::{scan_lan_devices, ApplyReport, FirewallEngine};
use crate::models::{AppConfig, DeviceAction, LogEntry, ProxyNode, TrafficSnapshot};
use crate::speedtest::SpeedtestControl;
use crate::ssveil::client::VeilClientPool;
use crate::xray_gen::generate_runtime_config_with_veil;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, oneshot, Mutex, RwLock};

const MAX_LOG_LINES: usize = 1000;
/// 单行日志的字节上限：Xray 报错时偶尔会整段回显配置，1000 行 × 无限长会撑爆路由器内存
const MAX_LOG_LINE_BYTES: usize = 2048;

/// 截断过长的日志行(保证落在 UTF-8 字符边界上)
pub fn clamp_log_line(mut s: String) -> String {
    if s.len() <= MAX_LOG_LINE_BYTES {
        return s;
    }
    let mut cut = MAX_LOG_LINE_BYTES;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s.push_str(" …(已截断)");
    s
}

/// 把整数写成十进制 + 换行，返回长度。不分配内存，可在 fork 之后的子进程里安全调用
pub fn format_i32_line(v: i32, out: &mut [u8; 16]) -> usize {
    let mut tmp = [0u8; 12];
    let mut n = 0usize;
    let neg = v < 0;
    let mut x = (v as i64).unsigned_abs();
    if x == 0 {
        tmp[0] = b'0';
        n = 1;
    }
    while x > 0 {
        tmp[n] = b'0' + (x % 10) as u8;
        x /= 10;
        n += 1;
    }
    let mut len = 0usize;
    if neg {
        out[len] = b'-';
        len += 1;
    }
    for i in (0..n).rev() {
        out[len] = tmp[i];
        len += 1;
    }
    out[len] = b'\n';
    len + 1
}

/// 给要启动的 Xray 子进程加资源护栏(在 fork 之后、exec 之前生效)：
/// - 提高文件描述符上限：路由器默认常是 1024，大量并发连接下 Xray 会因 `too many open files` 拒绝新连接；
/// - 调整 `oom_score_adj`：内存吃紧时让内核优先牺牲 Xray(而不是 sshd / dnsmasq / 系统服务)，
///   Xray 一死，看门狗会在数秒内 Fail-Open 恢复直连；
/// - 可选降低 CPU 优先级(测速用的临时 Xray 不应和正在转发的流量抢 CPU)。
/// 全部尽力而为，任何一步失败都不影响启动。
#[cfg(unix)]
pub fn harden_child(cmd: &mut Command, oom_score_adj: i32, nice: i32) {
    // SAFETY: pre_exec 闭包在 fork 之后只会有一个线程，只调用 async-signal-safe 的系统调用
    // (getrlimit/setrlimit/open/write/close/nice)，不分配内存、不加锁。
    unsafe {
        cmd.pre_exec(move || {
            let mut cur = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) == 0 {
                for target in [65535 as libc::rlim_t, 8192, 4096] {
                    if cur.rlim_cur >= target {
                        break;
                    }
                    let new = libc::rlimit {
                        rlim_cur: target,
                        rlim_max: if cur.rlim_max > target { cur.rlim_max } else { target },
                    };
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 {
                        break;
                    }
                }
            }

            let fd = libc::open(
                b"/proc/self/oom_score_adj\0".as_ptr() as *const libc::c_char,
                libc::O_WRONLY,
            );
            if fd >= 0 {
                let mut buf = [0u8; 16];
                let len = format_i32_line(oom_score_adj, &mut buf);
                libc::write(fd, buf.as_ptr() as *const libc::c_void, len);
                libc::close(fd);
            }

            if nice != 0 {
                libc::nice(nice);
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub fn harden_child(_cmd: &mut Command, _oom_score_adj: i32, _nice: i32) {}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum SsePayload {
    Log(LogEntry),
    Traffic(TrafficSnapshot),
    Status {
        running: bool,
        xray_version: String,
        active_node_id: Option<String>,
        circuit_open: bool,
    },
    /// 单个节点测速结果。delay_ms > 0 为成功；<= 0 为失败，此时 error 给出原因。
    /// mode 为测试方式("real" 真延迟 / "tcp" 仅 TCP 握手)，前端据此区分显示，避免把「端口通」当成「能用」
    Speedtest {
        node_id: String,
        delay_ms: i64,
        mode: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// 测速任务开始：前端据此把这些节点标记为「测试中…」
    SpeedtestStart {
        mode: String,
        ids: Vec<String>,
    },
    /// 该节点不适用于当前测速方式(如 TCPing 遇到 UDP 协议)：不改动它已有的结果，只结束「测试中…」并推进进度
    SpeedtestSkip {
        node_id: String,
    },
    /// 测速任务结束(完成或被取消)
    SpeedtestDone {
        total: usize,
        ok: usize,
        failed: usize,
        /// 因不适用而被跳过的节点数
        skipped: usize,
        cancelled: bool,
        fastest_id: Option<String>,
        fastest_ms: Option<i64>,
    },
}

pub struct ProcessManager {
    pub data_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub firewall: FirewallEngine,
    child: Mutex<Option<Child>>,
    /// 随活动配置驻留进程内的原生 SS-Veil 客户端桥接器退出句柄
    veil_bridges: Mutex<Vec<oneshot::Sender<()>>>,
    logs: RwLock<VecDeque<LogEntry>>,
    log_seq: AtomicU64,
    pub delays: RwLock<HashMap<String, i64>>,
    /// 测速失败原因(节点 ID -> 说明)
    pub delay_errors: RwLock<HashMap<String, String>>,
    /// 节点最近一次测速所用的方式(节点 ID -> "real" | "tcp")
    pub delay_modes: RwLock<HashMap<String, String>>,
    pub speedtest: SpeedtestControl,
    pub traffic: RwLock<TrafficSnapshot>,
    pub sse_tx: broadcast::Sender<SsePayload>,
    /// 复用的本地 HTTP 客户端(轮询 Xray metrics)，避免每秒重建 TLS 配置
    http: reqwest::Client,
    /// 串行化所有会改变「Xray 进程 / 防火墙规则」的操作(启动、重载、停止、自愈)。
    /// 没有它时，两个请求并发(如连点「重启核心」、改设置撞上订阅刷新)会交错执行
    /// kill → spawn → 改规则，留下孤儿 Xray 或错乱的规则。
    op_lock: Mutex<()>,
    /// 面板正在退出(收到 SIGTERM / SIGINT)。置位后后台自愈与新的启动请求都必须让路：
    /// 否则「刚把 Xray 停掉 → 协调循环发现核心没在跑 → 立刻又拉起一个」，进程退出后就留下孤儿 Xray。
    shutting_down: AtomicBool,
    /// 核心版本号缓存：以「文件路径 + 大小 + 修改时间」为键，核心被替换后自动失效。
    /// 没有它时每次状态广播/刷新都要 fork 一次 `xray version`(路由器上约几十毫秒 + 十几 MB 瞬时内存)。
    version_cache: std::sync::Mutex<Option<VersionCache>>,
}

struct VersionCache {
    path: PathBuf,
    len: u64,
    mtime: Option<std::time::SystemTime>,
    version: String,
}

impl ProcessManager {
    pub fn new(data_dir: PathBuf, tmp_dir: PathBuf, lan_iface: String) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&data_dir);
        let _ = std::fs::create_dir_all(&tmp_dir);
        // 测速期间事件密集(尤其是几百个节点 TCP 预筛瞬间出结果)，容量留足避免丢事件
        let (sse_tx, _) = broadcast::channel(2048);
        let firewall = FirewallEngine::new(lan_iface, &tmp_dir).with_data_dir(&data_dir);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(800))
            .no_proxy()
            .build()
            .unwrap_or_default();

        Arc::new(Self {
            data_dir,
            tmp_dir,
            firewall,
            child: Mutex::new(None),
            veil_bridges: Mutex::new(Vec::new()),
            logs: RwLock::new(VecDeque::with_capacity(MAX_LOG_LINES)),
            log_seq: AtomicU64::new(1),
            delays: RwLock::new(HashMap::new()),
            delay_errors: RwLock::new(HashMap::new()),
            delay_modes: RwLock::new(HashMap::new()),
            speedtest: SpeedtestControl::new(),
            traffic: RwLock::new(TrafficSnapshot::default()),
            sse_tx,
            http,
            op_lock: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
            version_cache: std::sync::Mutex::new(None),
        })
    }

    /// 标记面板进入退出流程(只会置位，不会复位)：此后自愈循环不再拉起核心，`apply_and_start*` 直接拒绝
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// 尝试拿到操作锁(拿不到说明有启动/重载/停止正在进行)。供后台自愈使用：宁可跳过本轮也不排队等待
    pub fn try_op_lock(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.op_lock.try_lock().ok()
    }

    /// 在 blocking 线程池里摘除防火墙规则。
    /// `FirewallEngine` 内部全是同步的外部命令调用(iptables/ipset/重启 dnsmasq，可能耗时数秒)，
    /// 直接在 async 里调用会占住只有 2 个线程的 tokio 运行时，导致面板 / SSE 整体卡顿。
    pub async fn fw_cleanup(&self) {
        let fw = self.firewall.clone();
        let _ = tokio::task::spawn_blocking(move || fw.cleanup()).await;
    }

    /// 在 blocking 线程池里挂载防火墙规则
    pub async fn fw_apply(&self, cfg: &AppConfig) -> Result<ApplyReport, String> {
        let fw = self.firewall.clone();
        let cfg = cfg.clone();
        tokio::task::spawn_blocking(move || fw.apply(&cfg))
            .await
            .map_err(|e| format!("防火墙任务异常终止: {e}"))?
    }

    pub fn xray_bin_path(&self) -> PathBuf {
        let tmp_bin = self.tmp_dir.join("xray");
        if tmp_bin.exists() {
            return tmp_bin;
        }
        let data_bin = self.data_dir.join("bin").join("xray");
        if data_bin.exists() {
            return data_bin;
        }
        if cfg!(windows) {
            self.data_dir.join("xray.exe")
        } else {
            PathBuf::from("xray")
        }
    }

    pub fn asset_dir(&self) -> PathBuf {
        if self.tmp_dir.join("geoip.dat").exists() {
            self.tmp_dir.clone()
        } else if self.data_dir.join("geoip.dat").exists() {
            self.data_dir.clone()
        } else {
            self.tmp_dir.clone()
        }
    }

    pub fn has_geo_assets(&self) -> bool {
        let dir = self.asset_dir();
        dir.join("geoip.dat").exists() && dir.join("geosite.dat").exists()
    }

    pub async fn get_xray_version(&self) -> String {
        let bin = self.xray_bin_path();
        // 能拿到文件元数据就启用缓存；拿不到(例如只在 PATH 里的相对名)就退化成每次执行
        let key = tokio::fs::metadata(&bin)
            .await
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        if let Some((len, mtime)) = key {
            if let Ok(guard) = self.version_cache.lock() {
                if let Some(c) = guard.as_ref() {
                    if c.path == bin && c.len == len && c.mtime == mtime {
                        return c.version.clone();
                    }
                }
            }
        }

        // 3 秒超时：核心文件损坏/卡死时不能把整个状态接口拖住
        let run = tokio::time::timeout(
            Duration::from_secs(3),
            Command::new(&bin).arg("version").kill_on_drop(true).output(),
        )
        .await;
        let version = match run {
            Ok(Ok(o)) if o.status.success() => {
                let s = String::from_utf8_lossy(&o.stdout);
                s.lines().next().unwrap_or("unknown").trim().to_string()
            }
            _ => return "未安装核心".to_string(),
        };

        if let Some((len, mtime)) = key {
            if let Ok(mut guard) = self.version_cache.lock() {
                *guard = Some(VersionCache {
                    path: bin,
                    len,
                    mtime,
                    version: version.clone(),
                });
            }
        }
        version
    }

    /// 抓取服务器 TLS 叶子证书的 SHA256 指纹(调用 `xray tls ping`)。
    /// 用于自签证书节点：Xray 26+ 已移除 allowInsecure，只能通过固定证书指纹(pcs)来信任它。
    pub async fn fetch_cert_fingerprint(
        &self,
        address: &str,
        port: u16,
        sni: &str,
    ) -> Result<CertInfo, String> {
        let address = address.trim().trim_matches(|c| c == '[' || c == ']');
        let sni = sni.trim();
        if address.is_empty() || port == 0 {
            return Err("请先填写服务器地址和端口".to_string());
        }
        if !is_safe_host(address) || (!sni.is_empty() && !is_safe_host(sni)) {
            return Err("服务器地址或 SNI 含有不支持的字符".to_string());
        }

        // SNI 非空且与服务器地址不同：用 -ip 指定实际连接的 IP，用 SNI 作为握手域名
        let host = if sni.is_empty() { address } else { sni };
        let mut cmd = Command::new(self.xray_bin_path());
        cmd.args(["tls", "ping"]);
        if !host.eq_ignore_ascii_case(address) {
            let ip = match address.parse::<std::net::IpAddr>() {
                Ok(ip) => ip,
                Err(_) => {
                    let mut addrs = tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::lookup_host((address, port)),
                    )
                    .await
                    .map_err(|_| "解析服务器域名超时".to_string())?
                    .map_err(|e| format!("解析服务器域名失败: {e}"))?;
                    addrs
                        .next()
                        .ok_or_else(|| "服务器域名没有解析到任何地址".to_string())?
                        .ip()
                }
            };
            cmd.arg("-ip").arg(ip.to_string());
        }
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        cmd.arg(format!("{host_fmt}:{port}"))
            .env("XRAY_LOCATION_ASSET", self.asset_dir())
            .stdin(Stdio::null())
            .kill_on_drop(true);

        let out = tokio::time::timeout(Duration::from_secs(20), cmd.output())
            .await
            .map_err(|_| "获取证书超时(20 秒)，请检查服务器地址/端口是否可达".to_string())?
            .map_err(|e| format!("无法调用 xray 核心(是否已上传 xray?): {e}"))?;
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        parse_tls_ping_output(&text)
    }

    pub async fn is_running(&self) -> bool {
        let mut guard = self.child.lock().await;
        if let Some(c) = guard.as_mut() {
            match c.try_wait() {
                Ok(None) => true,
                _ => {
                    *guard = None;
                    false
                }
            }
        } else {
            false
        }
    }

    pub async fn push_log(&self, source: &str, line: impl Into<String>) {
        let entry = LogEntry {
            seq: self.log_seq.fetch_add(1, Ordering::Relaxed),
            ts: now_secs(),
            source: source.to_string(),
            line: clamp_log_line(line.into()),
        };
        {
            let mut logs = self.logs.write().await;
            if logs.len() >= MAX_LOG_LINES {
                logs.pop_front();
            }
            logs.push_back(entry.clone());
        }
        let _ = self.sse_tx.send(SsePayload::Log(entry));
    }

    pub async fn recent_logs(&self) -> Vec<LogEntry> {
        self.logs.read().await.iter().cloned().collect()
    }

    pub async fn clear_logs(&self) {
        self.logs.write().await.clear();
    }

    /// Runs `xray run -test -c <path>` before applying any config
    pub async fn validate_config_file(&self, config_path: &Path) -> Result<(), String> {
        let bin = self.xray_bin_path();
        let out = Command::new(&bin)
            .args(["run", "-test", "-c"])
            .arg(config_path)
            .env("XRAY_LOCATION_ASSET", self.asset_dir())
            .output()
            .await
            .map_err(|e| format!("无法调用 xray 预检 ({:?}): {e}", bin))?;

        if out.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            Err(format!(
                "Xray 配置预检未通过:\n{}{}",
                stdout.trim(),
                stderr.trim()
            ))
        }
    }

    /// 杀掉遗留的主 Xray 进程，返回清理的数量。
    /// 后端被 kill -9 / 崩溃时，子进程会变成孤儿并继续占着端口，新启动的 Xray 会因
    /// `address already in use` 失败。只匹配「以本实例运行配置(`<tmp>/config.running.json`)启动」的进程，
    /// 不会误伤别处的 Xray，也不会碰测速用的临时 Xray。
    pub fn kill_orphan_xray(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            let marker = self.tmp_dir.join("config.running.json").display().to_string();
            let me = std::process::id().to_string();
            let mut killed = 0usize;
            if let Ok(rd) = std::fs::read_dir("/proc") {
                for e in rd.flatten() {
                    let pid = e.file_name().to_string_lossy().to_string();
                    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) || pid == me {
                        continue;
                    }
                    let Ok(raw) = std::fs::read(e.path().join("cmdline")) else {
                        continue;
                    };
                    let cmd = String::from_utf8_lossy(&raw).replace('\0', " ");
                    if cmd.contains(&marker)
                        && cmd.contains(" run ")
                        && std::process::Command::new("kill")
                            .args(["-9", &pid])
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false)
                    {
                        killed += 1;
                    }
                }
            }
            killed
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }

    /// Stops Xray & cleans firewall hooks (Fail-Open safe order: detach firewall FIRST, then kill Xray)
    pub async fn stop(self: &Arc<Self>) {
        let _op = self.op_lock.lock().await;
        self.stop_locked().await;
    }

    /// `stop` 的无锁版本：调用方必须已经持有 `op_lock`
    pub async fn stop_locked(self: &Arc<Self>) {
        self.fw_cleanup().await;
        {
            let mut guard = self.child.lock().await;
            if let Some(mut c) = guard.take() {
                let _ = c.kill().await;
            }
        }
        self.veil_bridges.lock().await.clear();
        *self.traffic.write().await = TrafficSnapshot::default();
        self.push_log("system", "已停止 Xray 核心并清理透明代理规则（已恢复直连）")
            .await;
        self.broadcast_status(None).await;
    }

    /// Validates staging config -> starts Xray -> verifies port ready -> atomically attaches firewall
    pub async fn apply_and_start(self: &Arc<Self>, cfg: &AppConfig) -> Result<(), String> {
        let _op = self.op_lock.lock().await;
        self.apply_and_start_locked(cfg).await
    }

    /// 为当前配置中涉及的所有 `SS-Veil` 节点拉起进程内本地 `127.0.0.1:0` SOCKS5(TCP+UDP) 混合桥
    async fn spawn_veil_bridges_for_cfg(
        &self,
        cfg: &AppConfig,
        mac_to_ip: &HashMap<String, String>,
    ) -> Result<(HashMap<String, u16>, Vec<oneshot::Sender<()>>), String> {
        let mut needed: Vec<&ProxyNode> = Vec::new();
        if let Some(aid) = &cfg.active_node_id {
            if let Some(n) = cfg.nodes.iter().find(|n| &n.id == aid) {
                if n.is_ssveil() && n.raw_outbound.is_none() {
                    needed.push(n);
                }
            }
        }
        for dp in &cfg.device_policies {
            if !dp.enabled {
                continue;
            }
            if let DeviceAction::Node(nid) = &dp.action {
                if mac_to_ip.contains_key(&dp.mac.to_lowercase()) {
                    if let Some(n) = cfg.nodes.iter().find(|n| &n.id == nid) {
                        if n.is_ssveil()
                            && n.raw_outbound.is_none()
                            && !needed.iter().any(|x| x.id == n.id)
                        {
                            needed.push(n);
                        }
                    }
                }
            }
        }

        let mut ports = HashMap::new();
        let mut guards = Vec::new();
        for node in needed {
            let pool = VeilClientPool::new(node.to_veil_client_config(Some(255), 6, 12))
                .map_err(|e| format!("初始化 SS-Veil 节点 [{}] 失败: {e}", node.name))?;
            let (addr, stop_tx) = pool
                .spawn_local_mixed_bridge("127.0.0.1:0".parse().unwrap())
                .await
                .map_err(|e| format!("绑定 SS-Veil 本地桥失败: {e}"))?;
            ports.insert(node.id.clone(), addr.port());
            guards.push(stop_tx);
        }
        Ok((ports, guards))
    }

    /// 生成运行配置并预检，通过后原子替换为正式运行配置；返回 `(正式配置路径, 新建的 SS-Veil 桥接器守护列表)`
    async fn prepare_runtime_config(
        &self,
        cfg: &AppConfig,
    ) -> Result<(PathBuf, Vec<oneshot::Sender<()>>), String> {
        let (_, mac_to_ip) = scan_lan_devices();
        let (veil_ports, veil_guards) = self.spawn_veil_bridges_for_cfg(cfg, &mac_to_ip).await?;
        let runtime_json =
            generate_runtime_config_with_veil(cfg, self.has_geo_assets(), &mac_to_ip, &veil_ports)?;

        let staging_path = self.tmp_dir.join("config.staging.json");
        let active_path = self.tmp_dir.join("config.running.json");
        let pretty = serde_json::to_vec_pretty(&runtime_json)
            .map_err(|e| format!("序列化运行配置失败: {e}"))?;
        tokio::fs::write(&staging_path, &pretty)
            .await
            .map_err(|e| format!("写入预检配置失败: {e}"))?;

        self.validate_config_file(&staging_path).await?;
        tokio::fs::rename(&staging_path, &active_path)
            .await
            .map_err(|e| format!("替换运行配置失败: {e}"))?;
        Ok((active_path, veil_guards))
    }

    /// `apply_and_start` 的无锁版本：调用方必须已经持有 `op_lock`(后台自愈用)
    pub async fn apply_and_start_locked(self: &Arc<Self>, cfg: &AppConfig) -> Result<(), String> {
        if !cfg.proxy_enabled {
            self.stop_locked().await;
            return Ok(());
        }
        // 面板正在退出：不能再拉起新的 Xray(进程一退出它就成了孤儿)
        if self.is_shutting_down() {
            return Err("面板正在退出，已取消本次启动".to_string());
        }

        // 生成配置 + 预检(`xray run -test`)：必须在动任何运行中的进程 / 防火墙规则之前完成
        let (active_path, new_veil_guards) = match self.prepare_runtime_config(cfg).await {
            Ok(p) => p,
            Err(e) => {
                // 新配置过不了预检：核心还在正常运行就什么都不动(原配置继续工作)；
                // 但如果核心此刻已经没在运行(例如刚崩溃、规则还挂着)，留着规则就是全屋黑洞，必须立刻摘掉
                if !self.is_running().await {
                    self.fw_cleanup().await;
                }
                return Err(e);
            }
        };

        // Detach firewall temporarily while restarting Xray so zero packets blackhole
        self.fw_cleanup().await;
        {
            let mut guard = self.child.lock().await;
            if let Some(mut old) = guard.take() {
                let _ = old.kill().await;
            }
        }
        let veil_count = new_veil_guards.len();
        *self.veil_bridges.lock().await = new_veil_guards;

        // 清掉上次遗留的孤儿 Xray(它们占着端口，会让下面的「端口就绪」判断被欺骗)
        let orphans = self.kill_orphan_xray();
        if orphans > 0 {
            self.push_log(
                "system",
                format!("已清理 {orphans} 个上次遗留的 Xray 进程(它们会占用端口，导致新核心无法启动)"),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        // 端口预检：spawn 之前 mixed_port 就能连通，说明被别的程序占着。
        // 此时再用「能连上端口」判断新 Xray 就绪毫无意义(连上的并不是它)，必须直接报错
        if tokio::net::TcpStream::connect(("127.0.0.1", cfg.mixed_port))
            .await
            .is_ok()
        {
            return Err(format!(
                "本地端口 {} 已被其他程序占用，Xray 无法启动。请到「设置」里更换 SOCKS/HTTP 端口，或结束占用该端口的程序",
                cfg.mixed_port
            ));
        }

        let bin = self.xray_bin_path();
        let mut cmd = Command::new(&bin);
        cmd.args(["run", "-c"])
            .arg(&active_path)
            .env("GOMEMLIMIT", "96MiB")
            .env("XRAY_LOCATION_ASSET", self.asset_dir())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // 内存吃紧时优先牺牲 Xray(+300)，保住 sshd / dnsmasq 等系统服务；同时放宽文件描述符上限
        harden_child(&mut cmd, 300, 0);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动 xray 进程失败: {e}"))?;

        if let Some(stdout) = child.stdout.take() {
            let pm = Arc::clone(self);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    pm.push_log("xray", line).await;
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let pm = Arc::clone(self);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    pm.push_log("xray", line).await;
                }
            });
        }

        {
            let mut guard = self.child.lock().await;
            *guard = Some(child);
        }

        // Wait up to 3 seconds for Xray mixed_port & tproxy_port to bind before attaching firewall
        let mut port_ready = false;
        for _ in 0..30 {
            if !self.is_running().await {
                return Err("Xray 启动后立即退出，请检查底部运行日志".to_string());
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", cfg.mixed_port))
                .await
                .is_ok()
            {
                port_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !port_ready {
            self.stop_locked().await;
            return Err("等待 Xray 端口就绪超时，已自动回退直连".to_string());
        }
        // 端口能连上还不够：TPROXY / DNS / 统计端口若 bind 失败，Xray 会在端口就绪后的瞬间退出。
        // 再确认一次进程仍然存活，避免误报「启动成功」并挂上防火墙规则(那会让全屋流量黑洞)
        tokio::time::sleep(Duration::from_millis(400)).await;
        if !self.is_running().await {
            self.stop_locked().await;
            return Err(
                "Xray 启动后很快退出(常见原因: TPROXY / DNS / 统计端口被占用)，已自动回退直连，请查看底部运行日志"
                    .to_string(),
            );
        }

        // Attach TPROXY & IPv6 leak rules LAST (Fail-Open safe!)
        let report = match self.fw_apply(cfg).await {
            Ok(r) => r,
            Err(e) => {
                self.stop_locked().await;
                return Err(e);
            }
        };
        for note in &report.notes {
            self.push_log("system", format!("⚠ {note}")).await;
        }
        if report.cn4_count > 0 {
            self.push_log(
                "system",
                format!(
                    "国内 IP 旁路已启用：{} 个国内网段在 iptables 层直接放行，不进入 Xray(保留硬件转发加速)",
                    report.cn4_count
                ),
            )
            .await;
        }

        let active_name = cfg
            .active_node_id
            .as_ref()
            .and_then(|id| cfg.nodes.iter().find(|n| &n.id == id))
            .map(|n| n.name.as_str())
            .unwrap_or("未知");

        if veil_count > 0 {
            self.push_log(
                "system",
                format!("内置原生 SS-Veil 抗检测传输引擎已就绪 ({veil_count} 个本地高速桥接通道)"),
            )
            .await;
        }
        self.push_log(
            "system",
            format!(
                "Xray 启动成功，当前活动节点: [{}]，TPROXY 透明代理与防泄漏护栏已生效",
                active_name
            ),
        )
        .await;
        self.broadcast_status(cfg.active_node_id.clone()).await;
        Ok(())
    }

    pub async fn broadcast_status(&self, active_node_id: Option<String>) {
        let running = self.is_running().await;
        let xray_version = self.get_xray_version().await;
        let _ = self.sse_tx.send(SsePayload::Status {
            running,
            xray_version,
            active_node_id,
            circuit_open: self.firewall.is_circuit_open(),
        });
    }

    /// Polls Xray HTTP `/debug/vars` metrics endpoint to compute active outbound traffic speed
    pub async fn poll_metrics_once(&self, metrics_port: u16, prev: &mut (u64, u64)) {
        if !self.is_running().await {
            return;
        }
        let url = format!("http://127.0.0.1:{metrics_port}/debug/vars");
        let Ok(resp) = self.http.get(&url).send().await else {
            return;
        };
        let Ok(val) = resp.json::<Value>().await else {
            return;
        };

        let (up, down) = extract_proxy_stats(&val);
        let up_bps = if prev.0 > 0 && up >= prev.0 {
            up - prev.0
        } else {
            0
        };
        let down_bps = if prev.1 > 0 && down >= prev.1 {
            down - prev.1
        } else {
            0
        };
        *prev = (up, down);

        let snap = TrafficSnapshot {
            up_bps,
            down_bps,
            total_up: up,
            total_down: down,
        };
        *self.traffic.write().await = snap.clone();
        let _ = self.sse_tx.send(SsePayload::Traffic(snap));
    }
}

fn extract_proxy_stats(val: &Value) -> (u64, u64) {
    // Xray /debug/vars format: { "stats": { "outbound": { "proxy": { "uplink": N, "downlink": M } } } }
    if let Some(outbounds) = val.pointer("/stats/outbound").and_then(|v| v.as_object()) {
        let mut total_up = 0u64;
        let mut total_down = 0u64;
        for (tag, obj) in outbounds {
            if tag == "proxy" || tag.starts_with("dev-") {
                total_up += obj.get("uplink").and_then(|x| x.as_u64()).unwrap_or(0);
                total_down += obj.get("downlink").and_then(|x| x.as_u64()).unwrap_or(0);
            }
        }
        return (total_up, total_down);
    }
    (0, 0)
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 服务器 TLS 叶子证书信息(来自 `xray tls ping`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// 64 位小写十六进制，可直接填入节点的证书指纹(pcs)
    pub sha256: String,
    pub domains: String,
    pub tls_version: String,
}

/// 传给 xray 命令行的主机名/IP 校验：只允许常见主机字符，且不能以 `-` 开头(否则会被当成命令行选项)
fn is_safe_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

/// 解析 `xray tls ping` 的输出，提取叶子证书 SHA256。
/// 输出分「without SNI」「with SNI」两段：with SNI 更接近真实使用，优先；任一段成功即可。
pub fn parse_tls_ping_output(out: &str) -> Result<CertInfo, String> {
    let (without_sni, with_sni) = match out.split_once("Pinging with SNI") {
        Some((a, b)) => (a, b),
        None => (out, ""),
    };
    for seg in [with_sni, without_sni] {
        if let Some(info) = parse_cert_segment(seg) {
            return Ok(info);
        }
    }
    let reason = out
        .lines()
        .map(str::trim)
        .rev()
        .find(|l| {
            let low = l.to_lowercase();
            low.contains("fail") || low.contains("error") || low.contains("timeout") || low.contains("refused")
        })
        .unwrap_or("服务器没有返回证书");
    Err(format!(
        "获取证书失败: {reason}。该节点可能不是 TLS 节点(如 REALITY 没有证书)，或服务器地址/端口不可达"
    ))
}

fn parse_cert_segment(seg: &str) -> Option<CertInfo> {
    let mut sha: Option<String> = None;
    let mut domains = String::new();
    let mut tls_version = String::new();
    for line in seg.lines().map(str::trim) {
        if let Some(v) = line.strip_prefix("Cert's leaf SHA256:") {
            sha = Some(
                v.chars()
                    .filter(|c| !matches!(c, ':' | ' '))
                    .collect::<String>()
                    .to_lowercase(),
            );
        } else if let Some(v) = line.strip_prefix("Cert's allowed domains:") {
            domains = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("TLS Version:") {
            tls_version = v.trim().to_string();
        }
    }
    let sha256 = sha.filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Some(CertInfo {
        sha256,
        domains,
        tls_version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实 Xray 26.11.9 `tls ping` 输出样本(without SNI 成功，with SNI 因为目标是 IP 而失败)
    const SAMPLE_IP: &str = "TLS ping:  203.0.113.7:10443\nUsing IP:  \n-------------------\nPinging without SNI\nHandshake succeeded\nTLS Version:                       TLS 1.3\nTLS Post-Quantum key exchange:     true (X25519MLKEM768)\nCertificate chain's total length:  821 (certs count: 1)\nCert's signature algorithm:        SHA256-RSA\nCert's publicKey algorithm:        RSA\nCert's leaf SHA256:                e41f04cc588f6664f640c1447c34f1c63648366aa53fa9e5e72c62e3f993ed33\nCert's allowed domains:            [www.example.com]\n-------------------\nPinging with SNI\nHandshake failure:  tls: failed to verify certificate: x509: cannot validate certificate for 203.0.113.7 because it doesn't contain any IP SANs\n-------------------\nTLS ping finished\n";

    #[test]
    fn parse_sample_without_sni() {
        let info = parse_tls_ping_output(SAMPLE_IP).unwrap();
        assert_eq!(
            info.sha256,
            "e41f04cc588f6664f640c1447c34f1c63648366aa53fa9e5e72c62e3f993ed33"
        );
        assert_eq!(info.domains, "[www.example.com]");
        assert_eq!(info.tls_version, "TLS 1.3");
    }

    #[test]
    fn with_sni_segment_wins_when_both_succeed() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let out = format!(
            "Pinging without SNI\nCert's leaf SHA256:   {a}\n-----\nPinging with SNI\nCert's leaf SHA256:   {b}\n"
        );
        assert_eq!(parse_tls_ping_output(&out).unwrap().sha256, b);
    }

    #[test]
    fn colon_and_uppercase_hash_is_normalized() {
        let raw = "AB:CD:".to_string() + &"0".repeat(60);
        let out = format!("Pinging without SNI\nCert's leaf SHA256: {raw}\n");
        let sha = parse_tls_ping_output(&out).unwrap().sha256;
        assert_eq!(sha.len(), 64);
        assert!(sha.starts_with("abcd"));
    }

    #[test]
    fn failure_reports_reason() {
        let out = "Pinging without SNI\nHandshake failure:  dial tcp 1.2.3.4:443: connect: connection refused\nPinging with SNI\nHandshake failure:  dial tcp 1.2.3.4:443: connect: connection refused\n";
        let err = parse_tls_ping_output(out).unwrap_err();
        assert!(err.contains("connection refused"), "{err}");
    }

    #[test]
    fn short_or_garbage_hash_is_rejected() {
        let out = "Pinging without SNI\nCert's leaf SHA256: deadbeef\n";
        assert!(parse_tls_ping_output(out).is_err());
    }

    #[test]
    fn host_validation_blocks_option_injection() {
        assert!(is_safe_host("example.com"));
        assert!(is_safe_host("203.0.113.7"));
        assert!(is_safe_host("2001:db8::1"));
        assert!(!is_safe_host("-ip"));
        assert!(!is_safe_host("a b"));
        assert!(!is_safe_host("a;rm -rf"));
        assert!(!is_safe_host(""));
    }

    #[test]
    fn long_log_lines_are_truncated_on_char_boundary() {
        let short = "hello".to_string();
        assert_eq!(clamp_log_line(short.clone()), short);

        // 全是 3 字节的汉字：截断点必须落在字符边界上，不能 panic
        let out = clamp_log_line("汉".repeat(5000));
        assert!(out.len() <= MAX_LOG_LINE_BYTES + 32, "len={}", out.len());
        assert!(out.ends_with("…(已截断)"));

        // 恰好等于上限的不动
        let exact = "a".repeat(MAX_LOG_LINE_BYTES);
        assert_eq!(clamp_log_line(exact.clone()), exact);
    }

    #[test]
    fn oom_score_is_formatted_without_allocation() {
        let fmt = |v: i32| {
            let mut b = [0u8; 16];
            let n = format_i32_line(v, &mut b);
            String::from_utf8(b[..n].to_vec()).unwrap()
        };
        assert_eq!(fmt(0), "0\n");
        assert_eq!(fmt(300), "300\n");
        assert_eq!(fmt(-1000), "-1000\n");
        assert_eq!(fmt(1000), "1000\n");
        assert_eq!(fmt(i32::MAX), "2147483647\n");
        assert_eq!(fmt(i32::MIN), "-2147483648\n");
    }

    /// 真正 fork 一个子进程，确认资源护栏确实生效(而不是只信代码)——只在 Linux 上有意义
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn harden_child_really_sets_oom_score_and_fd_limit() {
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "cat /proc/self/oom_score_adj; grep 'open files' /proc/self/limits",
        ]);
        harden_child(&mut cmd, 300, 0);
        let out = cmd.output().await.expect("spawn sh");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let mut lines = text.lines();
        assert_eq!(lines.next().map(str::trim), Some("300"), "oom_score_adj: {text}");

        // "Max open files            1048576              1048576              files"
        let limits = lines.next().unwrap_or_default();
        let soft: u64 = limits
            .split_whitespace()
            .nth(3)
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("无法解析文件描述符上限: {limits:?}"));
        let mut hard = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: 只读取当前进程的资源上限
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut hard) };
        assert!(
            soft >= 4096u64.min(hard.rlim_max as u64),
            "文件描述符上限没有被放宽: soft={soft} hard={}",
            hard.rlim_max
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn harden_child_lowers_cpu_priority_when_asked() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "nice"]);
        harden_child(&mut cmd, 800, 10);
        let out = cmd.output().await.expect("spawn sh");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "10");
    }

    /// 版本号缓存：同一个核心文件只执行一次 `xray version`，换了文件就自动刷新
    #[cfg(unix)]
    #[tokio::test]
    async fn xray_version_is_cached_until_the_binary_changes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sx-ver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pm = ProcessManager::new(dir.join("data"), dir.join("tmp"), "br-lan".to_string());
        let bin = dir.join("tmp").join("xray");
        let runs = dir.join("runs");

        let install = |ver: &str| {
            let script = format!(
                "#!/bin/sh\necho x >> '{}'\necho 'Xray {ver} (test)'\n",
                runs.display()
            );
            std::fs::write(&bin, script).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        // 刚写完的脚本偶尔会因别的线程 fork 而 ETXTBSY：失败不会被缓存，重试即可
        let version = || async {
            for _ in 0..5 {
                let v = pm.get_xray_version().await;
                if !v.contains("未安装") {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            "未安装核心".to_string()
        };

        install("1.0.0");
        assert!(version().await.contains("1.0.0"));
        assert!(version().await.contains("1.0.0"));
        assert!(version().await.contains("1.0.0"));
        let executed = std::fs::read_to_string(&runs).unwrap().lines().count();
        assert_eq!(executed, 1, "三次查询应只真正执行一次核心");

        install("2.0.0-beta.7");
        assert!(version().await.contains("2.0.0-beta.7"), "核心被替换后必须刷新");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 面板进入退出流程后，不能再拉起新的 Xray(进程一退出它就成了没人管的孤儿)，也不能去碰运行配置
    #[tokio::test]
    async fn shutdown_blocks_new_starts() {
        let dir = std::env::temp_dir().join(format!("sx-shut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pm = ProcessManager::new(dir.join("data"), dir.join("tmp"), "br-lan".to_string());
        assert!(!pm.is_shutting_down());

        pm.begin_shutdown();
        assert!(pm.is_shutting_down());

        let mut cfg = AppConfig::default();
        cfg.proxy_enabled = true;
        let err = pm.apply_and_start(&cfg).await.unwrap_err();
        assert!(err.contains("正在退出"), "{err}");
        assert!(
            !dir.join("tmp").join("config.running.json").exists(),
            "退出期间不应生成运行配置"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_core_reports_not_installed_without_panicking() {
        let dir = std::env::temp_dir().join(format!("sx-nover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pm = ProcessManager::new(dir.join("data"), dir.join("tmp"), "br-lan".to_string());
        // PATH 里也不应有 xray；即便有，结果也只能是一个字符串而不是 panic
        let v = pm.get_xray_version().await;
        assert!(!v.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
