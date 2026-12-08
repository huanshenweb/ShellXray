mod api;
mod auth;
mod firewall;
mod geoip;
mod models;
mod parser;
mod process;
mod quic_cert;
mod recovery;
mod speedtest;
#[allow(dead_code)]
mod ssveil;
mod store;
mod xray_gen;

use crate::api::{build_router, AppState};
use crate::auth::{LoginGuard, SessionStore};
use crate::process::ProcessManager;
use crate::recovery::{RecoveryTracker, Step};
use crate::store::ConfigStore;
use futures_util::FutureExt;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tower_http::catch_panic::CatchPanicLayer;

/// 见 Cargo.toml：musl 的 malloc 遇到跨线程释放会让内存无限增长，路由器上改用 dlmalloc
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL_ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

fn main() {
    // Limit worker threads to 2 on embedded routers to minimize idle RAM overhead
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");

    rt.block_on(async_main());
}

/// 单实例保护的结果
#[cfg_attr(not(unix), allow(dead_code))]
enum InstanceLock {
    /// 拿到锁：句柄必须一直持有到进程退出(进程消失时内核自动释放，kill -9 也一样)
    Held(#[allow(dead_code)] std::fs::File),
    /// 另一个 ShellXray 正持有锁
    Busy,
    /// 无法判断(文件系统不支持 flock 等)：放行，不能因为保护机制自身的问题导致起不来
    Unavailable,
}

/// 两个后端同时运行会互相破坏：后启动的一上来就摘规则、杀掉先启动的那个的 Xray。
/// 用 flock 保证同一时刻只有一个实例(`firewall_include.sh` 与 cron 看门狗都可能拉起后端)。
#[cfg(unix)]
fn acquire_instance_lock(tmp_dir: &Path) -> InstanceLock {
    use std::os::unix::io::AsRawFd;
    let _ = std::fs::create_dir_all(tmp_dir);
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(tmp_dir.join("shellxray.lock"));
    let Ok(file) = opened else {
        return InstanceLock::Unavailable;
    };
    // SAFETY: flock 只作用于我们刚刚打开的文件描述符
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        InstanceLock::Held(file)
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK) {
        InstanceLock::Busy
    } else {
        InstanceLock::Unavailable
    }
}

#[cfg(not(unix))]
fn acquire_instance_lock(_tmp_dir: &Path) -> InstanceLock {
    InstanceLock::Unavailable
}

/// 等待 LAN 接口拿到 IPv4 地址(开机早期 br-lan 可能还没就绪)。
/// 拿不到就回退到仅本机监听——绝不退化成 0.0.0.0，否则路由器的公网 IPv6 地址会把面板暴露到 WAN。
async fn wait_for_lan_ip(pm: &Arc<ProcessManager>) -> Option<String> {
    for attempt in 0..30 {
        let pm2 = Arc::clone(pm);
        let ip = tokio::task::spawn_blocking(move || pm2.firewall.detect_lan_ipv4().0)
            .await
            .ok()
            .flatten();
        if ip.is_some() {
            return ip;
        }
        if attempt == 0 {
            eprintln!("[ShellXray] 等待 LAN 接口获得 IPv4 地址…");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    None
}

async fn async_main() {
    let mut listen_arg: Option<String> = None;
    let mut data_dir = PathBuf::from("/data/ShellXray");
    let mut tmp_dir = PathBuf::from("/tmp/ShellXray");
    let mut lan_iface = String::from("br-lan");

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            // 这两个必须在任何副作用(摘规则、杀进程、起服务)之前就退出：
            // 安装脚本用 `--version` 预检二进制能否在本机 CPU 上执行；手滑敲 `--help` 也不能顺手启动一个实例
            "--version" | "-V" => {
                println!("shellxray {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--help" | "-h" => {
                println!(
                    "shellxray {}\n用法: shellxray [--listen IP:PORT] [--lan-iface br-lan] [--data-dir /data/ShellXray] [--tmp-dir /tmp/ShellXray]\n默认只监听 LAN 口 IPv4 的 8090 端口；--version 仅打印版本后退出。",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            "--listen" => listen_arg = args.next(),
            "--data-dir" => {
                if let Some(v) = args.next() {
                    data_dir = PathBuf::from(v);
                }
            }
            "--tmp-dir" => {
                if let Some(v) = args.next() {
                    tmp_dir = PathBuf::from(v);
                }
            }
            "--lan-iface" => {
                if let Some(v) = args.next() {
                    lan_iface = v;
                }
            }
            other => eprintln!("[ShellXray] 忽略未知参数: {other}"),
        }
    }

    // 0. 单实例：已有实例在运行就静默退出，什么都不动(不摘规则、不杀 Xray)
    let _instance_lock = match acquire_instance_lock(&tmp_dir) {
        InstanceLock::Busy => {
            eprintln!(
                "[ShellXray] 已有另一个实例正在运行(锁文件 {})，本进程直接退出",
                tmp_dir.join("shellxray.lock").display()
            );
            std::process::exit(0);
        }
        other => other,
    };

    let store = ConfigStore::new(&data_dir);
    let (mut initial_cfg, load_warning) = store.load_checked();
    let pm = ProcessManager::new(data_dir.clone(), tmp_dir.clone(), lan_iface);

    if let Some(w) = &load_warning {
        eprintln!("[ShellXray] {w}");
        pm.push_log("system", format!("⚠ {w}")).await;
    }

    // 1. 幂等 Fail-Open 基线：启动时先把一切恢复为直连，再按配置恢复代理
    pm.fw_cleanup().await;
    // 清理上次被强杀时遗留的测速临时配置与孤儿测速 Xray
    pm.cleanup_stale_speedtest();
    // 同理清理遗留的主 Xray：它会一直占着端口，让新核心 `address already in use` 启动失败
    let orphans = pm.kill_orphan_xray();
    if orphans > 0 {
        pm.push_log(
            "system",
            format!("已清理 {orphans} 个上次遗留的 Xray 进程(后端上次被强制结束时未能一并停止)"),
        )
        .await;
    }

    // 2. 看门狗此前触发过熔断：保持直连，等用户检查节点后手动开启
    if pm.firewall.is_circuit_open() && initial_cfg.proxy_enabled {
        initial_cfg.proxy_enabled = false;
        let _ = store.save(&mut initial_cfg);
        pm.push_log(
            "system",
            "检测到上次异常触发看门狗熔断 (Fail-Open)，已保持直连模式，请检查节点配置后手动开启",
        )
        .await;
    }
    // 配置里是「开启」时不在这里同步拉起 Xray：先让面板能打开，
    // 由下面的后台协调循环负责把核心恢复到期望状态(开机恢复与崩溃自愈共用同一套逻辑与重试节奏)。

    // 3. 监听地址：默认只绑 LAN 口 IPv4(绝不默认 0.0.0.0 / [::])，避免公网 IPv6 暴露面板
    let listen_str = match listen_arg {
        Some(l) => l,
        None => {
            let ip = wait_for_lan_ip(&pm).await;
            if ip.is_none() {
                eprintln!("[ShellXray] 等待 60 秒仍未获得 LAN 地址，面板退回仅本机(127.0.0.1)监听");
            }
            format!("{}:8090", ip.unwrap_or_else(|| "127.0.0.1".to_string()))
        }
    };
    let addr: SocketAddr = listen_str.parse().unwrap_or_else(|_| {
        eprintln!("[ShellXray] 监听地址 `{listen_str}` 无法解析，改用 127.0.0.1:8090");
        "127.0.0.1:8090".parse().unwrap()
    });

    let state = Arc::new(AppState {
        config: RwLock::new(initial_cfg),
        store,
        pm: Arc::clone(&pm),
        sessions: StdMutex::new(SessionStore::default()),
        login_guard: StdMutex::new(LoginGuard::default()),
    });

    // 4. 后台协调循环(每秒一次)：指标采集 + 防火墙钩子自愈 + 核心「期望运行」协调
    {
        let bg_state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut bg = BgState::default();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                // 单次 tick 里的任何 panic 都不能让整个后台循环死掉：自愈、指标、规则补回全靠它
                let outcome = AssertUnwindSafe(background_tick(&bg_state, &mut bg))
                    .catch_unwind()
                    .await;
                if outcome.is_err() {
                    bg_state
                        .pm
                        .push_log("system", "后台任务出现内部错误，已自动恢复继续运行")
                        .await;
                }
            }
        });
    }

    let app = build_router(Arc::clone(&state)).layer(CatchPanicLayer::new());

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[ShellXray] 无法监听 {addr}: {e}");
            // 起不来就别留着规则：恢复直连后再退出
            pm.stop().await;
            std::process::exit(1);
        }
    };
    println!("[ShellXray] Listening on http://{addr}");

    // 必须带上 ConnectInfo：登录限速要按来源地址统计
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(Arc::clone(&pm)))
    .await;
    if let Err(e) = served {
        eprintln!("[ShellXray] HTTP 服务异常退出: {e}");
        pm.stop().await;
        std::process::exit(1);
    }
}

#[derive(Default)]
struct BgState {
    tick: u64,
    prev_bytes: (u64, u64),
    recovery: RecoveryTracker,
}

/// 后台单次巡检。设计原则：**宁可跳过本轮，也不排队等待、不与用户操作抢锁**。
///
/// 加锁顺序(与 API 路径一致，避免死锁)：API 先持 `config.write()` 再等 `op_lock`，
/// 所以这里必须「先克隆配置快照 → try_op_lock → try_read 复核」，持有 `op_lock` 期间绝不去拿 config 写锁。
async fn background_tick(state: &Arc<AppState>, bg: &mut BgState) {
    bg.tick = bg.tick.wrapping_add(1);
    let pm = &state.pm;
    // 面板正在退出：核心是被「故意」停掉的，这时绝不能把它当成崩溃去自愈
    if pm.is_shutting_down() {
        return;
    }
    let snap = state.config.read().await.clone();

    if !snap.proxy_enabled {
        bg.prev_bytes = (0, 0);
        bg.recovery.reset();
        return;
    }

    // —— 核心在运行：采集指标，并定期检查防火墙钩子有没有被 `fw3 reload` 冲掉 ——
    if pm.is_running().await {
        // 不是「拉起来就清零」：连续稳定运行满一段时间才清零，防止「起来几秒就崩」的崩溃循环被无限重启
        bg.recovery.mark_running(Instant::now());
        pm.poll_metrics_once(snap.metrics_port, &mut bg.prev_bytes)
            .await;

        if bg.tick % 5 == 0 && snap.tproxy_enabled {
            let pm2 = Arc::clone(pm);
            let intact = tokio::task::spawn_blocking(move || pm2.firewall.is_hook_intact())
                .await
                .unwrap_or(true);
            if !intact {
                // 补规则与启动/重载互斥；用户正在操作就等下一轮
                if let Some(_guard) = pm.try_op_lock() {
                    match pm.fw_apply(&snap).await {
                        Ok(_) => {
                            pm.push_log(
                                "system",
                                "检测到系统防火墙重载冲掉了挂载点，已自动无感补回 TPROXY 规则",
                            )
                            .await;
                        }
                        Err(e) => {
                            pm.push_log("system", format!("补回 TPROXY 规则失败: {e}")).await;
                        }
                    }
                }
            }
        }
        return;
    }

    // —— 配置期望开启，但核心没在运行 ——
    bg.prev_bytes = (0, 0);
    bg.recovery.mark_not_running();

    if pm.firewall.is_circuit_open() {
        // 外部看门狗已熔断(Fail-Open)：同步配置状态，等用户检查后手动开启
        let mut wcfg = state.config.write().await;
        if wcfg.proxy_enabled {
            wcfg.proxy_enabled = false;
            let _ = state.store.save(&mut wcfg);
            drop(wcfg);
            bg.recovery.reset();
            pm.push_log(
                "system",
                "看门狗检测到 Xray 异常退出，已触发 Fail-Open 自动摘除规则恢复全屋直连！",
            )
            .await;
            pm.broadcast_status(snap.active_node_id.clone()).await;
        }
        return;
    }

    let now = Instant::now();
    match bg.recovery.next_step(now) {
        Step::Wait => {}
        Step::GiveUp => {
            // 用户此刻正在操作(启动/重载/停止)就让路，不重置计数，下一轮再判断
            let Some(guard) = pm.try_op_lock() else {
                return;
            };
            if pm.is_running().await {
                // 刚好被用户手动拉起来了：什么都不要动
                bg.recovery.reset();
                return;
            }
            // 彻底退回直连：摘规则 + 清理残留进程
            pm.stop_locked().await;
            // 操作锁必须先释放再去等配置写锁(API 路径的顺序是先持配置锁、再等操作锁)
            drop(guard);
            {
                let mut wcfg = state.config.write().await;
                // 拿到写锁后再复核：等锁期间用户可能已经成功重新开启，那就不能再关
                if wcfg.proxy_enabled && !pm.is_running().await {
                    wcfg.proxy_enabled = false;
                    let _ = state.store.save(&mut wcfg);
                }
            }
            bg.recovery.reset();
            pm.push_log(
                "system",
                "Xray 多次自动恢复均失败，已保持全屋直连。请检查节点 / 核心文件后手动重新开启",
            )
            .await;
        }
        Step::Attempt(n) => {
            // 拿不到操作锁说明用户正在启动/重载/停止，让路
            let Some(guard) = pm.try_op_lock() else {
                return;
            };
            // 持锁后复核：核心确实没在跑，且配置没有变化、仍期望开启(否则本轮作废)
            if pm.is_running().await {
                return;
            }
            let still_wanted = match state.config.try_read() {
                Ok(c) => c.proxy_enabled && c.revision == snap.revision,
                Err(_) => false,
            };
            if !still_wanted {
                return;
            }
            bg.recovery.record_attempt(now);
            pm.push_log(
                "system",
                format!(
                    "核心未在运行，正在自动拉起(第 {n}/{} 次)…",
                    RecoveryTracker::MAX_ATTEMPTS
                ),
            )
            .await;
            match pm.apply_and_start_locked(&snap).await {
                Ok(()) => {
                    // 失败计数留给 mark_running 在「稳定运行一段时间」后再清零
                    pm.push_log("system", "核心已自动恢复运行").await;
                }
                Err(e) => {
                    pm.push_log("system", format!("自动拉起失败: {e}")).await;
                }
            }
            drop(guard);
        }
    }
}

async fn shutdown_signal(pm: Arc<ProcessManager>) {
    // Ctrl-C(SIGINT) 与 SIGTERM 都要处理：`kill <pid>`、`docker stop`、procd/supervisor 停服务发的都是 SIGTERM，
    // 只处理 SIGINT 的话，Xray 会变成孤儿、防火墙规则也不会被摘除
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    println!("[ShellXray] Caught shutdown signal, detaching firewall (Fail-Open)...");
    // 第一件事：通知后台自愈与 API 别再拉起核心(否则下面刚停掉的 Xray 会被立刻重新拉起，退出后变成孤儿)
    pm.begin_shutdown();

    // 保险丝：无论后面哪一步卡住(比如 stop 在等一个迟迟不放的操作锁)，8 秒后强制退出。
    // 退出前规则已经摘除，进程消失也不会留下黑洞。
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(8)).await;
        std::process::exit(0);
    });

    // 先不经过操作锁直接摘规则恢复直连，再正常停 Xray(停止流程内部会再清理一遍，幂等)
    pm.fw_cleanup().await;
    pm.stop().await;

    // axum 的优雅退出会一直等 SSE 长连接关闭而不会自己结束：收尾后短暂留 1 秒就强制退出，
    // 避免 supervisor 等超时后再 kill -9
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        std::process::exit(0);
    });
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn second_instance_is_rejected_until_the_first_releases_the_lock() {
        let dir = std::env::temp_dir().join(format!("sx-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let first = acquire_instance_lock(&dir);
        assert!(matches!(first, InstanceLock::Held(_)), "第一个实例应拿到锁");
        // flock 以「打开的文件描述」为单位：同一进程里再打开一次也会冲突，正好模拟第二个实例
        assert!(matches!(acquire_instance_lock(&dir), InstanceLock::Busy));

        // 第一个实例退出(这里用 drop 代替进程消失，kill -9 时内核同样会释放)
        drop(first);
        // 并行跑的其它测试可能恰好在 fork 子进程：子进程 exec 之前还握着这个文件描述符的副本，
        // 锁要等它 exec(O_CLOEXEC 自动关闭)后才真正释放，所以这里给几十毫秒的宽限，而不是立刻断言
        let mut reacquired = false;
        for _ in 0..100 {
            if matches!(acquire_instance_lock(&dir), InstanceLock::Held(_)) {
                reacquired = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(reacquired, "第一个实例释放后，新实例必须能拿到锁");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unwritable_lock_location_does_not_block_startup() {
        // 锁目录不可用(这里用一个「文件」冒充目录)时只能放行：保护机制自身出问题不能让路由器上的面板起不来
        let file = std::env::temp_dir().join(format!("sx-lock-file-{}", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        assert!(matches!(acquire_instance_lock(&file), InstanceLock::Unavailable));
        let _ = std::fs::remove_file(&file);
    }
}
