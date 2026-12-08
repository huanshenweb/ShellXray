//! `ssveil-server` 独立高并发抗探测服务端可执行入口。
//!
//! 支持同时在一个进程内运行多个监听器（例如同时提供 Mode B 无域名无证书借站端口与 Mode A 自有域名 H2/H3 双栈端口），
//! 也支持 `--gen-key` 一键生成 32 字节高熵 Base64 `iPSK/uPSK` 密钥。

#[allow(dead_code)]
#[path = "../ssveil/mod.rs"]
mod ssveil;

use crate::ssveil::crypto::generate_psk_base64;
use crate::ssveil::server::{VeilServerConfig, VeilServerRuntime};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL_ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[derive(Deserialize)]
#[serde(untagged)]
enum ConfigFileFormat {
    Multi { servers: Vec<VeilServerConfig> },
    Single(VeilServerConfig),
}

fn raise_nofile_limit() {
    #[cfg(unix)]
    unsafe {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) == 0 {
            for target in [131072 as libc::rlim_t, 65535, 16384] {
                if cur.rlim_cur >= target {
                    break;
                }
                let new = libc::rlimit {
                    rlim_cur: target,
                    rlim_max: cur.rlim_max.max(target),
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 {
                    break;
                }
            }
        }
    }
}

fn main() {
    let mut cfg_path: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("ssveil-server {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--gen-key" => {
                println!("{}", generate_psk_base64());
                return;
            }
            "--help" | "-h" => {
                println!(
                    "ssveil-server (ShadowVeil SSV/1.0 Server)\n\
                     用法:\n  \
                       ssveil-server -c <config.json>   启动服务端(支持单实例或 {{\"servers\":[...]}} 多端口配置)\n  \
                       ssveil-server --gen-key          生成 32 字节 Base64 预共享密钥 (iPSK / uPSK)\n  \
                       ssveil-server --version          显示版本号"
                );
                return;
            }
            "-c" | "--config" => {
                cfg_path = args.next().map(PathBuf::from);
            }
            other => {
                eprintln!("[ssveil-server] 未知参数: {other}");
                std::process::exit(2);
            }
        }
    }

    let Some(path) = cfg_path else {
        eprintln!("错误: 请使用 -c <config.json> 指定配置文件（或运行 --help 查看帮助）");
        std::process::exit(2);
    };

    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("读取配置文件 {} 失败: {e}", path.display());
            std::process::exit(1);
        }
    };

    let configs: Vec<VeilServerConfig> = match serde_json::from_str::<ConfigFileFormat>(
        raw.trim_start_matches('\u{feff}'),
    ) {
        Ok(ConfigFileFormat::Multi { servers }) => servers,
        Ok(ConfigFileFormat::Single(one)) => vec![one],
        Err(e) => {
            eprintln!("解析配置文件 JSON 失败: {e}");
            std::process::exit(1);
        }
    };

    if configs.is_empty() {
        eprintln!("配置文件中未包含任何服务器监听项");
        std::process::exit(1);
    }

    raise_nofile_limit();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");

    rt.block_on(async move {
        let mut runtimes: Vec<Arc<VeilServerRuntime>> = Vec::with_capacity(configs.len());
        for c in configs {
            match VeilServerRuntime::build(c) {
                Ok(r) => runtimes.push(r),
                Err(e) => {
                    eprintln!("[ssveil-server] 初始化失败: {e}");
                    std::process::exit(1);
                }
            }
        }

        let mut tasks = Vec::new();
        for r in runtimes {
            tasks.push(tokio::spawn(async move {
                if let Err(e) = r.serve().await {
                    eprintln!("[ssveil-server] 监听异常退出: {e}");
                }
            }));
        }

        let _ = tokio::signal::ctrl_c().await;
        eprintln!("[ssveil-server] 收到退出信号，正在平滑排空退出...");
        for t in tasks {
            t.abort();
        }
    });
}
