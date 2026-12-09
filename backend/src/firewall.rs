use crate::models::{AppConfig, DeviceAction, LanDevice, ProxyNode, RoutingMode};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// ipset `shellxray_cn4` 的容量上限(与 `maxelem` 一致)，留一点余量
const CN4_MAX_ENTRIES: usize = 60_000;

/// `apply()` 成功后的报告：调用方据此写日志 / 向界面展示国内 IP 旁路是否生效
#[derive(Debug, Default, Clone)]
pub struct ApplyReport {
    /// 装载进国内 IP 旁路集合 `shellxray_cn4` 的网段数(0 = 未启用)
    pub cn4_count: usize,
    /// 需要告知用户的降级说明(如缺少 geoip.dat 时国内流量会全部经 Xray 转发)
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FirewallEngine {
    pub lan_iface: String,
    pub tmp_dir: std::path::PathBuf,
    /// geoip.dat 候选路径(按优先级，与 `ProcessManager::asset_dir` 保持一致：/tmp 优先)
    geoip_paths: Vec<PathBuf>,
    /// 当前已装载进 `shellxray_cn4` 的网段数
    cn4_loaded: Arc<AtomicUsize>,
    ipt_bin: String,
    ipt_restore_bin: String,
    ip6t_bin: String,
    ip6t_restore_bin: String,
}

impl FirewallEngine {
    pub fn new(lan_iface: String, tmp_dir: &Path) -> Self {
        let (ipt_bin, ipt_restore_bin) = if cmd_exists("iptables-legacy") {
            (
                "iptables-legacy".to_string(),
                "iptables-legacy-restore".to_string(),
            )
        } else {
            ("iptables".to_string(), "iptables-restore".to_string())
        };
        let (ip6t_bin, ip6t_restore_bin) = if cmd_exists("ip6tables-legacy") {
            (
                "ip6tables-legacy".to_string(),
                "ip6tables-legacy-restore".to_string(),
            )
        } else {
            ("ip6tables".to_string(), "ip6tables-restore".to_string())
        };

        Self {
            lan_iface,
            tmp_dir: tmp_dir.to_path_buf(),
            geoip_paths: vec![tmp_dir.join("geoip.dat")],
            cn4_loaded: Arc::new(AtomicUsize::new(0)),
            ipt_bin,
            ipt_restore_bin,
            ip6t_bin,
            ip6t_restore_bin,
        }
    }

    /// 追加 `<data_dir>/geoip.dat` 作为次选来源(核心文件可能只存放在持久分区)
    pub fn with_data_dir(mut self, data_dir: &Path) -> Self {
        self.geoip_paths.push(data_dir.join("geoip.dat"));
        self
    }

    /// 已装载进国内 IP 旁路集合的网段数；0 表示未启用(非 BypassCn 模式 / 缺少 geoip.dat / 未开启透明代理)
    pub fn cn4_count(&self) -> usize {
        self.cn4_loaded.load(Ordering::Relaxed)
    }

    /// 读取 CN IPv4 网段。失败时返回给用户看的降级说明，调用方继续(国内流量改走 Xray，功能不受影响)
    fn load_cn_cidrs(&self) -> Result<Arc<Vec<crate::geoip::Cidr4>>, String> {
        let Some(path) = self.geoip_paths.iter().find(|p| p.exists()) else {
            return Err(
                "未找到 geoip.dat：国内流量将全部经 Xray 转发(CPU 占用更高，且无法使用硬件转发加速)。请在「设置」里上传 geoip.dat"
                    .to_string(),
            );
        };
        crate::geoip::cn_ipv4_cached(path).map_err(|e| {
            format!("国内 IP 旁路未启用(国内流量将全部经 Xray 转发)：{e}")
        })
    }

    /// Detects primary IPv4 address & CIDRs on `lan_iface` dynamically (no hardcoded 192.168.31.0/24)
    pub fn detect_lan_ipv4(&self) -> (Option<String>, Vec<String>) {
        if !cfg!(target_os = "linux") {
            return (
                Some("127.0.0.1".to_string()),
                vec!["192.168.31.0/24".to_string()],
            );
        }
        let out = Command::new("ip")
            .args(["-o", "-4", "addr", "show", "dev", &self.lan_iface])
            .output();
        let mut primary_ip = None;
        let mut cidrs = Vec::new();
        if let Ok(o) = out {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if let Some(idx) = parts.iter().position(|&p| p == "inet") {
                    if let Some(&cidr) = parts.get(idx + 1) {
                        cidrs.push(cidr.to_string());
                        if primary_ip.is_none() {
                            primary_ip = cidr.split('/').next().map(|s| s.to_string());
                        }
                    }
                }
            }
        }
        if cidrs.is_empty() {
            cidrs.push("192.168.31.0/24".to_string());
        }
        (primary_ip, cidrs)
    }

    /// Checks if ShellCrash is currently active (process or lingering nat PREROUTING hijack chains)
    /// to prevent dual-proxy packet hijack collision or 2-minute cron resurrection.
    pub fn check_shellcrash_conflict(&self) -> Option<String> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        if let Ok(o) = Command::new("pidof").arg("CrashCore").output() {
            if o.status.success() && !o.stdout.is_empty() {
                return Some(
                    "检测到 ShellCrash (CrashCore) 正在运行！请先在路由器执行 `/data/ShellCrash/start.sh stop` 停止它，避免双透明代理抢占端口导致断网。"
                        .to_string(),
                );
            }
        }
        if let Ok(o) = Command::new(&self.ipt_bin)
            .args(["-t", "nat", "-S", "PREROUTING"])
            .output()
        {
            if o.status.success() {
                let rules = String::from_utf8_lossy(&o.stdout);
                if rules.contains("-j shellcrash") || rules.contains("-j shellcrash_dns") {
                    return Some(
                        "检测到路由器 nat 表仍残留 ShellCrash 劫持规则 (shellcrash / shellcrash_dns)！请先执行 `/data/ShellCrash/start.sh stop` 彻底摘除旧规则后再开启。"
                            .to_string(),
                    );
                }
            }
        }
        None
    }

    /// Idempotently cleans all ShellXray firewall hooks, policy routing, and dnsmasq config
    pub fn cleanup(&self) {
        // Clear watchdog active marker FIRST so watchdog won't misfire
        let _ = fs::remove_file(self.tmp_dir.join("proxy.enabled"));
        self.cn4_loaded.store(0, Ordering::Relaxed);

        if !cfg!(target_os = "linux") {
            return;
        }

        // Remove jump hooks cleanly
        while run_ok(
            &self.ipt_bin,
            &["-t", "mangle", "-D", "PREROUTING", "-j", "SHELLXRAY_PRE"],
        ) {}
        while run_ok(
            &self.ipt_bin,
            &[
                "-t",
                "mangle",
                "-D",
                "PREROUTING",
                "-p",
                "tcp",
                "-m",
                "socket",
                "--transparent",
                "-j",
                "SHELLXRAY_DIVERT",
            ],
        ) {}
        while run_ok(
            &self.ipt_bin,
            &[
                "-t",
                "mangle",
                "-D",
                "PREROUTING",
                "-p",
                "udp",
                "-m",
                "socket",
                "--transparent",
                "-j",
                "SHELLXRAY_DIVERT",
            ],
        ) {}
        while run_ok(
            &self.ipt_bin,
            &["-t", "filter", "-D", "FORWARD", "-j", "SHELLXRAY_FWD"],
        ) {}
        while run_ok(
            &self.ipt_bin,
            &["-t", "filter", "-D", "INPUT", "-j", "SHELLXRAY_IN"],
        ) {}

        for (tbl, chain) in [
            ("mangle", "SHELLXRAY_PRE"),
            ("mangle", "SHELLXRAY_DIVERT"),
            ("filter", "SHELLXRAY_FWD"),
            ("filter", "SHELLXRAY_IN"),
        ] {
            let _ = run_ok(&self.ipt_bin, &["-t", tbl, "-F", chain]);
            let _ = run_ok(&self.ipt_bin, &["-t", tbl, "-X", chain]);
        }

        while run_ok(
            &self.ip6t_bin,
            &["-t", "filter", "-D", "FORWARD", "-j", "SHELLXRAY6_FWD"],
        ) {}
        while run_ok(
            &self.ip6t_bin,
            &["-t", "filter", "-D", "INPUT", "-j", "SHELLXRAY6_IN"],
        ) {}
        for chain in ["SHELLXRAY6_FWD", "SHELLXRAY6_IN"] {
            let _ = run_ok(&self.ip6t_bin, &["-t", "filter", "-F", chain]);
            let _ = run_ok(&self.ip6t_bin, &["-t", "filter", "-X", chain]);
        }

        while run_ok(
            "ip",
            &["rule", "del", "fwmark", "0x197/0xfff", "lookup", "197"],
        ) {}
        let _ = run_ok("ip", &["route", "flush", "table", "197"]);

        if Path::new("/tmp/dnsmasq.d/shellxray.conf").exists() {
            let _ = fs::remove_file("/tmp/dnsmasq.d/shellxray.conf");
            reload_dnsmasq();
        }
    }

    /// Atomically applies TPROXY, QUIC suppression, IPv6 leak guard, and dnsmasq forwarding
    pub fn apply(&self, cfg: &AppConfig) -> Result<ApplyReport, String> {
        if !cfg!(target_os = "linux") {
            return Ok(ApplyReport::default());
        }

        if !cfg.tproxy_enabled {
            self.cleanup();
            return Ok(ApplyReport::default());
        }

        if let Some(conflict) = self.check_shellcrash_conflict() {
            return Err(conflict);
        }

        // Clear previous hooks idempotently before atomic rebuild
        self.cleanup();

        let (lan_ip, lan_cidrs) = self.detect_lan_ipv4();
        let (upstream_ipv4s, bootstrap_domains) = collect_upstream_endpoints(cfg);

        // 1. Build bypass ipset (RFC1918 / multicast / loopback / LAN CIDRs / upstream proxy IPs)
        let mut ipset_script = String::new();
        ipset_script.push_str("create shellxray_bypass4 hash:net family inet hashsize 1024 maxelem 65536 -exist\n");
        ipset_script.push_str("flush shellxray_bypass4\n");
        for net in [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "255.255.255.255/32",
        ] {
            ipset_script.push_str(&format!("add shellxray_bypass4 {net} -exist\n"));
        }
        for cidr in &lan_cidrs {
            ipset_script.push_str(&format!("add shellxray_bypass4 {cidr} -exist\n"));
        }
        if let Some(ip) = &lan_ip {
            ipset_script.push_str(&format!("add shellxray_bypass4 {ip}/32 -exist\n"));
        }
        for srv_ip in &upstream_ipv4s {
            ipset_script.push_str(&format!("add shellxray_bypass4 {srv_ip}/32 -exist\n"));
        }
        // 国内 IP 旁路集合：每次 apply 都先清空再填充。
        // 模式切换后不能残留旧数据(QUIC 拦截规则的例外判断也引用它)；BypassCn 模式下填入 geoip:cn 的 IPv4 网段，
        // 这些流量在 iptables 层直接放行、不进 Xray，既省 CPU 又保留 mtkhnat 硬件转发加速
        ipset_script.push_str("create shellxray_cn4 hash:net family inet hashsize 4096 maxelem 65536 -exist\n");
        ipset_script.push_str("flush shellxray_cn4\n");
        let mut report = ApplyReport::default();
        let mut cn_adds = String::new();
        if cfg.routing_mode == RoutingMode::BypassCn {
            match self.load_cn_cidrs() {
                Ok(list) => {
                    let take = list.len().min(CN4_MAX_ENTRIES);
                    for c in list.iter().take(take) {
                        cn_adds.push_str(&format!("add shellxray_cn4 {} -exist\n", c.to_ipset_string()));
                    }
                    report.cn4_count = take;
                    if list.len() > take {
                        report.notes.push(format!(
                            "国内网段共 {} 条，超出集合容量，仅装载前 {take} 条",
                            list.len()
                        ));
                    }
                }
                Err(note) => report.notes.push(note),
            }
        }

        // 先带国内网段提交；若内核 ipset 拒绝(版本差异 / 容量问题)，降级为不含国内网段再提交一次，
        // 绝不因为这个「优化项」让整个透明代理起不来
        if let Err(first_err) =
            pipe_command("ipset", &["restore"], &format!("{ipset_script}{cn_adds}"))
        {
            if report.cn4_count == 0 {
                return Err(format!("ipset restore 失败: {first_err}"));
            }
            pipe_command("ipset", &["restore"], &ipset_script)
                .map_err(|e| format!("ipset restore 失败: {e}"))?;
            report.cn4_count = 0;
            report.notes.push(format!(
                "装载国内 IP 网段失败，已降级为国内流量经 Xray 转发：{first_err}"
            ));
        }

        // 2. Policy routing table 197 for TPROXY
        let _ = run_ok(
            "ip",
            &["rule", "del", "fwmark", "0x197/0xfff", "lookup", "197"],
        );
        if !run_ok(
            "ip",
            &["rule", "add", "fwmark", "0x197/0xfff", "lookup", "197"],
        ) {
            return Err("添加 ip rule fwmark 0x197 失败".to_string());
        }
        if !run_ok(
            "ip",
            &[
                "route",
                "replace",
                "local",
                "0.0.0.0/0",
                "dev",
                "lo",
                "table",
                "197",
            ],
        ) {
            return Err("添加策略路由表 197 失败".to_string());
        }

        // 3. Build atomic iptables-restore --noflush ruleset (*mangle + *filter)
        let ipt_payload = build_ipv4_iptables_payload(&self.lan_iface, cfg);

        pipe_command(&self.ipt_restore_bin, &["--noflush"], &ipt_payload).map_err(|e| {
            self.cleanup();
            format!("iptables-restore 原子提交失败: {e}")
        })?;

        // Attach jump rules cleanly
        let socket_supported = run_ok(
            &self.ipt_bin,
            &[
                "-t",
                "mangle",
                "-I",
                "PREROUTING",
                "1",
                "-p",
                "tcp",
                "-m",
                "socket",
                "--transparent",
                "-j",
                "SHELLXRAY_DIVERT",
            ],
        );
        if socket_supported {
            let _ = run_ok(
                &self.ipt_bin,
                &[
                    "-t",
                    "mangle",
                    "-I",
                    "PREROUTING",
                    "2",
                    "-p",
                    "udp",
                    "-m",
                    "socket",
                    "--transparent",
                    "-j",
                    "SHELLXRAY_DIVERT",
                ],
            );
        }
        if !run_ok(
            &self.ipt_bin,
            &["-t", "mangle", "-A", "PREROUTING", "-j", "SHELLXRAY_PRE"],
        ) {
            self.cleanup();
            return Err("挂载 PREROUTING -> SHELLXRAY_PRE 失败".to_string());
        }
        let _ = run_ok(
            &self.ipt_bin,
            &["-t", "filter", "-I", "FORWARD", "1", "-j", "SHELLXRAY_FWD"],
        );
        // 入站防护：代理入站端口只服务局域网。挂不上也不影响透明代理本身，所以不当作错误
        let _ = run_ok(
            &self.ipt_bin,
            &["-t", "filter", "-I", "INPUT", "1", "-j", "SHELLXRAY_IN"],
        );

        // 4. IPv6：入站端口防护(Xray 的 TPROXY 入站是双栈监听，v6 方向同样不能被 WAN 直接访问)
        //    + 公网前缀防泄漏护栏(critical for China Unicom 2408::/64 dual-stack LAN!)
        {
            let mut ip6_payload = String::new();
            ip6_payload.push_str("*filter\n");
            ip6_payload.push_str(":SHELLXRAY6_FWD - [0:0]\n");
            ip6_payload.push_str(":SHELLXRAY6_IN - [0:0]\n");
            ip6_payload.push_str("-F SHELLXRAY6_FWD\n");
            ip6_payload.push_str("-F SHELLXRAY6_IN\n");
            for rule in input_guard_rules("SHELLXRAY6_IN", &self.lan_iface, &guarded_ports(cfg)) {
                ip6_payload.push_str(&rule);
                ip6_payload.push('\n');
            }
            if cfg.block_ipv6_leak {
                ip6_payload.push_str("-A SHELLXRAY6_FWD -d fe80::/10 -j RETURN\n");
                ip6_payload.push_str("-A SHELLXRAY6_FWD -d fc00::/7 -j RETURN\n");
                ip6_payload.push_str(&format!(
                    "-A SHELLXRAY6_FWD -i {} -j REJECT --reject-with icmp6-adm-prohibited\n",
                    self.lan_iface
                ));
            }
            ip6_payload.push_str("COMMIT\n");

            // 路由器没有 ip6tables(或内核没编 IPv6 过滤)时静默跳过：IPv6 防护是附加项，不能因此让透明代理起不来
            if pipe_command(&self.ip6t_restore_bin, &["--noflush"], &ip6_payload).is_ok() {
                if cfg.block_ipv6_leak {
                    let _ = run_ok(
                        &self.ip6t_bin,
                        &["-t", "filter", "-I", "FORWARD", "1", "-j", "SHELLXRAY6_FWD"],
                    );
                }
                let _ = run_ok(
                    &self.ip6t_bin,
                    &["-t", "filter", "-I", "INPUT", "1", "-j", "SHELLXRAY6_IN"],
                );
            }
        }

        // 5. Configure dnsmasq selective upstream (with `no-resolv` to prevent Xiaomi `all-servers`
        //    ISP DNS race pollution, and bootstrap server rules to prevent domain-node deadlocks)
        if Path::new("/tmp/dnsmasq.d").exists() {
            let wan_dns = read_wan_dns_servers();
            let dns_conf = build_dnsmasq_conf(cfg, &bootstrap_domains, &wan_dns);
            let conf_path = Path::new("/tmp/dnsmasq.d/shellxray.conf");
            if let Err(e) = fs::write(conf_path, &dns_conf) {
                self.cleanup();
                return Err(format!("写入 dnsmasq 配置失败: {e}"));
            }
            if let Err(e) = validate_dnsmasq_conf(conf_path) {
                let _ = fs::remove_file(conf_path);
                self.cleanup();
                return Err(format!("dnsmasq 配置预检未通过，已回滚保护局域网 DNS: {e}"));
            }
            if !reload_dnsmasq() {
                report.notes.push(
                    "dnsmasq 带着 DNS 接管配置重启失败，已自动移除该配置：局域网 DNS 暂时回到路由器原有解析(境外域名可能被污染)。请检查路由器 dnsmasq 配置后重新开启"
                        .to_string(),
                );
            }
        }

        // 6. Write watchdog active state & clear circuit breaker
        let _ = fs::remove_file(self.tmp_dir.join("circuit_open"));
        let _ = fs::write(
            self.tmp_dir.join("proxy.enabled"),
            cfg.tproxy_port.to_string(),
        );

        self.cn4_loaded.store(report.cn4_count, Ordering::Relaxed);
        Ok(report)
    }

    /// Periodic self-healer: if `fw3 reload` wiped PREROUTING hook while Xray is healthy, re-apply
    pub fn is_hook_intact(&self) -> bool {
        if !cfg!(target_os = "linux") {
            return true;
        }
        run_ok(
            &self.ipt_bin,
            &["-t", "mangle", "-C", "PREROUTING", "-j", "SHELLXRAY_PRE"],
        )
    }

    pub fn is_circuit_open(&self) -> bool {
        self.tmp_dir.join("circuit_open").exists()
    }
}

/// Reads `/proc/net/arp` and `/tmp/dhcp.leases` to discover online LAN devices & MAC->IP map
pub fn scan_lan_devices() -> (Vec<LanDevice>, HashMap<String, String>) {
    let mut lease_names: HashMap<String, (String, String)> = HashMap::new();
    if let Ok(leases) = fs::read_to_string("/tmp/dhcp.leases") {
        for line in leases.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                let mac = cols[1].to_lowercase();
                let ip = cols[2].to_string();
                let host = if cols[3] == "*" {
                    String::new()
                } else {
                    cols[3].to_string()
                };
                lease_names.insert(mac, (ip, host));
            }
        }
    }

    let mut devices_by_mac: HashMap<String, LanDevice> = HashMap::new();
    for (mac, (ip, hostname)) in &lease_names {
        devices_by_mac.insert(
            mac.clone(),
            LanDevice {
                ip: ip.clone(),
                mac: mac.clone(),
                hostname: hostname.clone(),
            },
        );
    }

    if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
        for line in arp.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 && cols[2] != "0x0" && cols[3] != "00:00:00:00:00:00" {
                let ip = cols[0].to_string();
                let mac = cols[3].to_lowercase();
                let hostname = lease_names
                    .get(&mac)
                    .map(|(_, h)| h.clone())
                    .unwrap_or_default();
                devices_by_mac.insert(mac.clone(), LanDevice { ip, mac, hostname });
            }
        }
    }

    let mut mac_to_ip = HashMap::new();
    let mut list: Vec<LanDevice> = devices_by_mac
        .into_values()
        .inspect(|d| {
            mac_to_ip.insert(d.mac.clone(), d.ip.clone());
        })
        .collect();
    list.sort_by(|a, b| a.ip.cmp(&b.ip));
    (list, mac_to_ip)
}

/// 需要「只对局域网开放」的本机入站端口：
/// TPROXY 入站是通配监听(内核要求，才能收到被 TPROXY 的任意目的地址流量)；
/// 开启「允许局域网使用 SOCKS/HTTP」后混合端口也会监听 0.0.0.0，而它没有认证，更不能被 WAN 直接访问。
fn guarded_ports(cfg: &AppConfig) -> Vec<u16> {
    let mut ports = vec![cfg.tproxy_port];
    if cfg.mixed_allow_lan && cfg.mixed_port != cfg.tproxy_port {
        ports.push(cfg.mixed_port);
    }
    ports
}

/// 入站防护链的规则(纯函数，便于测试)：本机回环与 LAN 口放行，其它接口直接访问这些端口一律丢弃。
/// 路由器自带防火墙默认就会拒绝 WAN 入站；这是纵深防御——防火墙被误改、上级路由 DMZ、开放 IPv6 入站时，
/// 不至于把无认证的代理端口暴露到外面。只匹配这些端口，其它入站流量不受任何影响(链末尾无判决，回到 INPUT 原有规则)。
fn input_guard_rules(chain: &str, lan_iface: &str, ports: &[u16]) -> Vec<String> {
    let mut rules = vec![
        format!("-A {chain} -i lo -j RETURN"),
        format!("-A {chain} -i {lan_iface} -j RETURN"),
    ];
    for p in ports {
        rules.push(format!("-A {chain} -p tcp --dport {p} -j DROP"));
        rules.push(format!("-A {chain} -p udp --dport {p} -j DROP"));
    }
    rules
}

fn is_valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// 生成 IPv4 `*mangle` + `*filter` 原子 `iptables-restore` 规则体。
/// 关键顺序：当开启 `block_quic_foreign`（且非全局直连模式）时，必须在 `*mangle SHELLXRAY_PRE` 的
/// `UDP TPROXY` **之前**将非直连/非国内的 `UDP 443` `RETURN` 放行至 `*filter FORWARD` (`SHELLXRAY_FWD`)，
/// 否则被 TPROXY 打上 `0x197` 标记的包会经策略路由表 `197` (`local`) 进入 `INPUT` 链，导致 `FORWARD` 链的
/// `REJECT` 规则永远匹配不到，浏览器会在闲置后的失效 QUIC 会话上傻等数秒超时！
pub(crate) fn build_ipv4_iptables_payload(lan_iface: &str, cfg: &AppConfig) -> String {
    let suppress_quic = cfg.block_quic_foreign && cfg.routing_mode != RoutingMode::Direct;

    let mut ipt_payload = String::new();
    ipt_payload.push_str("*mangle\n");
    ipt_payload.push_str(":SHELLXRAY_DIVERT - [0:0]\n");
    ipt_payload.push_str(":SHELLXRAY_PRE - [0:0]\n");
    ipt_payload.push_str("-F SHELLXRAY_DIVERT\n");
    ipt_payload.push_str("-F SHELLXRAY_PRE\n");
    ipt_payload.push_str("-A SHELLXRAY_DIVERT -j MARK --set-xmark 0x197/0xfff\n");
    ipt_payload.push_str("-A SHELLXRAY_DIVERT -j ACCEPT\n");

    // Only intercept packets entering from LAN interface
    ipt_payload.push_str(&format!("-A SHELLXRAY_PRE ! -i {lan_iface} -j RETURN\n"));
    // Bypass NTP (UDP 123) and local DNS (53 - handled via dnsmasq)
    ipt_payload.push_str("-A SHELLXRAY_PRE -p udp --dport 123 -j RETURN\n");
    ipt_payload.push_str("-A SHELLXRAY_PRE -p udp --dport 53 -j RETURN\n");
    ipt_payload.push_str("-A SHELLXRAY_PRE -p tcp --dport 53 -j RETURN\n");
    // Hardcoded RFC1918/multicast guard BEFORE ipset so LAN SSH (:22), Xiaomi admin (:80),
    // ShellXray (:8090), and upstream modem (192.168.1.1) stay 100% reachable even if ipset is flushed
    for local_net in [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ] {
        ipt_payload.push_str(&format!("-A SHELLXRAY_PRE -d {local_net} -j RETURN\n"));
    }
    // Bypass LAN / reserved / proxy server IPs
    ipt_payload.push_str("-A SHELLXRAY_PRE -m set --match-set shellxray_bypass4 dst -j RETURN\n");

    // Per-device MAC direct whitelist (preserves NAT type for consoles / IoT)
    for dp in &cfg.device_policies {
        if dp.enabled && dp.action == DeviceAction::Direct && is_valid_mac(&dp.mac) {
            ipt_payload.push_str(&format!(
                "-A SHELLXRAY_PRE -m mac --mac-source {} -j RETURN\n",
                dp.mac
            ));
        }
    }

    // Bypass CN IP set when in BypassCn mode
    if cfg.routing_mode == RoutingMode::BypassCn {
        ipt_payload.push_str("-A SHELLXRAY_PRE -m set --match-set shellxray_cn4 dst -j RETURN\n");
    }

    // 若开启「拦截国外 QUIC」，在此处跳过 UDP 443 的 TPROXY 打标，使其进入 *filter SHELLXRAY_FWD 立即触发 ICMP Port Unreachable！
    if suppress_quic {
        ipt_payload.push_str("-A SHELLXRAY_PRE -p udp --dport 443 -j RETURN\n");
    }

    // Intercept TCP + UDP via TPROXY
    ipt_payload.push_str(&format!(
        "-A SHELLXRAY_PRE -p tcp -j TPROXY --on-port {} --tproxy-mark 0x197/0xfff\n",
        cfg.tproxy_port
    ));
    ipt_payload.push_str(&format!(
        "-A SHELLXRAY_PRE -p udp -j TPROXY --on-port {} --tproxy-mark 0x197/0xfff\n",
        cfg.tproxy_port
    ));
    ipt_payload.push_str("COMMIT\n");

    // Optional foreign QUIC (UDP 443) REJECT in *filter so browsers fall back to TCP TLS in <0.1ms
    ipt_payload.push_str("*filter\n");
    ipt_payload.push_str(":SHELLXRAY_FWD - [0:0]\n");
    ipt_payload.push_str(":SHELLXRAY_IN - [0:0]\n");
    ipt_payload.push_str("-F SHELLXRAY_FWD\n");
    ipt_payload.push_str("-F SHELLXRAY_IN\n");
    if suppress_quic {
        // 兜底拦截任何已被 SHELLXRAY_DIVERT 透明 socket 捕获的存量 UDP 443 流，确保双路径 100% 秒回 ICMP Unreachable
        ipt_payload.push_str(&format!(
            "-A SHELLXRAY_IN -i {lan_iface} -p udp --dport 443 -m mark --mark 0x197/0xfff -j REJECT --reject-with icmp-port-unreachable\n"
        ));
    }
    for rule in input_guard_rules("SHELLXRAY_IN", lan_iface, &guarded_ports(cfg)) {
        ipt_payload.push_str(&rule);
        ipt_payload.push('\n');
    }
    if suppress_quic {
        for dp in &cfg.device_policies {
            if dp.enabled && dp.action == DeviceAction::Direct && is_valid_mac(&dp.mac) {
                ipt_payload.push_str(&format!(
                    "-A SHELLXRAY_FWD -m mac --mac-source {} -j RETURN\n",
                    dp.mac
                ));
            }
        }
        ipt_payload.push_str(&format!(
            "-A SHELLXRAY_FWD -i {lan_iface} -p udp --dport 443 -m set ! --match-set shellxray_bypass4 dst -m set ! --match-set shellxray_cn4 dst -j REJECT --reject-with icmp-port-unreachable\n"
        ));
    }
    ipt_payload.push_str("COMMIT\n");
    ipt_payload
}

fn cmd_exists(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin} >/dev/null 2>&1")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_ok(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn pipe_command(bin: &str, args: &[&str], input: &str) -> Result<(), String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法执行 {bin}: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("写入 {bin} stdin 失败: {e}"))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("等待 {bin} 失败: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Extracts all active outbound IPv4 addresses (for ipset bypass) and domain names (for DNS bootstrap)
/// from `active_node_id` and enabled `device_policies` custom nodes.
pub fn collect_upstream_endpoints(cfg: &AppConfig) -> (Vec<String>, Vec<String>) {
    let mut ipv4s = Vec::new();
    let mut domains = Vec::new();

    let mut inspect_node = |node: &ProxyNode| {
        push_endpoint(&node.address, &mut ipv4s, &mut domains);
        if let Some(raw) = &node.raw_outbound {
            extract_raw_outbound_hosts(raw, &mut ipv4s, &mut domains);
        }
    };

    if let Some(active_id) = &cfg.active_node_id {
        if let Some(node) = cfg.nodes.iter().find(|n| &n.id == active_id) {
            inspect_node(node);
        }
    }
    for dp in &cfg.device_policies {
        if !dp.enabled {
            continue;
        }
        if let DeviceAction::Node(nid) = &dp.action {
            if let Some(node) = cfg.nodes.iter().find(|n| &n.id == nid) {
                inspect_node(node);
            }
        }
    }

    (ipv4s, domains)
}

fn push_endpoint(raw_host: &str, ipv4s: &mut Vec<String>, domains: &mut Vec<String>) {
    let host = raw_host.trim().trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return;
    }
    if let Ok(ip4) = host.parse::<Ipv4Addr>() {
        if !ip4.is_unspecified() && !ip4.is_loopback() {
            let s = ip4.to_string();
            if !ipv4s.contains(&s) {
                ipv4s.push(s);
            }
        }
        return;
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return;
    }
    if is_safe_dns_domain(host) {
        let low = host.to_ascii_lowercase();
        if !domains.contains(&low) {
            domains.push(low);
        }
    }
}

fn extract_raw_outbound_hosts(raw: &Value, ipv4s: &mut Vec<String>, domains: &mut Vec<String>) {
    if let Some(addr) = raw.pointer("/settings/address").and_then(|v| v.as_str()) {
        push_endpoint(addr, ipv4s, domains);
    }
    for ptr in ["/settings/vnext", "/settings/servers"] {
        if let Some(arr) = raw.pointer(ptr).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(addr) = item.get("address").and_then(|v| v.as_str()) {
                    push_endpoint(addr, ipv4s, domains);
                }
            }
        }
    }
}

pub fn is_safe_dns_domain(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Reads upstream WAN IPv4 DNS servers from OpenWrt/MiWiFi `/tmp/resolv.conf.auto`
/// plus domestic public DNS fallbacks (`223.5.5.5`, `119.29.29.29`).
fn read_wan_dns_servers() -> Vec<String> {
    let mut servers = Vec::new();
    for path in ["/tmp/resolv.conf.auto", "/tmp/resolv.conf"] {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver") {
                    let candidate = rest.trim();
                    if let Ok(ip4) = candidate.parse::<Ipv4Addr>() {
                        // Exclude 127.0.0.1 (dnsmasq itself!) to avoid loop, while allowing
                        // upstream gateway (e.g. 192.168.1.1 on Xiaomi WAN) or Docker DNS (127.0.0.11)
                        if !ip4.is_unspecified() && ip4 != Ipv4Addr::LOCALHOST {
                            let s = ip4.to_string();
                            if !servers.contains(&s) {
                                servers.push(s);
                            }
                        }
                    }
                }
            }
        }
    }
    for fallback in ["223.5.5.5", "119.29.29.29"] {
        let s = fallback.to_string();
        if !servers.contains(&s) {
            servers.push(s);
        }
    }
    servers
}

/// Generates `/tmp/dnsmasq.d/shellxray.conf`:
/// - `no-resolv` stops Xiaomi's `all-servers` from racing ISP poisoned DNS against Xray `dns-in`
/// - Bootstrap `server=/<node_domain>/<wan_dns>` breaks circular deadlock for domain-based proxy nodes
/// - Preserves Xiaomi `/tmp/hosts/miwifi.com` local resolution while routing `api.miwifi.com` directly
fn build_dnsmasq_conf(
    cfg: &AppConfig,
    bootstrap_domains: &[String],
    wan_dns: &[String],
) -> String {
    let mut out = String::from("# Generated by ShellXray (Fail-open managed)\nno-resolv\n");
    out.push_str(&format!("server=127.0.0.1#{}\n", cfg.dns_port));

    // Bootstrap active / per-device proxy node domains via WAN DNS so Xray never deadlocks itself
    for dom in bootstrap_domains {
        for ns in wan_dns {
            out.push_str(&format!("server=/{dom}/{ns}\n"));
        }
    }

    // Always keep Xiaomi router cloud/OTA/App domains on domestic DNS (`/tmp/hosts` still wins for miwifi.com)
    let primary_cn_dns = wan_dns
        .iter()
        .find(|ip| !ip.starts_with("127."))
        .map(String::as_str)
        .unwrap_or("223.5.5.5");

    for mi_dom in ["miwifi.com", "xiaomi.com", "mi.com", "gorouter.info"] {
        out.push_str(&format!("server=/{mi_dom}/{primary_cn_dns}\n"));
        if primary_cn_dns != "223.5.5.5" {
            out.push_str(&format!("server=/{mi_dom}/223.5.5.5\n"));
        }
    }

    if cfg.routing_mode != RoutingMode::Global {
        for cn_dom in [
            "cn",
            "baidu.com",
            "qq.com",
            "weixin.qq.com",
            "taobao.com",
            "tmall.com",
            "alicdn.com",
            "aliyun.com",
            "jd.com",
            "bilibili.com",
            "hdslb.com",
            "163.com",
            "douyin.com",
            "bytedance.com",
        ] {
            out.push_str(&format!("server=/{cn_dom}/223.5.5.5\n"));
        }
    }

    out
}

fn validate_dnsmasq_conf(conf_path: &Path) -> Result<(), String> {
    if !cmd_exists("dnsmasq") {
        return Ok(());
    }
    let conf_arg = format!("--conf-file={}", conf_path.display());
    let out = Command::new("dnsmasq")
        .args([&conf_arg, "--test"])
        .output()
        .map_err(|e| format!("无法执行 dnsmasq --test: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }

    // On OpenWrt / Xiaomi MiWiFi, also syntax-check the active generated main config in /var/etc/
    if let Ok(entries) = fs::read_dir("/var/etc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("dnsmasq.conf") {
                let p = entry.path();
                if let Ok(o) = Command::new("dnsmasq").arg("-C").arg(&p).arg("--test").output() {
                    if !o.status.success() {
                        return Err(String::from_utf8_lossy(&o.stderr).trim().to_string());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Restarts dnsmasq cleanly so `conf-dir=/tmp/dnsmasq.d` (`no-resolv` / `server=`) changes take effect.
/// Note: `SIGHUP` in dnsmasq only reloads `/etc/hosts`, NOT `conf-dir` server directives!
///
/// 返回 `false` 表示 dnsmasq 带着我们的接管配置没能起来、已自动移除该配置回退(局域网 DNS 退回路由器原样)，
/// 调用方应把这件事告诉用户；返回 `true` 表示一切正常(或本来就没有接管配置需要回退)。
fn reload_dnsmasq() -> bool {
    if !cmd_exists("dnsmasq") {
        return true;
    }
    let conf = Path::new("/tmp/dnsmasq.d/shellxray.conf");
    // 路由器 CPU 弱，init 脚本重启 dnsmasq 偶尔要一两秒：最多等 3 秒再判断它是否起来
    let wait_alive = || {
        for _ in 0..30 {
            if run_ok("pidof", &["dnsmasq"]) {
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }
        false
    };

    if Path::new("/etc/init.d/dnsmasq").exists() {
        let _ = run_ok("/etc/init.d/dnsmasq", &["restart"]);
        if wait_alive() {
            return true;
        }
        // 带着 shellxray.conf 没能起来：移除它再重启，保证局域网至少还有 DNS
        let had_conf = conf.exists();
        if had_conf {
            let _ = fs::remove_file(conf);
        }
        let _ = run_ok("/etc/init.d/dnsmasq", &["restart"]);
        let _ = wait_alive();
        !had_conf
    } else {
        let _ = run_ok("killall", &["dnsmasq"]);
        for _ in 0..10 {
            if !run_ok("pidof", &["dnsmasq"]) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = run_ok("dnsmasq", &[]);
        if wait_alive() {
            return true;
        }
        let had_conf = conf.exists();
        if had_conf {
            let _ = fs::remove_file(conf);
        }
        let _ = run_ok("dnsmasq", &[]);
        let _ = wait_alive();
        !had_conf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DevicePolicy;
    use crate::parser::parse_single_uri;

    #[test]
    fn upstream_endpoints_split_ips_and_domains_without_duplicates() {
        let mut cfg = AppConfig::default();
        let mut n1 = parse_single_uri("vless://u@203.0.113.10:443?security=tls#ip-node", None).unwrap();
        n1.id = "n1".to_string();
        let mut n2 =
            parse_single_uri("hy2://pw@node01.example.com:8443?sni=node01.example.com#dom-node", None)
                .unwrap();
        n2.id = "n2".to_string();

        cfg.active_node_id = Some("n1".to_string());
        cfg.device_policies.push(DevicePolicy {
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            remark: "pc".to_string(),
            action: DeviceAction::Node("n2".to_string()),
            enabled: true,
        });
        cfg.nodes = vec![n1, n2];

        let (ips, doms) = collect_upstream_endpoints(&cfg);
        assert_eq!(ips, vec!["203.0.113.10".to_string()]);
        assert_eq!(doms, vec!["node01.example.com".to_string()]);
    }

    #[test]
    fn dnsmasq_conf_sets_no_resolv_and_bootstraps_node_domains() {
        let cfg = AppConfig::default();
        let doms = vec!["node01.example.com".to_string()];
        let wan = vec!["192.168.1.1".to_string(), "223.5.5.5".to_string()];
        let conf = build_dnsmasq_conf(&cfg, &doms, &wan);
        assert!(conf.contains("\nno-resolv\n"));
        assert!(conf.contains("\nserver=127.0.0.1#1053\n"));
        assert!(conf.contains("\nserver=/node01.example.com/192.168.1.1\n"));
        assert!(conf.contains("\nserver=/node01.example.com/223.5.5.5\n"));
        // Must NOT use `address=/miwifi.com/...` which would hijack api.miwifi.com!
        assert!(!conf.contains("address=/miwifi.com/"));
        assert!(conf.contains("\nserver=/miwifi.com/192.168.1.1\n"));
    }

    #[test]
    fn input_guard_only_touches_proxy_ports_and_lets_lan_and_loopback_through() {
        let mut cfg = AppConfig::default();
        cfg.tproxy_port = 12345;
        cfg.mixed_port = 10808;
        cfg.mixed_allow_lan = false;
        assert_eq!(guarded_ports(&cfg), vec![12345]);
        cfg.mixed_allow_lan = true;
        assert_eq!(guarded_ports(&cfg), vec![12345, 10808], "开放局域网后无认证的混合端口也必须受保护");

        let rules = input_guard_rules("SHELLXRAY_IN", "br-lan", &guarded_ports(&cfg));
        // 回环与 LAN 口必须排在丢弃规则之前，否则会把自己人挡在外面
        assert_eq!(rules[0], "-A SHELLXRAY_IN -i lo -j RETURN");
        assert_eq!(rules[1], "-A SHELLXRAY_IN -i br-lan -j RETURN");
        // 丢弃规则只针对代理端口(TCP+UDP)，没有任何「全部丢弃」的兜底规则
        let drops: Vec<&String> = rules.iter().filter(|r| r.ends_with("-j DROP")).collect();
        assert_eq!(drops.len(), 4);
        for r in &drops {
            assert!(r.contains("--dport 12345") || r.contains("--dport 10808"), "{r}");
        }
        assert!(rules.iter().all(|r| !r.contains("-j ACCEPT")), "只能丢弃或放回，不能 ACCEPT 绕过系统防火墙");
    }

    #[test]
    fn domain_safety_rejects_injections_and_ips() {
        assert!(is_safe_dns_domain("node01.example.com"));
        assert!(!is_safe_dns_domain("node01.example.com\naddress=/#/1.2.3.4"));
        assert!(!is_safe_dns_domain("-bad.com"));
        assert!(!is_safe_dns_domain("localhost"));
    }

    #[test]
    fn block_quic_foreign_bypasses_udp_tproxy_and_rejects_with_icmp() {
        let mut cfg = AppConfig::default();
        cfg.routing_mode = RoutingMode::BypassCn;
        cfg.block_quic_foreign = true;
        cfg.device_policies.push(DevicePolicy {
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            remark: "console".to_string(),
            action: DeviceAction::Direct,
            enabled: true,
        });

        let payload = build_ipv4_iptables_payload("br-lan", &cfg);
        let pos_cn = payload
            .find("-A SHELLXRAY_PRE -m set --match-set shellxray_cn4 dst -j RETURN")
            .expect("missing cn4 bypass");
        let pos_quic_ret = payload
            .find("-A SHELLXRAY_PRE -p udp --dport 443 -j RETURN")
            .expect("UDP 443 must RETURN before TPROXY so it reaches filter FORWARD");
        let pos_udp_tproxy = payload
            .find("-A SHELLXRAY_PRE -p udp -j TPROXY")
            .expect("missing UDP TPROXY");

        assert!(pos_cn < pos_quic_ret);
        assert!(
            pos_quic_ret < pos_udp_tproxy,
            "UDP 443 RETURN 必须排在 UDP TPROXY 之前，否则包会被路由至本机 INPUT 绕过 FORWARD REJECT"
        );
        assert!(payload.contains(
            "-A SHELLXRAY_FWD -m mac --mac-source aa:bb:cc:dd:ee:ff -j RETURN"
        ));
        assert!(payload.contains(
            "-A SHELLXRAY_FWD -i br-lan -p udp --dport 443 -m set ! --match-set shellxray_bypass4 dst -m set ! --match-set shellxray_cn4 dst -j REJECT --reject-with icmp-port-unreachable"
        ));
        assert!(payload.contains(
            "-A SHELLXRAY_IN -i br-lan -p udp --dport 443 -m mark --mark 0x197/0xfff -j REJECT --reject-with icmp-port-unreachable"
        ));
    }
}
