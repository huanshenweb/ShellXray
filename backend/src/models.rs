use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    BypassCn,
    GfwList,
    Global,
    Direct,
}

impl Default for RoutingMode {
    fn default() -> Self {
        Self::BypassCn
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubFetchMode {
    ProxyThenDirect,
    DirectThenProxy,
    DirectOnly,
    ProxyOnly,
}

impl Default for SubFetchMode {
    fn default() -> Self {
        Self::ProxyThenDirect
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAction {
    Direct,
    Proxy,
    Node(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePolicy {
    pub mac: String,
    #[serde(default)]
    pub remark: String,
    pub action: DeviceAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub last_updated: u64,
    #[serde(default)]
    pub node_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    pub id: String,
    #[serde(default)]
    pub sub_id: Option<String>,
    pub name: String,
    /// vless | vmess | trojan | shadowsocks | hysteria2 | custom
    pub protocol: String,
    pub address: String,
    pub port: u16,

    /// UUID (vless/vmess) or password (trojan/ss/hy2)
    #[serde(default)]
    pub credential: String,
    /// Cipher method for shadowsocks / vmess security
    #[serde(default)]
    pub cipher: String,
    /// e.g. xtls-rprx-vision or vless encryption ("none" / pq vlessenc)
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub vless_encryption: String,

    /// tcp | ws | grpc | xhttp | httpupgrade | kcp | quic
    #[serde(default = "default_tcp")]
    pub network: String,
    /// none | tls | reality
    #[serde(default = "default_none")]
    pub security: String,

    #[serde(default)]
    pub sni: String,
    #[serde(default = "default_chrome")]
    pub fingerprint: String,
    #[serde(default)]
    pub alpn: String,
    #[serde(default)]
    pub allow_insecure: bool,
    /// Xray 26+ TLS certificate pinning (pcs / pinnedPeerCertSha256)
    #[serde(default)]
    pub tls_pcs: String,
    #[serde(default)]
    pub tls_vcn: String,
    /// Encrypted Client Hello config list (ech / echConfigList)
    #[serde(default)]
    pub tls_ech: String,

    // REALITY specific
    #[serde(default)]
    pub reality_pbk: String,
    #[serde(default)]
    pub reality_sid: String,
    #[serde(default)]
    pub reality_spx: String,
    #[serde(default)]
    pub reality_pqv: String, // mldsa65pq / post-quantum verify key passthrough

    // Transport specific (ws / grpc / xhttp / hy2)
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub xhttp_mode: String,
    /// XHTTP extra JSON object (e.g. xPaddingBytes, xmux, downloadSettings)
    #[serde(default)]
    pub xhttp_extra: Option<Value>,
    #[serde(default)]
    pub obfs: String,
    #[serde(default)]
    pub obfs_password: String,

    // SS-Veil (SSV/1.0) specific
    /// shadow (Mode B 无域名借站) | web (Mode A 自有域名真站) | cdn (七层 CDN 中转)
    #[serde(default)]
    pub ssv_mode: String,
    /// balanced | stealth | lowlat
    #[serde(default)]
    pub ssv_shaping: String,
    /// direct | inner
    #[serde(default)]
    pub ssv_crypto: String,

    /// Anti-DPI TLS ClientHello fragmentation
    #[serde(default)]
    pub fragment: bool,

    /// Preserves raw share URI if imported from link
    #[serde(default)]
    pub raw_uri: Option<String>,
    /// Full custom Xray outbound JSON override (never loses unknown future Xray fields)
    #[serde(default)]
    pub raw_outbound: Option<Value>,
    /// Passthrough map for unknown future fields
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ProxyNode {
    pub fn fingerprint_key(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.protocol.to_lowercase(),
            self.address.to_lowercase(),
            self.port,
            self.credential
        )
    }

    /// 订阅刷新时，把用户在本机对「同一台服务器」做过的设置带到新解析出的节点上。
    ///
    /// 订阅内容里不会携带这些本地决定：证书指纹固定(自签证书服务器靠它才能通过校验)、
    /// 校验域名、TLS 分片开关。不继承的话，每次刷新订阅都会悄悄把这些设置清零，
    /// 自签证书节点会从「可用」变成「证书不受信任」。订阅自己带了值时以订阅为准。
    /// 调用方保证 `old` 与 `self` 的 `fingerprint_key()` 相同(协议 / 地址 / 端口 / 凭据一致)。
    pub fn inherit_local_settings(&mut self, old: &ProxyNode) {
        if self.tls_pcs.trim().is_empty() && !old.tls_pcs.trim().is_empty() {
            self.tls_pcs = old.tls_pcs.clone();
            if self.tls_vcn.trim().is_empty() {
                self.tls_vcn = old.tls_vcn.clone();
            }
        }
        if old.fragment {
            self.fragment = true;
        }
    }

    /// 是否为内置原生 `SS-Veil (SSV/1.0)` 协议节点
    pub fn is_ssveil(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("ssveil")
    }

    pub fn effective_ssv_mode(&self) -> &'static str {
        match self.ssv_mode.trim().to_ascii_lowercase().as_str() {
            "web" => "web",
            "cdn" => "cdn",
            "shadow" => "shadow",
            _ => {
                // 未显式指定时：SNI 与服务器地址不同(或地址为裸 IP 且带 SNI)推断为 shadow，否则 web
                let s = self.sni.trim();
                if !s.is_empty() && !s.eq_ignore_ascii_case(self.address.trim()) {
                    "shadow"
                } else {
                    "web"
                }
            }
        }
    }

    /// 转换为内置原生 `SS-Veil` 客户端连接池运行参数
    pub fn to_veil_client_config(
        &self,
        so_mark: Option<u32>,
        max_carriers: usize,
        buffer_pool_mb: usize,
    ) -> crate::ssveil::client::VeilClientConfig {
        use crate::ssveil::client::VeilClientConfig;
        use crate::ssveil::crypto::ShapingProfile;
        use crate::ssveil::tls13::VeilDeployMode;

        let mode_str = self.effective_ssv_mode();
        let mode = VeilDeployMode::from_str(mode_str);

        let alpn_raw = self.alpn.trim().to_ascii_lowercase();
        let (enable_h2_tcp, enable_h3_quic) = if alpn_raw.is_empty() {
            (true, mode == VeilDeployMode::Web)
        } else {
            let has_h3 = alpn_raw.split(',').any(|p| p.trim() == "h3");
            let has_h2 = alpn_raw
                .split(',')
                .any(|p| matches!(p.trim(), "h2" | "http/1.1"));
            if !has_h2 && has_h3 {
                (false, true)
            } else {
                (true, has_h3)
            }
        };

        let pins: Vec<String> = crate::xray_gen::normalize_pcs(&self.tls_pcs)
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();

        VeilClientConfig {
            server_host: self.address.clone(),
            server_port: self.port,
            credential: self.credential.clone(),
            mode,
            sni: self.sni.clone(),
            fingerprint: if self.fingerprint.trim().is_empty() {
                "chrome".to_string()
            } else {
                self.fingerprint.clone()
            },
            enable_h2_tcp,
            enable_h3_quic,
            force_inner_aead: self.ssv_crypto.trim().eq_ignore_ascii_case("inner"),
            shaping: ShapingProfile::from_str(&self.ssv_shaping),
            pinned_cert_sha256: pins,
            verify_cert_name: self.tls_vcn.clone(),
            so_mark,
            max_carriers,
            buffer_pool_mb,
        }
    }

    /// 是否走纯 UDP 承载(Hysteria2 / mKCP / QUIC 传输，或仅启用 h3 的 SS-Veil)。
    pub fn is_udp_transport(&self) -> bool {
        if self.is_ssveil() {
            let a = self.alpn.trim().to_ascii_lowercase();
            return a == "h3";
        }
        self.protocol.eq_ignore_ascii_case("hysteria2")
            || matches!(self.network.as_str(), "kcp" | "quic" | "hysteria")
    }

    /// 是否需要经 `fragment-out`(TLS ClientHello 分片)拨号。
    /// 分片只对 Xray TCP 承载的 TLS / REALITY 有意义；SS-Veil 由内置原生拟态栈直接发送握手，不经 Xray 分片。
    pub fn needs_fragment(&self) -> bool {
        self.fragment
            && !self.is_ssveil()
            && self.raw_outbound.is_none()
            && !self.is_udp_transport()
            && matches!(self.security.as_str(), "tls" | "reality")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_revision")]
    pub revision: u64,

    #[serde(default)]
    pub password_hash: Option<String>,

    #[serde(default)]
    pub proxy_enabled: bool,
    #[serde(default)]
    pub active_node_id: Option<String>,
    #[serde(default)]
    pub routing_mode: RoutingMode,

    #[serde(default = "default_true")]
    pub tproxy_enabled: bool,
    #[serde(default = "default_true")]
    pub block_quic_foreign: bool,
    #[serde(default = "default_true")]
    pub block_ipv6_leak: bool,
    #[serde(default = "default_true")]
    pub disable_ech: bool,
    #[serde(default = "default_true")]
    pub bt_direct: bool,

    #[serde(default)]
    pub sub_fetch_mode: SubFetchMode,
    #[serde(default = "default_ua")]
    pub sub_user_agent: String,
    #[serde(default = "default_speedtest_url")]
    pub speedtest_url: String,
    /// 真延迟测速并发度。路由器 CPU 弱，并发过高会让延迟被排队污染(实测 >=16 出现秒级尖峰)，默认 6
    #[serde(default = "default_speedtest_concurrency")]
    pub speedtest_concurrency: u32,
    /// 单次测速请求的总超时(秒)
    #[serde(default = "default_speedtest_timeout")]
    pub speedtest_timeout_secs: u32,

    #[serde(default = "default_tproxy_port")]
    pub tproxy_port: u16,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    /// 是否允许局域网内其他设备使用本机的 SOCKS/HTTP 混合代理端口(对应 v2rayN 的「允许来自局域网的连接」)。
    /// 默认只监听 127.0.0.1：这个端口没有任何认证，监听 0.0.0.0 会把它暴露在路由器所有网卡(含 WAN)上。
    #[serde(default)]
    pub mixed_allow_lan: bool,
    #[serde(default = "default_dns_port")]
    pub dns_port: u16,
    #[serde(default = "default_metrics_port")]
    pub metrics_port: u16,

    #[serde(default)]
    pub nodes: Vec<ProxyNode>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub device_policies: Vec<DevicePolicy>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: 2,
            revision: 1,
            password_hash: None,
            proxy_enabled: false,
            active_node_id: None,
            routing_mode: RoutingMode::BypassCn,
            tproxy_enabled: true,
            block_quic_foreign: true,
            block_ipv6_leak: true,
            disable_ech: true,
            bt_direct: true,
            sub_fetch_mode: SubFetchMode::ProxyThenDirect,
            sub_user_agent: default_ua(),
            speedtest_url: default_speedtest_url(),
            speedtest_concurrency: default_speedtest_concurrency(),
            speedtest_timeout_secs: default_speedtest_timeout(),
            tproxy_port: 12345,
            mixed_port: 10808,
            mixed_allow_lan: false,
            dns_port: 1053,
            metrics_port: 11111,
            nodes: Vec::new(),
            subscriptions: Vec::new(),
            device_policies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedItem {
    pub line: usize,
    pub preview: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub imported: Vec<ProxyNode>,
    pub skipped: Vec<SkippedItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub ts: u64,
    pub source: String,
    pub line: String,
}

/// 测速模式：real = 经 Xray 真连接延迟(同 v2rayN “真连接延迟测试”)；tcp = 仅测 TCP 握手(同 v2rayN “Tcping”)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeedtestMode {
    #[default]
    Real,
    Tcp,
}

impl SpeedtestMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Real => "real",
            Self::Tcp => "tcp",
        }
    }
}

/// 当前测速任务的运行状态(供 /api/state 与前端断线重连后恢复进度)
#[derive(Debug, Clone, Default, Serialize)]
pub struct SpeedtestStatus {
    pub running: bool,
    pub mode: String,
    pub total: usize,
    pub done: usize,
    /// 尚未得出结果的节点 ID(前端据此显示“测试中…”)
    pub testing: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub up_bps: u64,
    pub down_bps: u64,
    pub total_up: u64,
    pub total_down: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
}

fn default_true() -> bool {
    true
}
fn default_tcp() -> String {
    "tcp".to_string()
}
fn default_none() -> String {
    "none".to_string()
}
fn default_chrome() -> String {
    "chrome".to_string()
}
fn default_schema_version() -> u32 {
    2
}
fn default_revision() -> u64 {
    1
}
fn default_ua() -> String {
    "v2rayN/7.12".to_string()
}
/// 与 v2rayN 默认的“真连接延迟”测试地址保持一致
pub fn default_speedtest_url() -> String {
    "https://www.google.com/generate_204".to_string()
}
fn default_speedtest_concurrency() -> u32 {
    6
}
fn default_speedtest_timeout() -> u32 {
    8
}
fn default_tproxy_port() -> u16 {
    12345
}
fn default_mixed_port() -> u16 {
    10808
}
fn default_dns_port() -> u16 {
    1053
}
fn default_metrics_port() -> u16 {
    11111
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(extra: Value) -> ProxyNode {
        let mut v = json!({
            "id": "n1",
            "name": "测试",
            "protocol": "vless",
            "address": "203.0.113.9",
            "port": 443,
            "credential": "uuid-1"
        });
        if let (Some(base), Some(add)) = (v.as_object_mut(), extra.as_object()) {
            for (k, val) in add {
                base.insert(k.clone(), val.clone());
            }
        }
        serde_json::from_value(v).expect("最小节点必须能反序列化")
    }

    #[test]
    fn subscription_refresh_keeps_local_cert_pin_and_fragment() {
        let old = node(json!({"tls_pcs": "AB:CD", "tls_vcn": "real.example.com", "fragment": true}));
        let mut fresh = node(json!({"id": "n2"}));
        fresh.inherit_local_settings(&old);
        assert_eq!(fresh.tls_pcs, "AB:CD", "本地固定的证书指纹不能被订阅刷新清掉");
        assert_eq!(fresh.tls_vcn, "real.example.com");
        assert!(fresh.fragment, "本地开启的分片不能被订阅刷新关掉");
    }

    #[test]
    fn subscription_supplied_pin_wins_over_local_one() {
        let old = node(json!({"tls_pcs": "OLD", "tls_vcn": "old.example.com"}));
        let mut fresh = node(json!({"tls_pcs": "NEW"}));
        fresh.inherit_local_settings(&old);
        assert_eq!(fresh.tls_pcs, "NEW", "订阅自己带了指纹时必须以订阅为准");
        assert_eq!(fresh.tls_vcn, "", "指纹来自订阅时不应拼接旧的校验域名");
    }

    #[test]
    fn nothing_to_inherit_leaves_node_untouched() {
        let old = node(json!({}));
        let mut fresh = node(json!({"sni": "a.example.com"}));
        fresh.inherit_local_settings(&old);
        assert_eq!(fresh.tls_pcs, "");
        assert!(!fresh.fragment);
        assert_eq!(fresh.sni, "a.example.com");
    }
}