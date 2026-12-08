export type RoutingMode = 'bypass_cn' | 'gfw_list' | 'global' | 'direct'
export type SubFetchMode = 'proxy_then_direct' | 'direct_then_proxy' | 'direct_only' | 'proxy_only'

export interface ProxyNode {
  id: string
  sub_id?: string | null
  name: string
  protocol: string
  address: string
  port: number
  credential: string
  cipher: string
  flow: string
  vless_encryption: string
  network: string
  security: string
  sni: string
  fingerprint: string
  alpn: string
  allow_insecure: boolean
  tls_pcs?: string
  tls_vcn?: string
  tls_ech?: string
  reality_pbk: string
  reality_sid: string
  reality_spx: string
  reality_pqv: string
  host: string
  path: string
  service_name: string
  xhttp_mode: string
  xhttp_extra?: Record<string, unknown> | null
  obfs: string
  obfs_password: string
  ssv_mode?: string
  ssv_shaping?: string
  ssv_crypto?: string
  fragment: boolean
  raw_uri?: string | null
  raw_outbound?: Record<string, unknown> | null
}

export interface Subscription {
  id: string
  name: string
  url: string
  enabled: boolean
  /** Unix 秒；0 表示尚未成功更新过 */
  last_updated: number
  node_count: number
}

export type DeviceAction = 'direct' | 'proxy' | { node: string }

export interface DevicePolicy {
  mac: string
  remark: string
  action: DeviceAction
  enabled: boolean
}

export interface LanDevice {
  ip: string
  mac: string
  hostname: string
}

export interface AppConfig {
  schema_version: number
  revision: number
  proxy_enabled: boolean
  active_node_id: string | null
  routing_mode: RoutingMode
  tproxy_enabled: boolean
  block_quic_foreign: boolean
  block_ipv6_leak: boolean
  disable_ech: boolean
  bt_direct: boolean
  sub_fetch_mode: SubFetchMode
  sub_user_agent: string
  speedtest_url: string
  /** 真延迟测速同时进行的请求数(1-32)。路由器算力弱，默认 6 */
  speedtest_concurrency: number
  /** 单个节点测速超时(秒，3-30) */
  speedtest_timeout_secs: number
  tproxy_port: number
  mixed_port: number
  /** SOCKS/HTTP 混合端口是否对局域网开放(默认只监听本机，因为它没有认证) */
  mixed_allow_lan?: boolean
  dns_port: number
  metrics_port: number
  nodes: ProxyNode[]
  subscriptions: Subscription[]
  device_policies: DevicePolicy[]
}

export interface TrafficSnapshot {
  up_bps: number
  down_bps: number
  total_up: number
  total_down: number
}

export interface LogEntry {
  seq: number
  ts: number
  source: string
  line: string
}

export interface SkippedItem {
  line: number
  preview: string
  reason: string
}

/** real = 经 Xray 的真连接延迟；tcp = 仅 TCP 握手(TCPing) */
export type SpeedtestMode = 'real' | 'tcp'

/** 当前测速任务进度(来自 /api/state 与 SSE 事件) */
export interface SpeedtestStatus {
  running: boolean
  mode: string
  total: number
  done: number
  /** 尚未得出结果的节点 ID，界面据此显示「测试中…」 */
  testing: string[]
}

export interface SpeedtestDonePayload {
  total: number
  ok: number
  failed: number
  /** 因不适用而被跳过的节点数(例如 TCPing 遇到 Hysteria2) */
  skipped: number
  cancelled: boolean
  fastest_id: string | null
  fastest_ms: number | null
}

/** GET /api/state 的完整返回 */
export interface StateResponse {
  config: AppConfig
  running: boolean
  xray_version: string
  lan_ip: string | null
  lan_cidrs: string[]
  lan_iface: string
  has_geo: boolean
  /** 已装载进 ipset 的国内 IPv4 网段数(0 = 没有装载) */
  cn4_count: number
  circuit_open: boolean
  delays: Record<string, number>
  delay_errors: Record<string, string>
  delay_modes: Record<string, string>
  speedtest: SpeedtestStatus
  traffic: TrafficSnapshot
}

/** 服务器 TLS 叶子证书信息(自签证书节点用它的 SHA256 指纹做 pinnedPeerCertSha256 固定) */
export interface CertInfo {
  sha256: string
  /** 证书声明的域名，Xray 原样输出的文本，形如 "[www.example.com]"；可能为空 */
  domains: string
  tls_version: string
}

/** 右键菜单项 */
export interface MenuItem {
  key: string
  label: string
  hint?: string
  icon?: string
  danger?: boolean
  disabled?: boolean
  separator?: boolean
}
