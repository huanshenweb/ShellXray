# 04. 配置规范、`ssv://` 分享链接标准与工程落地方案

本文档定义 `SS-Veil (SSV/1.0)` 的 URI 分享链接编码标准、客户端/服务端生产配置模板、与 **`ShellXray` 路由器透明代理体系**的融合方案，以及基于 Rust 的模块化实现与实验室验收矩阵。

---

## 一、`ssv://` 标准分享链接规范（兼容 SIP002 风格）

为继承 Shadowsocks `ss://`（SIP002）简洁易用的生态体验，并直接适配 `ShellXray` / `v2rayN` 面板的 **`Ctrl + V` 剪贴板一键解析与订阅分发**，`SS-Veil` 定义如下标准 URI 格式：

```text
ssv://<URLSafeBase64NoPad(iPSK[:uPSK])>@<host>:<port>/?<query_params>#<UrlEncodedNodeTag>
```

### 1.1 认证字段（UserInfo）编码规则
- **单用户模式**：对 44 字符标准 Base64 `iPSK`（或原始 32 字节密钥串）采用 URL-Safe Base64（无 `=` 填充）编码；
- **多用户模式**：将 `<iPSK_Base64>:<uPSK_Base64>` 拼接后进行 URL-Safe Base64（无 `=` 填充）编码，解码后以 `:` 分割即可无歧义提取双密钥。

### 1.2 查询参数（Query Parameters）规范表

| 参数名 | 可选值 / 类型 | 默认值 | 含义说明 |
| :--- | :--- | :---: | :--- |
| `mode` | `web` \| `shadow` \| `cdn` | `web` | `web` = Mode A 自有域名真站；`shadow` = Mode B 无域名源站借用；`cdn` = 七层 CDN 中转 |
| `sni` | 域名字符串 | `<host>` | TLS `ClientHello` 中的 `server_name`（Mode B 下必填被借用的源站域名） |
| `fp` | `chrome` \| `firefox` \| `safari` \| `random` | `chrome` | 客户端 uTLS 浏览器协议栈指纹模板（默认最新稳定版 Chrome + PQ 混合密钥） |
| `alpn` | `h2,h3` \| `h2` \| `h3` | `h2,h3` | 启用的承载传输协议，`h2,h3` 表示启用 TCP + QUIC 智能双栈竞速与自动熔断 |
| `crypto` | `direct` \| `inner` | 自动推断 | `mode=web/shadow` 默认为 `direct`（单层 TLS AEAD 直通）；`mode=cdn` 自动强制为 `inner` |
| `shaping` | `balanced` \| `stealth` \| `lowlat` | `balanced` | 流量塑形档位：`balanced` 三阶段均衡；`stealth` 增强掩护填充；`lowlat` 游戏极致低延迟 |
| `pin` | Hex / Base64 字符串 | 空 | （可选）服务端证书公钥 SPKI SHA-256 指纹固定（增强 Mode A 自管证书安全性） |
| `ech` | Base64 ECHConfigList \| `auto` | 空 | （可选）开启 TLS 1.3 Encrypted ClientHello（`auto` 表示通过 DoH 查询 HTTPS 记录获取） |

### 1.3 典型分享链接示例

```text
# 示例 1：Mode A 自有域名真站双栈（H2 + H3 自动竞速熔断，单层加密满速）
ssv://N1p4S0t5amhXMnFMMlZrOXdCRnJUeTlFcFpNMHNCVnc0TXlLOHpQMWNBQT0@edge-jp01.example.com:443/?mode=web&fp=chrome&alpn=h2,h3&shaping=balanced#JP-Tokyo-Veil01

# 示例 2：Mode B 无域名裸 IP 借站模式（借用同机房企业源站 SNI）
ssv://N1p4S0t5amhXMnFMMlZrOXdCRnJUeTlFcFpNMHNCVnc0TXlLOHpQMWNBQT0@203.0.113.88:443/?mode=shadow&sni=assets.enterprise-cdn.example.net&fp=chrome&alpn=h2#SG-Direct-Shadow02
```

---

## 二、服务端与客户端标准配置模板

### 2.1 服务端配置示例 A：自有域名真站共生模式（Mode A + 多用户 + H2/H3 双栈）

```json
{
  "role": "server",
  "listen_tcp": "0.0.0.0:443",
  "listen_udp": "0.0.0.0:443",
  "listen_ipv6": true,
  "mode": "web",
  "identity_psk": "7ZxKKyjhW2qL2Vk9wBFrTy9EpZM0sBVw4MyK8zP1cAA=",
  "users": [
    { "name": "home-router", "user_psk": "qL9mP4vX8nK2tR6wY1zC5bN7mQ3jH0fG9dS4aE6uI8o=", "max_udp_assocs": 256 },
    { "name": "mobile-5g",   "user_psk": "mN8bV7cX6zL5kJ4hG3fD2sA1pO0iU9yT8rE7wQ6aZ5x=", "max_udp_assocs": 128 }
  ],
  "tls": {
    "acme_domains": ["edge-jp01.example.com"],
    "acme_email": "ops@example.com",
    "enable_ocsp_stapling": true,
    "enable_ktls": true
  },
  "fallback_web": {
    "upstream": "unix:/run/nginx-decoy.sock",
    "inject_alt_svc_h3": true,
    "bulkhead": {
      "max_concurrent_global": 256,
      "max_concurrent_per_subnet24": 8,
      "rate_limit_cps": 40
    }
  },
  "security": {
    "replay_window_sec": 90,
    "replay_filter_memory_mb": 8,
    "block_private_outbound": true
  }
}
```

### 2.2 服务端配置示例 B：无域名源站借用模式（Mode B + 自动特征校准）

```json
{
  "role": "server",
  "listen_tcp": "0.0.0.0:443",
  "mode": "shadow",
  "identity_psk": "7ZxKKyjhW2qL2Vk9wBFrTy9EpZM0sBVw4MyK8zP1cAA=",
  "shadow_origin": {
    "dest": "assets.enterprise-cdn.example.net:443",
    "allowed_sni": ["assets.enterprise-cdn.example.net"],
    "auto_calibrate_interval_sec": 21600,
    "max_origin_rtt_ms": 10,
    "bulkhead": {
      "max_concurrent_global": 128,
      "max_concurrent_per_subnet24": 6,
      "rate_limit_cps": 25
    }
  },
  "security": {
    "replay_window_sec": 90,
    "block_private_outbound": true
  }
}
```

### 2.3 客户端配置示例：小米 / OpenWrt 路由器轻量高稳态预设

```json
{
  "role": "client",
  "profile": "router_low_mem",
  "inbounds": [
    { "type": "tproxy", "listen": "127.0.0.1:12345", "tcp": true, "udp": true },
    { "type": "socks5", "listen": "127.0.0.1:10808", "udp": true }
  ],
  "outbound": {
    "server": "edge-jp01.example.com:443",
    "mode": "web",
    "sni": "edge-jp01.example.com",
    "identity_psk": "7ZxKKyjhW2qL2Vk9wBFrTy9EpZM0sBVw4MyK8zP1cAA=",
    "user_psk": "qL9mP4vX8nK2tR6wY1zC5bN7mQ3jH0fG9dS4aE6uI8o=",
    "fingerprint": "chrome",
    "transports": ["h2", "h3"],
    "crypto_layer": "single-direct",
    "shaping": "balanced",
    "so_mark": 255
  },
  "pool_and_stability": {
    "min_warm_carriers": 1,
    "max_carriers": 4,
    "max_streams_per_carrier": 24,
    "soft_rotate_mb_range": [24, 96],
    "soft_rotate_sec_range": [240, 720],
    "max_buffer_pool_mb": 8,
    "dead_peer_suspect_ms": 1500,
    "watch_netlink_wan_change": true
  }
}
```

---

## 三、与 `ShellXray` 路由器架构的无缝集成路径

结合当前工作区 **`ShellXray`**（Rust 静态控制面 + 嵌入式小闪存 `/tmp` 内存运行 + `iptables/ipset` 国内旁路硬件加速 + 3 秒级 Fail-Open 看门狗）的既有工程优势，`SS-Veil` 可采用**双轨平滑接入架构**：

```mermaid
flowchart LR
    LAN["局域网设备流量\n(br-lan)"] --> Iptables["iptables / ipset (shellxray_cn4)\n国内 IP 直连走 mtkhnat 硬件加速\n海外流量 TPROXY 透明劫持"]
    Iptables -- "经典协议 (VLESS/HY2/Trojan)" --> XrayCore["Xray-core 数据面"]
    Iptables -- "SS-Veil 节点 (TPROXY :12345)" --> VeilDaemon["ssveil-client (纯 Rust musl 静态二进制)\n体积 ~1.6MB (xz 压缩后 <650KB)\n常驻物理内存 <12MB"]
    Control["ShellXray Rust 控制面板 (:8090)\n• Ctrl+V 自动识别导入 ssv://\n• Google 204 真连接测速\n• 3s 看门狗统一守护与崩溃兜底直连"] --> XrayCore
    Control --> VeilDaemon
```

1. **极致闪存与内存友好**：
   - 使用 Rust（`tokio` + `blake3` + `boring`/`aws-lc-rs` + `quinn`）编译 `aarch64-unknown-linux-musl` 静态单二进制并启用 LTO 与符号剥离，经 `CRC32 xz` 压缩后仅占 **`~650 KB`** `/data` 闪存，完美适配小米 AX3000T / AX6000 等小闪存机型。
2. **复用 `ShellXray` 既有防泄漏与守护设施**：
   - 直接复用 `ShellXray` 已有的**局域网公网 IPv6 防直连泄漏规则**、**国内 IPv4 `ipset` 内核旁路**、**按设备 MAC 分流策略**以及 **6 秒断网自愈看门狗（Fail-Open Watchdog）**；
   - 在前端节点管理面板中新增 `SS-Veil (ssv://)` 协议卡片与一键生成 `32-Byte Base64 iPSK` 按钮即可完成闭环。

---

## 四、Rust 模块化落地路线图（Implementation Roadmap）

建议按 Workspace 拆分为 5 个高内聚低耦合的 Rust Crate 分四阶段推进：

### 4.1 Workspace Crate 划分
1. **`ssveil-crypto`**：封装 `BLAKE3` 密钥派生树、`ClientHello.legacy_session_id` 令牌编解码、固定 8MB 双缓冲原子布隆防重放器、Mode B 确定性临时证书生成器。
2. **`ssveil-wire`**：零拷贝 `Veil-Frame` 8 种帧编解码器、SS 兼容 `ATYP` 地址解析、压缩 UDP 关联头状态机与三级固定大小 Slab 缓冲池。
3. **`ssveil-shaper`**：Phase 0/1/2A/2B 三阶段流量状态机、内层 TLS 握手头嗅探器、对数分桶量化与微距拆分调度器。
4. **`ssveil-transport`**：客户端 uTLS / `H3-QUIC` 拟态承载层、服务端 Pre-Auth 栈式解析分流器、`Origin Calibrator`（Mode B 源站校准器）与 Linux `kTLS` 套接字升级适配。
5. **`ssveil-daemon`**：统一客户端（TPROXY / SOCKS5 / Netlink 监控 / 双车道连接池）与服务端（`SO_REUSEPORT` / 回落舱壁限流器 / SSRF 过滤器）可执行入口。

### 4.2 四阶段迭代里程碑
- **Milestone 1（核心链路闭环）**：完成 `ssveil-crypto` + `ssveil-wire` + `H2-TCP` 直连单层加密（Mode A & Mode B）与基础 SOCKS5/TPROXY 转发，跑通 0-RTT TCP/UDP 全流程。
- **Milestone 2（拟态与塑形加固）**：接入 BoringSSL/uTLS 浏览器指纹模板、服务端 Mode B `ServerHello` 自动校准器、三阶段消除 `TLS-in-TLS` 塑形器与回落舱壁限流器。
- **Milestone 3（双栈弱网与路由器稳定性）**：接入 `H3-QUIC`（含 RFC 9221 原生 Datagram）、H3/H2 自动熔断状态机、大象流分舱调度、按需死链探测与 Netlink 秒级重拨自愈。
- **Milestone 4（`ShellXray` 面板集成与全量压测）**：在 `ShellXray` 后端加入 `ssv://` URI 解析与配置渲染，通过 `lab/` 容器化测试床完成全套红蓝对抗与混沌稳定性验收。

---

## 五、实验室抗检测、性能与稳定性验收矩阵

协议实现后，可直接基于本仓库 `lab/` 目录下的容器仿真拓扑执行以下量化达标验收：

| 测试域 | 测试用例设计 | 量化通过标准（Pass Criteria） |
| :--- | :--- | :--- |
| **指纹拟态验收** | 使用 `tshark` / `ja4` 抓取 `SS-Veil` 客户端与真实 Chrome 130+ 访问同一域名的握手包 | `JA3`、`JA4`、`JA4S` 指纹与 ALPN/扩展类型集合一致；`legacy_session_id` 通过 NIST SP 800-22 随机性检验 |
| **抗 `TLS-in-TLS` 分析** | 在隧道内连续发起 1,000 次 HTTPS 网页访问，采集外层前 10 个 TLS 记录包长分布 | 内层 `517B ClientHello` 与 `~4500B Cert` 尖峰完全消失；首飞与前 8 帧包长分布拟合真实 H2 浏览基线，稳态大文件传输额外带宽开销 `< 1.5%` |
| **反主动探测红队测试** | 自动化脚本依次执行：① 5ms/60s 握手重放；② 篡改 `legacy_session_id`；③ 篡改首个 `0x17` 密文比特；④ 明文 HTTP GET；⑤ Slowloris 1B/s 慢连接 | 所有探测获得的证书、HTTP 响应码、TLS `Alert(20)` 报文及连接关闭耗时与直接访问目标真站/源站 **100% 一致，零 `RST` 异常特征** |
| **探测洪泛防雪崩测试** | 压测机以 `20,000 CPS` 发送伪造 `ClientHello` 轰击服务端 5 分钟，同时正常客户端持续跑流 | 服务端内存增长 `< 2 MB`（重放过滤器恒定 8MB），无 `EMFILE` 报错，正常已认证客户端 **0 断流、延迟波动 `< 5 ms`** |
| **弱网与 UDP 阻断熔断** | `tc netem` 注入 `8% 丢包 + 160ms RTT`，运行中途通过 `iptables` 突然阻断 `UDP 443` | 丢包环境下 H3 吞吐显著优于单连接 TCP；阻断 UDP 443 后 **`< 100 ms` 自动无感切回 `H2-TCP`**，正在进行的 TCP 与 UDP 会话不断开 |
| **路由器极限内存与重拨自愈** | 限制容器内存 `24 MB` 并发 64 线程满速下载 + 随机重置虚拟 WAN 口 IP 模拟 PPPoE 重拨 | 客户端进程 RSS 全程 **`< 16 MB` 零 OOM**；WAN IP 变更后 **`< 2.0 秒` 全自动恢复代理连通** |
