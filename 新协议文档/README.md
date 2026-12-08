# ShadowVeil (`SS-Veil` / `SSV 1.0`) 协议构思与技术规范总纲

> **定位**：基于 Shadowsocks（SS-AEAD / SIP022 SS-2022）极简预共享对称密钥内核演进的**新一代高拟态、抗流量分析、反主动探测且兼顾双端工业级稳定性的安全传输协议**。

---

## 一、设计背景与核心问题剖析

经典 **Shadowsocks（含 SS-AEAD 与 SS-2022）** 凭借**零握手冗余（0-RTT 首包携带目标地址与载荷）**、**极简对称密码学（PSK + BLAKE3）**和**极低的路由器 CPU/内存开销**，长期以来是嵌入式网关（如 OpenWrt / 小米路由器）与高并发服务端最经典的设计范式。

然而在现代深度包检测（DPI）、统计机器学习分类器与自动化主动探测（Active Probing）体系下，传统 SS 架构面临四大核心瓶颈：

1. **「全随机字节流（Look-Like-Nothing）」的豁免制封锁困境**
   - 传统 SS 将整条 TCP/UDP 流加密为高熵全随机字节，缺乏合法的 TLS 1.3 / HTTP/3 明文握手语义与记录头结构。在现代防火墙「白名单豁免制（仅豁免符合标准 TLS/HTTP/QUIC 语法特征的加密流，其余高熵未知长连接直接阻断）」策略下，纯随机流极易在数秒至数分钟内被识别并触发端口封禁。
2. **主动探测（Active Probing）与重放试探识别**
   - 即便 SS-2022 引入了时间戳与重放过滤器，当审查者重放捕获的数据包、篡改首包比特或发起标准 HTTPS/HTTP 主动探测时，SS 服务端只能选择「静默丢弃 / TCP `RST` / 超时断开」。而真实的 443 端口 Web 服务器绝不会对合法的 `ClientHello` 或 HTTP 请求静默断开，这种**行为差异（Behavioral Oracle）**成为主动探测确认代理节点的直接证据。
3. **套壳 TLS 后的「TLS-in-TLS」流量特征与双重加密损耗**
   - 若简单将 SS 套入普通 TLS 隧道（SS-over-TLS）：
     - **特征层面**：内层浏览器访问 HTTPS 网站时的内层 TLS 握手包长序列（`ClientHello ~517B` $\rightarrow$ `ServerHello + Certs ~4500B` $\rightarrow$ `Finished ~80B`）及恒定帧头增量仍会原样穿透外层密文长度，被统计流量分析（Traffic Fingerprinting）精准识别；
     - **性能层面**：每个字节经历内层 SS-AEAD 与外层 TLS Record AEAD **双重对称加密与多次用户态拷贝**，在 ARM64 家用路由器上吞吐量腰斩。
4. **速度与双端稳定性的结构性矛盾**
   - 单 TCP 连接超多路复用会导致严重的队头阻塞（HoL Blocking）及非自然长连接特征；完全不复用又会产生单 IP 瞬时并发连接风暴；
   - 弱网丢包、运营商 UDP QoS 限速、家用宽带 PPPoE 重拨导致半开死连接卡死、主动探测洪泛耗尽服务端文件描述符（FD）等问题，要求协议在设计之初就把**客户端与服务端的自愈与资源隔离**纳入协议状态机。

---

## 二、`SS-Veil (SSV/1.0)` 核心设计哲学

**ShadowVeil（简称 `SS-Veil` / `SSV`）** 完整保留了 Shadowsocks **「预共享对称主密钥 `iPSK/uPSK` + `BLAKE3` 派生 + 0-RTT 目标寻址 + 轻量无状态感 UDP 转发」** 的核心基因，并在外层传输、流量形态与连接生命周期上进行了彻底重构：

1. **零特征隐式认证（Zero-Tell Handshake Auth）**
   - 不发明任何私有明文握手头，直接复用标准 TLS 1.3 `ClientHello.legacy_session_id`（Chrome/Firefox 兼容模式下恒为 32 字节随机域）嵌入基于 `iPSK + BLAKE3` 的 **IND-\$-CPA 不可区分一次性认证令牌**，并密码学绑定 `ClientHello.random`、`SNI` 与 ECDHE/后量子混合 `KeyShare`。
   - **旁路观察者**看到的 100% 是标准浏览器访问 HTTPS 网站的握手流；**主动探测者**发送任何伪造、篡改或重放报文，服务端均在 `< 500 ns` 常数时间内无感回落至**真实网站响应（Mode A）**或**同机房真实源站透明中继（Mode B）**，无任何时序与关闭行为差异。
2. **单层加密直通（Single-Layer Crypto）+ CDN 端到端加密双模自适应**
   - 直连模式下，通过 `TLS 1.3 Exporter (RFC 8446 §7.5)` 将外层 TLS 记录层密钥与 `iPSK` 双向绑定，**直接复用外层 TLS 1.3 硬件加速 AEAD（AES-GCM / ChaCha20-Poly1305）作为唯一加密层**，彻底消除双重加密损耗，并支持 Linux `kTLS` 内核态加速；
   - 经由 CDN / 七层反代中转时，自动开启内层 `SS-2022 BLAKE3-AEAD` 载荷加密，确保边缘节点零明文可见。
3. **分阶段自适应 Web 流量塑形（Phase-Aware Stochastic Shaping）**
   - 仅在**子流建立与内层 TLS 握手前 `N` 个分片阶段**启用基于真实浏览器 H2 请求/响应长度分布的分桶量化填充（Bucket Padding）与微距粘包拆分，彻底抹除 `TLS-in-TLS` 包长序列指纹；
   - 一旦子流进入大流量稳态（4K 视频、大文件下载），自动切换至 **MTU 对齐零冗余直传模式**，有效载荷传输效率 `> 98.5%`；交互式小包流（SSH、游戏语音）强制 `0 ms` 零延迟立即刷出。
4. **拟态浏览器连接池与 `H2-TCP` / `H3-QUIC` 混合双擎调度**
   - 摒弃反常的「单连接万年不断」与「百连接并发风暴」，模拟现代浏览器维护 `2 ~ 6` 条动态外层承载连接（Carrier Pool），支持基于字节配额与随机寿命的 **`CARRIER_GOAWAY` 无损软轮转**；
   - 同时支持 `TLS 1.3 over TCP` 与 `HTTP/3 (QUIC v1 + RFC 9221 Datagram)`，内置毫秒级运营商 UDP 阻断/限速熔断器，自动平滑升降级。
5. **双端工业级高可用与嵌入式友好（Router-First Stability）**
   - **客户端**：固定内存缓冲池（路由器端常驻内存 `< 16 MB`）、流级 `WINDOW` 背压防 OOM、**零空闲心跳特征的按需死链探测（On-Demand Smart-Ping）**，PPPoE 重拨或网络切换 `1.5s` 内秒级切流自愈；
   - **服务端**：Pre-Auth 阶段**零堆内存分配（Zero-Heap Pre-Auth）**、`O(1)` 常数内存双缓冲布谷鸟/布隆防重放过滤器（固定 `8 MB` 支撑百万级握手）、回落流量令牌桶舱壁隔离（防止主动扫描洪泛耗尽服务端回落句柄影响正常用户）。

---

## 三、主流协议横向对比矩阵

| 维度 | Classic SS / SS-2022 | Trojan / VMess+TLS | VLESS + REALITY + Vision | Hysteria2 (QUIC) | **SS-Veil (`SSV/1.0`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **密钥与配置复杂度** | 极简对称 PSK | 需域名 + 证书 + 密码 | 需 X25519 公私钥 + ShortID + 目标站 | 需证书 / Salamander 密码 | **极简 SS 风格 `iPSK/uPSK`（支持有域名 Mode A 与无域名 Mode B）** |
| **外层协议拟态真实度** | 全随机流（易被豁免制识别） | 真实 TLS 1.3 | 真实 TLS 1.3（借用目标站 SNI） | QUIC / 混淆 UDP（易受运营商 QoS） | **真实浏览器 TLS 1.3 (`h2`) + 标准 HTTP/3 (`h3`) 双栈拟态** |
| **抗主动探测与重放** | 丢包/断开（存在行为差异） | 依赖反代真站配置 | 透明转发至目标站 | 正常 HTTP/3 伪装站 | **常数时间隐式认证 + 零差异真站/源站透明回落 + 固定内存防重放** |
| **抗 `TLS-in-TLS` 分析** | 无 | 弱（内层握手包长穿透） | Vision 填充握手阶段 | 仅基础 Padding | **分阶段桶量化整形 + 随机 `CHAFF` 掩护帧（稳态自动归零开销）** |
| **加密层 CPU 开销** | 单层 AEAD（极快） | 双层加密（损耗高） | 内层 TLS 1.3 直通（单层） | 单层 QUIC AEAD | **直连全流量单层 TLS AEAD（不限内层协议，兼容 `kTLS`）** |
| **弱网抗丢包与防 QoS** | 受限于单 TCP 或裸 UDP | TCP 队头阻塞 | TCP 队头阻塞 | 强抗丢包，但易遭 UDP 阻断 | **`H2-TCP` 连接池 + `H3-QUIC` 智能竞速与 UDP 阻断无感熔断回退** |
| **路由器与服务端稳定性** | 极高，但缺连接池自愈 | 中等 | 高，但单连接无复用或复用特征明显 | 客户端内存与 CPU 偏高 | **固定内存池 + 零心跳按需死链自愈 + Pre-Auth 零堆分配防扫描洪泛** |

---

## 四、`SS-Veil` 协议分层架构图

```mermaid
flowchart TD
    subgraph AppLayer["应用流量接入层 (Transparent Proxy / SOCKS5 / TUN)"]
        TCPApp["TCP 流量 (HTTPS / Web / SSH / 下载)"]
        UDPApp["UDP 流量 (DNS / 游戏 Full-Cone NAT / QUIC)"]
    end

    subgraph VeilCore["SS-Veil 核心协议引擎 (继承 SS 寻址与 PSK 内核)"]
        Classifier["流量阶段与类型识别器\n(Handshake / Interactive / Bulk)"]
        MuxScheduler["拟态浏览器连接池调度器 (2~6 Carriers)\n流并发控制 + GOAWAY 无损软轮转 + 按需死链自愈"]
        Shaper["分阶段自适应流量塑形器\n(前 N 帧桶量化填充 + 握手拆分 + CHAFF 掩护)"]
        Framer["Veil-Frame 轻量帧编解码 (6B 帧头)\n0-RTT STREAM_OPEN + 流级背压 + 压缩 UDP 头"]
    end

    subgraph CryptoAuth["密码学与零特征隐式认证层 (BLAKE3 + iPSK/uPSK)"]
        CHAuth["ClientHello legacy_session_id 隐式令牌\n(IND-$-CPA 加密 + KeyShare/SNI 绑定 + O(1) 多用户检索)"]
        ExporterBind["TLS 1.3 Exporter 双向密钥绑定\n(直连单层硬件 AEAD / CDN 模式内层 BLAKE3-AEAD)"]
    end

    subgraph CarrierEngine["双栈拟态传输承载层 (Happy-Eyeballs & 熔断升降级)"]
        H2Carrier["主稳态承载：TCP + uTLS 1.3 (ALPN: h2)\n支持 Linux kTLS / BBR"]
        H3Carrier["弱网加速承载：UDP + QUIC v1 (ALPN: h3)\nRFC 9221 原生 Datagram 零重传延迟"]
    end

    subgraph ServerGuard["服务端反探测守卫与舱壁隔离层"]
        ReplayFilter["固定 8MB 时间切片双缓冲防重放器"]
        FallbackGate["零差异回落网关 (令牌桶限流防扫描 DoS)\nMode A: 本地真站 Web / Mode B: 同域源站透明直通"]
    end

    TCPApp --> Classifier
    UDPApp --> Classifier
    Classifier --> MuxScheduler
    MuxScheduler --> Shaper
    Shaper --> Framer
    Framer --> ExporterBind
    CHAuth --> CarrierEngine
    ExporterBind --> H2Carrier
    ExporterBind --> H3Carrier
    H2Carrier --> ReplayFilter
    H3Carrier --> ReplayFilter
    ReplayFilter -- "认证通过 (<500ns)" --> VeilCore
    ReplayFilter -- "重放 / 探测 / 普通访客" --> FallbackGate
```

---

## 五、工程实现与快速一键部署

本协议已在仓库内完成纯 Rust 原生双端开发并内置入 `ShellXray`：

- **核心源码目录**：[`../backend/src/ssveil/`](../backend/src/ssveil/mod.rs)（涵盖 `crypto.rs`、`wire.rs`、`shaper.rs`、`tls13.rs`、`client.rs`、`server.rs`）及独立服务端入口 [`../backend/src/bin/ssveil_server.rs`](../backend/src/bin/ssveil_server.rs)。
- **VPS 服务端一键安装（无域名免证书开箱即用，自动打印 `ssv://` 链接）**：
  ```bash
  sh -c "$(curl -fsSL https://raw.githubusercontent.com/huanshenweb/ShellXray/main/scripts/onekey_ssveil_server.sh)"
  ```
- **路由器客户端一键安装（已内置 `SS-Veil` 原生引擎与 `Ctrl + V` 导入支持）**：详见项目主文档 [`../README.md`](../README.md)。

---

## 六、规范文档目录索引

本目录包含 `SS-Veil (SSV/1.0)` 的完整工程级规范文档套件，按模块拆分为以下四份核心技术文档：

1. **[01-wire-protocol-and-crypto.md](./01-wire-protocol-and-crypto.md) —— 密码学架构与二进制帧格式规范**
   - `iPSK` / `uPSK` 密钥体系与 `BLAKE3` 密钥派生树；
   - `ClientHello.legacy_session_id` 32 字节隐式认证令牌构造与 `O(1)` 多用户快速校验算法；
   - `TLS 1.3 Exporter` 双向认证绑定、直连单层加密与 CDN 内层 AEAD 切换规范；
   - `Veil-Frame` 8 种核心二进制帧布局、0-RTT 目标寻址与压缩头部 UDP 关联格式。
2. **[02-anti-detection-and-active-probing.md](./02-anti-detection-and-active-probing.md) —— 抗流量特征分析与反主动探测设计**
   - 自有域名真站共生模式（Mode A）与无域名借站拟态模式（Mode B）的完整交互状态机；
   - 浏览器 TLS 指纹（uTLS / ECH / ALPN / 扩展顺序）与服务端 `ServerHello` 特征校准；
   - 三阶段自适应流量塑形算法（消除 `TLS-in-TLS` 特征、包长分布拟合、零固定周期心跳设计）；
   - 针对重放、比特翻转、慢速连接（Slowloris）、跨协议试探的全谱系防御矩阵。
3. **[03-performance-and-dual-end-stability.md](./03-performance-and-dual-end-stability.md) —— 高吞吐性能与双端工业级稳定性工程**
   - `H2-TCP` 与 `H3-QUIC` 双栈连接池调度、无损软轮转（Soft Rotation）与运营商 UDP 熔断回退状态机；
   - 单层硬件 AEAD / `kTLS` 零拷贝优化与大流隔离防队头阻塞机制；
   - 客户端稳定性：嵌入式路由器 `< 16 MB` 固定缓冲池、流级信用窗口背压、按需死链检测与网络切换秒级自愈；
   - 服务端稳定性：Pre-Auth 零堆分配、固定内存双缓冲重放过滤器、回落舱壁隔离（Bulkhead）与 SSRF 安全防护。
4. **[04-config-uri-and-implementation-roadmap.md](./04-config-uri-and-implementation-roadmap.md) —— 配置规范、`ssv://` 分享链接与落地方案**
   - 客户端与服务端标准 JSON 配置模板（Mode A / Mode B / 路由器轻量预设）；
   - 兼容 `v2rayN` / `ShellXray` 剪贴板导入习惯的 `ssv://` URI 标准编码规范；
   - 与 `ShellXray`（小米/OpenWrt 路由器面板）透明代理及内核分流的集成架构；
   - Rust 最小可行实现（MVP）模块划分与实验室抗检测/稳定性压测验收矩阵。
