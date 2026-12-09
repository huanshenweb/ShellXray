# 03. 高吞吐性能架构与客户端/服务端双端稳定性工程

抗检测协议若以牺牲吞吐速度、增加首包延迟或在弱网/高负载下频繁断流内存泄漏为代价，便无法在实际生产环境（尤其是 `7×24` 小时运行的家用路由器与高并发跨境节点）长期服役。本文档规范 `SS-Veil (SSV/1.0)` 的速度优化路径与双端工业级稳定性机制。

---

## 一、高吞吐与低延迟性能引擎

### 1.1 单层硬件 AEAD 直通与 Linux `kTLS` 卸载

传统「SS/VMess 套 TLS」架构慢的根源在于**双重对称加密与四次用户态缓冲区拷贝**。`SS-Veil` 在直连模式（`single-direct`）下通过 `TLS 1.3 Exporter` 双向认证绑定后，直接将外层 TLS 1.3 记录层作为唯一加密层：

| 数据路径指标 | 传统 `SS-AEAD over TLS` | `SS-Veil` 直连单层模式 (`single-direct`) | 性能收益（以 ARM64 Cortex-A53 路由器实测模型计） |
| :--- | :---: | :---: | :--- |
| **每字节对称加密次数** | 2 次（内层 + 外层） | **1 次**（仅外层 TLS 1.3 硬件 AEAD） | CPU 密码学开销直接降低 **~50%** |
| **每分片额外头部+Tag 开销** | 34B (SS) + 22B (TLS) = 56B | **6B (`Veil-Frame`) + 22B (TLS) = 28B** | 协议帧封装损耗减半，稳态有效率 **`> 98.5%`** |
| **硬件指令集与内核加速** | 难以启用 `kTLS` | 原生命中 `AES-NI` / `ARMv8-CE` + **Linux `kTLS`** | 路由器单核吞吐从 `~300 Mbps` 跃升至 **`800 ~ 1400+ Mbps`** |
| **适用内层流量范围** | 任意 TCP/UDP | **任意 TCP/UDP**（不局限于内层必须是 TLS 1.3） | 相比仅加速内层 TLS 1.3 的拼接方案，对 HTTP/游戏/BT/QUIC 全流量均享单层加速且无 `Alert` 状态失步隐患 |

- **`writev` / `sendmsg` 向量化零拷贝拼装**：`Veil-Frame` 6 字节帧头在栈上生成，与有效载荷 Buffer Slice 及静态零填充页（Static Zero Page）通过 Scatter-Gather I/O 一次性送入 TLS 记录加密器，热路径**零 `memcpy` 拼接**。
- **0-RTT 代理载荷首飞（Zero-Extra-RTT Piggybacking）**：
  - 连接池启动即后台预热首条 TCP 承载连接；热连接就绪时，新代理请求直接封装为 `STREAM_OPEN`（含目标地址 + 应用首包）立即发出，**代理层附加建连延迟 = `0 ms`**；
  - 冷启动/扩容建连时：`CCS` + `ClientFinished` + `Veil-Preface` + `STREAM_OPEN` + 应用首包合并在**同一次 TCP 发送系统调用**中发出，相比传统 SOCKS5/Trojan 分步握手减少 `1 ~ 2` 个跨境 RTT。
- **抗拨号风暴连接池与后台单路扩容（Anti-Storm Carrier Pool Scaling）**：
  - 单条承载连接软并发阈值为 `SOFT_STREAMS_PER_CARRIER = 16`（硬上限 `64`），冷启动期间并发请求共享等待在途单次握手完成（杜绝握手期“不可见”引发的并发拨号风暴）；当存量连接达到软阈值或晋升为大象流车道（`is_bulk_lane`）时，前台请求仍 `0 ms` 复用现有热连接，同时后台单路异步补充 1 条干净承载连接。
- **8 帧浅数据队列 + 高优控制帧分道 + 内核低水位套接字（Eliminating HoL Bufferbloat）**：
  - 客户端与服务端数据出站通道严格限制为 **`8` 帧浅队列**（`CARRIER_DATA_QUEUE_CAP = 8`），并将 `STREAM_WINDOW`、`STREAM_RST`、`CARRIER_CHAFF` DPD 探针/应答及 `CARRIER_GOAWAY` 分离至独立高优控制通道优先写出；同时在 Linux 承载套接字显式启用 `TCP_CONGESTION="bbr"`、`TCP_NOTSENT_LOWAT=128KB`、`TCP_USER_TIMEOUT=18s` 与 `SO_KEEPALIVE`，从应用层与内核层双重根治大流下载时的队头阻塞。
- **全双工读写分离与异步取消安全（Cancellation-Safe Full-Duplex Split）**：
  - 客户端与服务端的 TLS 1.3 承载层均拆分为独立的 `Tls13ReadHalf`（配备 `64 KB` 预分配缓冲、一次 `32 KB` 系统调用批量解包多条 TLS 记录，且**绝不置于 `tokio::select!` 分支中**）与 `Tls13WriteHalf`（批量合并写出与按需 DPD 定时器），从根源上杜绝异步 `select!` 取消半读 TLS 记录引发的字节丢失与 `bad_record_mac` 断流。

### 1.2 「大象流 / 老鼠流」双车道分舱调度（根治 TCP 队头阻塞）

在多路复用场景下，若将大流量下载（大象流）与网页点击/DNS/SSH（老鼠流）混跑在同一条 TCP 承载连接上，大象流填满内核 TCP 发送窗口（Bufferbloat）且偶发丢包重传时，会直接卡死同连接上的所有交互小包。

`SS-Veil` 连接池调度器引入**双车道动态分舱（Two-Lane Flow Isolation）**：

```mermaid
flowchart LR
    NewReq["新子流请求\n(DNS / 网页 / SSH / 视频初建)"] --> FastLane["低延迟交互车道 (Fast Carriers #1..#2)\n单连接队列深度浅，保障首包秒开"]
    BulkDetect{"子流累计流量 > 512KB\n且瞬时速率 > 2MB/s ?"}
    FastLane --> BulkDetect
    BulkDetect -- "否 (轻量网页/交互流)" --> FastLaneKeep["继续驻留低延迟车道"]
    BulkDetect -- "是 (晋升为大象流)" --> MarkBulk["将该承载连接标记为 BULK_LANE\n专供当前大流跑满 BBR 带宽"]
    MarkBulk --> SpawnClean["连接池自动补齐/启用干净的 Fast Carrier\n接管后续新进轻量请求"]
```

- **效果**：家里有人在用满千兆宽带观看 8K 视频或全速下载大文件时，同一台路由器下其他设备的网页打开、微信消息、SSH 终端与游戏语音依然走干净的低队列承载连接，**延迟抖动（Jitter）保持在基线水平**。

---

## 二、`H2-TCP` + `H3-QUIC` 混合双栈兼容与无感熔断

面对复杂的国内外运营商网络（跨洋高丢包链路 vs 运营商晚高峰 UDP QoS 限速/校园网彻底封禁 UDP 443），单一传输协议无法兼顾所有场景。`SS-Veil` 内置**双栈智能评分与毫秒级无感熔断器**：

### 2.1 双承载通道协同分工

| 承载引擎 | 适用优势场景 | 核心收益 |
| :--- | :--- | :--- |
| **`H2-TCP` (`TCP + TLS 1.3`)** | 运营商针对 UDP 实施限速/阻断、企业内网防火墙、高带宽低丢包专线 | **100% 网络穿透兼容性**，吃满网卡 TSO/GSO 与内核 `kTLS` 硬件卸载 |
| **`H3-QUIC` (`UDP + QUIC v1`)** | 晚高峰国际出口 `2% ~ 10%` 丢包弱网、移动蜂窝 5G/Wi-Fi 频繁切换、竞技游戏 UDP | **流间零队头阻塞** + **QUIC Connection Migration（IP/端口切换不断流）** + **RFC 9221 原生不可靠 Datagram（零重传延迟跑游戏/语音）** |

### 2.2 旁路质量遥测与三级熔断状态机

客户端无需发送额外测速垃圾流量，直接从真实业务帧被动统计指数移动平均指标（EWMA `SRTT`、重传/丢包率 `Loss`、有效吞吐峰值 `PeakGoodput`）：

```mermaid
stateDiagram-v2
    [*] --> DualActive: 默认混合双栈 (H3 优先承载弱网流与原生 UDP，H2 并发保底)
    DualActive --> Degraded_TCP_Only: 触发熔断条件：<br/>1. 连续 2 次 QUIC 握手超时 (>1.2s)<br/>2. 活跃负载下 H3 吞吐 < 35% H2 吞吐 (遭遇 UDP QoS)<br/>3. H3 连续 PTO 丢包 > 15%
    Degraded_TCP_Only --> HalfOpen_Probe: 指数退避冷却到期 (30s -> 120s -> 600s)<br/>且当前存在真实出站业务请求
    HalfOpen_Probe --> DualActive: 后台单条影子 H3 握手成功且 RTT/吞吐达标
    HalfOpen_Probe --> Degraded_TCP_Only: 探测仍失败，退避时间翻倍
```

- **零阻塞后台 Happy-Eyeballs 双栈探测**：在 `h2,h3` 双栈模式下，前台请求**绝不同步等待 `H3-QUIC` 握手超时**——若尚无已就绪的热 QUIC 连接，前台请求 `0 ms` 立即走 `H2-TCP` 转发，同时后台异步探测 `H3-QUIC`，避免运营商阻断 UDP 时产生 `1.6s+` 的首包卡顿。
- **UDP 转发无缝兜底**：当处于 `DualActive` 时，客户端代理的 UDP 流量走 `H3-QUIC` 原生 `DATAGRAM`（极致低延迟）；一旦触发 `Degraded_TCP_Only` 熔断，所有新旧 UDP 会话**在 `50 ms` 内自动无缝切换为通过 `H2-TCP` 的 `UDP_ASSOC_DATA` 帧封装传输**，上层游戏/语音/DNS 全程不断网。

---

## 三、客户端极致稳定性工程（面向嵌入式路由器与移动弱网）

针对 `ShellXray` 等运行在小米 / OpenWrt 路由器（常见 128MB ~ 512MB 总物理内存）上的 `7×24` 小时无人值守场景，客户端从架构根源杜绝内存膨胀与半开假死：

### 3.1 严格内存上限与三级零碎片固定缓冲池（Bounded Tiered Slab Pool）

客户端严禁在数据转发热路径动态 `malloc/Vec::with_capacity` 任意大小缓冲区，全部从预分配的三级环形对象池借还：

- **`Tier-S (2 KB)`**：专供控制帧、DNS 查询、SSH/IM 交互小包；
- **`Tier-M (16 KB)`**：匹配标准 TLS 1.3 最大记录块，承载常规网页浏览；
- **`Tier-L (32 KB)`**：仅分配给晋升为 `Phase 2A` 的高速大象流。

> **路由器低内存保护线（Hard Memory Ceiling）**：在 `profile = "router"` 预设下，缓冲池硬上限锁定为 **`8 MB`**（整个客户端进程常驻物理内存 RSS 稳定在 **`< 14 MB`**）。当全局缓冲池使用率达 `85%` 时，自动暂停发放额外大窗口扩容信用，从物理机制上**彻底杜绝大流量下载触发路由器 Linux OOM Killer**。

### 3.2 按字节窗口保护的无界流通道与自适应 BDP 扩容（Byte-Bounded Flow Control & Auto-BDP Scaling）

- 每条子流初始接收窗口为 **`2048 KB (2 MB)`**；当接收端持续快速排空（本地积压 `<= 128 KB` 的快速消费者）时，窗口按 BDP 自动倍增扩容至 **`8 MB ~ 16 MB`**（在 `250 ms` 跨洋高延迟链路上单流理论吞吐上限提升至 `512 Mbps`），而慢消费者与短请求仍保持 `2 MB` 低内存占用。
- 子流事件投递采用**无界通道（`unbounded_channel`）配合字节级 `queued_bytes` 硬护栏**（而非固定条数通道），彻底消除小包分片叠加慢消费者暂停读取时的通道溢出丢流，恢复读取后表现与原生直连 TCP 完全一致。
- 当承载死亡、收到 `STREAM_RST` 或下行异常中断（非正常 `FIN` 半关闭）时，下行协程立即关闭本地写半部并通过 `Notify` 打断上行本地读取阻塞，确保本地应用在毫秒至数秒内立即收到 EOF 且零流槽位泄漏。

### 3.3 零心跳特征的「按需死链检测」与秒级对冲自愈（On-Demand DPD & Hedging）

家用宽带凌晨 PPPoE 自动重拨换 IP、光猫闪断、移动设备进出电梯切 5G/Wi-Fi 时，原有 TCP 连接会变成“本地不知情、对端已丢弃”的**半开死连接（ Blackhole Socket）**，传统协议往往卡死 `60 ~ 120 秒` 等待操作系统 TCP Keepalive 超时。

`SS-Veil` 通过**业务驱动的按需活性探测 + 并发对冲重发**将故障恢复压缩至 **`1.2 ~ 2.0 秒`**，且**保持空闲期零心跳包**：

1. **纯空闲期**：`inflight_streams == 0`，不发任何探测包（零流量特征、省电）。
2. **疑似死链触发条件**：承载连接上存在**已发出请求但尚未收到首字节响应（或正在持续下载却突然中断）**的子流，且该承载连接在 $T_{\text{suspect}} = \text{clamp}(2.5 \times \text{SRTT}, 1200\text{ms}, 2800\text{ms})$ 时间内未收到任何下行字节。
3. **双路并发自愈动作**：
   - **动作 A（原连接试探）**：立即在疑似死链上发送一帧随机长度 `CARRIER_CHAFF (Flags = FLAG_ACK_REQ)`；
   - **动作 B（新请求对冲隔离）**：立即将该承载连接置为 `SUSPECT`（暂停接纳新子流），并行唤醒或新建一条干净承载连接接管所有新进入的用户请求（用户刷新网页或新开应用**秒通无需等待旧连接超时**）；
   - **动作 C（快速裁决与无损重试）**：若发出 `FLAG_ACK_REQ` 后 `1000 ms` 内仍无任何字节返回，立即强制销毁旧套接字（`TCP RST` 本地清理），并将上面尚未收到任何下行字节（`rx_bytes == 0`，具备天然重连幂等性）的挂起 `STREAM_OPEN` 自动迁移至新连接重发！
4. **操作系统网络事件直通联动（Netlink / IP Helper Hook）**：
   - 监听 Linux `NETLINK_ROUTE`（`RTM_NEWADDR` / `RTM_DELADDR` / 默认路由变更）。一旦检测到路由器 `pppoe-wan` 重拨变更公网 IP，**`0 ms` 立即废弃绑定旧源 IP 的全部 TCP 承载连接并重建连接池**，实现重拨后全屋无感秒级复网。

---

## 四、服务端工业级高并发与抗攻击稳定性工程

公网服务端长期暴露于全网扫描器、审查主动探测洪泛及异常慢速连接之下，必须保证**控制面永不雪崩、正常认证用户资源永远优先**。

### 4.1 Pre-Auth 零堆内存分配流水线（Zero-Heap Pre-Auth）

- 新 TCP 连接 `accept()` 后，仅借用 Worker 线程绑定的固定 `4 KB` 栈/池化临时读缓冲读取首个握手包；
- 在 `Veil-CH-Auth`（`BLAKE3` + 时间窗 + 防重放校验）**完全通过之前，服务端绝不在堆上初始化完整的 `VeilSession`、多路复用表或子流哈希表**；
- 即使遭受每秒 `50,000` 次伪造握手扫描，认证筛查仅消耗单核约 `1.5%` 的 `BLAKE3` 算力与零 GC/堆碎片压力。

### 4.2 固定 `8 MB` 无锁时间切片双缓冲防重放器（Constant-Memory Replay Filter）

传统基于 `HashMap<Nonce, Timestamp>` 的防重放缓存会在高频握手攻击下无限膨胀直至撑爆服务端内存，且过期清理锁竞争严重。

`SS-Veil` 采用**固定内存双缓冲缓存行对齐布隆过滤器（Time-Sliced Dual Blocked-Bloom Filter）**：
- 维护两个固定大小为 **`4 MB`**（$2^{25}$ bits，按 64-Byte CPU Cache Line 分块）的原子位数组 `Bucket_Active` 与 `Bucket_Previous`；
- 每 `120 秒`（大于 $\pm 90\text{s}$ 允许时钟偏差窗口）后台无锁轮换一次：清空最老的 `Bucket_Previous` 作为新的 `Bucket_Active`；
- 查询时并发检查 `Active | Previous`，插入时通过单次缓存行内的原子 `AtomicU64::fetch_or` 置位 `Bucket_Active`；
- **稳定性保证**：在单窗口 **200 万次握手** 负载下误判率 $< 10^{-7}$，且无论遭遇多大规模攻击，**内存占用永远恒定为 `8.00 MB`，零锁阻塞、零内存增长**。

### 4.3 回落网关「舱壁隔离」机制（Fallback Bulkhead — 防探测洪泛借刀杀人）

> **关键实战隐患**：在借用源站模式（Mode B）或反代真站模式（Mode A）下，若攻击者每秒发起 10,000 次伪造握手触发服务端回落，无保护的服务端会向源站 `dest` 发起 10,000 条并发连接——不仅瞬间耗尽服务端文件描述符（`EMFILE`）导致正常代理用户断网，还会导致源站 `dest` 将代理 VPS IP 当作 DDoS 攻击者直接拉黑！

`SS-Veil` 实施严格的**认证优先舱壁隔离（Auth-First Resource Partitioning）**：

1. **文件描述符（FD）硬配额隔离**：
   - 启动时自动提升 `RLIMIT_NOFILE`（建议 `>= 65535`），其中 **`85%` 的句柄池专供通过认证的 `SS-Veil` 会话使用**；
   - 未认证回落网关全局并发硬上限默认限制为 `max_fallback_concurrent = 256`，单来源 `/24` IPv4（或 `/48` IPv6）子网并发回落上限为 `8` 条，并配令牌桶速率限制（如全局 `40 conn/s`）。
2. **过载拟态优雅降级**：
   - 日常低频主动探测（每秒数次至数十次）100% 享受完整源站透传/真站服务；
   - 当遭遇大规模恶意连接洪泛触发舱壁上限时，超额未认证连接按真实高负载 Nginx 行为延迟关闭或返回标准 TLS `internal_error` / HTTP `503`，**既保护了 Mode B 借用源站不被打爆，又确保已认证用户在攻击期间 0 丢包、0 断流**。

### 4.4 全状态机超时矩阵、UDP 配额淘汰与 SSRF 安全护栏

服务端对所有资源施加确定性生命周期边界，消灭一切“幽灵句柄泄漏”：

| 资源/状态阶段 | 默认超时 / 配额上限 | 回收动作 |
| :--- | :---: | :--- |
| **Pre-Auth 首包读取** | `5s`（对齐 Web 前端标准） | 超时未收齐 `ClientHello` 直接回收句柄 |
| **空闲承载连接 (Idle Carrier)** | `120s ~ 180s` 随机抖动 | 发送标准 TLS `close_notify` 后优雅关闭 |
| **TCP 子流半关闭 (`FIN_WAIT`)** | `15s` | 单向 `STREAM_FIN` 后对端迟迟不关则发送 `STREAM_RST` 回收子流槽位 |
| **UDP Full-Cone 关联表** | DNS `53` 端口 `20s`；常规 UDP `180s`；单用户上限 `256` 个关联 | 超出上限按 **O(1) LRU（最近最少使用）** 自动淘汰最老空闲 UDP Socket |
| **出站拨号 SSRF 安全护栏** | 默认强制启用 `block_private_outbound = true` | 服务端在解析与连接 `SS_TargetAddr` 时，**内核级拦截回环、局域网与云厂商元数据地址**（`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`::1`、`fc00::/7`），防止密钥意外泄露后攻击者探测服务端内网或窃取云主机 IAM 凭据 |
| **零断流平滑热更新** | `SO_REUSEPORT` + `SIGTERM` 优雅排空 | 新进程无缝接管监听端口，旧进程向活跃承载连接广播 `CARRIER_GOAWAY` 并等待存量流自然结束后退出 |
