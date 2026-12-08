# 02. 抗流量特征分析与反主动探测体系设计

`SS-Veil (SSV/1.0)` 的核心安全目标是：**对于链路上具备线速深度包检测（DPI）、统计机器学习流量分类能力以及全端口主动重放/篡改探测能力的审查系统，`SS-Veil` 的外部可观测行为与普通用户使用主流浏览器访问真实 HTTPS（HTTP/2 & HTTP/3）网站在语法、统计特征与交互状态机上不可区分。**

---

## 一、现代审查检测威胁模型解构

为避免局部修补式的“伪装”，`SS-Veil` 针对现代流量审查的三层检测漏斗逐层建立正交防线：

| 检测层级 | 典型审查技术手段 | 传统代理暴露的破绽（Tells） | `SS-Veil` 对应防御机制 |
| :--- | :--- | :--- | :--- |
| **L1 语法与指纹层** | 全随机熵检测、TLS `JA3/JA4/JA4S` 指纹库、证书链明文/长度审计、ALPN 校验 | 纯 SS 无 TLS 头直接触发高熵阻断；Go/Rust 默认 TLS 库指纹与浏览器迥异；自签证书或固定长度伪证书被识别 | Chrome/Firefox 原生 `uTLS` 栈（含 GREASE/扩展洗牌/PQ 混合密钥）+ `ServerHello` 源站镜像校准 |
| **L2 统计流量分析层** | `TLS-in-TLS` 嵌套握手包长分类器、首飞往返时序、单 TCP 超长寿命高并发检测、周期心跳自相关分析 | 内层 `ClientHello (517B)` $\rightarrow$ `Cert (4500B)` 穿透外层密文长度；单连接存活数小时并发百流；固定 `30.0s` 心跳包 | **三阶段自适应流量塑形**（前 $N$ 帧桶量化与拆分 + 稳态零开销）+ **拟态浏览器连接池软轮转** + **零空闲心跳** |
| **L3 主动探测与重放层** | 捕获首包延迟重放、篡改握手后首个 `0x17` 密文比特、明文 HTTP/TLS1.2 降级试探、Slowloris 慢速试探 | 重放或篡改后直接发 `TCP RST` 或静默超时，与真实 Nginx/Caddy 返回网页或标准 TLS `Alert(20)` 的行为不同 | **常数时间 `<500ns` 隐式校验 + 零差异真站/源站透明桥接 + 原生标准 TLS 记录栈错误响应** |

---

## 二、双模外层网站拟态架构（Mode A & Mode B）

`SS-Veil` 在同一套密码学内核之上支持两种部署形态，兼顾**拥有独立域名的高稳态场景**与**仅持裸 IP 的零域名部署场景**。

### 2.1 Mode A：自有域名真站共生模式（主推长期高稳态方案）

服务端绑定真实域名并自动维护合法 CA 证书（Let's Encrypt / ZeroSSL ECDSA P-256 + RSA 双栈证书与 OCSP Stapling），同时监听 `TCP 443`、`UDP 443`（以及 `TCP 80` 自动 `301` 跳转 HTTPS）：

1. **真站业务同端口无缝分流**：
   - 当传入连接的 `ClientHello.legacy_session_id` 未通过 `SS-Veil` 校验时（普通人类访客、搜索引擎爬虫、Censys/Shodan 扫描器或审查机构主动探测器），连接**无需中断或重握手**，直接由同一个 TLS 监听器完成真实证书握手，并通过零拷贝内存管道或本地 Unix Domain Socket 交由真实 Web 服务（静态文档站、个人博客、企业官网或网盘前端）处理。
2. **`Alt-Svc` 协议升级自然闭环**：
   - 真站 HTTP 响应头天然携带 `Alt-Svc: h3=":443"; ma=86400`。因此当 `SS-Veil` 客户端在同一 IP:443 上同时或交替使用 `TCP/TLS 1.3 (h2)` 与 `UDP/QUIC (h3)` 时，完全符合真实浏览器先走 H2 再平滑升级/竞速 H3 的全网标准路径。

### 2.2 Mode B：无域名同域源站借用模式（Origin-Shadow 零域名方案）

当服务端仅有裸 IP、不具备域名时，`SS-Veil` 采用增强型源站影子拟态机制：

1. **严谨的借用源站（`dest`）准入自检**：
   - 推荐选择**同机房 / 同 ASN（往返延迟 `< 3 ms`）**、支持 `TLS 1.3 + X25519 + ALPN h2`、证书链稳定且非超大型公共门户的企业官网或静态资源站。
2. **启动期与周期性 `ServerHello` 特征自动校准（Origin Calibrator）**：
   - 传统伪装协议在认证通过后由代理服务端自行构造 `ServerHello`，容易因服务端 TLS 库的扩展排列顺序、是否发送兼容 `ChangeCipherSpec (0x14)` 记录、以及加密证书记录总长度与真实 `dest` 不一致而暴露 `JA4S` 指纹。
   - `SS-Veil` 服务端在启动时及每 6 小时自动向 `dest` 发起一次真实浏览器握手探测，精确采集并克隆以下参数模板：
     - `dest` 首选的 `cipher_suite`（如 `0x1301 TLS_AES_128_GCM_SHA256`）；
     - `ServerHello` 扩展出现顺序与 `middlebox_compat_mode`（是否回送 `0x14` CCS 记录）；
     - `dest` 从 `EncryptedExtensions` 到 `ServerFinished` 的**加密握手记录字节分布序列 $L_{\text{origin}}$**。
   - 当合法 `SS-Veil` 客户端接入时，服务端通过调整临时 X.509v3 证书中的扩展填充字节，使握手期发出的 TLS 密文记录长度精确拟合 $L_{\text{origin}}$（偏差控制在 $\pm 16$ 字节以内），彻底消除旁路观察者的握手尺寸区分器。
3. **未认证流量双向零拷贝透明中继**：
   - 一旦首包校验未通过，服务端立即向 `dest:443` 建立直连 TCP 连接，将刚刚收到的原始 `ClientHello` 原封不动转发给 `dest`，并利用 Linux `splice()` 进行双向字节透传——审查探测器实质上是在**与真实的 `dest` 服务器直接对话**，获得 100% 合法的 CA 证书链、OCSP 响应、HTTP/2 页面与原生的连接超时行为。

---

## 三、客户端协议栈指纹完美对齐（Browser Stack Fidelity）

`SS-Veil` 客户端禁止直接使用语言标准库（如原生 `rustls` 默认配置或 Go `crypto/tls` 默认参数）裸连公网，必须通过拟态指纹层对齐真实主流客户端：

1. **TLS 1.3 `ClientHello` 完整克隆（基于 BoringSSL / uTLS 模板）**：
   - 默认内置并随版本更新 `Chrome_Latest`、`Firefox_Latest`、`Safari_iOS_Latest` 三套精确模板；
   - 完整复现 Chrome **TLS 扩展随机洗牌（Extension Permutation）**、**GREASE 值随机注入**、`compress_certificate`（Brotli 证书压缩）、`alps`（Application-Layer Protocol Settings）以及后量子混合密钥协商 **`X25519MLKEM768` (`0x11ec`)**；
   - 支持 **ECH（Encrypted ClientHello）**：在支持 ECH 的 CDN 或前端场景下，外层明文 SNI 仅展示公共外层域名，彻底隐藏真实业务域名。
2. **HTTP/3 (QUIC) 指纹对齐**：
   - QUIC Initial 包填充严格遵循 RFC 9000 `>= 1200 Bytes` 规范，Transport Parameters 编码顺序、初始流控窗口参数及 GREASE Transport Parameter 与 Chrome `quiche` 栈保持一致。

---

## 四、抗统计流量特征分析：三阶段自适应塑形引擎

即便外层 TLS 握手无懈可击，若不对内层载荷形态加以治理，内层代理的 HTTPS 握手（`TLS-in-TLS`）与长连接行为仍会被基于包长序列与到达时间间隔（IAT）的随机森林/CNN 分类器识别。

`SS-Veil` 设计了**分阶段自适应流量塑形状态机（Phase-Aware Stochastic Shaper）**，在**消除指纹**与**满速吞吐**之间取得工程最优解：

```mermaid
stateDiagram-v2
    [*] --> Phase0_Preface: 新承载连接建立 (Carrier Open)
    Phase0_Preface --> Phase1_Handshake: 首飞帧桶量化模拟 H2 SETTINGS + HEADERS
    Phase1_Handshake --> Phase2A_Bulk: 子流累计传输 > 32KB 且连续大包 (视频/下载)
    Phase1_Handshake --> Phase2B_Interactive: 识别为稀疏小包 / 携带 FLAG_NODELAY (SSH/游戏/DNS)
    Phase2A_Bulk --> Phase2A_Bulk: PadLen = 0 (MTU 满载直通，有效率 >98.5%)
    Phase2B_Interactive --> Phase2B_Interactive: 0ms 零延迟刷出 + 极小包离散桶掩护 [96B..224B]
```

### 4.1 Phase 0：连接首飞拟态（Carrier First-Flight Mimicry）
真实浏览器完成 TLS 握手后的首个加密记录必定包含 HTTP/2 连接序言（`PRI * HTTP/2.0...` + `SETTINGS` + `WINDOW_UPDATE` + 首个请求的 `HEADERS` 帧），总长度通常落在 `280 ~ 920 Bytes` 区间。
- `SS-Veil` 在承载连接发送 `Veil-Preface` + 首个 `STREAM_OPEN` 时，若合并长度不足目标采样值，自动置位 `FLAG_PADDED` 将首包对齐至从浏览器 H2 首请求经验分布采样的目标长度，杜绝裸露短短几十字节代理头的异常首包。

### 4.2 Phase 1：消除 `TLS-in-TLS` 嵌套握手特征（前 8 个双向块或前 16 KB）
每个新开启的 TCP 子流（`StreamID`）在前 `8` 个双向数据块内处于 **Phase 1 敏感塑形期**：
1. **内层上行 `ClientHello` 指纹打散**：
   - 当检测到子流首包以 `0x16 0x03 0x01` / `0x16 0x03 0x03`（内层 TLS 握手记录）开头时，避免原样输出典型的 `517B` 或 `1200~1550B` 单包长度：
   - 以 $50\%$ 概率通过**对数均匀分桶（Log-Uniform Buckets：`{416, 640, 896, 1184, 1408}` $\pm [0..31]$B 随机抖动）**向上填充；
   - 以 $50\%$ 概率将其拆分为 `2` 个紧邻的 `STREAM_DATA` 记录（模拟浏览器连续发送 `HEADERS` 与 `CONTINUATION/DATA` 帧）。
2. **内层下行 `ServerHello + Certificate` 突发重塑**：
   - 真实内层网站返回的 TLS 证书链通常产生 `3500 ~ 5800 Bytes` 的特征性单次突发响应；
   - 服务端下行塑形器将该突发重切分为不等长的 Web 资源响应块（例如切分为符合 HTTP/2 帧特征的随机分片组合，并在尾部混入 `64 ~ 384 Bytes` 的 `CARRIER_CHAFF` 掩护填充），同时施加 `0.2 ~ 1.5 ms` 的亚毫秒随机发送微抖动（对人类网页加载无任何体感延迟，但彻底瓦解基于固定包长序列转移矩阵的 `TLS-in-TLS` 检测器）。

### 4.3 Phase 2A & 2B：稳态高速归零开销与交互流零延迟保护
- **Phase 2A（大吞吐稳态期）**：当子流双向累计载荷超过 `32 KB`（内层 TLS 握手早已结束，进入纯加密视频流、网页大图或文件下载阶段），塑形器自动切换至 **零填充直通档（`PadLen = 0`）**，按标准 MTU 或 `4KB ~ 16KB` TLS 记录满载发送。因为真实浏览器从 HTTPS 网站下载静态资源或观看视频时同样是连续满载的 TLS `0x17` 记录，此时不加任何填充不仅**最像真实 Web 下载**，而且将带宽损耗降至 `< 1.5%`！
- **Phase 2B（交互式小包保护期）**：对于 SSH 终端、即时通讯信令或游戏控制流（单包 `< 96 Bytes` 且间隔稀疏），强制启用 `0 ms` 立即刷出（绝不引入攒包延迟），仅将极小包离散补齐至 `{96, 128, 160, 224}` 字节桶之一，防止基于精确字节数的按键侧信道推断。

### 4.4 拟态浏览器连接池与「零周期心跳」铁律
1. **拟态连接池并发模型（`2 ~ 6` 动态承载连接）**：
   - 模拟现代 Chromium 内核对同一 Web Origin / CDN 节点的并发连接习惯，维护 `2 ~ 6` 条活跃承载连接，单连接最大并发子流限制在 `16 ~ 32` 条。
   - **随机配额软退役（Randomized Soft-Rotation）**：每条承载连接在创建时随机抽取寿命上限 $T_{\text{life}} \sim \text{Uniform}(180\text{s}, 900\text{s})$ 与流量软配额 $B_{\text{quota}} \sim \text{Pareto}(24\text{MB}, 128\text{MB})$。达标后发送 `CARRIER_GOAWAY` 进入只排空不纳新状态，新请求平滑切入新连接，彻底消灭「单条 TCP 存活 24 小时传输数十 GB」的强代理特征。
2. **严禁固定周期心跳（Zero Periodic Keepalive）**：
   - 众多传统协议因默认每 `30.000s` 发送一次固定大小 Ping 包而被时间序列自相关算法一击即中。
   - `SS-Veil` **在连接完全无业务读写时保持 100% 静默**，空闲超时（随机 `60 ~ 180s`）后像真实浏览器一样发送标准 TLS `close_notify` 并正常挥手关闭；活性检测仅在**存在待响应业务数据却迟迟未收到回包时**按需触发（详见文档 `03`）。

---

## 五、全谱系反主动探测防御矩阵（Zero-Oracle Guarantee）

以下矩阵详列审查者可能实施的 8 类主动探测攻击以及 `SS-Veil` 服务端的精确响应行为，确保在所有维度上均实现**零预言机泄漏（Zero Behavioral Oracle）**：

| 编号 | 主动探测攻击手法 | 传统代理常见破绽 | `SS-Veil` 服务端精确行为表现 | 可观测区分度 |
| :---: | :--- | :--- | :--- | :---: |
| **P1** | **重放捕获的合法 `ClientHello`**（毫秒级立即重放或跨小时重放） | 若无防重放则进入代理等待状态；若有粗糙防重放则直接 `RST` 断开 | `< 500 ns` 命中双缓冲重放过滤器（或超出 $\pm 90\text{s}$ 时间窗），**零延迟转入 Mode A 真站 / Mode B 源站透明中继**，返回真实证书与网页 | **0（与普通访客完全一致）** |
| **P2** | **篡改 `legacy_session_id` 或 `KeyShare` 任意 1 比特** | 解密失败后关闭套接字或超时不响应 | `BLAKE3` 绑定标签校验不匹配，常数时间内无感落入真站/源站响应流程 | **0** |
| **P3** | **握手后密文篡改探测（Post-Handshake Bit-Flip）**：放行握手，篡改首个 `0x17` 密文包 1 比特 | 私有加密协议往往直接 `close()` 发 TCP `FIN/RST`，缺少标准 TLS Alert | 因外层使用**原生标准 TLS 1.3 记录栈**，AEAD 认证失败自动回送标准 RFC 8446 加密/明文 `Alert(fatal, bad_record_mac = 20)` 后正常 `FIN` | **0（与 Nginx / Cloudflare 完全一致）** |
| **P4** | **向 443 端口发送明文 `GET / HTTP/1.1`** | 解析 TLS 头失败直接踢掉连接 | 首字节非 `0x16` 直接回落：Mode A 返回真实 Web 服务器标准 `400 Plain HTTP request sent to HTTPS port`；Mode B 原样透传源站响应 | **0** |
| **P5** | **TLS 1.0 / 1.1 / 1.2 降级握手或非常规 ALPN 探测** | 强制仅支持 TLS 1.3 且报错码与 Web 服务不符 | 回落网关由真站 Web 服务或真实源站 `dest` 原生响应对应的 TLS 1.2 握手或标准 `protocol_version` Alert | **0** |
| **P6** | **Slowloris 慢速逐字节试探**（每秒发 1 字节 `ClientHello` 测超时阈值） | 代理特有的激进超时（如 `2s` 强断）暴露自身非标准 Web 服务器 | Pre-Auth 读取窗口对齐主流 Nginx `client_header_timeout`（或 Mode B 建立流式透传），且由独立前置限流器保护不占代理工作线程 | **0** |
| **P7** | **TCP 半关闭试探（发完部分握手包后发 `FIN`）** | 代理状态机异常崩溃或立即回 `RST` | 遵循标准 Linux Web 服务半关闭状态机正常排空并回 `FIN+ACK` | **0** |
| **P8** | **全网空间测绘资产指纹关联（Censys / FOFA / Quake）** | 暴露异常开放端口、默认自签证书 `Organization`、特定 HTTP 404 Banner | 公网仅开放 `443`（及可选 `80`）；全天 24 小时展示真实业务网站内容、真实 CA 证书及标准 HTTP 安全响应头 | **0** |
