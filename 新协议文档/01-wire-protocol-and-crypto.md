# 01. `SS-Veil (SSV/1.0)` 密码学架构与二进制帧格式规范

本文档定义 `SS-Veil` 的底层密码学原语、零特征握手认证算法、会话密钥绑定流程以及内层 `Veil-Frame` 二进制线速协议格式。所有多字节整数统一采用**网络字节序（Big-Endian）**。

---

## 一、SS-2022 基因继承与密钥派生体系

`SS-Veil` 延续了 **Shadowsocks-2022 (SIP022)** 的极简对称密码学路线：客户端与服务端无需维护繁重的客户端 X.509 证书链，仅依靠高熵预共享对称密钥与 `BLAKE3` 密钥派生函数（KDF）完成认证与会话建立。

### 1.1 密钥层级定义

| 密钥名称 | 长度 | 编码格式 | 作用说明 |
| :--- | :---: | :---: | :--- |
| **`iPSK` (Identity PSK)** | 32 Bytes (256-bit) | 标准 Base64 (44 字符) | 节点级主身份预共享密钥（必选）。单用户模式下直接作为唯一根密钥；多用户模式下保护外层隐式令牌载荷。 |
| **`uPSK` (User PSK)** | 32 Bytes (256-bit) | 标准 Base64 (44 字符) | 用户级预共享密钥（多租户可选）。用于实现 `O(1)` 时间复杂度的多用户区分、独立流量审计与配额吊销。 |

> **高熵强约束**：服务端启动时必须校验解码后的 `iPSK` 与 `uPSK` 严格等于 32 字节（256-bit CSPRNG 生成），拒绝弱口令字符串直接派生（彻底消除字典离线爆破风险，与 SIP022 安全基线一致）。

### 1.2 启动期预计算密钥树（Precomputed Key Schedule）

为确保服务端在遭受每秒数万次连接扫描时保持纳秒级处理能力，以下派生密钥在**进程启动或配置热重载时一次性预计算并驻留内存**：

```text
# 1. ClientHello 令牌流加密基密钥
K_enc_base = BLAKE3_DeriveKey("ss-veil-v1-ch-enc-base", iPSK)          # 32 Bytes

# 2. ClientHello 令牌 MAC 基密钥
K_mac_base = BLAKE3_DeriveKey("ss-veil-v1-ch-mac-base", iPSK)          # 32 Bytes

# 3. 认证密钥 AuthKey 与 24-bit 用户索引提示 uid_hint
- 单用户模式 (MultiUser = false):
    AuthKey  = K_mac_base                                              # 32 Bytes
    uid_hint = CSPRNG(3)                                               # 每次握手随机生成 3 字节

- 多用户模式 (MultiUser = true, 针对每个用户 uPSK_i):
    AuthKey_i  = BLAKE3_Keyed(K_mac_base, uPSK_i)                      # 32 Bytes
    uid_hint_i = Trunc24(BLAKE3_DeriveKey("ss-veil-v1-uid-hint", uPSK_i)) # 3 Bytes (存入哈希表)
```

---

## 二、零特征隐式握手认证 (`Veil-CH-Auth`)

### 2.1 为什么选择 `ClientHello.legacy_session_id`

在 TLS 1.3 标准（RFC 8446 §4.1.2 与附录 D.4 中间盒兼容模式）中，所有现代主流浏览器（Chrome、Edge、Firefox、Safari）发起的 TLS 1.3 `ClientHello` 均包含：
- `random`：32 字节密码学真随机数（注：TLS 1.3 已废弃前 4 字节明文时间戳，全 32 字节均为均匀随机）；
- `legacy_session_id`：**固定 32 字节伪随机字节序列**。

`SS-Veil` 将认证令牌无痕编码进 `legacy_session_id` 的 32 字节内，使得整个 `ClientHello` 报文在长度、字段分布、熵值、扩展顺序及 JA3/JA4 指纹上与真实 Chrome/Firefox 浏览器**逐比特同分布**。

### 2.2 32 字节隐式令牌二进制布局

客户端首先使用 CSPRNG 生成 32 字节 `ClientHello.random`（记为 $R_c$），随后构造 16 字节明文令牌块 $P$：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        unix_ts (32 bits)                      |  Bytes 0..3
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|ver(4) |flg(4) |              uid_hint (24 bits)               |  Bytes 4..7
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                     nonce_salt (64 bits)                      +  Bytes 8..15
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`unix_ts` (4 Bytes, `u32`)**：客户端当前 UTC Unix 秒级时间戳（服务端默认允许 $\pm 90$ 秒时钟偏差窗口）。
- **`ver` (高 4 bits)**：协议主版本号，`SSV/1.0` 固定为 `0x1`。
- **`flg` (低 4 bits)**：
  - `bit 0` (`0x01`)：`FLAG_MULTI_USER`，置 `1` 表示启用 `uPSK` 多用户检索；置 `0` 表示单用户模式；
  - `bit 1` (`0x02`)：`FLAG_INNER_AEAD`，置 `1` 表示经由 CDN/七层反代，强制启用内层独立 AEAD 加密；
  - `bits 3..2`：流量塑形档位协商提示（`00` 标准 Web、`01` 强混淆高抖动、`10` 游戏低延迟优先）。
- **`uid_hint` (3 Bytes, `u24`)**：多用户模式下为预计算的 `uid_hint_i`；单用户模式下填充 3 字节真随机数。
- **`nonce_salt` (8 Bytes)**：每次连接生成的 64-bit 真随机盐值。

### 2.3 Encrypt-then-MAC 令牌生成算法（客户端）

```text
# 步骤 1：基于本次握手的 32B ClientHello.random (R_c) 生成一次性流掩码 Pad16
Pad16 = Trunc128(BLAKE3_Keyed(K_enc_base, R_c))                        # 16 Bytes

# 步骤 2：加密明文块 P 得到密文前半段 C
C = P XOR Pad16                                                        # 16 Bytes

# 步骤 3：绑定上下文计算认证标签 Tag（防御篡改、降级与跨站重放）
# 其中 SNI_Bytes 为 server_name 扩展域名原文，KeyShare_PubKey 为客户端首个 ECDHE/PQ 混合公钥字节
Transcript_Bind = R_c || C || uint16_be(len(SNI_Bytes)) || SNI_Bytes || KeyShare_PubKey
Tag = Trunc128(BLAKE3_Keyed(AuthKey, Transcript_Bind))                 # 16 Bytes

# 步骤 4：拼装 32 字节 legacy_session_id
ClientHello.legacy_session_id = C || Tag                               # 16B + 16B = 32 Bytes
```

### 2.4 服务端 `< 500 ns` 常数时间 `O(1)` 校验算法

服务端在接收到首个 TCP/QUIC 负载并解析出 TLS `ClientHello` 后，**不分配任何会话级堆内存**，直接在栈上执行以下 5 步流水线：

1. **防重放快速拦截**：取重放键 `ReplayKey = R_c[0..16] || Tag`（32 Bytes）查询双缓冲重放过滤器。若已存在，立即标记为 `UNAUTHENTICATED` 并转入回落网关。
2. **一次性掩码还原**：计算 `Pad16 = Trunc128(BLAKE3_Keyed(K_enc_base, R_c))`，执行 `P = C XOR Pad16`。
3. **版本与时间窗校验**：检查 `(P.ver_flg >> 4) == 0x1` 且 `abs(now_sec - P.unix_ts) <= 90`。
4. **`O(1)` 用户密钥定位**：
   - 若 `FLAG_MULTI_USER == 0`，使用 `K_mac_base`；
   - 若 `FLAG_MULTI_USER == 1`，以 `P.uid_hint` 在只读哈希表中检索候选 `AuthKey` 列表（24-bit 空间在万级用户下桶平均长度 $\approx 1.0006$）。
5. **上下文绑定 MAC 校验与原子登记**：
   - 重新计算 `Expected_Tag = Trunc128(BLAKE3_Keyed(AuthKey, Transcript_Bind))`；
   - 使用常数时间比较 `ct_eq(Tag, Expected_Tag)`；
   - 校验通过后，将 `ReplayKey` **原子插入**重放过滤器（若并发插入发现已存在则同样拒绝），连接正式晋升为已认证 `SS-Veil` 承载通道。

> **不可区分性证明摘要（IND-\$-CPA）**：对于不知晓 `iPSK` 的任意多项式时间敌手（DPI / GFW），由于每次握手的 $R_c$ 为全新 256-bit 均匀随机量，`BLAKE3_Keyed` 作为伪随机函数（PRF）输出的 `Pad16` 与 `Tag` 均与均匀随机比特串计算不可区分；因此 `C || Tag` 在统计与密码学意义上均等同于 32 字节真随机数，且不存在任何跨连接关联性（即使同一用户连续发起 10,000 次握手，`uid_hint` 亦被每次全新的 `Pad16` 完全掩盖）。

---

## 三、服务端反向认证与单层/双层加密绑定

客户端认证服务端、防止主动中间人（Active MITM）骗取代理首包目标地址，是抗审查协议的核心安全边界。`SS-Veil` 针对不同部署模式提供严密的双向绑定：

### 3.1 握手期防中间人机制

```mermaid
sequenceDiagram
    participant C as SS-Veil Client (uTLS)
    participant S as SS-Veil Server
    participant D as 真实网站 / 借用源站 (Fallback)

    C->>S: TLS 1.3 ClientHello (R_c, legacy_session_id = C || Tag, KeyShare)
    alt Tag / 时间窗 / 重放校验失败 (普通访客或主动探测器)
        S->>D: 零时延透明桥接 / 本地真站 Web 处理
        D-->>C: 100% 真实证书 + 真实 HTTP/2 / HTTP/3 页面响应
    else 认证通过 (合法 SS-Veil 客户端)
        Note over S: Mode A: 使用自有合法 CA 证书签名<br/>Mode B: 使用由 AuthKey + R_c 派生种子的<br/>Ed25519/ECDSA 临时证书完成 TLS 1.3 握手
        S-->>C: ServerHello + {EncryptedExtensions, Certificate, CertVerify, Finished}
        Note over C: Mode A: 校验 CA 证书链 + 域名 SAN (+ 可选 SPKI Pin)<br/>Mode B: 校验临时证书公钥严格等于 KDF(AuthKey, R_c, R_s)<br/>若不匹配 -> 判定遭遇 MITM，发送普通 HTTP GET / 后正常关闭！
        C->>S: {ClientFinished} + {Veil-Preface + 0-RTT STREAM_OPEN 帧}
    end
```

- **Mode A（自有域名真站模式）**：客户端执行标准 Web PKI 证书链与域名校验（并支持配置 `pin_sha256` 锁定公钥指纹）。
- **Mode B（无域名借站拟态模式）**：由于 TLS 1.3 的 `Certificate` 与 `CertificateVerify` 均处于 `handshake_traffic_secret` 加密保护之下，旁路 DPI 无法观测证书内容（仅能看到密文记录长度，服务端自动填充证书扩展使其密文长度精确对齐目标源站 `dest` 的真实证书链长度）。服务端使用 `Seed_cert = BLAKE3_Keyed(AuthKey, R_c || ServerHello.random || "ssv-mode-b-cert")` 确定性派生临时签名密钥对。客户端在解密 `Certificate` 后立即验证该公钥：若遭遇中间人劫持，中间人无法伪造对应公钥，客户端**绝不发出任何代理目标地址**，而是伪装成普通浏览器发起一次常规 `GET / HTTP/2` 请求后优雅断开！

### 3.2 `TLS 1.3 Exporter` 会话绑定与加密层选择

TLS 1.3 握手完成后，双端调用 RFC 8446 §7.5 标准导出器接口提取基于完整握手转录哈希（Transcript Hash）的 64 字节主导出密钥：

```text
E_tls = TLS_Exporter("EXPORTER-ss-veil-v1", context="", length=64)
```

随后根据握手标志位 `FLAG_INNER_AEAD` 进入对应的加密数据面：

#### 模式一：直连单层加密直通（`crypto_layer = single-direct`，默认推荐）
- **适用场景**：客户端直连服务端 IP/域名，或经过四层 TCP/UDP 端口转发中转（外层 TLS 在 `SS-Veil` 服务端终结）。
- **连接序言（`Veil-Preface`，首包前 24 字节，0 额外 RTT）**：
  - 客户端在发送 `ClientFinished` 的同一系统调用（`writev`/`sendmsg`）中，紧随首个 TLS `0x17` 记录发送：
    - `ClientVerify (16B) = Trunc128(BLAKE3_Keyed(AuthKey, E_tls[0..32] || "c2s-bind"))`
    - `CarrierMeta (8B)`：`[MagicFlags(2B)][MaxStreams(2B)][RecvWindowKB(2B)][Reserved(2B)]`
    - 紧接着**在同一 TLS 记录内附带首个 `STREAM_OPEN` 帧（含目标地址与首包应用数据）**，实现真正的 **0-RTT 代理载荷捎带**！
  - 服务端校验 `ClientVerify` 无误后，在首个下行 TLS `0x17` 记录开头返回 `ServerVerify (16B) = Trunc128(BLAKE3_Keyed(AuthKey, E_tls[32..64] || "s2c-bind"))`。
- **性能收益**：后续所有 `Veil-Frame` 直接写入 TLS 1.3 记录层，由硬件加速的 `TLS_AES_128_GCM_SHA256` 或 `TLS_CHACHA20_POLY1305_SHA256`（以及 Linux 内核 `kTLS`）执行**唯一一次 AEAD 加密**，消除 100% 的内层重复加密开销！

#### 模式二：CDN / 七层反代端到端内层 AEAD（`crypto_layer = inner-aead`）
- **适用场景**：外层流量承载于 Cloudflare / 商业 CDN 的 HTTP/2 Extended CONNECT、gRPC 或分块流式 HTTP 请求之上，外层 TLS 在 CDN 边缘节点卸载。
- **加密构造（完全兼容 SS-2022 流式分块 AEAD 思想）**：
  - 客户端首包发送 32 字节随机 `ClientSalt`，服务端首包返回 32 字节随机 `ServerSalt`；
  - 派生上下行独立会话密钥：
    - `K_c2s = BLAKE3_DeriveKey("ss-veil-v1-inner-c2s", AuthKey || ClientSalt)`
    - `K_s2c = BLAKE3_DeriveKey("ss-veil-v1-inner-s2c", AuthKey || ServerSalt)`
  - 采用递增 96-bit Nonce 的 `AES-256-GCM` 或 `ChaCha20-Poly1305` 分块保护内层 `Veil-Frame`，确保 CDN 边缘节点无法窥探任何代理元数据与载荷。

---

## 四、`Veil-Frame` 内层二进制帧协议规范

在承载通道内部，所有控制、TCP 子流、UDP 数据报与流量塑形均统一抽象为紧凑的 **`Veil-Frame`** 结构，基础帧头仅占 **6 字节**（相比传统多路复用协议节省 50% 以上头部开销）。

### 4.1 通用帧头结构（6 Bytes + 可选填充长度）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| FrameType(8)  |   Flags (8)   |         StreamID (16)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        PayloadLen (16)        |   [Optional PadLen (16)]      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Payload (PayloadLen Bytes)                  |
+---------------------------------------------------------------+
|                   [Padding (PadLen Bytes)]                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`FrameType` (1 Byte)**：帧类型编码（`0x01` ~ `0x08`）。
- **`Flags` (1 Byte)**：
  - `0x01` (`FLAG_PADDED`)：置位时帧头第 7~8 字节存在 `PadLen (u16)`，帧尾附带 `PadLen` 字节的随机/零填充（因外层已有 TLS AEAD 加密，填充全 `0x00` 字节既无需消耗随机数 CPU，在线路上密文又完全随机不可区分！）；
  - `0x02` (`FLAG_FIN`)：捎带半关闭标志（允许在发送最后一帧数据时同步关闭写方向，省去独立 `STREAM_FIN` 帧）；
  - `0x04` (`FLAG_NODELAY`)：交互式高优先级流提示，指示对端禁用微距粘包等待立即刷出套接字；
  - `0x08` (`FLAG_ACK_REQ`)：仅用于 `CARRIER_CHAFF` 帧，请求对端立即回送一帧随机长度 `CARRIER_CHAFF`（用于按需死链活性探测）。
- **`StreamID` (2 Bytes, `u16`)**：
  - `0x0000` 保留给承载连接级控制帧（`CARRIER_GOAWAY`、`CARRIER_CHAFF`）；
  - 客户端发起的子流使用奇数 ID（`1, 3, 5, ..., 65535`），单条承载连接生命周期内单调递增不复用（耗尽前触发连接软轮转）。
- **`PayloadLen` (2 Bytes, `u16`)**：有效载荷字节数（`0 ~ 32768`，单帧上限 32 KB，便于嵌入式设备固定大小缓冲池零碎片分配）。

### 4.2 八大核心帧类型明细表

| 编码 | 帧名称 | `StreamID` | 载荷结构与语义说明 |
| :---: | :--- | :---: | :--- |
| `0x01` | **`STREAM_OPEN`** | 奇数 `>0` | **开启 TCP 代理子流（0-RTT 捎带载荷）**：<br/>载荷格式：`[InitWinKB(2B)][SS_TargetAddr][InitialPayload]`。<br/>其中 `SS_TargetAddr` 100% 兼容 Shadowsocks 规范：<br/>• `ATYP=0x01` (IPv4): `4B IP + 2B Port`<br/>• `ATYP=0x03` (Domain): `1B Len + Domain + 2B Port`<br/>• `ATYP=0x04` (IPv6): `16B IP + 2B Port`<br/>紧随目标地址后直接携带应用层首包（如内层 `ClientHello` 或 HTTP 请求）。 |
| `0x02` | **`STREAM_DATA`** | 奇数 `>0` | **子流双向数据帧**：携带最多 32 KB 纯应用层字节，可结合 `FLAG_PADDED` 与 `FLAG_FIN`。 |
| `0x03` | **`STREAM_FIN`** | 奇数 `>0` | **TCP 半关闭帧（Write EOF）**：PayloadLen = 0。映射为底层 `shutdown(SHUT_WR)`，完美保留标准 TCP 半关闭语义。 |
| `0x04` | **`STREAM_RST`** | 奇数 `>0` | **子流异常重置帧**：载荷为 `[ErrorCode(1B)]`（如 `0x01` 连接被拒、`0x02` DNS 失败、`0x03` 规则阻断、`0x04` 超时）。仅销毁当前子流，绝不影响同承载连接上的其他子流。 |
| `0x05` | **`STREAM_WINDOW`** | 奇数 `>0` | **流级背压信用增量帧**：载荷为 `[WindowIncrementBytes(4B, u32)]`。接收端消费缓冲区后回传信用值，防止高速服务端撑爆慢速局域网客户端/路由器内存。 |
| `0x06` | **`UDP_ASSOC_DATA`** | `AssocID (>0)` | **压缩头部 UDP 转发帧（Full-Cone NAT）**：<br/>载荷格式：`[UdpFlags(1B)][Optional SS_TargetAddr][DatagramPayload]`。<br/>• 当 `UdpFlags & 0x01 == 1`（首包或目标地址变更）：携带完整 `SS_TargetAddr` 并在双端缓存映射；<br/>• 当 `UdpFlags & 0x01 == 0`（同目标后续包）：**省略目标地址头**，每包节省 `7 ~ 25` 字节（对高频游戏与 QUIC UDP 包收益显著）！ |
| `0x07` | **`CARRIER_GOAWAY`** | `0x0000` | **承载连接无损软退役帧**：载荷为 `[LastAcceptedStreamID(2B)][Reason(1B)]`。收到后不再往该承载连接分配新子流，已有活跃子流继续正常收发直至自然结束，实现**零断流连接轮转**。 |
| `0x08` | **`CARRIER_CHAFF`** | `0x0000` | **掩护填充与按需活性探测帧**：载荷为任意长度全零字节（外层加密后呈高熵随机密文），接收端静默丢弃；若携带 `FLAG_ACK_REQ`，对端在 `0 ~ 15ms` 随机微抖动后回复一帧不同随机长度（`64 ~ 512B`）的 `CARRIER_CHAFF`。 |

### 4.3 `H3-QUIC` 模式下的原生映射优化

当底层承载运行在 **HTTP/3 (`QUIC v1`, RFC 9000 + RFC 9221)** 之上时，`SS-Veil` 自动省去冗余的队列管理层，利用 QUIC 原生传输特性：
1. **TCP 代理子流**：直接映射为独立的 **QUIC 双向流（Bidirectional Stream）**。流首部仅发送一次精简版 `STREAM_OPEN` 头（`[SS_TargetAddr]`），后续直接裸传原始数据字节（连 6 字节 `Veil-Frame` 头都在稳态阶段省去！），由 QUIC 内核直接提供无队头阻塞的流级流控与半关闭（FIN）。
2. **UDP 代理数据包**：优先通过 **RFC 9221 QUIC `DATAGRAM` 帧** 发送 `[AssocID(2B)][UdpFlags(1B)][Optional SS_TargetAddr][Payload]`。因为 QUIC Datagram 属于**不可靠加密数据报**，丢包不会触发重传阻塞，彻底根除传统「TCP 承载 UDP」导致的音视频卡顿与竞技游戏延迟跳变！
