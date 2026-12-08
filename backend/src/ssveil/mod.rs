//! ShadowVeil (`SS-Veil` / `SSV 1.0`) 协议完整实现。
//!
//! 模块划分：
//! - `crypto`: `iPSK/uPSK` + `BLAKE3` 预计算密钥树、`ClientHello.legacy_session_id` 零特征隐式认证、
//!   `TLS 1.3 Exporter` 双向会话绑定、CDN 内层 AEAD 以及恒定内存双缓冲防重放过滤器。
//! - `wire`: `Veil-Frame` 6 字节紧凑帧编解码、Shadowsocks `ATYP` 0-RTT 目标地址编码、
//!   压缩头部 UDP 关联帧与固定上限三级缓冲池。
//! - `shaper`: 消除 `TLS-in-TLS` 特征的三阶段自适应流量塑形引擎。
//! - `tls13`: 原生 RFC 8446 拟态浏览器 TLS 1.3 协议栈（GREASE / 扩展洗牌 / Mode A 真证书 & Mode B 校准临时证书）。
//! - `client`: 拟态浏览器连接池（`H2-TCP` + `H3-QUIC` 混合双栈熔断、双车道大象流隔离、按需死链探测与本地 SOCKS5/HTTP 混合桥接器）。
//! - `server`: Pre-Auth 零堆分配服务端、Mode A 真站 / Mode B 源站透明回落、舱壁限流防洪与 SSRF 安全护栏。

pub mod client;
pub mod crypto;
pub mod server;
pub mod shaper;
pub mod tls13;
pub mod wire;
