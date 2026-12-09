//! `Veil-Frame` 6 字节紧凑二进制帧协议、Shadowsocks `ATYP` 寻址与三级零碎片缓冲池。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;

pub const FRAME_STREAM_OPEN: u8 = 0x01;
pub const FRAME_STREAM_DATA: u8 = 0x02;
pub const FRAME_STREAM_FIN: u8 = 0x03;
pub const FRAME_STREAM_RST: u8 = 0x04;
pub const FRAME_STREAM_WINDOW: u8 = 0x05;
pub const FRAME_UDP_ASSOC_DATA: u8 = 0x06;
pub const FRAME_CARRIER_GOAWAY: u8 = 0x07;
pub const FRAME_CARRIER_CHAFF: u8 = 0x08;

pub const FLAG_PADDED: u8 = 0x01;
pub const FLAG_FIN: u8 = 0x02;
pub const FLAG_NODELAY: u8 = 0x04;
pub const FLAG_ACK_REQ: u8 = 0x08;

pub const UDP_FLAG_HAS_ADDR: u8 = 0x01;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// 单帧最大有效载荷 (32 KB)
pub const MAX_FRAME_PAYLOAD: usize = 32 * 1024;
/// 单帧最大附加填充 (4 KB)
pub const MAX_FRAME_PADDING: usize = 4 * 1024;

/// 默认初始流级接收信用窗口 (2048 KB = 2 MB，冷启动低内存占用，高速流将按 BDP 自动倍增扩容)
pub const DEFAULT_INIT_WINDOW_KB: u16 = 2048;

/// 高速大流自适应 BDP 窗口上限 (16 MB：在 250ms 跨洋高延迟链路上单流理论上限达 512 Mbps，150ms 达 850+ Mbps)
pub const MAX_AUTO_WINDOW_BYTES: usize = 16 * 1024 * 1024;

/// 承载连接数据帧出站浅队列深度（8 帧：消除应用层队列堆积导致的队头阻塞，同时保持单核高吞吐）
pub const CARRIER_DATA_QUEUE_CAP: usize = 8;

/// 兼容 Shadowsocks 规范的目标地址 (`[ATYP][DST.ADDR][DST.PORT]`)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(dom, port) => {
                let bytes = dom.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err("目标域名长度超出 1..255 字节范围".to_string());
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// 解码目标地址，返回 `(TargetAddr, 消耗字节数)`
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), String> {
        if buf.is_empty() {
            return Err("空的目标地址头".to_string());
        }
        match buf[0] {
            ATYP_IPV4 => {
                if buf.len() < 7 {
                    return Err("IPv4 地址头截断".to_string());
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            ATYP_IPV6 => {
                if buf.len() < 19 {
                    return Err("IPv6 地址头截断".to_string());
                }
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(oct);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            ATYP_DOMAIN => {
                if buf.len() < 2 {
                    return Err("域名长度字节截断".to_string());
                }
                let dlen = buf[1] as usize;
                if dlen == 0 || buf.len() < 2 + dlen + 2 {
                    return Err("域名目标地址截断".to_string());
                }
                let dom = std::str::from_utf8(&buf[2..2 + dlen])
                    .map_err(|_| "目标域名包含非法 UTF-8 字节".to_string())?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
                Ok((Self::Domain(dom, port), 4 + dlen))
            }
            other => Err(format!("未知的 SS ATYP 类型: 0x{other:02x}")),
        }
    }
}

/// 内存与网络层传输的 `Veil-Frame`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VeilFrame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u16,
    pub payload: Vec<u8>,
    pub pad_len: u16,
}

impl VeilFrame {
    pub fn stream_open(
        stream_id: u16,
        init_win_kb: u16,
        target: &TargetAddr,
        initial_data: &[u8],
        pad_len: u16,
        nodelay: bool,
    ) -> Result<Self, String> {
        let mut payload = Vec::with_capacity(32 + initial_data.len());
        payload.extend_from_slice(&init_win_kb.to_be_bytes());
        target.encode_into(&mut payload)?;
        payload.extend_from_slice(initial_data);
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err("STREAM_OPEN 首包超出单帧上限".to_string());
        }
        let mut flags = if pad_len > 0 { FLAG_PADDED } else { 0 };
        if nodelay {
            flags |= FLAG_NODELAY;
        }
        Ok(Self {
            frame_type: FRAME_STREAM_OPEN,
            flags,
            stream_id,
            payload,
            pad_len,
        })
    }

    pub fn parse_stream_open(payload: &[u8]) -> Result<(u16, TargetAddr, &[u8]), String> {
        if payload.len() < 3 {
            return Err("STREAM_OPEN 载荷过短".to_string());
        }
        let init_win_kb = u16::from_be_bytes([payload[0], payload[1]]);
        let (target, consumed) = TargetAddr::decode(&payload[2..])?;
        let initial_data = &payload[2 + consumed..];
        Ok((init_win_kb, target, initial_data))
    }

    pub fn stream_data(
        stream_id: u16,
        data: Vec<u8>,
        pad_len: u16,
        fin: bool,
        nodelay: bool,
    ) -> Self {
        let mut flags = 0;
        if pad_len > 0 {
            flags |= FLAG_PADDED;
        }
        if fin {
            flags |= FLAG_FIN;
        }
        if nodelay {
            flags |= FLAG_NODELAY;
        }
        Self {
            frame_type: FRAME_STREAM_DATA,
            flags,
            stream_id,
            payload: data,
            pad_len,
        }
    }

    pub fn stream_fin(stream_id: u16) -> Self {
        Self {
            frame_type: FRAME_STREAM_FIN,
            flags: FLAG_FIN,
            stream_id,
            payload: Vec::new(),
            pad_len: 0,
        }
    }

    pub fn stream_rst(stream_id: u16, err_code: u8) -> Self {
        Self {
            frame_type: FRAME_STREAM_RST,
            flags: 0,
            stream_id,
            payload: vec![err_code],
            pad_len: 0,
        }
    }

    pub fn stream_window(stream_id: u16, increment_bytes: u32) -> Self {
        Self {
            frame_type: FRAME_STREAM_WINDOW,
            flags: 0,
            stream_id,
            payload: increment_bytes.to_be_bytes().to_vec(),
            pad_len: 0,
        }
    }

    pub fn udp_datagram(
        assoc_id: u16,
        target: Option<&TargetAddr>,
        datagram: &[u8],
        pad_len: u16,
    ) -> Result<Self, String> {
        let mut payload = Vec::with_capacity(24 + datagram.len());
        if let Some(addr) = target {
            payload.push(UDP_FLAG_HAS_ADDR);
            addr.encode_into(&mut payload)?;
        } else {
            payload.push(0x00);
        }
        payload.extend_from_slice(datagram);
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err("UDP 数据报超出 32KB 上限".to_string());
        }
        Ok(Self {
            frame_type: FRAME_UDP_ASSOC_DATA,
            flags: if pad_len > 0 {
                FLAG_PADDED | FLAG_NODELAY
            } else {
                FLAG_NODELAY
            },
            stream_id: assoc_id,
            payload,
            pad_len,
        })
    }

    pub fn parse_udp_datagram(payload: &[u8]) -> Result<(Option<TargetAddr>, &[u8]), String> {
        if payload.is_empty() {
            return Err("空的 UDP_ASSOC_DATA 载荷".to_string());
        }
        let uflags = payload[0];
        if (uflags & UDP_FLAG_HAS_ADDR) != 0 {
            let (addr, consumed) = TargetAddr::decode(&payload[1..])?;
            Ok((Some(addr), &payload[1 + consumed..]))
        } else {
            Ok((None, &payload[1..]))
        }
    }

    pub fn carrier_goaway(last_stream_id: u16, reason: u8) -> Self {
        let mut payload = Vec::with_capacity(3);
        payload.extend_from_slice(&last_stream_id.to_be_bytes());
        payload.push(reason);
        Self {
            frame_type: FRAME_CARRIER_GOAWAY,
            flags: 0,
            stream_id: 0,
            payload,
            pad_len: 0,
        }
    }

    pub fn parse_carrier_goaway(payload: &[u8]) -> Option<(u16, u8)> {
        if payload.len() < 2 {
            return None;
        }
        let last_sid = u16::from_be_bytes([payload[0], payload[1]]);
        let reason = payload.get(2).copied().unwrap_or(0);
        Some((last_sid, reason))
    }

    pub fn carrier_chaff(chaff_bytes: usize, ack_req: bool) -> Self {
        let len = chaff_bytes.min(MAX_FRAME_PADDING);
        Self {
            frame_type: FRAME_CARRIER_CHAFF,
            flags: if ack_req { FLAG_ACK_REQ } else { 0 },
            stream_id: 0,
            // 外层由 TLS 1.3 AEAD 加密，填充 0x00 在网线上即为不可区分密文，且省去 CSPRNG 开销
            payload: vec![0u8; len],
            pad_len: 0,
        }
    }

    /// 序列化至字节流（6 字节基础头 + 可选 2 字节 PadLen + Payload + 全零填充）
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let has_pad = self.pad_len > 0;
        let flags = if has_pad {
            self.flags | FLAG_PADDED
        } else {
            self.flags & !FLAG_PADDED
        };
        let plen = self.payload.len() as u16;
        out.reserve(8 + self.payload.len() + self.pad_len as usize);
        out.push(self.frame_type);
        out.push(flags);
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&plen.to_be_bytes());
        if has_pad {
            out.extend_from_slice(&self.pad_len.to_be_bytes());
        }
        out.extend_from_slice(&self.payload);
        if has_pad {
            out.resize(out.len() + self.pad_len as usize, 0u8);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode_into(&mut v);
        v
    }
}

/// 流式零碎片 `Veil-Frame` 解码器
pub struct FrameDecoder {
    buf: Vec<u8>,
    read_pos: usize,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(32 * 1024),
            read_pos: 0,
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        if self.read_pos > 0 && self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 32 * 1024 {
            self.buf.drain(0..self.read_pos);
            self.read_pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    pub fn next_frame(&mut self) -> Result<Option<VeilFrame>, String> {
        let avail = &self.buf[self.read_pos..];
        if avail.len() < 6 {
            return Ok(None);
        }
        let frame_type = avail[0];
        if !(FRAME_STREAM_OPEN..=FRAME_CARRIER_CHAFF).contains(&frame_type) {
            return Err(format!("收到未知的 Veil-Frame 类型: 0x{frame_type:02x}"));
        }
        let flags = avail[1];
        let stream_id = u16::from_be_bytes([avail[2], avail[3]]);
        let payload_len = u16::from_be_bytes([avail[4], avail[5]]) as usize;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(format!("帧载荷超出 32KB 上限: {payload_len}"));
        }

        let has_pad = (flags & FLAG_PADDED) != 0;
        let hdr_len = if has_pad { 8 } else { 6 };
        if avail.len() < hdr_len {
            return Ok(None);
        }
        let pad_len = if has_pad {
            u16::from_be_bytes([avail[6], avail[7]]) as usize
        } else {
            0
        };
        if pad_len > MAX_FRAME_PADDING * 4 {
            return Err(format!("帧填充长度异常: {pad_len}"));
        }

        let total_len = hdr_len + payload_len + pad_len;
        if avail.len() < total_len {
            return Ok(None);
        }

        let payload = avail[hdr_len..hdr_len + payload_len].to_vec();
        self.read_pos += total_len;
        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        }

        Ok(Some(VeilFrame {
            frame_type,
            flags,
            stream_id,
            payload,
            pad_len: pad_len as u16,
        }))
    }
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// 面向嵌入式路由器的三级固定上限缓冲池 (`2KB / 16KB / 32KB`)，防止热路径堆碎片与 OOM
pub struct BoundedSlabPool {
    tier_s: Mutex<Vec<Vec<u8>>>,
    tier_m: Mutex<Vec<Vec<u8>>>,
    tier_l: Mutex<Vec<Vec<u8>>>,
    max_per_tier: (usize, usize, usize),
}

impl BoundedSlabPool {
    pub fn new_with_budget_mb(budget_mb: usize) -> Self {
        let total_bytes = budget_mb.max(2) * 1024 * 1024;
        // 10% 给 2KB 小包，40% 给 16KB 常规块，50% 给 32KB 大流量块
        let max_s = ((total_bytes / 10) / 2048).max(16);
        let max_m = ((total_bytes * 4 / 10) / 16384).max(16);
        let max_l = ((total_bytes / 2) / 32768).max(8);
        Self {
            tier_s: Mutex::new(Vec::with_capacity(max_s.min(64))),
            tier_m: Mutex::new(Vec::with_capacity(max_m.min(64))),
            tier_l: Mutex::new(Vec::with_capacity(max_l.min(32))),
            max_per_tier: (max_s, max_m, max_l),
        }
    }

    pub fn checkout(&self, needed: usize) -> Vec<u8> {
        if needed <= 2048 {
            if let Ok(mut g) = self.tier_s.lock() {
                if let Some(mut b) = g.pop() {
                    b.resize(needed, 0);
                    return b;
                }
            }
            vec![0u8; needed.max(2048)]
        } else if needed <= 16384 {
            if let Ok(mut g) = self.tier_m.lock() {
                if let Some(mut b) = g.pop() {
                    b.resize(needed, 0);
                    return b;
                }
            }
            vec![0u8; needed.max(16384)]
        } else {
            if let Ok(mut g) = self.tier_l.lock() {
                if let Some(mut b) = g.pop() {
                    b.resize(needed, 0);
                    return b;
                }
            }
            vec![0u8; needed.max(32768)]
        }
    }

    pub fn checkin(&self, mut buf: Vec<u8>) {
        let cap = buf.capacity();
        buf.clear();
        if (2048..16384).contains(&cap) {
            if let Ok(mut g) = self.tier_s.lock() {
                if g.len() < self.max_per_tier.0 {
                    g.push(buf);
                }
            }
        } else if (16384..32768).contains(&cap) {
            if let Ok(mut g) = self.tier_m.lock() {
                if g.len() < self.max_per_tier.1 {
                    g.push(buf);
                }
            }
        } else if cap >= 32768 {
            if let Ok(mut g) = self.tier_l.lock() {
                if g.len() < self.max_per_tier.2 {
                    g.push(buf);
                }
            }
        }
    }
}

/// 判断 `TcpListener::accept()` 错误是否属于单个客户端瞬态断连（无需 sleep 退避）；
/// 若返回 `false`（如 `EMFILE` / `ENFILE` / `ENOMEM` 资源耗尽），调用方必须 `sleep` 退避以免占满 CPU 忙等。
pub fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
}

/// 为 `SS-Veil` 承载 TCP 套接字统一配置低延迟、死链保活、内核未发送队列水位与 BBR 拥塞控制：
/// - `TCP_NODELAY = 1`
/// - `SO_KEEPALIVE = 1`（Linux: `keepidle=45s, keepintvl=15s, keepcnt=3`，兜底纯空闲期死连接回收）
/// - `TCP_USER_TIMEOUT = 18000ms`（Linux: 已发数据 18 秒无 ACK 即由内核快速判定黑洞断开）
/// - `TCP_NOTSENT_LOWAT = 131072`（Linux: 限制内核发送缓冲中未发出的积压字节 <= 128KB，消除内核层队头阻塞）
/// - `TCP_CONGESTION = "bbr"`（Linux best-effort: 内核已加载 `tcp_bbr` 时显式启用 BBR 拥塞控制）
pub fn configure_carrier_tcp_socket(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of_val(&one) as libc::socklen_t,
            );
        }

        #[cfg(target_os = "linux")]
        unsafe {
            // 20s + 5s*3 = 35s 内提前探测并剔除静默老化的 NAT 死连接（早于家用光猫常见的 60s 老化阈值）
            let idle: libc::c_int = 20;
            let intvl: libc::c_int = 5;
            let cnt: libc::c_int = 3;
            let user_timeout_ms: libc::c_int = 12_000;
            // <linux/tcp.h> TCP_NOTSENT_LOWAT = 25 (全架构通用)
            const TCP_NOTSENT_LOWAT_OPT: libc::c_int = 25;
            let notsent_lowat: libc::c_int = 128 * 1024;

            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                &idle as *const _ as *const libc::c_void,
                std::mem::size_of_val(&idle) as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                &intvl as *const _ as *const libc::c_void,
                std::mem::size_of_val(&intvl) as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                &cnt as *const _ as *const libc::c_void,
                std::mem::size_of_val(&cnt) as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                &user_timeout_ms as *const _ as *const libc::c_void,
                std::mem::size_of_val(&user_timeout_ms) as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_NOTSENT_LOWAT_OPT,
                &notsent_lowat as *const _ as *const libc::c_void,
                std::mem::size_of_val(&notsent_lowat) as libc::socklen_t,
            );
            let bbr = b"bbr";
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                bbr.as_ptr() as *const libc::c_void,
                bbr.len() as libc::socklen_t,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veil_frame_roundtrip_with_padding_and_compressed_udp() {
        let target = TargetAddr::Domain("www.google.com".to_string(), 443);
        let f1 = VeilFrame::stream_open(1, 256, &target, b"GET /generate_204", 180, false).unwrap();
        let f2 = VeilFrame::udp_datagram(3, Some(&target), b"quic-pkt-1", 40).unwrap();
        let f3 = VeilFrame::udp_datagram(3, None, b"quic-pkt-2-compressed", 0).unwrap();

        let mut wire = Vec::new();
        f1.encode_into(&mut wire);
        f2.encode_into(&mut wire);
        f3.encode_into(&mut wire);

        let mut dec = FrameDecoder::new();
        // 模拟任意 TCP 分片逐段到达
        for chunk in wire.chunks(7) {
            dec.feed(chunk);
        }

        let d1 = dec.next_frame().unwrap().unwrap();
        let (win, addr, init) = VeilFrame::parse_stream_open(&d1.payload).unwrap();
        assert_eq!(win, 256);
        assert_eq!(addr, target);
        assert_eq!(init, b"GET /generate_204");
        assert_eq!(d1.pad_len, 180);

        let d2 = dec.next_frame().unwrap().unwrap();
        let (uaddr1, upkt1) = VeilFrame::parse_udp_datagram(&d2.payload).unwrap();
        assert_eq!(uaddr1, Some(target));
        assert_eq!(upkt1, b"quic-pkt-1");

        let d3 = dec.next_frame().unwrap().unwrap();
        let (uaddr2, upkt2) = VeilFrame::parse_udp_datagram(&d3.payload).unwrap();
        assert_eq!(uaddr2, None, "同关联后续 UDP 包应省略目标地址头");
        assert_eq!(upkt2, b"quic-pkt-2-compressed");
        assert!(dec.next_frame().unwrap().is_none());
    }
}
