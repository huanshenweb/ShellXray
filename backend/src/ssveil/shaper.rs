//! `SS-Veil` 三阶段自适应流量塑形引擎（Phase-Aware Stochastic Traffic Shaper）。
//!
//! 设计目标：
//! - Phase 0 (首飞序言拟态)：将承载连接首个数据包对齐至真实浏览器 HTTP/2 `SETTINGS + HEADERS` 长度区间 `[320, 880]`；
//! - Phase 1 (内层握手消除)：在每条子流前 8 个分片（或前 16 KB）识别内层 TLS 握手 (`0x16 0x03`)，
//!   对上行 `ClientHello (~517B)` 执行对数分桶填充或双帧拆分，对下行 `ServerHello+Cert (~4500B)`
//!   执行不规则 Web 资源块切分 + `CARRIER_CHAFF` 掩护，彻底打碎 `TLS-in-TLS` 指纹；
//! - Phase 2A (高速稳态零开销)：子流传输超过 32 KB 后自动归零填充开销 (`PadLen = 0`)，有效率 > 98.5%；
//! - Phase 2B (交互式零延迟)：小包稀疏流 (`< 96B` 如 SSH/游戏控制) 强制 `0 ms` 刷出并离散填充至 `[96..224]` 字节桶。

use crate::ssveil::crypto::ShapingProfile;
use crate::ssveil::wire::{VeilFrame, MAX_FRAME_PADDING, MAX_FRAME_PAYLOAD};
use rand::Rng;

const PHASE1_PACKET_LIMIT: u32 = 8;
const PHASE1_BYTE_LIMIT: usize = 16 * 1024;
const BULK_THRESHOLD_BYTES: usize = 32 * 1024;

const HANDSHAKE_BUCKETS: [usize; 6] = [416, 640, 896, 1184, 1408, 1664];
const INTERACTIVE_BUCKETS: [usize; 4] = [96, 128, 160, 224];

/// 采样承载连接首飞目标字节长度（模拟 Chrome H2 Connection Preface + SETTINGS + Initial HEADERS）
pub fn sample_preface_target_len(profile: ShapingProfile) -> usize {
    let mut rng = rand::thread_rng();
    match profile {
        ShapingProfile::LowLatency => rng.gen_range(260..=460),
        ShapingProfile::Balanced => rng.gen_range(320..=820),
        ShapingProfile::Stealth => rng.gen_range(440..=980),
    }
}

/// 单条代理子流的自适应塑形状态机
#[derive(Debug, Clone)]
pub struct StreamShaper {
    profile: ShapingProfile,
    is_server_downlink: bool,
    chunks_seen: u32,
    bytes_seen: usize,
}

/// 塑形输出动作：一组待立即入队发送的 `VeilFrame` + 可选亚毫秒微抖动建议(微秒)
pub struct ShapedOutput {
    pub frames: Vec<VeilFrame>,
    pub jitter_micros: u64,
}

impl StreamShaper {
    pub fn new(profile: ShapingProfile, is_server_downlink: bool) -> Self {
        Self {
            profile,
            is_server_downlink,
            chunks_seen: 0,
            bytes_seen: 0,
        }
    }

    /// 计算 `STREAM_OPEN` 首帧的填充长度与 `nodelay` 标志
    pub fn plan_open_padding(&mut self, raw_open_len: usize, initial_data: &[u8]) -> (u16, bool) {
        self.chunks_seen = self.chunks_seen.saturating_add(1);
        self.bytes_seen = self.bytes_seen.saturating_add(initial_data.len());

        let mut rng = rand::thread_rng();
        if self.profile == ShapingProfile::LowLatency {
            let pad = if raw_open_len < 128 {
                (128 - raw_open_len) + rng.gen_range(0..=24)
            } else {
                rng.gen_range(0..=24)
            };
            return (pad.min(MAX_FRAME_PADDING) as u16, true);
        }

        let target = if looks_like_tls_handshake(initial_data) {
            pick_bucket_target(raw_open_len, &HANDSHAKE_BUCKETS, 31)
        } else {
            sample_preface_target_len(self.profile)
        };
        let pad = target.saturating_sub(raw_open_len).min(MAX_FRAME_PADDING);
        let nodelay = initial_data.len() < 160;
        (pad as u16, nodelay)
    }

    /// 对子流后续数据块进行三阶段自适应切分与桶填充
    pub fn shape_data(&mut self, stream_id: u16, data: &[u8], fin: bool) -> ShapedOutput {
        if data.is_empty() {
            return ShapedOutput {
                frames: if fin {
                    vec![VeilFrame::stream_fin(stream_id)]
                } else {
                    Vec::new()
                },
                jitter_micros: 0,
            };
        }

        let prev_bytes = self.bytes_seen;
        let prev_chunks = self.chunks_seen;
        self.chunks_seen = self.chunks_seen.saturating_add(1);
        self.bytes_seen = self.bytes_seen.saturating_add(data.len());

        // —— Phase 2A：高速大流量稳态期 (> 32 KB 且单包 >= 1024 B) -> 零填充直传 ——
        if prev_bytes >= BULK_THRESHOLD_BYTES && data.len() >= 1024 {
            let mut frames = Vec::new();
            let chunks: Vec<&[u8]> = data.chunks(16 * 1024).collect();
            for (idx, part) in chunks.iter().enumerate() {
                let is_last = idx + 1 == chunks.len();
                frames.push(VeilFrame::stream_data(
                    stream_id,
                    part.to_vec(),
                    0,
                    fin && is_last,
                    false,
                ));
            }
            return ShapedOutput {
                frames,
                jitter_micros: 0,
            };
        }

        // —— Phase 2B：交互式极小包 (< 96 B，如 SSH 敲击 / 游戏指令) -> 0ms 零延迟离散桶掩护 ——
        if self.profile == ShapingProfile::LowLatency
            || (prev_chunks > PHASE1_PACKET_LIMIT && data.len() < 96)
        {
            let pad = if data.len() < 96 {
                let target = pick_bucket_target(data.len(), &INTERACTIVE_BUCKETS, 12);
                target.saturating_sub(data.len())
            } else {
                0
            };
            let mut frames = Vec::new();
            let parts: Vec<&[u8]> = data.chunks(MAX_FRAME_PAYLOAD).collect();
            for (idx, part) in parts.iter().enumerate() {
                let is_last = idx + 1 == parts.len();
                frames.push(VeilFrame::stream_data(
                    stream_id,
                    part.to_vec(),
                    if is_last { pad as u16 } else { 0 },
                    fin && is_last,
                    true,
                ));
            }
            return ShapedOutput {
                frames,
                jitter_micros: 0,
            };
        }

        // —— Phase 1：敏感握手与前 N 帧塑形期 (消除 TLS-in-TLS 包长特征) ——
        let mut rng = rand::thread_rng();
        let in_phase1 = prev_chunks <= PHASE1_PACKET_LIMIT || prev_bytes <= PHASE1_BYTE_LIMIT;
        let is_tls_hs = looks_like_tls_handshake(data);

        if in_phase1 && (is_tls_hs || self.profile == ShapingProfile::Stealth) {
            // 情况 A：下行内层 ServerHello + Certificate 突发 (典型 1800 ~ 6500B) -> 不规则切分 + CHAFF
            if self.is_server_downlink && data.len() > 1400 {
                let mut frames = Vec::new();
                let mut offset = 0usize;
                while offset < data.len() {
                    let remain = data.len() - offset;
                    let slice_len = if remain > 1420 {
                        rng.gen_range(920..=1380).min(remain)
                    } else {
                        remain
                    };
                    let is_last = offset + slice_len >= data.len();
                    let pad = if is_last {
                        let target = pick_bucket_target(slice_len, &HANDSHAKE_BUCKETS, 48);
                        target.saturating_sub(slice_len).min(512) as u16
                    } else {
                        rng.gen_range(0..=36) as u16
                    };
                    frames.push(VeilFrame::stream_data(
                        stream_id,
                        data[offset..offset + slice_len].to_vec(),
                        pad,
                        fin && is_last,
                        false,
                    ));
                    offset += slice_len;
                }
                if self.profile == ShapingProfile::Stealth || rng.gen_bool(0.35) {
                    frames.push(VeilFrame::carrier_chaff(rng.gen_range(72..=280), false));
                }
                let jitter = rng.gen_range(150..=1100);
                return ShapedOutput {
                    frames,
                    jitter_micros: jitter,
                };
            }

            // 情况 B：上行内层 ClientHello (~450..1600B) -> 50% 双帧拆分，50% 对数桶量化填充
            if !self.is_server_downlink && (300..=1800).contains(&data.len()) && rng.gen_bool(0.5) {
                let split_at = rng.gen_range(160..data.len().saturating_sub(80).max(161));
                let pad1 = rng.gen_range(16..=88) as u16;
                let rem = data.len() - split_at;
                let target2 = pick_bucket_target(rem, &HANDSHAKE_BUCKETS, 32);
                let pad2 = target2.saturating_sub(rem).min(512) as u16;
                return ShapedOutput {
                    frames: vec![
                        VeilFrame::stream_data(
                            stream_id,
                            data[..split_at].to_vec(),
                            pad1,
                            false,
                            false,
                        ),
                        VeilFrame::stream_data(
                            stream_id,
                            data[split_at..].to_vec(),
                            pad2,
                            fin,
                            true,
                        ),
                    ],
                    jitter_micros: 0,
                };
            }

            // 常规 Phase 1 桶填充
            let mut frames = Vec::new();
            let parts: Vec<&[u8]> = data.chunks(16 * 1024).collect();
            for (idx, part) in parts.iter().enumerate() {
                let is_last = idx + 1 == parts.len();
                let pad = if is_last && part.len() < 1664 {
                    let target = pick_bucket_target(part.len(), &HANDSHAKE_BUCKETS, 31);
                    target.saturating_sub(part.len()).min(640) as u16
                } else {
                    0
                };
                frames.push(VeilFrame::stream_data(
                    stream_id,
                    part.to_vec(),
                    pad,
                    fin && is_last,
                    part.len() < 512,
                ));
            }
            return ShapedOutput {
                frames,
                jitter_micros: 0,
            };
        }

        // 默认过渡帧：轻度对齐，超出 1400B 不再附加冗余
        let mut frames = Vec::new();
        let parts: Vec<&[u8]> = data.chunks(16 * 1024).collect();
        for (idx, part) in parts.iter().enumerate() {
            let is_last = idx + 1 == parts.len();
            let pad = if is_last && in_phase1 && part.len() < 320 {
                rng.gen_range(16..=96) as u16
            } else {
                0
            };
            frames.push(VeilFrame::stream_data(
                stream_id,
                part.to_vec(),
                pad,
                fin && is_last,
                part.len() < 256,
            ));
        }
        ShapedOutput {
            frames,
            jitter_micros: 0,
        }
    }
}

#[inline]
pub fn looks_like_tls_handshake(buf: &[u8]) -> bool {
    buf.len() >= 5 && matches!(buf[0], 0x16 | 0x14) && buf[1] == 0x03 && buf[2] <= 0x04
}

fn pick_bucket_target(len: usize, buckets: &[usize], jitter_max: usize) -> usize {
    let mut rng = rand::thread_rng();
    let base = buckets
        .iter()
        .copied()
        .find(|&b| b >= len)
        .unwrap_or_else(|| len + rng.gen_range(32..=160));
    let jitter = if jitter_max > 0 {
        rng.gen_range(0..=jitter_max)
    } else {
        0
    };
    base + jitter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erases_inner_tls_client_hello_and_switches_to_zero_overhead_in_bulk() {
        let mut shaper = StreamShaper::new(ShapingProfile::Balanced, false);
        // 典型 517 字节内层 TLS ClientHello (0x16 0x03 0x01 ...)
        let mut inner_ch = vec![0u8; 517];
        inner_ch[0] = 0x16;
        inner_ch[1] = 0x03;
        inner_ch[2] = 0x01;

        let out = shaper.shape_data(1, &inner_ch, false);
        let wire_total: usize = out.frames.iter().map(|f| f.to_bytes().len()).sum();
        assert_ne!(
            wire_total,
            517 + 6,
            "内层 517B ClientHello 不能仅以固定 +6B 增量原样穿透"
        );

        // 推进超过 32KB 进入 Phase 2A 稳态下载
        let big = vec![0xaa; 40 * 1024];
        let _ = shaper.shape_data(1, &big, false);

        let steady = vec![0xbb; 8192];
        let out_steady = shaper.shape_data(1, &steady, false);
        assert_eq!(out_steady.frames.len(), 1);
        assert_eq!(out_steady.frames[0].pad_len, 0, "稳态大流量填充必须自动归零");
    }
}
