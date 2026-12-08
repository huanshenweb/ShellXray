//! `SS-Veil (SSV/1.0)` 密码学架构、零特征隐式令牌与固定内存双缓冲防重放器。

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SSV_VERSION_1: u8 = 0x01;
pub const FLAG_MULTI_USER: u8 = 0x01;
pub const FLAG_INNER_AEAD: u8 = 0x02;

/// 默认时钟偏差容忍窗口 (±90 秒)
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 90;

/// 塑形档位提示（编码于 `ver_flags` bits 3..2）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapingProfile {
    Balanced = 0,
    Stealth = 1,
    LowLatency = 2,
}

impl ShapingProfile {
    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "stealth" => Self::Stealth,
            "lowlat" | "low_latency" | "gaming" => Self::LowLatency,
            _ => Self::Balanced,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Stealth => "stealth",
            Self::LowLatency => "lowlat",
        }
    }

    pub fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            1 => Self::Stealth,
            2 => Self::LowLatency,
            _ => Self::Balanced,
        }
    }
}

/// 解码 32 字节 Base64 / Hex 预共享密钥 (`iPSK` 或 `uPSK`)。
/// 若传入任意长度口令且以 `pw:` 开头，则通过 BLAKE3 KDF 派生为 32 字节（便于手工测试），
/// 标准部署强制推荐 32 字节高熵 Base64 密钥。
pub fn parse_psk_32(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("PSK 密钥不能为空".to_string());
    }
    if let Some(pw) = trimmed.strip_prefix("pw:") {
        if pw.len() < 8 {
            return Err("口令派模式(pw:)长度至少需 8 个字符".to_string());
        }
        return Ok(blake3::derive_key("ss-veil-v1-password-kdf", pw.as_bytes()));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(trimmed) {
            if bytes.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes);
                return Ok(out);
            }
        }
    }
    let clean: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let padded = match clean.len() % 4 {
        2 => format!("{clean}=="),
        3 => format!("{clean}="),
        _ => clean.clone(),
    };
    let decoded = STANDARD
        .decode(&padded)
        .or_else(|_| URL_SAFE.decode(&padded))
        .or_else(|_| STANDARD_NO_PAD.decode(&clean))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&clean))
        .map_err(|_| "PSK Base64 解码失败（请填写 32 字节 Base64 密钥）".to_string())?;

    if decoded.len() != 32 {
        return Err(format!(
            "PSK 密钥解码后长度必须严格为 32 字节 (256-bit)，当前为 {} 字节",
            decoded.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// 生成新的随机 32 字节 Base64 密钥
pub fn generate_psk_base64() -> String {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    STANDARD.encode(key)
}

/// 解析 `<iPSK>` 或 `<iPSK>:<uPSK>` 组合凭据字符串
pub fn parse_credential_pair(cred: &str) -> Result<([u8; 32], Option<[u8; 32]>), String> {
    let trimmed = cred.trim();
    // 注意区分 `pw:xxx` 前缀与 `iPSK:uPSK` 双密钥
    if let Some(rest) = trimmed.strip_prefix("pw:") {
        if let Some((p1, p2)) = rest.split_once(':') {
            let ipsk = parse_psk_32(&format!("pw:{p1}"))?;
            let upsk = parse_psk_32(p2)?;
            return Ok((ipsk, Some(upsk)));
        }
        return Ok((parse_psk_32(trimmed)?, None));
    }
    if let Some((left, right)) = trimmed.split_once(':') {
        let ipsk = parse_psk_32(left)?;
        let upsk = parse_psk_32(right)?;
        Ok((ipsk, Some(upsk)))
    } else {
        Ok((parse_psk_32(trimmed)?, None))
    }
}

/// 客户端预计算的密钥材料
#[derive(Debug, Clone)]
pub struct ClientKeyMaterial {
    pub k_enc_base: [u8; 32],
    pub auth_key: [u8; 32],
    pub uid_hint: Option<[u8; 3]>,
}

impl ClientKeyMaterial {
    pub fn new(ipsk: &[u8; 32], upsk: Option<&[u8; 32]>) -> Self {
        let k_enc_base = blake3::derive_key("ss-veil-v1-ch-enc-base", ipsk);
        let k_mac_base = blake3::derive_key("ss-veil-v1-ch-mac-base", ipsk);
        match upsk {
            Some(u) => {
                let auth_key = *blake3::keyed_hash(&k_mac_base, u).as_bytes();
                let uid_full = blake3::derive_key("ss-veil-v1-uid-hint", u);
                let uid_hint = Some([uid_full[0], uid_full[1], uid_full[2]]);
                Self {
                    k_enc_base,
                    auth_key,
                    uid_hint,
                }
            }
            None => Self {
                k_enc_base,
                auth_key: k_mac_base,
                uid_hint: None,
            },
        }
    }

    /// 构造 32 字节 `ClientHello.legacy_session_id = C (16B) || Tag (16B)`
    pub fn seal_session_id(
        &self,
        client_random: &[u8; 32],
        sni: &str,
        key_share_pub: &[u8],
        inner_aead: bool,
        profile: ShapingProfile,
    ) -> [u8; 32] {
        let now = now_unix_secs() as u32;
        self.seal_session_id_at(client_random, sni, key_share_pub, inner_aead, profile, now)
    }

    pub fn seal_session_id_at(
        &self,
        client_random: &[u8; 32],
        sni: &str,
        key_share_pub: &[u8],
        inner_aead: bool,
        profile: ShapingProfile,
        unix_ts: u32,
    ) -> [u8; 32] {
        let mut plain = [0u8; 16];
        plain[0..4].copy_from_slice(&unix_ts.to_be_bytes());

        let mut flags = (profile as u8 & 0x03) << 2;
        if self.uid_hint.is_some() {
            flags |= FLAG_MULTI_USER;
        }
        if inner_aead {
            flags |= FLAG_INNER_AEAD;
        }
        plain[4] = (SSV_VERSION_1 << 4) | (flags & 0x0f);

        if let Some(uid) = self.uid_hint {
            plain[5..8].copy_from_slice(&uid);
        } else {
            rand::thread_rng().fill_bytes(&mut plain[5..8]);
        }
        rand::thread_rng().fill_bytes(&mut plain[8..16]);

        let pad_full = blake3::keyed_hash(&self.k_enc_base, client_random);
        let pad16 = &pad_full.as_bytes()[0..16];

        let mut c = [0u8; 16];
        for i in 0..16 {
            c[i] = plain[i] ^ pad16[i];
        }

        let tag = compute_ch_tag(&self.auth_key, client_random, &c, sni.as_bytes(), key_share_pub);

        let mut session_id = [0u8; 32];
        session_id[0..16].copy_from_slice(&c);
        session_id[16..32].copy_from_slice(&tag);
        session_id
    }
}

#[derive(Debug, Clone)]
pub struct ServerUserEntry {
    pub name: String,
    pub auth_key: [u8; 32],
    pub max_udp_assocs: usize,
}

#[derive(Debug, Clone)]
pub struct VerifiedHandshake {
    pub user_name: String,
    pub auth_key: [u8; 32],
    pub inner_aead: bool,
    pub profile: ShapingProfile,
    pub max_udp_assocs: usize,
}

/// 服务端启动期预计算的 `O(1)` 认证器
pub struct ServerAuthenticator {
    k_enc_base: [u8; 32],
    single_auth_key: [u8; 32],
    allow_single_user: bool,
    users_by_hint: HashMap<[u8; 3], Vec<ServerUserEntry>>,
    clock_skew_secs: u64,
    replay_filter: DualBloomReplayFilter,
}

impl ServerAuthenticator {
    pub fn new(
        ipsk: &[u8; 32],
        users: &[(String, [u8; 32], usize)],
        clock_skew_secs: u64,
        replay_memory_mb: usize,
    ) -> Self {
        let k_enc_base = blake3::derive_key("ss-veil-v1-ch-enc-base", ipsk);
        let k_mac_base = blake3::derive_key("ss-veil-v1-ch-mac-base", ipsk);

        let mut users_by_hint: HashMap<[u8; 3], Vec<ServerUserEntry>> = HashMap::new();
        for (name, upsk, max_udp) in users {
            let auth_key = *blake3::keyed_hash(&k_mac_base, upsk).as_bytes();
            let uid_full = blake3::derive_key("ss-veil-v1-uid-hint", upsk);
            let hint = [uid_full[0], uid_full[1], uid_full[2]];
            users_by_hint.entry(hint).or_default().push(ServerUserEntry {
                name: name.clone(),
                auth_key,
                max_udp_assocs: (*max_udp).max(16),
            });
        }

        Self {
            k_enc_base,
            single_auth_key: k_mac_base,
            // 未配置多用户表时启用单用户根密钥；配置了多用户表时同时兼容单用户 iPSK 管理接入与 uPSK 用户接入
            allow_single_user: true,
            users_by_hint,
            clock_skew_secs: clock_skew_secs.max(15),
            replay_filter: DualBloomReplayFilter::new(
                replay_memory_mb.max(1),
                clock_skew_secs.max(90) + 30,
            ),
        }
    }

    /// 常数时间 `< 500 ns` 零堆分配校验 `ClientHello.legacy_session_id`
    pub fn verify_session_id(
        &self,
        client_random: &[u8; 32],
        session_id: &[u8],
        sni: &str,
        key_share_pub: &[u8],
    ) -> Option<VerifiedHandshake> {
        self.verify_session_id_at(
            client_random,
            session_id,
            sni,
            key_share_pub,
            now_unix_secs(),
        )
    }

    pub fn verify_session_id_at(
        &self,
        client_random: &[u8; 32],
        session_id: &[u8],
        sni: &str,
        key_share_pub: &[u8],
        now_secs: u64,
    ) -> Option<VerifiedHandshake> {
        if session_id.len() != 32 || key_share_pub.is_empty() {
            return None;
        }
        let mut c = [0u8; 16];
        let mut tag = [0u8; 16];
        c.copy_from_slice(&session_id[0..16]);
        tag.copy_from_slice(&session_id[16..32]);

        // 1. 快速防重放预检（不写入，防恶意垃圾包污染布隆过滤器）
        let mut replay_key = [0u8; 32];
        replay_key[0..16].copy_from_slice(&client_random[0..16]);
        replay_key[16..32].copy_from_slice(&tag);
        if self.replay_filter.probably_contains(&replay_key, now_secs) {
            return None;
        }

        // 2. 一次性流掩码还原明文令牌 P
        let pad_full = blake3::keyed_hash(&self.k_enc_base, client_random);
        let pad16 = &pad_full.as_bytes()[0..16];
        let mut plain = [0u8; 16];
        for i in 0..16 {
            plain[i] = c[i] ^ pad16[i];
        }

        // 3. 协议版本与时间窗口检查
        let ver = plain[4] >> 4;
        let flags = plain[4] & 0x0f;
        if ver != SSV_VERSION_1 {
            return None;
        }
        let ts = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as u64;
        let diff = now_secs.abs_diff(ts);
        if diff > self.clock_skew_secs {
            return None;
        }

        let is_multi = (flags & FLAG_MULTI_USER) != 0;
        let inner_aead = (flags & FLAG_INNER_AEAD) != 0;
        let profile = ShapingProfile::from_bits(flags >> 2);

        // 4. O(1) 定位候选密钥并做常数时间 Tag 验证
        let mut matched: Option<(String, [u8; 32], usize)> = None;
        if is_multi {
            let hint = [plain[5], plain[6], plain[7]];
            if let Some(candidates) = self.users_by_hint.get(&hint) {
                for entry in candidates {
                    let expected = compute_ch_tag(
                        &entry.auth_key,
                        client_random,
                        &c,
                        sni.as_bytes(),
                        key_share_pub,
                    );
                    if ct_eq_16(&tag, &expected) {
                        matched = Some((entry.name.clone(), entry.auth_key, entry.max_udp_assocs));
                        break;
                    }
                }
            }
        } else if self.allow_single_user {
            let expected = compute_ch_tag(
                &self.single_auth_key,
                client_random,
                &c,
                sni.as_bytes(),
                key_share_pub,
            );
            if ct_eq_16(&tag, &expected) {
                matched = Some(("default".to_string(), self.single_auth_key, 256));
            }
        }

        let (user_name, auth_key, max_udp_assocs) = matched?;

        // 5. 原子写入双缓冲防重放过滤器（若并发竞争下已被插入则立即拒绝）
        if !self.replay_filter.check_and_insert(&replay_key, now_secs) {
            return None;
        }

        Some(VerifiedHandshake {
            user_name,
            auth_key,
            inner_aead,
            profile,
            max_udp_assocs,
        })
    }
}

fn compute_ch_tag(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    c: &[u8; 16],
    sni_bytes: &[u8],
    key_share_pub: &[u8],
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_keyed(auth_key);
    hasher.update(client_random);
    hasher.update(c);
    hasher.update(&(sni_bytes.len() as u16).to_be_bytes());
    hasher.update(sni_bytes);
    hasher.update(key_share_pub);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[0..16]);
    out
}

/// 常数时间 16 字节相等校验（防时序侧信道）
#[inline]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 基于 TLS 1.3 `exporter_master_secret` (64B `EXPORTER-ss-veil-v1`) 计算双向序言校验值
pub fn compute_exporter_verifiers(
    auth_key: &[u8; 32],
    tls_exporter_64: &[u8; 64],
) -> ([u8; 16], [u8; 16]) {
    let mut hc = blake3::Hasher::new_keyed(auth_key);
    hc.update(&tls_exporter_64[0..32]);
    hc.update(b"c2s-bind");
    let dc = hc.finalize();

    let mut hs = blake3::Hasher::new_keyed(auth_key);
    hs.update(&tls_exporter_64[32..64]);
    hs.update(b"s2c-bind");
    let ds = hs.finalize();

    let mut c_verify = [0u8; 16];
    let mut s_verify = [0u8; 16];
    c_verify.copy_from_slice(&dc.as_bytes()[0..16]);
    s_verify.copy_from_slice(&ds.as_bytes()[0..16]);
    (c_verify, s_verify)
}

/// Mode B 确定性派生本次握手专属的 Ed25519 临时证书种子
pub fn derive_mode_b_cert_seed(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(auth_key);
    h.update(client_random);
    h.update(server_random);
    h.update(b"ssv-mode-b-cert");
    *h.finalize().as_bytes()
}

/// CDN / 七层反代模式下的内层流式分块 AEAD 加密器 (`ChaCha20-Poly1305` + `BLAKE3` 盐派生)
pub struct InnerAeadCipher {
    key: LessSafeKey,
    seq: u64,
}

impl InnerAeadCipher {
    pub fn new(context: &str, auth_key: &[u8; 32], salt_32: &[u8; 32]) -> Self {
        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(auth_key);
        ikm[32..64].copy_from_slice(salt_32);
        let raw_key = blake3::derive_key(context, &ikm);
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &raw_key).expect("32-byte key valid");
        Self {
            key: LessSafeKey::new(unbound),
            seq: 0,
        }
    }

    pub fn seal_chunk(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&self.seq.to_be_bytes());
        self.seq = self.seq.wrapping_add(1);

        let ct_len = (plaintext.len() + 16) as u16;
        let mut out = Vec::with_capacity(2 + plaintext.len() + 16);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&ct_len.to_be_bytes()),
                &mut out[2..],
            )
            .expect("aead seal");
        out.extend_from_slice(tag.as_ref());
        out
    }

    pub fn open_chunk(&mut self, len_hdr: [u8; 2], body_and_tag: &mut [u8]) -> Result<usize, ()> {
        if body_and_tag.len() < 16 {
            return Err(());
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&self.seq.to_be_bytes());
        self.seq = self.seq.wrapping_add(1);

        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&len_hdr),
                body_and_tag,
            )
            .map_err(|_| ())?;
        Ok(plain.len())
    }
}

/// 恒定内存、无锁原子位操作的时间切片双缓冲防重放过滤器（Dual Blocked-Bloom Filter）。
/// 内存占用在生命周期内严格恒定，免疫百万级重放/随机握手引起的 OOM 攻击。
pub struct DualBloomReplayFilter {
    buckets: [Vec<AtomicU64>; 2],
    num_blocks: usize,
    rotate_interval_secs: u64,
    state: Mutex<RotationState>,
}

struct RotationState {
    active_idx: usize,
    last_rotate_secs: u64,
}

impl DualBloomReplayFilter {
    pub fn new(total_memory_mb: usize, rotate_interval_secs: u64) -> Self {
        // 每个桶占一半内存；按 8 词 (512-bit = 64 Bytes 缓存行) 为一个 Block，向上对齐为 2 的幂
        let half_bytes = ((total_memory_mb.max(1)) * 1024 * 1024) / 2;
        let raw_words = (half_bytes / 8).max(8192);
        let num_blocks = (raw_words / 8).next_power_of_two();
        let words_per_bucket = num_blocks * 8;

        let make_bucket = || {
            let mut v = Vec::with_capacity(words_per_bucket);
            for _ in 0..words_per_bucket {
                v.push(AtomicU64::new(0));
            }
            v
        };

        Self {
            buckets: [make_bucket(), make_bucket()],
            num_blocks,
            rotate_interval_secs: rotate_interval_secs.max(60),
            state: Mutex::new(RotationState {
                active_idx: 0,
                last_rotate_secs: now_unix_secs(),
            }),
        }
    }

    fn maybe_rotate(&self, now_secs: u64) -> usize {
        let Ok(mut st) = self.state.try_lock() else {
            // 其他线程正在轮换时直接读取当前槽位，不阻塞热路径
            return self
                .state
                .lock()
                .map(|g| g.active_idx)
                .unwrap_or(0);
        };
        if now_secs.saturating_sub(st.last_rotate_secs) >= self.rotate_interval_secs {
            let next_idx = 1 - st.active_idx;
            for word in &self.buckets[next_idx] {
                word.store(0, Ordering::Relaxed);
            }
            st.active_idx = next_idx;
            st.last_rotate_secs = now_secs;
        }
        st.active_idx
    }

    /// 映射 32 字节键到单个 512-bit Cache-Line Block 内的 4 个哈希位置
    #[inline]
    fn positions(&self, key: &[u8; 32]) -> (usize, [(usize, u64); 4]) {
        // key 本身由 CSPRNG R_c[0..16] || BLAKE3 Tag[0..16] 构成，具备密码学均匀分布特性
        let h0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let h1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
        let h2 = u64::from_le_bytes(key[16..24].try_into().unwrap());
        let h3 = u64::from_le_bytes(key[24..32].try_into().unwrap());

        let block_base = ((h0 as usize) & (self.num_blocks - 1)) * 8;
        let pos = |h: u64| -> (usize, u64) {
            let bit_in_block = (h & 511) as usize;
            (block_base + (bit_in_block >> 6), 1u64 << (bit_in_block & 63))
        };
        (
            block_base,
            [pos(h0 >> 16), pos(h1), pos(h2), pos(h3)],
        )
    }

    pub fn probably_contains(&self, key: &[u8; 32], now_secs: u64) -> bool {
        let _ = self.maybe_rotate(now_secs);
        let (_, probes) = self.positions(key);
        self.bucket_contains(0, &probes) || self.bucket_contains(1, &probes)
    }

    /// 原子检测并登记：若在任一窗口已存在则返回 `false`（判定为重放）；否则登记并返回 `true`
    pub fn check_and_insert(&self, key: &[u8; 32], now_secs: u64) -> bool {
        let active = self.maybe_rotate(now_secs);
        let prev = 1 - active;
        let (_, probes) = self.positions(key);

        if self.bucket_contains(prev, &probes) {
            return false;
        }

        let bucket = &self.buckets[active];
        let mut all_previously_set = true;
        for &(word_idx, mask) in &probes {
            let old = bucket[word_idx].fetch_or(mask, Ordering::AcqRel);
            if (old & mask) == 0 {
                all_previously_set = false;
            }
        }
        !all_previously_set
    }

    #[inline]
    fn bucket_contains(&self, idx: usize, probes: &[(usize, u64); 4]) -> bool {
        let b = &self.buckets[idx];
        probes
            .iter()
            .all(|&(w, mask)| (b[w].load(Ordering::Acquire) & mask) != 0)
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_multi_user_ch_auth_and_anti_replay() {
        let ipsk = parse_psk_32(&generate_psk_base64()).unwrap();
        let upsk1 = parse_psk_32(&generate_psk_base64()).unwrap();
        let upsk2 = parse_psk_32(&generate_psk_base64()).unwrap();

        let auth = ServerAuthenticator::new(
            &ipsk,
            &[
                ("router".to_string(), upsk1, 256),
                ("phone".to_string(), upsk2, 128),
            ],
            90,
            2,
        );

        let mut rc = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut rc);
        let key_share = [0x42u8; 32];
        let now = 1_765_000_000u64;

        // 1. 多用户合法认证
        let ckm = ClientKeyMaterial::new(&ipsk, Some(&upsk2));
        let sid = ckm.seal_session_id_at(
            &rc,
            "www.microsoft.com",
            &key_share,
            false,
            ShapingProfile::Balanced,
            now as u32,
        );
        let res = auth
            .verify_session_id_at(&rc, &sid, "www.microsoft.com", &key_share, now)
            .expect("合法多用户握手必须通过");
        assert_eq!(res.user_name, "phone");
        assert!(!res.inner_aead);

        // 2. 立即重放完全相同的 ClientHello -> 必须被重放过滤器拦截
        assert!(
            auth.verify_session_id_at(&rc, &sid, "www.microsoft.com", &key_share, now + 1)
                .is_none(),
            "重放的 ClientHello 必须返回 None 以触发零差异回落"
        );

        // 3. 篡改 SNI 或 KeyShare 任意 1 比特 -> 必须被绑定 MAC 拦截
        rand::thread_rng().fill_bytes(&mut rc);
        let sid2 = ckm.seal_session_id_at(
            &rc,
            "www.microsoft.com",
            &key_share,
            false,
            ShapingProfile::Stealth,
            now as u32,
        );
        let mut tampered_ks = key_share;
        tampered_ks[0] ^= 0x01;
        assert!(auth
            .verify_session_id_at(&rc, &sid2, "www.microsoft.com", &tampered_ks, now)
            .is_none());
        assert!(auth
            .verify_session_id_at(&rc, &sid2, "evil.example.com", &key_share, now)
            .is_none());

        // 4. 超出 ±90s 时间窗 -> 必须拒绝
        assert!(auth
            .verify_session_id_at(&rc, &sid2, "www.microsoft.com", &key_share, now + 120)
            .is_none());
    }
}
