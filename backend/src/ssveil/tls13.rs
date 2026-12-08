//! 原生 RFC 8446 拟态浏览器 TLS 1.3 协议栈（基于 `ring` + `rustls-webpki`）。
//!
//! 解决标准 TLS 库无法同时满足的三项核心抗检测能力：
//! 1. 客户端按 Chrome / Firefox / Safari 指纹发送真实 GREASE、扩展洗牌与内嵌 `C || Tag` 的 32 字节 `legacy_session_id`；
//! 2. 服务端 Pre-Auth 阶段在栈缓冲内无损嗅探 `ClientHello`，校验失败时将原始字节零修改透传至真实网站 / 借用源站；
//! 3. Mode B 零域名借站模式下自动探测源站 `ServerHello` 特征，并生成长度精确校准的确定性 Ed25519 临时 X.509v3 证书；
//!    Mode A 真站模式下直接加载任意标准 PEM 证书链与私钥完成合法 WebPKI TLS 1.3 握手。

use crate::ssveil::crypto::{
    derive_mode_b_cert_seed, ClientKeyMaterial, ServerAuthenticator, ShapingProfile,
    VerifiedHandshake,
};
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, CHACHA20_POLY1305};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::digest::{Context as ShaContext, SHA256};
use ring::hkdf::{self, KeyType, HKDF_SHA256};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey as SigPublicKey, ED25519};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::SigningKey;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const TLS_CONTENT_ALERT: u8 = 0x15;
pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
pub const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;

pub const TLS_HS_CLIENT_HELLO: u8 = 0x01;
pub const TLS_HS_SERVER_HELLO: u8 = 0x02;
pub const TLS_HS_NEW_SESSION_TICKET: u8 = 0x04;
pub const TLS_HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
pub const TLS_HS_CERTIFICATE: u8 = 0x0b;
pub const TLS_HS_CERTIFICATE_VERIFY: u8 = 0x0f;
pub const TLS_HS_FINISHED: u8 = 0x14;

pub const CIPHER_TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const CIPHER_TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub const CIPHER_TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

#[inline]
pub fn is_grease_u16(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn pick_grease() -> u16 {
    let mut rng = rand::thread_rng();
    GREASE_VALUES[rng.gen_range(0..GREASE_VALUES.len())]
}

/// 源站 `ServerHello` 拟态校准模板（Mode B 启动期与周期性自动探测更新）
#[derive(Debug, Clone, Copy)]
pub struct OriginCalibration {
    pub cipher_suite: u16,
    pub send_ccs: bool,
    pub target_encrypted_flight_len: usize,
}

impl Default for OriginCalibration {
    fn default() -> Self {
        Self {
            cipher_suite: CIPHER_TLS_AES_128_GCM_SHA256,
            send_ccs: true,
            target_encrypted_flight_len: 2680,
        }
    }
}

/// 主动向 Mode B 借用源站发起一次真实 TLS 1.3 握手嗅探，采集其首选套件、CCS 行为与加密证书链字节尺寸
pub async fn calibrate_origin_tls13(dest_host_port: &str, sni: &str) -> OriginCalibration {
    let mut cal = OriginCalibration::default();
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(dest_host_port)).await
    else {
        return cal;
    };

    let rng_sys = SystemRandom::new();
    let Ok(eph) = EphemeralPrivateKey::generate(&X25519, &rng_sys) else {
        return cal;
    };
    let Ok(pub_key) = eph.compute_public_key() else {
        return cal;
    };
    let mut rc = [0u8; 32];
    let mut sid = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut rc);
    rand::thread_rng().fill_bytes(&mut sid);

    let (_, record) = build_client_hello_record(
        &rc,
        &sid,
        pub_key.as_ref(),
        sni,
        "chrome",
        &["h2", "http/1.1"],
    );
    if stream.write_all(&record).await.is_err() {
        return cal;
    }

    let mut buf = vec![0u8; 16384];
    let mut filled = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1800);
    while tokio::time::Instant::now() < deadline && filled < buf.len() {
        match tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf[filled..]))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => filled += n,
            _ => {
                if filled > 0 {
                    break;
                }
            }
        }
    }

    let mut pos = 0usize;
    let mut saw_ccs = false;
    let mut enc_total = 0usize;
    while pos + 5 <= filled {
        let ctype = buf[pos];
        let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if pos + 5 + rlen > filled {
            break;
        }
        let body = &buf[pos + 5..pos + 5 + rlen];
        match ctype {
            TLS_CONTENT_HANDSHAKE => {
                if body.len() >= 42 && body[0] == TLS_HS_SERVER_HELLO {
                    let sid_len = body[38] as usize;
                    if body.len() >= 39 + sid_len + 2 {
                        let cs = u16::from_be_bytes([body[39 + sid_len], body[39 + sid_len + 1]]);
                        if matches!(
                            cs,
                            CIPHER_TLS_AES_128_GCM_SHA256 | CIPHER_TLS_CHACHA20_POLY1305_SHA256
                        ) {
                            cal.cipher_suite = cs;
                        }
                    }
                }
            }
            TLS_CONTENT_CHANGE_CIPHER_SPEC => saw_ccs = true,
            TLS_CONTENT_APPLICATION_DATA => enc_total += rlen,
            _ => {}
        }
        pos += 5 + rlen;
    }

    cal.send_ccs = saw_ccs;
    if (600..=12000).contains(&enc_total) {
        cal.target_encrypted_flight_len = enc_total;
    }
    cal
}

/// 构造拟态主流浏览器的 TLS 1.3 `ClientHello`，返回 `(HandshakeMessage不含5B记录头, 完整TLS记录)`
pub fn build_client_hello_record(
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8],
    sni: &str,
    fingerprint: &str,
    alpns: &[&str],
) -> (Vec<u8>, Vec<u8>) {
    let fp = fingerprint.trim().to_ascii_lowercase();
    let use_grease = fp != "firefox";

    let g_cipher = pick_grease();
    let g_ext1 = pick_grease();
    let mut g_ext2 = pick_grease();
    if g_ext2 == g_ext1 {
        g_ext2 = 0xfafa ^ g_ext1 | 0x0a0a;
    }
    let g_group = pick_grease();
    let g_ver = pick_grease();

    // 1. Cipher Suites（对齐现代 Chrome / Firefox TLS 1.3 + 兼容套件列表）
    let mut ciphers: Vec<u16> = Vec::with_capacity(16);
    if use_grease {
        ciphers.push(g_cipher);
    }
    if fp == "safari" || fp == "ios" {
        ciphers.extend_from_slice(&[
            CIPHER_TLS_AES_128_GCM_SHA256,
            CIPHER_TLS_AES_256_GCM_SHA384,
            CIPHER_TLS_CHACHA20_POLY1305_SHA256,
            0xc02c,
            0xc02b,
            0xccaa,
            0xc030,
            0xc02f,
        ]);
    } else {
        ciphers.extend_from_slice(&[
            CIPHER_TLS_AES_128_GCM_SHA256,
            CIPHER_TLS_AES_256_GCM_SHA384,
            CIPHER_TLS_CHACHA20_POLY1305_SHA256,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ]);
    }

    // 2. 构建核心扩展列表
    let mut middle_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(12);

    // server_name (0x0000) — 仅当 SNI 不是纯 IP 字面量时携带（符合 RFC 6066 浏览器规范）
    let clean_sni = sni.trim().trim_matches(['[', ']']);
    if !clean_sni.is_empty() && clean_sni.parse::<std::net::IpAddr>().is_err() {
        let sbytes = clean_sni.as_bytes();
        let mut ext = Vec::with_capacity(5 + sbytes.len());
        ext.extend_from_slice(&((sbytes.len() + 3) as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sbytes.len() as u16).to_be_bytes());
        ext.extend_from_slice(sbytes);
        middle_exts.push((0x0000, ext));
    }

    // extended_master_secret (0x0017) & renegotiation_info (0xff01)
    middle_exts.push((0x0017, Vec::new()));
    middle_exts.push((0xff01, vec![0x00]));

    // supported_groups (0x000a)
    {
        let mut groups: Vec<u16> = Vec::new();
        if use_grease {
            groups.push(g_group);
        }
        groups.extend_from_slice(&[0x001d, 0x0017, 0x0018]);
        let mut ext = Vec::with_capacity(2 + groups.len() * 2);
        ext.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            ext.extend_from_slice(&g.to_be_bytes());
        }
        middle_exts.push((0x000a, ext));
    }

    // ec_point_formats (0x000b)
    middle_exts.push((0x000b, vec![0x01, 0x00]));

    // status_request (0x0005 - OCSP Stapling)
    middle_exts.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]));

    // ALPN (0x0010)
    if !alpns.is_empty() {
        let mut list = Vec::new();
        for a in alpns {
            let ab = a.as_bytes();
            if !ab.is_empty() && ab.len() < 255 {
                list.push(ab.len() as u8);
                list.extend_from_slice(ab);
            }
        }
        if !list.is_empty() {
            let mut ext = Vec::with_capacity(2 + list.len());
            ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
            ext.extend_from_slice(&list);
            middle_exts.push((0x0010, ext));
        }
    }

    // signature_algorithms (0x000d)
    {
        let schemes: [u16; 8] = [
            0x0403, // ecdsa_secp256r1_sha256
            0x0804, // rsa_pss_rsae_sha256
            0x0401, // rsa_pkcs1_sha256
            0x0503, // ecdsa_secp384r1_sha384
            0x0805, // rsa_pss_rsae_sha384
            0x0807, // ed25519
            0x0806, // rsa_pss_rsae_sha512
            0x0601, // rsa_pkcs1_sha512
        ];
        let mut ext = Vec::with_capacity(2 + schemes.len() * 2);
        ext.extend_from_slice(&((schemes.len() * 2) as u16).to_be_bytes());
        for s in schemes {
            ext.extend_from_slice(&s.to_be_bytes());
        }
        middle_exts.push((0x000d, ext));
    }

    // key_share (0x0033)
    {
        let mut shares = Vec::with_capacity(44);
        if use_grease {
            shares.extend_from_slice(&g_group.to_be_bytes());
            shares.extend_from_slice(&1u16.to_be_bytes());
            shares.push(0x00);
        }
        shares.extend_from_slice(&0x001du16.to_be_bytes());
        shares.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
        shares.extend_from_slice(x25519_pub);

        let mut ext = Vec::with_capacity(2 + shares.len());
        ext.extend_from_slice(&(shares.len() as u16).to_be_bytes());
        ext.extend_from_slice(&shares);
        middle_exts.push((0x0033, ext));
    }

    // psk_key_exchange_modes (0x002d)
    middle_exts.push((0x002d, vec![0x01, 0x01]));

    // supported_versions (0x002b)
    {
        let mut vers = Vec::new();
        if use_grease {
            vers.extend_from_slice(&g_ver.to_be_bytes());
        }
        vers.extend_from_slice(&0x0304u16.to_be_bytes()); // TLS 1.3
        vers.extend_from_slice(&0x0303u16.to_be_bytes()); // TLS 1.2
        let mut ext = Vec::with_capacity(1 + vers.len());
        ext.push(vers.len() as u8);
        ext.extend_from_slice(&vers);
        middle_exts.push((0x002b, ext));
    }

    // compress_certificate (0x001b - Chrome Brotli 特征)
    if fp != "safari" {
        middle_exts.push((0x001b, vec![0x02, 0x00, 0x02]));
    }

    // Chrome 110+ 随机洗牌非首尾扩展顺序（Extension Permutation）
    if matches!(fp.as_str(), "chrome" | "edge" | "random" | "randomized" | "")
        && middle_exts.len() > 2
    {
        // 保留 SNI 在前部或参与洗牌均可；为最高中间件兼容性保留 SNI 第 0 位，其余全部随机置换
        middle_exts[1..].shuffle(&mut rand::thread_rng());
    }

    let mut all_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(middle_exts.len() + 3);
    if use_grease {
        all_exts.push((g_ext1, Vec::new()));
    }
    all_exts.extend(middle_exts);
    if use_grease {
        all_exts.push((g_ext2, vec![0x00]));
    }

    let encode_exts = |list: &[(u16, Vec<u8>)]| -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        for (etype, edata) in list {
            out.extend_from_slice(&etype.to_be_bytes());
            out.extend_from_slice(&(edata.len() as u16).to_be_bytes());
            out.extend_from_slice(edata);
        }
        out
    };

    let mut exts_bytes = encode_exts(&all_exts);

    // Chrome padding (0x0015)：若 Handshake 长度落在 256..511 字节区间则补齐至 512 字节（RFC 7685）
    let prelim_body_len = 2 + 32 + 1 + 32 + 2 + ciphers.len() * 2 + 2 + 2 + exts_bytes.len();
    let prelim_hs_len = 4 + prelim_body_len;
    if prelim_hs_len < 512 {
        let needed_total = 512 - prelim_hs_len;
        let pad_data_len = needed_total.saturating_sub(4);
        exts_bytes.extend_from_slice(&0x0015u16.to_be_bytes());
        exts_bytes.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
        exts_bytes.resize(exts_bytes.len() + pad_data_len, 0u8);
    }

    // 3. 拼装 ClientHello Body
    let mut body = Vec::with_capacity(520);
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(client_random);
    body.push(32u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cs in &ciphers {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.push(0x01); // legacy_compression_methods len = 1
    body.push(0x00); // null compression
    body.extend_from_slice(&(exts_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts_bytes);

    let hs_msg = wrap_handshake_msg(TLS_HS_CLIENT_HELLO, &body);
    let record = wrap_tls_record(TLS_CONTENT_HANDSHAKE, 0x0301, &hs_msg);
    (hs_msg, record)
}

/// 服务端 Pre-Auth 解析出的 `ClientHello` 视图
#[derive(Debug, Clone)]
pub struct ParsedClientHello {
    pub hs_bytes: Vec<u8>,
    pub client_random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub sni: String,
    pub x25519_key_share: Option<[u8; 32]>,
    pub primary_key_share: Vec<u8>,
    pub alpns: Vec<String>,
    pub supports_tls13: bool,
}

/// 从已读取的初始原始 TCP 字节流中解析 `ClientHello`（支持跨多个 TLS Record 分片的 `ClientHello`）
pub fn parse_client_hello_from_records(raw: &[u8]) -> Result<Option<(ParsedClientHello, usize)>, ()> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw[0] != TLS_CONTENT_HANDSHAKE || (raw.len() >= 2 && raw[1] != 0x03) {
        return Err(());
    }

    let mut hs_accum = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        if raw.len() - pos < 5 {
            return Ok(None);
        }
        if raw[pos] != TLS_CONTENT_HANDSHAKE || raw[pos + 1] != 0x03 {
            return Err(());
        }
        let rlen = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        if rlen == 0 || rlen > 16384 {
            return Err(());
        }
        if raw.len() - pos < 5 + rlen {
            return Ok(None);
        }
        hs_accum.extend_from_slice(&raw[pos + 5..pos + 5 + rlen]);
        pos += 5 + rlen;

        if hs_accum.len() >= 4 {
            if hs_accum[0] != TLS_HS_CLIENT_HELLO {
                return Err(());
            }
            let hlen =
                ((hs_accum[1] as usize) << 16) | ((hs_accum[2] as usize) << 8) | (hs_accum[3] as usize);
            if hlen > 32768 {
                return Err(());
            }
            if hs_accum.len() >= 4 + hlen {
                let hs_bytes = hs_accum[..4 + hlen].to_vec();
                let parsed = parse_client_hello_handshake(&hs_bytes)?;
                return Ok(Some((parsed, pos)));
            }
        }
    }
    Ok(None)
}

fn parse_client_hello_handshake(hs_bytes: &[u8]) -> Result<ParsedClientHello, ()> {
    if hs_bytes.len() < 4 + 2 + 32 + 1 {
        return Err(());
    }
    let body = &hs_bytes[4..];
    let mut p = 2usize; // skip legacy_version
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&body[p..p + 32]);
    p += 32;

    let sid_len = body[p] as usize;
    p += 1;
    if sid_len > 32 || body.len() < p + sid_len + 2 {
        return Err(());
    }
    let session_id = body[p..p + sid_len].to_vec();
    p += sid_len;

    let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if cs_len < 2 || cs_len % 2 != 0 || body.len() < p + cs_len + 1 {
        return Err(());
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in body[p..p + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease_u16(cs) {
            cipher_suites.push(cs);
        }
    }
    p += cs_len;

    let comp_len = body[p] as usize;
    p += 1;
    if body.len() < p + comp_len {
        return Err(());
    }
    p += comp_len;

    let mut sni = String::new();
    let mut x25519_key_share = None;
    let mut primary_key_share = Vec::new();
    let mut alpns = Vec::new();
    let mut supports_tls13 = false;

    if p + 2 <= body.len() {
        let exts_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;
        if p + exts_len > body.len() {
            return Err(());
        }
        let exts = &body[p..p + exts_len];
        let mut ep = 0usize;
        while ep + 4 <= exts.len() {
            let etype = u16::from_be_bytes([exts[ep], exts[ep + 1]]);
            let elen = u16::from_be_bytes([exts[ep + 2], exts[ep + 3]]) as usize;
            ep += 4;
            if ep + elen > exts.len() {
                return Err(());
            }
            let edata = &exts[ep..ep + elen];
            ep += elen;

            if is_grease_u16(etype) {
                continue;
            }
            match etype {
                0x0000 => {
                    // server_name
                    if edata.len() >= 5 && edata[2] == 0x00 {
                        let nlen = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if edata.len() >= 5 + nlen {
                            if let Ok(s) = std::str::from_utf8(&edata[5..5 + nlen]) {
                                sni = s.to_string();
                            }
                        }
                    }
                }
                0x0010 => {
                    // ALPN
                    if edata.len() >= 2 {
                        let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        let mut ap = 2usize;
                        while ap < edata.len().min(2 + list_len) {
                            let alen = edata[ap] as usize;
                            ap += 1;
                            if ap + alen <= edata.len() {
                                if let Ok(s) = std::str::from_utf8(&edata[ap..ap + alen]) {
                                    alpns.push(s.to_string());
                                }
                            }
                            ap += alen;
                        }
                    }
                }
                0x002b => {
                    // supported_versions
                    if !edata.is_empty() {
                        let vlen = edata[0] as usize;
                        for vc in edata[1..edata.len().min(1 + vlen)].chunks_exact(2) {
                            if u16::from_be_bytes([vc[0], vc[1]]) == 0x0304 {
                                supports_tls13 = true;
                            }
                        }
                    }
                }
                0x0033 => {
                    // key_share
                    if edata.len() >= 2 {
                        let klen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        let mut kp = 2usize;
                        while kp + 4 <= edata.len().min(2 + klen) {
                            let grp = u16::from_be_bytes([edata[kp], edata[kp + 1]]);
                            let dlen = u16::from_be_bytes([edata[kp + 2], edata[kp + 3]]) as usize;
                            kp += 4;
                            if kp + dlen > edata.len() {
                                break;
                            }
                            let kbytes = &edata[kp..kp + dlen];
                            kp += dlen;
                            if is_grease_u16(grp) {
                                continue;
                            }
                            if primary_key_share.is_empty() {
                                primary_key_share = kbytes.to_vec();
                            }
                            if grp == 0x001d && kbytes.len() == 32 {
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(kbytes);
                                x25519_key_share = Some(arr);
                                primary_key_share = kbytes.to_vec();
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedClientHello {
        hs_bytes: hs_bytes.to_vec(),
        client_random,
        session_id,
        cipher_suites,
        sni,
        x25519_key_share,
        primary_key_share,
        alpns,
        supports_tls13,
    })
}

// ======================= RFC 8446 TLS 1.3 Key Schedule & Record Crypter =======================

struct HkdfLen(usize);
impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, HkdfLen(out_len))
        .expect("tls13 hkdf expand");
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).expect("tls13 hkdf fill");
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(data);
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

struct Tls13KeySchedule {
    cipher_suite: u16,
    handshake_secret: hkdf::Prk,
}

struct HandshakeTrafficSecrets {
    c_hs: Vec<u8>,
    s_hs: Vec<u8>,
}

struct ApplicationTrafficSecrets {
    c_ap: Vec<u8>,
    s_ap: Vec<u8>,
    exporter_64: [u8; 64],
}

impl Tls13KeySchedule {
    fn new(cipher_suite: u16, shared_secret: &[u8]) -> Self {
        let zero32 = [0u8; 32];
        let early_prk = hkdf::Salt::new(HKDF_SHA256, &zero32).extract(&zero32);
        let empty_hash = sha256_bytes(&[]);
        let derived1 = hkdf_expand_label(&early_prk, b"derived", &empty_hash, 32);
        let handshake_secret = hkdf::Salt::new(HKDF_SHA256, &derived1).extract(shared_secret);
        Self {
            cipher_suite,
            handshake_secret,
        }
    }

    fn handshake_secrets(&self, transcript_ch_sh: &[u8; 32]) -> HandshakeTrafficSecrets {
        let c_hs = hkdf_expand_label(&self.handshake_secret, b"c hs traffic", transcript_ch_sh, 32);
        let s_hs = hkdf_expand_label(&self.handshake_secret, b"s hs traffic", transcript_ch_sh, 32);
        HandshakeTrafficSecrets { c_hs, s_hs }
    }

    fn application_secrets(&self, transcript_ch_sf: &[u8; 32]) -> ApplicationTrafficSecrets {
        let empty_hash = sha256_bytes(&[]);
        let derived2 = hkdf_expand_label(&self.handshake_secret, b"derived", &empty_hash, 32);
        let zero32 = [0u8; 32];
        let master_prk = hkdf::Salt::new(HKDF_SHA256, &derived2).extract(&zero32);

        let c_ap = hkdf_expand_label(&master_prk, b"c ap traffic", transcript_ch_sf, 32);
        let s_ap = hkdf_expand_label(&master_prk, b"s ap traffic", transcript_ch_sf, 32);
        let exp_master = hkdf_expand_label(&master_prk, b"exp master", transcript_ch_sf, 32);

        // RFC 8446 §7.5 TLS-Exporter("EXPORTER-ss-veil-v1", "", 64)
        let exp_prk = hkdf::Prk::new_less_safe(HKDF_SHA256, &exp_master);
        let derived_exp = hkdf_expand_label(&exp_prk, b"EXPORTER-ss-veil-v1", &empty_hash, 32);
        let derived_exp_prk = hkdf::Prk::new_less_safe(HKDF_SHA256, &derived_exp);
        let out_vec = hkdf_expand_label(&derived_exp_prk, b"exporter", &empty_hash, 64);
        let mut exporter_64 = [0u8; 64];
        exporter_64.copy_from_slice(&out_vec);

        ApplicationTrafficSecrets {
            c_ap,
            s_ap,
            exporter_64,
        }
    }
}

fn compute_finished_verify_data(base_traffic_secret: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let prk = hkdf::Prk::new_less_safe(HKDF_SHA256, base_traffic_secret);
    let finished_key = hkdf_expand_label(&prk, b"finished", &[], 32);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &finished_key);
    let tag = hmac::sign(&key, transcript_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// RFC 8446 §5.2 TLS 1.3 记录层 AEAD 加解密器
pub struct Tls13RecordKey {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Tls13RecordKey {
    pub fn new(cipher_suite: u16, traffic_secret: &[u8]) -> Self {
        let prk = hkdf::Prk::new_less_safe(HKDF_SHA256, traffic_secret);
        let (alg, key_len) = if cipher_suite == CIPHER_TLS_CHACHA20_POLY1305_SHA256 {
            (&CHACHA20_POLY1305, 32)
        } else {
            (&AES_128_GCM, 16)
        };
        let raw_key = hkdf_expand_label(&prk, b"key", &[], key_len);
        let raw_iv = hkdf_expand_label(&prk, b"iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&raw_iv);
        let unbound = UnboundKey::new(alg, &raw_key).expect("valid tls13 aead key");
        Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        }
    }

    #[inline]
    fn next_nonce(&mut self) -> Nonce {
        let mut n = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        Nonce::assume_unique_for_key(n)
    }

    /// 封装单条 TLS 1.3 密文记录 (`0x17 0x03 0x03 || len || AEAD(content || inner_type || zeros)`)
    pub fn encrypt_record(&mut self, inner_type: u8, content: &[u8], record_pad: usize) -> Vec<u8> {
        let inner_len = content.len() + 1 + record_pad;
        let ct_len = (inner_len + 16) as u16;
        let hdr = [
            TLS_CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            (ct_len & 0xff) as u8,
        ];
        let mut out = Vec::with_capacity(5 + ct_len as usize);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(content);
        out.push(inner_type);
        if record_pad > 0 {
            out.resize(out.len() + record_pad, 0u8);
        }
        let nonce = self.next_nonce();
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&hdr), &mut out[5..])
            .expect("tls13 record seal");
        out.extend_from_slice(tag.as_ref());
        out
    }

    /// 解密单条 TLS 1.3 `0x17` 记录，返回 `(inner_content_type, plaintext_vec)`；
    /// 若被篡改或 MAC 不匹配则返回 `Err(())`，调用方据此发送 RFC 8446 标准 `Alert(fatal, bad_record_mac = 20)`！
    pub fn decrypt_record(&mut self, hdr: &[u8; 5], ciphertext: &mut [u8]) -> Result<(u8, Vec<u8>), ()> {
        if hdr[0] != TLS_CONTENT_APPLICATION_DATA || ciphertext.len() < 17 {
            return Err(());
        }
        let nonce = self.next_nonce();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(hdr), ciphertext)
            .map_err(|_| ())?;

        // 从尾部剥离零填充并提取真实的 inner ContentType (RFC 8446 §5.4)
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(());
        }
        let inner_type = plain[end - 1];
        Ok((inner_type, plain[..end - 1].to_vec()))
    }
}

/// 已完成 TLS 1.3 双向握手与密钥导出的加密字节通道（供 `Veil-Frame` 单层直通读写）
pub struct Tls13Stream<S> {
    pub io: S,
    pub read_key: Tls13RecordKey,
    pub write_key: Tls13RecordKey,
    pub exporter_64: [u8; 64],
    pub alpn: String,
    pub early_app_plaintext: Vec<u8>,
}

/// 独立的 TLS 1.3 读取半部（自带 64KB 预读字节缓冲，单次 `read()` 系统调用批量解出多条记录，
/// 且在专属读取协程中运行，彻底根除 `tokio::select!` 中途取消导致的半条记录字节丢失与 `bad_record_mac` 断流！）
pub struct Tls13ReadHalf<R> {
    io: R,
    read_key: Tls13RecordKey,
    early_app_plaintext: Vec<u8>,
    wire_buf: Vec<u8>,
    read_pos: usize,
    fatal_alert_code: Option<u8>,
}

/// 独立的 TLS 1.3 写入半部（在专属写入协程中运行，与下行解密完全并行全双工）
pub struct Tls13WriteHalf<W> {
    io: W,
    write_key: Tls13RecordKey,
    wire_scratch: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Tls13Stream<S> {
    /// 拆分为完全独立的无锁全双工 `(Tls13ReadHalf, Tls13WriteHalf)`
    pub fn into_split(self) -> (Tls13ReadHalf<tokio::io::ReadHalf<S>>, Tls13WriteHalf<tokio::io::WriteHalf<S>>) {
        let (r, w) = tokio::io::split(self.io);
        (
            Tls13ReadHalf {
                io: r,
                read_key: self.read_key,
                early_app_plaintext: self.early_app_plaintext,
                wire_buf: Vec::with_capacity(65536),
                read_pos: 0,
                fatal_alert_code: None,
            },
            Tls13WriteHalf {
                io: w,
                write_key: self.write_key,
                wire_scratch: Vec::with_capacity(32768 + 128),
            },
        )
    }

    /// 发送应用层明文（自动按 16 KB 上限切分为标准 TLS 1.3 `0x17` 加密记录）
    pub async fn write_app_data(&mut self, data: &[u8]) -> std::io::Result<()> {
        let mut wire = Vec::with_capacity(data.len() + 64);
        for chunk in data.chunks(16384) {
            wire.extend_from_slice(&self.write_key.encrypt_record(
                TLS_CONTENT_APPLICATION_DATA,
                chunk,
                0,
            ));
        }
        self.io.write_all(&wire).await
    }

    /// 读取下一条应用层数据记录
    pub async fn read_app_data(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if !self.early_app_plaintext.is_empty() {
            return Ok(Some(std::mem::take(&mut self.early_app_plaintext)));
        }
        loop {
            let mut hdr = [0u8; 5];
            match self.io.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen > 16384 + 256 {
                let _ = send_plain_fatal_alert(&mut self.io, 22).await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "TLS 1.3 record overflow",
                ));
            }
            let mut body = vec![0u8; rlen];
            self.io.read_exact(&mut body).await?;

            match hdr[0] {
                TLS_CONTENT_CHANGE_CIPHER_SPEC => continue,
                TLS_CONTENT_ALERT => return Ok(None),
                TLS_CONTENT_APPLICATION_DATA => {
                    match self.read_key.decrypt_record(&hdr, &mut body) {
                        Ok((TLS_CONTENT_APPLICATION_DATA, plain)) => {
                            if !plain.is_empty() {
                                return Ok(Some(plain));
                            }
                        }
                        Ok((TLS_CONTENT_ALERT, alert_bytes)) => {
                            if alert_bytes.len() >= 2 && alert_bytes[1] == 0 {
                                return Ok(None);
                            }
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "peer sent TLS alert",
                            ));
                        }
                        Ok((TLS_CONTENT_HANDSHAKE, _)) => continue,
                        _ => {
                            let _ = send_plain_fatal_alert(&mut self.io, 20).await;
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "TLS 1.3 bad_record_mac",
                            ));
                        }
                    }
                }
                _ => {
                    let _ = send_plain_fatal_alert(&mut self.io, 10).await;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected TLS content type",
                    ));
                }
            }
        }
    }

    pub async fn send_close_notify(&mut self) -> std::io::Result<()> {
        let rec = self
            .write_key
            .encrypt_record(TLS_CONTENT_ALERT, &[1, 0], 0);
        self.io.write_all(&rec).await?;
        self.io.shutdown().await
    }
}

impl<R: AsyncRead + Unpin> Tls13ReadHalf<R> {
    pub fn take_fatal_alert(&mut self) -> Option<u8> {
        self.fatal_alert_code.take()
    }

    /// 批量缓冲读取并解密当前已到达的所有完整 TLS 1.3 应用数据记录，合并返回以最大化吞吐
    pub async fn read_app_data(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if !self.early_app_plaintext.is_empty() {
            return Ok(Some(std::mem::take(&mut self.early_app_plaintext)));
        }
        let mut out_plain = Vec::new();

        loop {
            // 先尝试从内存缓冲里一次性解出所有已完整到达的 TLS 记录（零额外系统调用！）
            while self.wire_buf.len() - self.read_pos >= 5 {
                let p = self.read_pos;
                let hdr = [
                    self.wire_buf[p],
                    self.wire_buf[p + 1],
                    self.wire_buf[p + 2],
                    self.wire_buf[p + 3],
                    self.wire_buf[p + 4],
                ];
                let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if rlen > 16384 + 256 {
                    self.fatal_alert_code = Some(22);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "TLS 1.3 record overflow",
                    ));
                }
                if self.wire_buf.len() - p < 5 + rlen {
                    break;
                }
                self.read_pos += 5 + rlen;

                match hdr[0] {
                    TLS_CONTENT_CHANGE_CIPHER_SPEC => continue,
                    TLS_CONTENT_ALERT => {
                        if !out_plain.is_empty() {
                            return Ok(Some(out_plain));
                        }
                        return Ok(None);
                    }
                    TLS_CONTENT_APPLICATION_DATA => {
                        let body_slice = &mut self.wire_buf[p + 5..p + 5 + rlen];
                        match self.read_key.decrypt_record(&hdr, body_slice) {
                            Ok((TLS_CONTENT_APPLICATION_DATA, plain)) => {
                                if !plain.is_empty() {
                                    out_plain.extend_from_slice(&plain);
                                }
                            }
                            Ok((TLS_CONTENT_ALERT, alert_bytes)) => {
                                if !out_plain.is_empty() {
                                    return Ok(Some(out_plain));
                                }
                                if alert_bytes.len() >= 2 && alert_bytes[1] == 0 {
                                    return Ok(None);
                                }
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionReset,
                                    "peer sent TLS alert",
                                ));
                            }
                            Ok((TLS_CONTENT_HANDSHAKE, _)) => continue,
                            _ => {
                                self.fatal_alert_code = Some(20);
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "TLS 1.3 bad_record_mac",
                                ));
                            }
                        }
                    }
                    _ => {
                        self.fatal_alert_code = Some(10);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "unexpected TLS content type",
                        ));
                    }
                }
            }

            if self.read_pos == self.wire_buf.len() {
                self.wire_buf.clear();
                self.read_pos = 0;
            } else if self.read_pos >= 32768 {
                self.wire_buf.drain(0..self.read_pos);
                self.read_pos = 0;
            }

            // 如果内存缓冲里已经解出了有效应用数据，立即交付上层，绝不多等下一次网络包！
            if !out_plain.is_empty() {
                return Ok(Some(out_plain));
            }

            // 否则发起单次最多 32KB 的大块系统读取
            let old_len = self.wire_buf.len();
            self.wire_buf.resize(old_len + 32768, 0);
            match self.io.read(&mut self.wire_buf[old_len..]).await {
                Ok(0) => {
                    self.wire_buf.truncate(old_len);
                    return Ok(None);
                }
                Ok(n) => {
                    self.wire_buf.truncate(old_len + n);
                }
                Err(e) => {
                    self.wire_buf.truncate(old_len);
                    return Err(e);
                }
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> Tls13WriteHalf<W> {
    pub async fn write_app_data(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.wire_scratch.clear();
        for chunk in data.chunks(16384) {
            self.wire_scratch.extend_from_slice(&self.write_key.encrypt_record(
                TLS_CONTENT_APPLICATION_DATA,
                chunk,
                0,
            ));
        }
        self.io.write_all(&self.wire_scratch).await
    }

    pub async fn send_plain_alert(&mut self, desc: u8) -> std::io::Result<()> {
        send_plain_fatal_alert(&mut self.io, desc).await
    }

    pub async fn send_close_notify(&mut self) -> std::io::Result<()> {
        let rec = self
            .write_key
            .encrypt_record(TLS_CONTENT_ALERT, &[1, 0], 0);
        self.io.write_all(&rec).await?;
        self.io.shutdown().await
    }
}

pub async fn send_plain_fatal_alert<S: AsyncWrite + Unpin>(io: &mut S, desc: u8) -> std::io::Result<()> {
    let rec = wrap_tls_record(TLS_CONTENT_ALERT, 0x0303, &[2, desc]);
    io.write_all(&rec).await?;
    io.flush().await
}

// ======================= Mode A & Mode B 证书签名与验证 =======================

/// Mode A 服务端真实证书身份（支持 ECDSA / Ed25519 / RSA 任意 PEM 证书链与私钥）
#[derive(Clone)]
pub struct ServerTlsIdentity {
    pub cert_chain_der: Vec<Vec<u8>>,
    pub signing_key: Arc<dyn SigningKey>,
}

impl ServerTlsIdentity {
    pub fn from_pem_files(cert_pem_path: &str, key_pem_path: &str) -> Result<Self, String> {
        let cert_raw =
            std::fs::read(cert_pem_path).map_err(|e| format!("读取证书文件 {cert_pem_path} 失败: {e}"))?;
        let key_raw =
            std::fs::read(key_pem_path).map_err(|e| format!("读取私钥文件 {key_pem_path} 失败: {e}"))?;
        Self::from_pem_slices(&cert_raw, &key_raw)
    }

    pub fn from_pem_slices(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let mut cert_chain_der = Vec::new();
        for item in CertificateDer::pem_slice_iter(cert_pem) {
            let c = item.map_err(|e| format!("解析 PEM 证书失败: {e}"))?;
            cert_chain_der.push(c.as_ref().to_vec());
        }
        if cert_chain_der.is_empty() {
            return Err("PEM 证书文件中未找到任何 CERTIFICATE 块".to_string());
        }
        let priv_key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| format!("解析 PEM 私钥失败: {e}"))?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&priv_key)
            .map_err(|e| format!("不支持的私钥算法类型: {e}"))?;
        Ok(Self {
            cert_chain_der,
            signing_key,
        })
    }
}

/// 构造 Mode B 确定性 Ed25519 X.509v3 DER 临时证书（含精确对齐源站加密握手尺寸的自定义填充扩展）
pub fn build_mode_b_ed25519_cert_der(
    seed_32: &[u8; 32],
    sni: &str,
    extra_pad_bytes: usize,
) -> (Vec<u8>, Ed25519KeyPair) {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed_32).expect("valid 32-byte ed25519 seed");
    let pub_bytes = kp.public_key().as_ref();
    let cn = if sni.trim().is_empty() {
        "www.example.com"
    } else {
        sni.trim()
    };

    // ASN.1 DER 辅助构造器
    let der_tlv = |tag: u8, content: &[u8]| -> Vec<u8> {
        let mut v = Vec::with_capacity(5 + content.len());
        v.push(tag);
        let l = content.len();
        if l < 128 {
            v.push(l as u8);
        } else if l < 256 {
            v.push(0x81);
            v.push(l as u8);
        } else {
            v.push(0x82);
            v.push((l >> 8) as u8);
            v.push((l & 0xff) as u8);
        }
        v.extend_from_slice(content);
        v
    };

    // Ed25519 AlgorithmIdentifier: SEQUENCE { OID 1.3.101.112 } -> 30 05 06 03 2b 65 70
    let alg_id = vec![0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

    // SerialNumber: INTEGER (16 random-looking deterministic bytes from seed, positive MSB)
    let mut serial = seed_32[0..16].to_vec();
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let serial_der = der_tlv(0x02, &serial);

    // Name: SEQUENCE { SET { SEQUENCE { OID commonName(2.5.4.3), UTF8String(cn) } } }
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    let name_der = der_tlv(0x30, &rdn);

    // Validity: GeneralizedTime 20250101000000Z .. 20300101000000Z
    let mut val_inner = Vec::new();
    val_inner.extend_from_slice(&der_tlv(0x18, b"20250101000000Z"));
    val_inner.extend_from_slice(&der_tlv(0x18, b"20300101000000Z"));
    let validity_der = der_tlv(0x30, &val_inner);

    // SubjectPublicKeyInfo: SEQUENCE { alg_id, BIT STRING (0x00 || 32B pubkey) }
    let mut bit_str = Vec::with_capacity(33);
    bit_str.push(0x00);
    bit_str.extend_from_slice(pub_bytes);
    let mut spki_inner = alg_id.clone();
    spki_inner.extend_from_slice(&der_tlv(0x03, &bit_str));
    let spki_der = der_tlv(0x30, &spki_inner);

    // Extensions [3]: SAN (2.5.29.17) + Optional Length-Calibration Extension (1.3.6.1.4.1.57392.1)
    let mut exts_seq_inner = Vec::new();
    // SAN dNSName [2] IMPLICIT
    let san_val = der_tlv(0x30, &der_tlv(0x82, cn.as_bytes()));
    let mut san_ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
    san_ext.extend_from_slice(&der_tlv(0x04, &san_val));
    exts_seq_inner.extend_from_slice(&der_tlv(0x30, &san_ext));

    if extra_pad_bytes > 0 {
        let pad_len = extra_pad_bytes.min(8192);
        // 确定性伪随机填充字节，避免全零明文结构假设
        let mut xof = blake3::Hasher::new_keyed(seed_32);
        xof.update(b"cert-pad");
        let mut pad_buf = vec![0u8; pad_len];
        xof.finalize_xof().fill(&mut pad_buf);

        let mut pad_ext = vec![0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xc0, 0x30, 0x01];
        pad_ext.extend_from_slice(&der_tlv(0x04, &pad_buf));
        exts_seq_inner.extend_from_slice(&der_tlv(0x30, &pad_ext));
    }

    let exts_explicit = der_tlv(0xa3, &der_tlv(0x30, &exts_seq_inner));

    // TBSCertificate
    let mut tbs_inner = Vec::with_capacity(256 + extra_pad_bytes);
    tbs_inner.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]); // version v3
    tbs_inner.extend_from_slice(&serial_der);
    tbs_inner.extend_from_slice(&alg_id);
    tbs_inner.extend_from_slice(&name_der);
    tbs_inner.extend_from_slice(&validity_der);
    tbs_inner.extend_from_slice(&name_der);
    tbs_inner.extend_from_slice(&spki_der);
    tbs_inner.extend_from_slice(&exts_explicit);
    let tbs_der = der_tlv(0x30, &tbs_inner);

    let sig = kp.sign(&tbs_der);
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig.as_ref());

    let mut cert_inner = tbs_der;
    cert_inner.extend_from_slice(&alg_id);
    cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bits));
    (der_tlv(0x30, &cert_inner), kp)
}

fn build_cert_verify_input(server_side: bool, transcript_hash: &[u8; 32]) -> Vec<u8> {
    let ctx: &[u8] = if server_side {
        b"TLS 1.3, server CertificateVerify\x00"
    } else {
        b"TLS 1.3, client CertificateVerify\x00"
    };
    let mut msg = Vec::with_capacity(64 + ctx.len() + 32);
    msg.resize(64, 0x20);
    msg.extend_from_slice(ctx);
    msg.extend_from_slice(transcript_hash);
    msg
}

// ======================= 客户端与服务端完整 TLS 1.3 握手状态机 =======================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VeilDeployMode {
    /// 自有域名真站模式 (`mode=web`)
    Web,
    /// 零域名源站借用模式 (`mode=shadow`)
    Shadow,
    /// 七层 CDN 中转模式 (`mode=cdn`)
    Cdn,
}

impl VeilDeployMode {
    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "shadow" | "reality" | "borrow" => Self::Shadow,
            "cdn" => Self::Cdn,
            _ => Self::Web,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Shadow => "shadow",
            Self::Cdn => "cdn",
        }
    }
}

pub struct ClientTls13Config {
    pub sni: String,
    pub fingerprint: String,
    pub mode: VeilDeployMode,
    pub pinned_cert_sha256: Vec<String>,
    pub verify_cert_name: String,
    pub inner_aead: bool,
    pub profile: ShapingProfile,
    pub keys: ClientKeyMaterial,
}

/// 客户端执行零特征隐式认证 TLS 1.3 握手，并在 `ClientFinished` 同一个 TCP 写缓冲区捎带发出 `first_app_flight`（0-RTT 首包载荷）！
pub async fn client_handshake_tls13<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    cfg: &ClientTls13Config,
    first_app_flight: &[u8],
) -> Result<Tls13Stream<S>, String> {
    client_handshake_tls13_with_exporter(io, cfg, |_| first_app_flight.to_vec()).await
}

/// 在计算出 `exporter_64` 后立即构造 `Veil-Preface + STREAM_OPEN`，与 `ClientFinished` 合并于单次 TCP 系统调用发出（立省 1 个跨境 RTT！）
pub async fn client_handshake_tls13_with_exporter<S, F>(
    mut io: S,
    cfg: &ClientTls13Config,
    build_first_flight: F,
) -> Result<Tls13Stream<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&[u8; 64]) -> Vec<u8>,
{
    let rng_sys = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng_sys)
        .map_err(|_| "生成 X25519 密钥失败".to_string())?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| "计算 X25519 公钥失败".to_string())?;

    let mut client_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);

    let session_id = cfg.keys.seal_session_id(
        &client_random,
        &cfg.sni,
        eph_pub.as_ref(),
        cfg.inner_aead,
        cfg.profile,
    );

    let (ch_hs, ch_record) = build_client_hello_record(
        &client_random,
        &session_id,
        eph_pub.as_ref(),
        &cfg.sni,
        &cfg.fingerprint,
        &["h2", "http/1.1"],
    );

    io.write_all(&ch_record)
        .await
        .map_err(|e| format!("发送 ClientHello 失败: {e}"))?;

    let mut transcript = ShaContext::new(&SHA256);
    transcript.update(&ch_hs);

    // 1. 读取 ServerHello
    let (sh_ctype, sh_rec_body) = read_raw_tls_record(&mut io).await?;
    if sh_ctype == TLS_CONTENT_ALERT {
        return Err(format!("服务端拒绝 TLS 握手 (Alert {:?})", sh_rec_body));
    }
    if sh_ctype != TLS_CONTENT_HANDSHAKE
        || sh_rec_body.len() < 42
        || sh_rec_body[0] != TLS_HS_SERVER_HELLO
    {
        return Err("服务端未返回合法的 TLS 1.3 ServerHello".to_string());
    }

    let (server_random, cipher_suite, server_x25519) = parse_server_hello(&sh_rec_body)?;
    transcript.update(&sh_rec_body);
    let th_ch_sh = context_snapshot(&transcript);

    // 2. ECDHE 共享密钥与 TLS 1.3 Key Schedule
    let peer_pub = UnparsedPublicKey::new(&X25519, &server_x25519);
    let ks = agreement::agree_ephemeral(eph_priv, &peer_pub, |shared| {
        Tls13KeySchedule::new(cipher_suite, shared)
    })
    .map_err(|_| "X25519 密钥协商失败".to_string())?;

    let hs_secrets = ks.handshake_secrets(&th_ch_sh);
    let mut s_hs_key = Tls13RecordKey::new(cipher_suite, &hs_secrets.s_hs);
    let mut c_hs_key = Tls13RecordKey::new(cipher_suite, &hs_secrets.c_hs);

    // 3. 读取服务端加密握手消息流 (EncryptedExtensions, Certificate, CertificateVerify, Finished)
    let mut hs_stream_buf = Vec::new();
    let mut negotiated_alpn = String::from("h2");
    let mut server_certs: Vec<Vec<u8>> = Vec::new();
    let mut cert_verified = false;
    let mut finished_ok = false;
    let mut th_before_cert_verify = [0u8; 32];
    let mut th_before_s_fin = [0u8; 32];

    while !finished_ok {
        let mut hdr = [0u8; 5];
        io.read_exact(&mut hdr)
            .await
            .map_err(|e| format!("读取服务端握手记录失败: {e}"))?;
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rlen > 16384 + 256 {
            return Err("服务端握手记录超长".to_string());
        }
        let mut rbody = vec![0u8; rlen];
        io.read_exact(&mut rbody)
            .await
            .map_err(|e| format!("读取服务端握手负载失败: {e}"))?;

        if hdr[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        }
        if hdr[0] == TLS_CONTENT_ALERT {
            return Err(format!("服务端在握手期返回 Alert: {:?}", rbody));
        }
        let (inner_type, plain) = s_hs_key
            .decrypt_record(&hdr, &mut rbody)
            .map_err(|_| "解密服务端 TLS 1.3 握手记录失败（可能遭劫持或协议不匹配）".to_string())?;

        if inner_type == TLS_CONTENT_APPLICATION_DATA {
            continue;
        }
        if inner_type != TLS_CONTENT_HANDSHAKE {
            return Err(format!("握手期收到异常内部记录类型: 0x{inner_type:02x}"));
        }
        hs_stream_buf.extend_from_slice(&plain);

        while let Some((msg_type, msg_full, msg_body_range)) = pop_handshake_msg(&mut hs_stream_buf)? {
            let msg_body = &msg_full[msg_body_range];
            match msg_type {
                TLS_HS_ENCRYPTED_EXTENSIONS => {
                    if let Some(a) = parse_alpn_from_encrypted_extensions(msg_body) {
                        negotiated_alpn = a;
                    }
                    transcript.update(&msg_full);
                }
                TLS_HS_CERTIFICATE => {
                    server_certs = parse_tls13_certificate_list(msg_body)?;
                    transcript.update(&msg_full);
                    th_before_cert_verify = context_snapshot(&transcript);
                }
                TLS_HS_CERTIFICATE_VERIFY => {
                    if msg_body.len() < 4 {
                        return Err("CertificateVerify 报文过短".to_string());
                    }
                    let scheme = u16::from_be_bytes([msg_body[0], msg_body[1]]);
                    let sig_len = u16::from_be_bytes([msg_body[2], msg_body[3]]) as usize;
                    if msg_body.len() < 4 + sig_len {
                        return Err("CertificateVerify 签名截断".to_string());
                    }
                    let sig = &msg_body[4..4 + sig_len];

                    // 防中间人核心验证：若遭遇主动 MITM 或由于时钟偏差回落到了真实源站，
                    // 客户端绝不发出任何代理地址，发送一次普通 HTTP 请求后安全退出！
                    if let Err(verify_err) = verify_server_identity(
                        cfg,
                        &client_random,
                        &server_random,
                        &server_certs,
                        scheme,
                        sig,
                        &th_before_cert_verify,
                    ) {
                        // 优雅掩护退出：完成标准 ClientFinished 并发送无害的 HTTP GET /，不暴露客户端身份
                        transcript.update(&msg_full);
                        let _ = send_innocent_decoy_and_close(
                            &mut io,
                            &ks,
                            &mut transcript,
                            &hs_secrets.c_hs,
                            &mut c_hs_key,
                            cipher_suite,
                            &cfg.sni,
                        )
                        .await;
                        return Err(verify_err);
                    }
                    cert_verified = true;
                    transcript.update(&msg_full);
                    th_before_s_fin = context_snapshot(&transcript);
                }
                TLS_HS_FINISHED => {
                    if !cert_verified {
                        return Err("服务端未提供有效证书签名即发送 Finished".to_string());
                    }
                    let expected_fin =
                        compute_finished_verify_data(&hs_secrets.s_hs, &th_before_s_fin);
                    if msg_body.len() != 32 || !ct_eq_slice(msg_body, &expected_fin) {
                        return Err("服务端 TLS 1.3 Finished MAC 校验失败".to_string());
                    }
                    transcript.update(&msg_full);
                    finished_ok = true;
                    break;
                }
                _ => {
                    transcript.update(&msg_full);
                }
            }
        }
    }

    let th_ch_sf = context_snapshot(&transcript);
    let app_secrets = ks.application_secrets(&th_ch_sf);
    let mut write_app_key = Tls13RecordKey::new(cipher_suite, &app_secrets.c_ap);
    let read_app_key = Tls13RecordKey::new(cipher_suite, &app_secrets.s_ap);

    // 4. 在单次 TCP write 调用中合并发出: CCS + {ClientFinished} + {0-RTT Veil-Preface & STREAM_OPEN}
    let first_app_flight = build_first_flight(&app_secrets.exporter_64);
    let c_fin_data = compute_finished_verify_data(&hs_secrets.c_hs, &th_ch_sf);
    let c_fin_hs = wrap_handshake_msg(TLS_HS_FINISHED, &c_fin_data);
    let c_fin_rec = c_hs_key.encrypt_record(TLS_CONTENT_HANDSHAKE, &c_fin_hs, 0);

    let mut flight = Vec::with_capacity(6 + c_fin_rec.len() + first_app_flight.len() + 64);
    flight.extend_from_slice(&[TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flight.extend_from_slice(&c_fin_rec);
    for chunk in first_app_flight.chunks(16384) {
        flight.extend_from_slice(&write_app_key.encrypt_record(
            TLS_CONTENT_APPLICATION_DATA,
            chunk,
            0,
        ));
    }
    io.write_all(&flight)
        .await
        .map_err(|e| format!("发送 ClientFinished 与首飞载荷失败: {e}"))?;

    Ok(Tls13Stream {
        io,
        read_key: read_app_key,
        write_key: write_app_key,
        exporter_64: app_secrets.exporter_64,
        alpn: negotiated_alpn,
        early_app_plaintext: Vec::new(),
    })
}

/// 当检测到服务端证书不匹配（例如客户端时钟偏差 > 90s 导致服务端无感回落到真实源站，或遭遇主动 MITM）时，
/// 客户端不产生任何突兀的 `RST`，而是像普通浏览器一样发一个 `GET /` 后正常关闭！
async fn send_innocent_decoy_and_close<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    ks: &Tls13KeySchedule,
    transcript: &mut ShaContext,
    c_hs_secret: &[u8],
    c_hs_key: &mut Tls13RecordKey,
    cipher_suite: u16,
    sni: &str,
) -> Result<(), ()> {
    // 继续读完剩余的 ServerFinished 以拿到完整 Transcript
    let mut hdr = [0u8; 5];
    if tokio::time::timeout(Duration::from_millis(400), io.read_exact(&mut hdr))
        .await
        .is_ok()
    {
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rlen <= 4096 {
            let mut b = vec![0u8; rlen];
            let _ = tokio::time::timeout(Duration::from_millis(400), io.read_exact(&mut b)).await;
        }
    }
    let th = context_snapshot(transcript);
    let app = ks.application_secrets(&th);
    let mut wkey = Tls13RecordKey::new(cipher_suite, &app.c_ap);
    let cfin = wrap_handshake_msg(
        TLS_HS_FINISHED,
        &compute_finished_verify_data(c_hs_secret, &th),
    );
    let mut out = vec![TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
    out.extend_from_slice(&c_hs_key.encrypt_record(TLS_CONTENT_HANDSHAKE, &cfin, 0));
    let host = if sni.is_empty() { "localhost" } else { sni };
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n");
    out.extend_from_slice(&wkey.encrypt_record(TLS_CONTENT_APPLICATION_DATA, req.as_bytes(), 0));
    out.extend_from_slice(&wkey.encrypt_record(TLS_CONTENT_ALERT, &[1, 0], 0));
    let _ = io.write_all(&out).await;
    let _ = io.shutdown().await;
    Ok(())
}

fn verify_server_identity(
    cfg: &ClientTls13Config,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    certs_der: &[Vec<u8>],
    scheme: u16,
    sig: &[u8],
    th_before_cv: &[u8; 32],
) -> Result<(), String> {
    let Some(leaf_der) = certs_der.first() else {
        return Err("服务端未返回叶子证书".to_string());
    };
    let cv_input = build_cert_verify_input(true, th_before_cv);

    match cfg.mode {
        VeilDeployMode::Shadow => {
            // Mode B：叶子证书公钥必须严格等于 AuthKey + R_c + R_s 确定性派生的 Ed25519 公钥！
            if scheme != 0x0807 {
                return Err("服务端回落至真实源站：请检查节点 iPSK/uPSK 密钥或路由器系统时间(误差需在 ±90 秒内)".to_string());
            }
            let expected_seed =
                derive_mode_b_cert_seed(&cfg.keys.auth_key, client_random, server_random);
            let expected_kp = Ed25519KeyPair::from_seed_unchecked(&expected_seed)
                .map_err(|_| "派生校验密钥失败".to_string())?;
            let expected_pub = expected_kp.public_key().as_ref();

            // 确认 DER 证书中嵌入了该 32 字节 Ed25519 SubjectPublicKeyInfo，且 TLS 1.3 转录签名有效
            let mut spki_pattern = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
            spki_pattern.extend_from_slice(expected_pub);
            if !leaf_der
                .windows(spki_pattern.len())
                .any(|w| ct_eq_slice(w, &spki_pattern))
            {
                return Err("Mode B 服务端身份校验未通过（可能密钥不匹配、时钟偏差 >90s 或遭遇中间人）".to_string());
            }
            SigPublicKey::new(&ED25519, expected_pub)
                .verify(&cv_input, sig)
                .map_err(|_| "Mode B 服务端 CertificateVerify Ed25519 签名无效".to_string())?;
            Ok(())
        }
        VeilDeployMode::Web | VeilDeployMode::Cdn => {
            let leaf_cert = CertificateDer::from(leaf_der.as_slice());
            let parsed = webpki::EndEntityCert::try_from(&leaf_cert)
                .map_err(|e| format!("解析服务端 X.509 证书失败: {e}"))?;

            // 1. 始终校验服务端真正持有该证书的私钥（TLS 1.3 CertificateVerify 签名校验）
            let webpki_alg = match scheme {
                0x0403 => webpki::ring::ECDSA_P256_SHA256,
                0x0503 => webpki::ring::ECDSA_P384_SHA384,
                0x0807 => webpki::ring::ED25519,
                0x0804 => webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                0x0805 => webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
                0x0806 => webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
                _ => return Err(format!("不支持的服务端证书签名算法: 0x{scheme:04x}")),
            };
            parsed
                .verify_signature(webpki_alg, &cv_input, sig)
                .map_err(|e| format!("服务端 TLS 1.3 证书私钥签名无效: {e}"))?;

            // 2. 若用户配置了 SHA-256 证书指纹固定 (pcs)，直接按固定指纹严格比对
            if !cfg.pinned_cert_sha256.is_empty() {
                let actual_hex = hex::encode(Sha256::digest(leaf_der));
                if !cfg
                    .pinned_cert_sha256
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&actual_hex))
                {
                    return Err(format!(
                        "服务端证书指纹不匹配: 实际为 {actual_hex}"
                    ));
                }
                if !cfg.verify_cert_name.trim().is_empty() {
                    let sn = ServerName::try_from(cfg.verify_cert_name.trim().to_string())
                        .map_err(|_| "校验证书域名格式无效".to_string())?;
                    parsed
                        .verify_is_valid_for_subject_name(&sn)
                        .map_err(|e| format!("证书不包含指定的校验域名: {e}"))?;
                }
                return Ok(());
            }

            // 3. 标准 WebPKI 权威 CA 根证书链 + 有效期 + SAN 域名校验
            let intermediates: Vec<CertificateDer<'_>> = certs_der[1..]
                .iter()
                .map(|c| CertificateDer::from(c.as_slice()))
                .collect();
            let now = UnixTime::now();
            let supported_algs = &[
                webpki::ring::ECDSA_P256_SHA256,
                webpki::ring::ECDSA_P256_SHA384,
                webpki::ring::ECDSA_P384_SHA256,
                webpki::ring::ECDSA_P384_SHA384,
                webpki::ring::ED25519,
                webpki::ring::RSA_PKCS1_2048_8192_SHA256,
                webpki::ring::RSA_PKCS1_2048_8192_SHA384,
                webpki::ring::RSA_PKCS1_2048_8192_SHA512,
                webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            ];
            parsed
                .verify_for_usage(
                    supported_algs,
                    webpki_roots::TLS_SERVER_ROOTS,
                    &intermediates,
                    now,
                    webpki::KeyUsage::server_auth(),
                    None,
                    None,
                )
                .map_err(|e| {
                    format!("证书不受系统根 CA 信任 ({e})；若使用自签证书请在节点中固定 SHA256 证书指纹")
                })?;

            let check_name = if !cfg.verify_cert_name.trim().is_empty() {
                cfg.verify_cert_name.trim()
            } else {
                cfg.sni.trim()
            };
            if !check_name.is_empty() {
                let sn = ServerName::try_from(check_name.to_string())
                    .map_err(|_| "SNI 域名格式无效".to_string())?;
                parsed
                    .verify_is_valid_for_subject_name(&sn)
                    .map_err(|e| format!("服务端证书与 SNI ({check_name}) 不匹配: {e}"))?;
            }
            Ok(())
        }
    }
}

/// 服务端 Pre-Auth 检查结果
pub enum ServerPreAuthOutcome {
    /// 通过 `Veil-CH-Auth`，返回已解析的握手与认证用户上下文（以及在 TCP 缓冲区可能多读到的后续字节）
    Authenticated {
        ch: ParsedClientHello,
        auth: VerifiedHandshake,
        leftover_after_ch: Vec<u8>,
    },
    /// 普通访客、重放包、主动探测或非 TLS 流量 -> 返回已从套接字读取的全部原始字节，零修改移交回落网关
    Fallback { raw_initial_bytes: Vec<u8> },
}

/// 服务端在栈/固定小缓冲上执行 Pre-Auth 首包读取与 `< 500 ns` 零特征认证筛查
pub async fn server_pre_auth_inspect<S: AsyncRead + Unpin>(
    io: &mut S,
    authenticator: &ServerAuthenticator,
    allowed_snis: &[String],
    read_timeout: Duration,
) -> std::io::Result<ServerPreAuthOutcome> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + read_timeout;

    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Ok(ServerPreAuthOutcome::Fallback {
                raw_initial_bytes: buf,
            });
        }
        match tokio::time::timeout(remain, io.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return Ok(ServerPreAuthOutcome::Fallback {
                    raw_initial_bytes: buf,
                });
            }
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 16384 {
                    return Ok(ServerPreAuthOutcome::Fallback {
                        raw_initial_bytes: buf,
                    });
                }
                match parse_client_hello_from_records(&buf) {
                    Err(()) => {
                        // 明文 HTTP GET / 非 TLS 探针 -> 立刻无延迟进入回落
                        return Ok(ServerPreAuthOutcome::Fallback {
                            raw_initial_bytes: buf,
                        });
                    }
                    Ok(None) => continue,
                    Ok(Some((ch, consumed))) => {
                        if !ch.supports_tls13 || ch.x25519_key_share.is_none() {
                            return Ok(ServerPreAuthOutcome::Fallback {
                                raw_initial_bytes: buf,
                            });
                        }
                        if !allowed_snis.is_empty()
                            && !allowed_snis
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(&ch.sni))
                        {
                            return Ok(ServerPreAuthOutcome::Fallback {
                                raw_initial_bytes: buf,
                            });
                        }
                        let Some(verified) = authenticator.verify_session_id(
                            &ch.client_random,
                            &ch.session_id,
                            &ch.sni,
                            &ch.primary_key_share,
                        ) else {
                            return Ok(ServerPreAuthOutcome::Fallback {
                                raw_initial_bytes: buf,
                            });
                        };
                        let leftover = buf[consumed..].to_vec();
                        return Ok(ServerPreAuthOutcome::Authenticated {
                            ch,
                            auth: verified,
                            leftover_after_ch: leftover,
                        });
                    }
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Ok(ServerPreAuthOutcome::Fallback {
                    raw_initial_bytes: buf,
                });
            }
        }
    }
}

/// 服务端对已通过 `Veil-CH-Auth` 的连接完成标准 TLS 1.3 握手（支持 Mode A 真证书与 Mode B 校准临时证书）
pub async fn server_complete_tls13<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    ch: ParsedClientHello,
    auth: &VerifiedHandshake,
    mode_a_identity: Option<&ServerTlsIdentity>,
    calibration: OriginCalibration,
    mut rx_buf: Vec<u8>,
) -> Result<Tls13Stream<S>, String> {
    let client_x25519 = ch
        .x25519_key_share
        .ok_or_else(|| "缺少 X25519 KeyShare".to_string())?;

    let cipher_suite = if ch.cipher_suites.contains(&calibration.cipher_suite)
        && matches!(
            calibration.cipher_suite,
            CIPHER_TLS_AES_128_GCM_SHA256 | CIPHER_TLS_CHACHA20_POLY1305_SHA256
        ) {
        calibration.cipher_suite
    } else if ch
        .cipher_suites
        .contains(&CIPHER_TLS_CHACHA20_POLY1305_SHA256)
    {
        CIPHER_TLS_CHACHA20_POLY1305_SHA256
    } else {
        CIPHER_TLS_AES_128_GCM_SHA256
    };

    let rng_sys = SystemRandom::new();
    let s_eph_priv = EphemeralPrivateKey::generate(&X25519, &rng_sys)
        .map_err(|_| "生成服务端 X25519 失败".to_string())?;
    let s_eph_pub = s_eph_priv
        .compute_public_key()
        .map_err(|_| "计算服务端 X25519 公钥失败".to_string())?;

    let mut server_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_random);

    let sh_hs = build_server_hello_hs(
        &server_random,
        &ch.session_id,
        cipher_suite,
        s_eph_pub.as_ref(),
    );

    let mut transcript = ShaContext::new(&SHA256);
    transcript.update(&ch.hs_bytes);
    transcript.update(&sh_hs);
    let th_ch_sh = context_snapshot(&transcript);

    let peer_pub = UnparsedPublicKey::new(&X25519, &client_x25519);
    let ks = agreement::agree_ephemeral(s_eph_priv, &peer_pub, |shared| {
        Tls13KeySchedule::new(cipher_suite, shared)
    })
    .map_err(|_| "服务端 ECDHE 协商失败".to_string())?;

    let hs_secrets = ks.handshake_secrets(&th_ch_sh);
    let mut s_hs_key = Tls13RecordKey::new(cipher_suite, &hs_secrets.s_hs);
    let mut c_hs_key = Tls13RecordKey::new(cipher_suite, &hs_secrets.c_hs);

    // 1. EncryptedExtensions (协商 ALPN h2 / http/1.1)
    let chosen_alpn = if ch.alpns.iter().any(|a| a == "h2") {
        "h2"
    } else if let Some(first) = ch.alpns.first() {
        first.as_str()
    } else {
        "h2"
    };
    let ee_hs = build_encrypted_extensions_hs(chosen_alpn);
    transcript.update(&ee_hs);

    // 2. Certificate + CertificateVerify
    let (cert_hs, cv_hs) = if let Some(id) = mode_a_identity {
        let cert_hs = build_tls13_certificate_hs(&id.cert_chain_der);
        transcript.update(&cert_hs);
        let th_cv = context_snapshot(&transcript);
        let cv_in = build_cert_verify_input(true, &th_cv);

        let schemes = [
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
        ];
        let signer = id
            .signing_key
            .choose_scheme(&schemes)
            .ok_or_else(|| "Mode A 私钥无可用的 TLS 1.3 签名方案".to_string())?;
        let scheme_u16 = u16::from(signer.scheme());
        let sig = signer
            .sign(&cv_in)
            .map_err(|e| format!("Mode A 证书签名失败: {e}"))?;
        let cv_hs = build_cert_verify_hs(scheme_u16, &sig);
        transcript.update(&cv_hs);
        (cert_hs, cv_hs)
    } else {
        // Mode B：生成长度精确对齐借用源站的确定性 Ed25519 临时证书
        let seed = derive_mode_b_cert_seed(&auth.auth_key, &ch.client_random, &server_random);
        let base_overhead = ee_hs.len() + 260 + 76 + 36 + 32;
        let extra_pad = calibration
            .target_encrypted_flight_len
            .saturating_sub(base_overhead);
        let (cert_der, kp) = build_mode_b_ed25519_cert_der(&seed, &ch.sni, extra_pad);
        let cert_hs = build_tls13_certificate_hs(&[cert_der]);
        transcript.update(&cert_hs);
        let th_cv = context_snapshot(&transcript);
        let cv_in = build_cert_verify_input(true, &th_cv);
        let sig = kp.sign(&cv_in);
        let cv_hs = build_cert_verify_hs(0x0807, sig.as_ref());
        transcript.update(&cv_hs);
        (cert_hs, cv_hs)
    };

    // 3. ServerFinished
    let th_before_sfin = context_snapshot(&transcript);
    let sfin_data = compute_finished_verify_data(&hs_secrets.s_hs, &th_before_sfin);
    let sfin_hs = wrap_handshake_msg(TLS_HS_FINISHED, &sfin_data);
    transcript.update(&sfin_hs);

    let th_ch_sf = context_snapshot(&transcript);
    let app_secrets = ks.application_secrets(&th_ch_sf);
    let read_app_key = Tls13RecordKey::new(cipher_suite, &app_secrets.c_ap);
    let write_app_key = Tls13RecordKey::new(cipher_suite, &app_secrets.s_ap);

    // 4. 一次性发出 ServerHello + [CCS] + {EE + Cert + CV + SFin}
    let mut hs_plain =
        Vec::with_capacity(ee_hs.len() + cert_hs.len() + cv_hs.len() + sfin_hs.len());
    hs_plain.extend_from_slice(&ee_hs);
    hs_plain.extend_from_slice(&cert_hs);
    hs_plain.extend_from_slice(&cv_hs);
    hs_plain.extend_from_slice(&sfin_hs);

    let mut out_flight = Vec::with_capacity(sh_hs.len() + hs_plain.len() + 64);
    out_flight.extend_from_slice(&wrap_tls_record(TLS_CONTENT_HANDSHAKE, 0x0303, &sh_hs));
    if calibration.send_ccs {
        out_flight.extend_from_slice(&[TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }
    for part in hs_plain.chunks(16384) {
        out_flight.extend_from_slice(&s_hs_key.encrypt_record(TLS_CONTENT_HANDSHAKE, part, 0));
    }
    io.write_all(&out_flight)
        .await
        .map_err(|e| format!("发送服务端握手响应失败: {e}"))?;

    // 5. 读取并验证 ClientFinished（同时妥善保留同一 TCP 包中紧随到达的 0-RTT 应用层密文记录！）
    let expected_cfin = compute_finished_verify_data(&hs_secrets.c_hs, &th_ch_sf);
    let mut client_fin_ok = false;
    let mut hs_in = Vec::new();
    let mut read_app_key = read_app_key;
    let mut early_app_plaintext = Vec::new();

    while !client_fin_ok {
        while rx_buf.len() < 5 {
            let mut tmp = [0u8; 4096];
            let n = io
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取 ClientFinished 失败: {e}"))?;
            if n == 0 {
                return Err("客户端在发送 ClientFinished 前断开".to_string());
            }
            rx_buf.extend_from_slice(&tmp[..n]);
        }
        let hdr: [u8; 5] = [rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3], rx_buf[4]];
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rlen > 16384 + 256 {
            let _ = send_plain_fatal_alert(&mut io, 22).await;
            return Err("客户端握手记录溢出".to_string());
        }
        while rx_buf.len() < 5 + rlen {
            let mut tmp = [0u8; 4096];
            let n = io
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取 ClientFinished 体失败: {e}"))?;
            if n == 0 {
                return Err("客户端握手记录截断".to_string());
            }
            rx_buf.extend_from_slice(&tmp[..n]);
        }
        let mut rbody = rx_buf[5..5 + rlen].to_vec();
        rx_buf.drain(0..5 + rlen);

        if hdr[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        }
        if hdr[0] != TLS_CONTENT_APPLICATION_DATA {
            let _ = send_plain_fatal_alert(&mut io, 10).await;
            return Err("预期加密 ClientFinished 记录".to_string());
        }

        let Ok((inner_type, plain)) = c_hs_key.decrypt_record(&hdr, &mut rbody) else {
            let _ = send_plain_fatal_alert(&mut io, 20).await;
            return Err("ClientFinished AEAD 解密失败".to_string());
        };
        if inner_type != TLS_CONTENT_HANDSHAKE {
            let _ = send_plain_fatal_alert(&mut io, 10).await;
            return Err("预期 Handshake 内部类型".to_string());
        }
        hs_in.extend_from_slice(&plain);
        if let Some((mtype, mfull, mrange)) = pop_handshake_msg(&mut hs_in)? {
            if mtype != TLS_HS_FINISHED {
                let _ = send_plain_fatal_alert(&mut io, 10).await;
                return Err("预期 ClientFinished 消息".to_string());
            }
            let fin_body = &mfull[mrange];
            if fin_body.len() != 32 || !ct_eq_slice(fin_body, &expected_cfin) {
                let _ = send_plain_fatal_alert(&mut io, 51).await; // decrypt_error
                return Err("ClientFinished MAC 校验失败".to_string());
            }
            client_fin_ok = true;
        }
    }

    // 处理与 ClientFinished 粘包到达的首飞 0-RTT 应用层记录！
    while rx_buf.len() >= 5 {
        let hdr: [u8; 5] = [rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3], rx_buf[4]];
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rx_buf.len() < 5 + rlen {
            break;
        }
        let mut rbody = rx_buf[5..5 + rlen].to_vec();
        rx_buf.drain(0..5 + rlen);
        if hdr[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC {
            continue;
        }
        match read_app_key.decrypt_record(&hdr, &mut rbody) {
            Ok((TLS_CONTENT_APPLICATION_DATA, p)) => early_app_plaintext.extend_from_slice(&p),
            _ => {
                let _ = send_plain_fatal_alert(&mut io, 20).await;
                return Err("首飞应用层记录 bad_record_mac".to_string());
            }
        }
    }
    if !rx_buf.is_empty() {
        // 尚有半条未收齐的 TLS 记录残留在 rx_buf：补齐该条记录以保证后续 io 流对齐在记录边界
        let hdr: [u8; 5] = if rx_buf.len() >= 5 {
            [rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3], rx_buf[4]]
        } else {
            while rx_buf.len() < 5 {
                let mut b = [0u8; 5];
                let n = io
                    .read(&mut b[..5 - rx_buf.len()])
                    .await
                    .map_err(|e| format!("补齐首飞头失败: {e}"))?;
                if n == 0 {
                    break;
                }
                rx_buf.extend_from_slice(&b[..n]);
            }
            if rx_buf.len() < 5 {
                return Err("首飞记录头截断".to_string());
            }
            [rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3], rx_buf[4]]
        };
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rlen > 16384 + 256 {
            let _ = send_plain_fatal_alert(&mut io, 22).await;
            return Err("首飞记录超长".to_string());
        }
        while rx_buf.len() < 5 + rlen {
            let need = 5 + rlen - rx_buf.len();
            let mut tmp = vec![0u8; need.min(4096)];
            let n = io
                .read(&mut tmp)
                .await
                .map_err(|e| format!("补齐首飞体失败: {e}"))?;
            if n == 0 {
                return Err("首飞记录体截断".to_string());
            }
            rx_buf.extend_from_slice(&tmp[..n]);
        }
        let mut rbody = rx_buf[5..5 + rlen].to_vec();
        match read_app_key.decrypt_record(&hdr, &mut rbody) {
            Ok((TLS_CONTENT_APPLICATION_DATA, p)) => early_app_plaintext.extend_from_slice(&p),
            _ => {
                let _ = send_plain_fatal_alert(&mut io, 20).await;
                return Err("首飞补齐记录 bad_record_mac".to_string());
            }
        }
    }

    Ok(Tls13Stream {
        io,
        read_key: read_app_key,
        write_key: write_app_key,
        exporter_64: app_secrets.exporter_64,
        alpn: chosen_alpn.to_string(),
        early_app_plaintext,
    })
}

// ======================= TLS 报文编解码辅助函数 =======================

fn wrap_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let l = body.len();
    let mut out = Vec::with_capacity(4 + l);
    out.push(msg_type);
    out.push(((l >> 16) & 0xff) as u8);
    out.push(((l >> 8) & 0xff) as u8);
    out.push((l & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn wrap_tls_record(content_type: u8, legacy_ver: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&legacy_ver.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_raw_tls_record<S: AsyncRead + Unpin>(io: &mut S) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    io.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("读取 TLS 记录头失败: {e}"))?;
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if rlen > 16384 + 256 {
        return Err(format!("TLS 记录长度超限: {rlen}"));
    }
    let mut body = vec![0u8; rlen];
    io.read_exact(&mut body)
        .await
        .map_err(|e| format!("读取 TLS 记录体失败: {e}"))?;
    Ok((hdr[0], body))
}

fn parse_server_hello(hs: &[u8]) -> Result<([u8; 32], u16, [u8; 32]), String> {
    if hs.len() < 4 + 2 + 32 + 1 {
        return Err("ServerHello 长度过短".to_string());
    }
    let body = &hs[4..];
    let mut p = 2usize;
    let mut sr = [0u8; 32];
    sr.copy_from_slice(&body[p..p + 32]);
    p += 32;

    // 检测 HelloRetryRequest 特殊魔数随机值
    const HRR_MAGIC: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    if sr == HRR_MAGIC {
        return Err("服务端请求 HelloRetryRequest（请确认服务端支持 X25519 TLS 1.3）".to_string());
    }

    let sid_len = body[p] as usize;
    p += 1;
    if body.len() < p + sid_len + 3 {
        return Err("ServerHello 会话字段截断".to_string());
    }
    p += sid_len;
    let cs = u16::from_be_bytes([body[p], body[p + 1]]);
    if !matches!(
        cs,
        CIPHER_TLS_AES_128_GCM_SHA256 | CIPHER_TLS_CHACHA20_POLY1305_SHA256
    ) {
        return Err(format!("服务端选择了未启用的密码套件: 0x{cs:04x}"));
    }
    p += 3; // skip cipher_suite(2) + compression(1)

    if body.len() < p + 2 {
        return Err("ServerHello 缺少 TLS 1.3 扩展".to_string());
    }
    let exts_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if body.len() < p + exts_len {
        return Err("ServerHello 扩展截断".to_string());
    }
    let exts = &body[p..p + exts_len];
    let mut ep = 0usize;
    let mut got_tls13 = false;
    let mut x25519_pub = None;

    while ep + 4 <= exts.len() {
        let et = u16::from_be_bytes([exts[ep], exts[ep + 1]]);
        let el = u16::from_be_bytes([exts[ep + 2], exts[ep + 3]]) as usize;
        ep += 4;
        if ep + el > exts.len() {
            break;
        }
        let ed = &exts[ep..ep + el];
        ep += el;
        match et {
            0x002b if ed.len() == 2 && u16::from_be_bytes([ed[0], ed[1]]) == 0x0304 => {
                got_tls13 = true;
            }
            0x0033 if ed.len() == 36 && u16::from_be_bytes([ed[0], ed[1]]) == 0x001d => {
                let klen = u16::from_be_bytes([ed[2], ed[3]]) as usize;
                if klen == 32 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&ed[4..36]);
                    x25519_pub = Some(k);
                }
            }
            _ => {}
        }
    }

    if !got_tls13 {
        return Err("服务端未协商 TLS 1.3 (0x0304)".to_string());
    }
    let pubk = x25519_pub.ok_or_else(|| "ServerHello 未包含 X25519 公钥".to_string())?;
    Ok((sr, cs, pubk))
}

fn build_server_hello_hs(
    server_random: &[u8; 32],
    session_id_echo: &[u8],
    cipher_suite: u16,
    x25519_pub: &[u8],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(48);
    // supported_versions (0x002b) = 0x0304
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    // key_share (0x0033) = X25519 (0x001d) + 32B
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&((4 + x25519_pub.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
    exts.extend_from_slice(x25519_pub);

    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(server_random);
    body.push(session_id_echo.len() as u8);
    body.extend_from_slice(session_id_echo);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake_msg(TLS_HS_SERVER_HELLO, &body)
}

fn build_encrypted_extensions_hs(alpn: &str) -> Vec<u8> {
    let ab = alpn.as_bytes();
    let mut alpn_ext = Vec::with_capacity(3 + ab.len());
    alpn_ext.extend_from_slice(&((1 + ab.len()) as u16).to_be_bytes());
    alpn_ext.push(ab.len() as u8);
    alpn_ext.extend_from_slice(ab);

    let mut exts = Vec::with_capacity(4 + alpn_ext.len());
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_ext);

    let mut body = Vec::with_capacity(2 + exts.len());
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake_msg(TLS_HS_ENCRYPTED_EXTENSIONS, &body)
}

fn parse_alpn_from_encrypted_extensions(body: &[u8]) -> Option<String> {
    if body.len() < 2 {
        return None;
    }
    let elen = u16::from_be_bytes([body[0], body[1]]) as usize;
    let exts = body.get(2..2 + elen)?;
    let mut p = 0usize;
    while p + 4 <= exts.len() {
        let et = u16::from_be_bytes([exts[p], exts[p + 1]]);
        let l = u16::from_be_bytes([exts[p + 2], exts[p + 3]]) as usize;
        p += 4;
        let ed = exts.get(p..p + l)?;
        p += l;
        if et == 0x0010 && ed.len() >= 3 {
            let slen = ed[2] as usize;
            if ed.len() >= 3 + slen {
                return std::str::from_utf8(&ed[3..3 + slen])
                    .ok()
                    .map(|s| s.to_string());
            }
        }
    }
    None
}

fn build_tls13_certificate_hs(certs_der: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for cert in certs_der {
        let l = cert.len();
        list.push(((l >> 16) & 0xff) as u8);
        list.push(((l >> 8) & 0xff) as u8);
        list.push((l & 0xff) as u8);
        list.extend_from_slice(cert);
        list.extend_from_slice(&0u16.to_be_bytes()); // per-cert extensions = empty
    }
    let list_len = list.len();
    let mut body = Vec::with_capacity(4 + list_len);
    body.push(0x00); // certificate_request_context len = 0
    body.push(((list_len >> 16) & 0xff) as u8);
    body.push(((list_len >> 8) & 0xff) as u8);
    body.push((list_len & 0xff) as u8);
    body.extend_from_slice(&list);
    wrap_handshake_msg(TLS_HS_CERTIFICATE, &body)
}

fn parse_tls13_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if body.len() < 4 {
        return Err("Certificate 消息过短".to_string());
    }
    let ctx_len = body[0] as usize;
    if body.len() < 1 + ctx_len + 3 {
        return Err("Certificate context 截断".to_string());
    }
    let mut p = 1 + ctx_len;
    let list_len = ((body[p] as usize) << 16) | ((body[p + 1] as usize) << 8) | (body[p + 2] as usize);
    p += 3;
    if body.len() < p + list_len {
        return Err("Certificate 列表截断".to_string());
    }
    let end = p + list_len;
    let mut certs = Vec::new();
    while p + 3 <= end {
        let clen = ((body[p] as usize) << 16) | ((body[p + 1] as usize) << 8) | (body[p + 2] as usize);
        p += 3;
        if p + clen + 2 > end {
            return Err("单张证书条目截断".to_string());
        }
        certs.push(body[p..p + clen].to_vec());
        p += clen;
        let ext_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2 + ext_len;
    }
    Ok(certs)
}

fn build_cert_verify_hs(scheme: u16, sig: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + sig.len());
    body.extend_from_slice(&scheme.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(sig);
    wrap_handshake_msg(TLS_HS_CERTIFICATE_VERIFY, &body)
}

fn pop_handshake_msg(buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>, std::ops::Range<usize>)>, String> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let mtype = buf[0];
    let mlen = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    if mlen > 65536 {
        return Err("TLS 握手单条消息超出 64KB 上限".to_string());
    }
    if buf.len() < 4 + mlen {
        return Ok(None);
    }
    let full: Vec<u8> = buf.drain(0..4 + mlen).collect();
    Ok(Some((mtype, full, 4..4 + mlen)))
}

fn context_snapshot(ctx: &ShaContext) -> [u8; 32] {
    let d = ctx.clone().finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[inline]
fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for i in 0..a.len() {
        d |= a[i] ^ b[i];
    }
    d == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssveil::crypto::{generate_psk_base64, parse_psk_32};

    #[tokio::test]
    async fn full_mode_b_tls13_handshake_0rtt_and_bad_record_mac_alert() {
        let ipsk = parse_psk_32(&generate_psk_base64()).unwrap();
        let auth = Arc::new(ServerAuthenticator::new(&ipsk, &[], 90, 2));
        let (mut c_io, mut s_io) = tokio::io::duplex(65536);

        let auth_srv = Arc::clone(&auth);
        let srv_task = tokio::spawn(async move {
            let outcome = server_pre_auth_inspect(
                &mut s_io,
                &auth_srv,
                &["www.microsoft.com".to_string()],
                Duration::from_secs(3),
            )
            .await
            .unwrap();
            let ServerPreAuthOutcome::Authenticated {
                ch,
                auth: v_auth,
                leftover_after_ch,
            } = outcome
            else {
                panic!("预期认证通过");
            };
            let mut stream = server_complete_tls13(
                s_io,
                ch,
                &v_auth,
                None,
                OriginCalibration::default(),
                leftover_after_ch,
            )
            .await
            .unwrap();
            let first = stream.read_app_data().await.unwrap().unwrap();
            assert_eq!(first, b"0RTT-VEIL-PREFACE-AND-OPEN");
            stream.write_app_data(b"PONG-FROM-VEIL-SERVER").await.unwrap();
            stream
        });

        let c_cfg = ClientTls13Config {
            sni: "www.microsoft.com".to_string(),
            fingerprint: "chrome".to_string(),
            mode: VeilDeployMode::Shadow,
            pinned_cert_sha256: Vec::new(),
            verify_cert_name: String::new(),
            inner_aead: false,
            profile: ShapingProfile::Balanced,
            keys: ClientKeyMaterial::new(&ipsk, None),
        };
        let mut c_stream = client_handshake_tls13(&mut c_io, &c_cfg, b"0RTT-VEIL-PREFACE-AND-OPEN")
            .await
            .unwrap();
        let reply = c_stream.read_app_data().await.unwrap().unwrap();
        assert_eq!(reply, b"PONG-FROM-VEIL-SERVER");

        let mut s_stream = srv_task.await.unwrap();
        assert_eq!(c_stream.exporter_64, s_stream.exporter_64);

        // 模拟主动探测器篡改握手后第一个 0x17 密文包的 1 个比特 -> 服务端必须回送 RFC 8446 Alert(2, 20)
        let mut forged_rec = c_stream
            .write_key
            .encrypt_record(TLS_CONTENT_APPLICATION_DATA, b"probe", 0);
        forged_rec[10] ^= 0x01;
        c_stream.io.write_all(&forged_rec).await.unwrap();
        assert!(s_stream.read_app_data().await.is_err());

        let mut alert_buf = [0u8; 7];
        c_stream.io.read_exact(&mut alert_buf).await.unwrap();
        assert_eq!(
            alert_buf,
            [TLS_CONTENT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 20],
            "密文篡改必须回发标准 TLS Alert(fatal=2, bad_record_mac=20)"
        );
    }
}
