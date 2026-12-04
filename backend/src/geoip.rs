//! 零依赖解析 Xray/V2Ray 的 `geoip.dat`(protobuf)，只提取指定国家的 IPv4 网段。
//!
//! 用途：把 CN 网段灌进 ipset(`shellxray_cn4`)，让国内流量在 iptables 层直接放行、不进 Xray，
//! 既省路由器 CPU，也保留 mtkhnat 硬件转发加速(被 TPROXY 的流量无法硬件加速)。
//!
//! 协议结构(v2fly `geoip.proto`)：
//! ```text
//! GeoIPList { repeated GeoIP entry = 1; }
//! GeoIP     { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3; }
//! CIDR      { bytes ip = 1; uint32 prefix = 2; }
//! ```
//! 解析时按条目流式读取并复用同一块缓冲，峰值内存 = 最大单个条目(<1 MB)，不会把整个 10 MB 文件读进内存。

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

/// 单个条目的合理上限，防止损坏文件里的巨大长度字段把内存撑爆
const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr4 {
    pub net: u32,
    pub prefix: u8,
}

impl Cidr4 {
    fn new(ip: [u8; 4], prefix: u8) -> Self {
        let raw = u32::from_be_bytes(ip);
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix as u32)
        };
        Self {
            net: raw & mask,
            prefix,
        }
    }

    /// `a.b.c.d/n`，供 `ipset add` 使用
    pub fn to_ipset_string(self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.net), self.prefix)
    }

    #[cfg(test)]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix as u32)
        };
        (u32::from(ip) & mask) == self.net
    }
}

/// 读取 varint；干净的文件结尾返回 `Ok(None)`，读到一半断掉返回错误
fn read_varint<R: Read>(r: &mut R) -> io::Result<Option<u64>> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut first = true;
    loop {
        let mut b = [0u8; 1];
        match r.read(&mut b)? {
            0 => {
                return if first {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "varint 被截断",
                    ))
                };
            }
            _ => {}
        }
        first = false;
        if shift >= 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "varint 过长"));
        }
        value |= ((b[0] & 0x7f) as u64) << shift;
        if b[0] & 0x80 == 0 {
            return Ok(Some(value));
        }
        shift += 7;
    }
}

/// 从内存切片读取 varint，返回 (值, 消耗字节数)
fn slice_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((value, i + 1));
        }
        shift += 7;
    }
    None
}

/// 跳过一个未知字段，返回消耗的字节数
fn skip_field(wire: u64, buf: &[u8]) -> Option<usize> {
    match wire {
        0 => slice_varint(buf).map(|(_, n)| n),
        1 => (buf.len() >= 8).then_some(8),
        2 => {
            let (len, n) = slice_varint(buf)?;
            let end = n.checked_add(usize::try_from(len).ok()?)?;
            (end <= buf.len()).then_some(end)
        }
        5 => (buf.len() >= 4).then_some(4),
        _ => None,
    }
}

/// 解析一个 CIDR 子消息；非 IPv4(如 16 字节的 IPv6)返回 None
fn parse_cidr(buf: &[u8]) -> Option<Cidr4> {
    let mut pos = 0usize;
    let mut ip: Option<[u8; 4]> = None;
    let mut prefix: Option<u32> = None;
    while pos < buf.len() {
        let (tag, n) = slice_varint(&buf[pos..])?;
        pos += n;
        let (field, wire) = (tag >> 3, tag & 7);
        match (field, wire) {
            (1, 2) => {
                let (len, n) = slice_varint(&buf[pos..])?;
                pos += n;
                let len = usize::try_from(len).ok()?;
                let end = pos.checked_add(len)?;
                let bytes = buf.get(pos..end)?;
                if bytes.len() == 4 {
                    ip = Some([bytes[0], bytes[1], bytes[2], bytes[3]]);
                }
                pos = end;
            }
            (2, 0) => {
                let (v, n) = slice_varint(&buf[pos..])?;
                pos += n;
                prefix = Some(v as u32);
            }
            _ => pos += skip_field(wire, &buf[pos..])?,
        }
    }
    let (ip, prefix) = (ip?, prefix?);
    (prefix <= 32).then(|| Cidr4::new(ip, prefix as u8))
}

/// 解析一个 GeoIP 条目；国家代码不匹配或 `reverse_match` 为真时返回 `Ok(None)`
fn parse_entry(buf: &[u8], code: &str) -> Result<Option<Vec<Cidr4>>, String> {
    let bad = || "geoip.dat 条目格式损坏".to_string();
    let mut pos = 0usize;
    let mut matched: Option<bool> = None;
    let mut reverse = false;
    let mut cidrs: Vec<Cidr4> = Vec::new();
    while pos < buf.len() {
        let (tag, n) = slice_varint(&buf[pos..]).ok_or_else(bad)?;
        pos += n;
        let (field, wire) = (tag >> 3, tag & 7);
        match (field, wire) {
            (1, 2) => {
                let (len, n) = slice_varint(&buf[pos..]).ok_or_else(bad)?;
                pos += n;
                let len = usize::try_from(len).map_err(|_| bad())?;
                let end = pos.checked_add(len).ok_or_else(bad)?;
                let name = buf.get(pos..end).ok_or_else(bad)?;
                let is_match = name.eq_ignore_ascii_case(code.as_bytes());
                matched = Some(is_match);
                pos = end;
                if !is_match {
                    return Ok(None); // 国家代码最先出现是常态：不匹配就不必再解析 CIDR
                }
            }
            (2, 2) => {
                let (len, n) = slice_varint(&buf[pos..]).ok_or_else(bad)?;
                pos += n;
                let len = usize::try_from(len).map_err(|_| bad())?;
                let end = pos.checked_add(len).ok_or_else(bad)?;
                let sub = buf.get(pos..end).ok_or_else(bad)?;
                if let Some(c) = parse_cidr(sub) {
                    cidrs.push(c);
                }
                pos = end;
            }
            (3, 0) => {
                let (v, n) = slice_varint(&buf[pos..]).ok_or_else(bad)?;
                pos += n;
                reverse = v != 0;
            }
            _ => pos += skip_field(wire, &buf[pos..]).ok_or_else(bad)?,
        }
    }
    if matched == Some(true) && !reverse {
        Ok(Some(cidrs))
    } else {
        Ok(None)
    }
}

/// 从 `geoip.dat` 提取 `code`(不区分大小写，如 "CN")的全部 IPv4 网段，已排序去重。
/// 找不到该国家、文件损坏都返回 `Err`，调用方据此降级(不填充 ipset)而不是中断代理启动。
pub fn load_country_ipv4(path: &Path, code: &str) -> Result<Vec<Cidr4>, String> {
    let file = File::open(path).map_err(|e| format!("无法打开 {}: {e}", path.display()))?;
    let mut r = BufReader::with_capacity(64 * 1024, file);
    let mut buf: Vec<u8> = Vec::new();
    let mut found: Option<Vec<Cidr4>> = None;

    loop {
        let tag = match read_varint(&mut r).map_err(|e| format!("geoip.dat 读取失败: {e}"))? {
            Some(t) => t,
            None => break,
        };
        let (field, wire) = (tag >> 3, tag & 7);
        if field == 1 && wire == 2 {
            let len = read_varint(&mut r)
                .map_err(|e| format!("geoip.dat 读取失败: {e}"))?
                .ok_or_else(|| "geoip.dat 被截断".to_string())?;
            if len > MAX_ENTRY_BYTES {
                return Err("geoip.dat 条目长度异常，文件可能已损坏".to_string());
            }
            buf.clear();
            buf.resize(len as usize, 0);
            r.read_exact(&mut buf)
                .map_err(|e| format!("geoip.dat 被截断: {e}"))?;
            if let Some(list) = parse_entry(&buf, code)? {
                found.get_or_insert_with(Vec::new).extend(list);
            }
        } else {
            // 顶层出现未知字段：按 wire type 跳过
            match wire {
                0 => {
                    read_varint(&mut r).map_err(|e| format!("geoip.dat 读取失败: {e}"))?;
                }
                1 => {
                    io::copy(&mut (&mut r).take(8), &mut io::sink())
                        .map_err(|e| format!("geoip.dat 读取失败: {e}"))?;
                }
                5 => {
                    io::copy(&mut (&mut r).take(4), &mut io::sink())
                        .map_err(|e| format!("geoip.dat 读取失败: {e}"))?;
                }
                2 => {
                    let len = read_varint(&mut r)
                        .map_err(|e| format!("geoip.dat 读取失败: {e}"))?
                        .ok_or_else(|| "geoip.dat 被截断".to_string())?;
                    io::copy(&mut (&mut r).take(len), &mut io::sink())
                        .map_err(|e| format!("geoip.dat 读取失败: {e}"))?;
                }
                _ => return Err("geoip.dat 不是有效的 protobuf 文件".to_string()),
            }
        }
    }

    let mut list = found.ok_or_else(|| format!("geoip.dat 中没有 {code} 条目"))?;
    if list.is_empty() {
        return Err(format!("geoip.dat 中的 {code} 条目没有任何 IPv4 网段"));
    }
    list.sort_unstable();
    list.dedup();
    Ok(list)
}

struct Cached {
    path: std::path::PathBuf,
    len: u64,
    mtime: Option<SystemTime>,
    list: std::sync::Arc<Vec<Cidr4>>,
}

/// 带缓存的 CN 网段读取：文件(路径+大小+修改时间)没变就直接复用，
/// 防火墙自愈(`fw3 reload` 后补规则)会反复触发 apply，不应每次都重新解析 10 MB 文件
pub fn cn_ipv4_cached(path: &Path) -> Result<std::sync::Arc<Vec<Cidr4>>, String> {
    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let meta = std::fs::metadata(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    let (len, mtime) = (meta.len(), meta.modified().ok());
    if let Ok(guard) = cache.lock() {
        if let Some(c) = guard.as_ref() {
            if c.path == path && c.len == len && c.mtime == mtime {
                return Ok(std::sync::Arc::clone(&c.list));
            }
        }
    }
    let list = std::sync::Arc::new(load_country_ipv4(path, "CN")?);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(Cached {
            path: path.to_path_buf(),
            len,
            mtime,
            list: std::sync::Arc::clone(&list),
        });
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn len_field(field: u64, data: &[u8]) -> Vec<u8> {
        let mut out = varint((field << 3) | 2);
        out.extend(varint(data.len() as u64));
        out.extend_from_slice(data);
        out
    }

    fn cidr(ip: &[u8], prefix: u32) -> Vec<u8> {
        let mut m = len_field(1, ip);
        m.extend(varint(2 << 3));
        m.extend(varint(prefix as u64));
        m
    }

    fn entry(code: &str, cidrs: &[Vec<u8>]) -> Vec<u8> {
        let mut e = len_field(1, code.as_bytes());
        for c in cidrs {
            e.extend(len_field(2, c));
        }
        e
    }

    fn write_tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("sx_geoip_{}_{name}.dat", std::process::id()));
        std::fs::File::create(&p).unwrap().write_all(data).unwrap();
        p
    }

    fn list_of(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in entries {
            out.extend(len_field(1, e));
        }
        out
    }

    #[test]
    fn extracts_only_cn_ipv4_case_insensitive() {
        let data = list_of(&[
            entry("US", &[cidr(&[8, 8, 8, 0], 24)]),
            entry(
                "cn",
                &[
                    cidr(&[223, 5, 5, 0], 24),
                    cidr(&[114, 114, 0, 0], 16),
                    // IPv6 条目(16 字节)必须被忽略
                    cidr(&[0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32),
                ],
            ),
            entry("JP", &[cidr(&[1, 0, 0, 0], 24)]),
        ]);
        let p = write_tmp("basic", &data);
        let got = load_country_ipv4(&p, "CN").unwrap();
        let _ = std::fs::remove_file(&p);
        assert_eq!(got.len(), 2);
        assert!(got.iter().any(|c| c.contains("223.5.5.5".parse().unwrap())));
        assert!(got.iter().any(|c| c.contains("114.114.114.114".parse().unwrap())));
        assert!(!got.iter().any(|c| c.contains("8.8.8.8".parse().unwrap())));
    }

    #[test]
    fn network_address_is_masked_and_formatted_for_ipset() {
        // 前缀不对齐的 IP 要规整，否则部分 ipset 版本会拒绝
        let data = list_of(&[entry("CN", &[cidr(&[1, 2, 3, 77], 24)])]);
        let p = write_tmp("mask", &data);
        let got = load_country_ipv4(&p, "CN").unwrap();
        let _ = std::fs::remove_file(&p);
        assert_eq!(got[0].to_ipset_string(), "1.2.3.0/24");
    }

    #[test]
    fn country_code_after_cidr_still_matches_and_duplicates_collapse() {
        // 字段顺序不保证：国家代码放在 CIDR 之后；同一网段重复出现只保留一份
        let mut e = Vec::new();
        e.extend(len_field(2, &cidr(&[10, 0, 0, 0], 8)));
        e.extend(len_field(2, &cidr(&[10, 0, 0, 0], 8)));
        e.extend(len_field(1, b"CN"));
        let p = write_tmp("order", &list_of(&[e]));
        let got = load_country_ipv4(&p, "CN").unwrap();
        let _ = std::fs::remove_file(&p);
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn reverse_match_entries_are_ignored() {
        let mut e = entry("CN", &[cidr(&[1, 1, 1, 0], 24)]);
        e.extend(varint(3 << 3));
        e.extend(varint(1)); // reverse_match = true
        let p = write_tmp("reverse", &list_of(&[e]));
        let got = load_country_ipv4(&p, "CN");
        let _ = std::fs::remove_file(&p);
        assert!(got.is_err());
    }

    #[test]
    fn missing_country_and_garbage_return_err_without_panicking() {
        let p = write_tmp("none", &list_of(&[entry("US", &[cidr(&[8, 8, 8, 0], 24)])]));
        assert!(load_country_ipv4(&p, "CN").is_err());
        let _ = std::fs::remove_file(&p);

        // 条目长度字段声明了一个巨大的值
        let mut huge = varint((1 << 3) | 2);
        huge.extend(varint(u64::MAX >> 4));
        let p = write_tmp("huge", &huge);
        assert!(load_country_ipv4(&p, "CN").is_err());
        let _ = std::fs::remove_file(&p);

        // 条目被截断
        let full = list_of(&[entry("CN", &[cidr(&[1, 1, 1, 0], 24)])]);
        let p = write_tmp("trunc", &full[..full.len() - 3]);
        assert!(load_country_ipv4(&p, "CN").is_err());
        let _ = std::fs::remove_file(&p);

        // 纯随机字节(不是 protobuf)
        let p = write_tmp("junk", &[0xff; 64]);
        assert!(load_country_ipv4(&p, "CN").is_err());
        let _ = std::fs::remove_file(&p);

        assert!(load_country_ipv4(Path::new("/definitely/not/here.dat"), "CN").is_err());
    }

    #[test]
    fn real_geoip_dat_if_present() {
        // 仓库里带了真实的 geoip.dat 缓存(docker 构建用)：存在就做一次真实数据的体检
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docker/cache/xray-amd64/geoip.dat");
        if !p.exists() {
            return;
        }
        let got = load_country_ipv4(&p, "CN").expect("真实 geoip.dat 应能解析出 CN");
        assert!(
            (3_000..60_000).contains(&got.len()),
            "CN IPv4 网段数量异常: {}",
            got.len()
        );
        let has = |ip: &str| got.iter().any(|c| c.contains(ip.parse().unwrap()));
        assert!(has("223.5.5.5"), "阿里 DNS 应属 CN");
        assert!(has("114.114.114.114"));
        assert!(!has("8.8.8.8"));
        assert!(!has("1.1.1.1"));
        assert!(!has("149.28.10.200"));
    }
}
