use crate::models::{ImportResult, ProxyNode, SkippedItem};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{Map, Value};
use std::collections::HashMap;
use url::Url;
use uuid::Uuid;

pub fn parse_import_text(raw: &str, sub_id: Option<&str>) -> ImportResult {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ImportResult {
            imported: Vec::new(),
            skipped: Vec::new(),
        };
    }

    // 1. Check if input is raw JSON (single outbound, array of outbounds, or full Xray config)
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            return parse_json_import(val, sub_id);
        }
    }

    // 2. Check if whole payload is Base64-encoded subscription text
    let decoded_whole = if !trimmed.contains("://") {
        decode_b64_flexible(trimmed)
    } else {
        None
    };
    let content = decoded_whole.as_deref().unwrap_or(trimmed);

    let mut imported = Vec::new();
    let mut skipped = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let line_no = idx + 1;
        match parse_single_uri(line, sub_id) {
            Ok(node) => imported.push(node),
            Err(reason) => skipped.push(SkippedItem {
                line: line_no,
                preview: truncate_preview(line),
                reason,
            }),
        }
    }

    ImportResult { imported, skipped }
}

fn parse_json_import(val: Value, sub_id: Option<&str>) -> ImportResult {
    let mut imported = Vec::new();
    let mut skipped = Vec::new();

    let items: Vec<Value> = match val {
        Value::Array(arr) => arr,
        Value::Object(mut map) => {
            if let Some(Value::Array(outbounds)) = map.remove("outbounds") {
                outbounds
            } else {
                vec![Value::Object(map)]
            }
        }
        _ => Vec::new(),
    };

    for (idx, item) in items.into_iter().enumerate() {
        let protocol = item
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        if matches!(protocol.as_str(), "freedom" | "blackhole" | "dns" | "metrics") {
            continue;
        }
        if protocol.is_empty() {
            skipped.push(SkippedItem {
                line: idx + 1,
                preview: "JSON Object".to_string(),
                reason: "缺少 protocol 字段".to_string(),
            });
            continue;
        }

        let tag = item
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("自定义JSON节点")
            .to_string();

        let (address, port) = extract_addr_port_from_outbound(&item);

        imported.push(ProxyNode {
            id: Uuid::new_v4().to_string(),
            sub_id: sub_id.map(|s| s.to_string()),
            name: tag,
            protocol,
            address,
            port,
            credential: String::new(),
            cipher: String::new(),
            flow: String::new(),
            vless_encryption: "none".to_string(),
            network: item
                .pointer("/streamSettings/network")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .to_string(),
            security: item
                .pointer("/streamSettings/security")
                .and_then(|v| v.as_str())
                .unwrap_or("none")
                .to_string(),
            sni: String::new(),
            fingerprint: "chrome".to_string(),
            alpn: String::new(),
            allow_insecure: false,
            tls_pcs: String::new(),
            tls_vcn: String::new(),
            tls_ech: String::new(),
            reality_pbk: String::new(),
            reality_sid: String::new(),
            reality_spx: String::new(),
            reality_pqv: String::new(),
            host: String::new(),
            path: String::new(),
            service_name: String::new(),
            xhttp_mode: String::new(),
            xhttp_extra: None,
            obfs: String::new(),
            obfs_password: String::new(),
            ssv_mode: String::new(),
            ssv_shaping: String::new(),
            ssv_crypto: String::new(),
            fragment: false,
            raw_uri: None,
            raw_outbound: Some(item),
            extra: Map::new(),
        });
    }

    ImportResult { imported, skipped }
}

fn extract_addr_port_from_outbound(item: &Value) -> (String, u16) {
    if let Some(vnext) = item.pointer("/settings/vnext/0") {
        let addr = vnext
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or("custom")
            .to_string();
        let port = vnext.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
        return (addr, port);
    }
    if let Some(srv) = item.pointer("/settings/servers/0") {
        let addr = srv
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or("custom")
            .to_string();
        let port = srv.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
        return (addr, port);
    }
    let addr = item
        .pointer("/settings/address")
        .and_then(|v| v.as_str())
        .unwrap_or("custom-json")
        .to_string();
    let port = item
        .pointer("/settings/port")
        .and_then(|v| v.as_u64())
        .unwrap_or(443) as u16;
    (addr, port)
}

pub fn parse_single_uri(uri: &str, sub_id: Option<&str>) -> Result<ProxyNode, String> {
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless_or_trojan(uri, "vless", sub_id)
    } else if lower.starts_with("trojan://") {
        parse_vless_or_trojan(uri, "trojan", sub_id)
    } else if lower.starts_with("vmess://") {
        parse_vmess(uri, sub_id)
    } else if lower.starts_with("ssv://") || lower.starts_with("ssveil://") {
        parse_ssveil(uri, sub_id)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(uri, sub_id)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hysteria2(uri, sub_id)
    } else if lower.starts_with("ssr://") {
        Err("不支持已淘汰的 ssr:// 协议".to_string())
    } else if lower.starts_with("tuic://") {
        Err("Xray-core 原生不支持 tuic:// 出站".to_string())
    } else if lower.starts_with("proxies:") || lower.starts_with("mixed-port:") {
        Err("检测到 Clash YAML 配置文件，请使用标准节点订阅或设置 UA 为 v2rayN".to_string())
    } else {
        let scheme = uri.split("://").next().unwrap_or("未知格式");
        Err(format!("不支持的链接协议或格式: {scheme}"))
    }
}

fn parse_vless_or_trojan(
    uri: &str,
    proto: &str,
    sub_id: Option<&str>,
) -> Result<ProxyNode, String> {
    let parsed = Url::parse(uri).map_err(|e| format!("URL 解析失败: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "缺少服务器地址".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed.port().ok_or_else(|| "缺少端口号".to_string())?;
    let cred = urlencoding::decode(parsed.username())
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| parsed.username().to_string());
    if cred.is_empty() {
        return Err("缺少 UUID 或密码".to_string());
    }

    let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let remark = parsed
        .fragment()
        .and_then(|f| urlencoding::decode(f).ok().map(|s| s.into_owned()))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{proto}-{host}:{port}"));

    let mut network = q
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string())
        .to_lowercase();
    if network == "splithttp" {
        network = "xhttp".to_string();
    }

    let security = q
        .get("security")
        .cloned()
        .unwrap_or_else(|| {
            if proto == "trojan" {
                "tls".to_string()
            } else {
                "none".to_string()
            }
        })
        .to_lowercase();

    let sni = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .cloned()
        .unwrap_or_default();
    let fp = q
        .get("fp")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "chrome".to_string());

    let allow_insecure = matches!(
        q.get("allowInsecure")
            .or_else(|| q.get("insecure"))
            .map(|s| s.as_str()),
        Some("1" | "true")
    );

    let xhttp_extra = q
        .get("extra")
        .and_then(|raw_extra| serde_json::from_str::<Value>(raw_extra).ok())
        .filter(|v| v.is_object())
        .or_else(|| {
            q.get("x_padding_bytes")
                .or_else(|| q.get("xPaddingBytes"))
                .filter(|s| !s.trim().is_empty())
                .map(|pad| serde_json::json!({ "xPaddingBytes": pad.trim() }))
        });

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        sub_id: sub_id.map(|s| s.to_string()),
        name: remark,
        protocol: proto.to_string(),
        address: host,
        port,
        credential: cred,
        cipher: String::new(),
        flow: q.get("flow").cloned().unwrap_or_default(),
        vless_encryption: q
            .get("encryption")
            .cloned()
            .unwrap_or_else(|| "none".to_string()),
        network,
        security,
        sni,
        fingerprint: fp,
        alpn: q.get("alpn").cloned().unwrap_or_default(),
        allow_insecure,
        tls_pcs: q.get("pcs").cloned().unwrap_or_default(),
        tls_vcn: q.get("vcn").cloned().unwrap_or_default(),
        tls_ech: q.get("ech").cloned().unwrap_or_default(),
        reality_pbk: q.get("pbk").cloned().unwrap_or_default(),
        reality_sid: q.get("sid").cloned().unwrap_or_default(),
        reality_spx: q.get("spx").cloned().unwrap_or_default(),
        reality_pqv: q.get("pqv").cloned().unwrap_or_default(),
        host: q
            .get("host")
            .or_else(|| q.get("authority"))
            .cloned()
            .unwrap_or_default(),
        path: q.get("path").cloned().unwrap_or_default(),
        service_name: q.get("serviceName").cloned().unwrap_or_default(),
        xhttp_mode: q.get("mode").cloned().unwrap_or_default(),
        xhttp_extra,
        obfs: String::new(),
        obfs_password: String::new(),
        ssv_mode: String::new(),
        ssv_shaping: String::new(),
        ssv_crypto: String::new(),
        fragment: false,
        raw_uri: Some(uri.to_string()),
        raw_outbound: None,
        extra: Map::new(),
    })
}

fn parse_vmess(uri: &str, sub_id: Option<&str>) -> Result<ProxyNode, String> {
    let b64 = uri.trim_start_matches("vmess://").trim_start_matches("VMESS://");
    let decoded = decode_b64_flexible(b64).ok_or_else(|| "VMess Base64 解码失败".to_string())?;
    let v: Value =
        serde_json::from_str(&decoded).map_err(|e| format!("VMess JSON 解析失败: {e}"))?;

    let address = val_str(&v, "add");
    if address.is_empty() {
        return Err("VMess 缺少 add 地址".to_string());
    }
    let port: u16 = match v.get("port") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as u16,
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    };
    if port == 0 {
        return Err("VMess 端口号无效".to_string());
    }
    let id = val_str(&v, "id");
    if id.is_empty() {
        return Err("VMess 缺少 UUID (id)".to_string());
    }
    let name = {
        let ps = val_str(&v, "ps");
        if ps.is_empty() {
            format!("vmess-{address}:{port}")
        } else {
            ps
        }
    };
    let mut network = val_str(&v, "net").to_lowercase();
    if network.is_empty() {
        network = "tcp".to_string();
    } else if network == "splithttp" {
        network = "xhttp".to_string();
    }
    let security = match val_str(&v, "tls").to_lowercase().as_str() {
        "tls" => "tls".to_string(),
        "reality" => "reality".to_string(),
        _ => "none".to_string(),
    };
    let cipher = {
        let scy = val_str(&v, "scy");
        if scy.is_empty() {
            "auto".to_string()
        } else {
            scy
        }
    };

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        sub_id: sub_id.map(|s| s.to_string()),
        name,
        protocol: "vmess".to_string(),
        address,
        port,
        credential: id,
        cipher,
        flow: String::new(),
        vless_encryption: String::new(),
        network,
        security,
        sni: val_str(&v, "sni"),
        fingerprint: {
            let fp = val_str(&v, "fp");
            if fp.is_empty() {
                "chrome".to_string()
            } else {
                fp
            }
        },
        alpn: val_str(&v, "alpn"),
        allow_insecure: false,
        tls_pcs: val_str(&v, "pcs"),
        tls_vcn: val_str(&v, "vcn"),
        tls_ech: val_str(&v, "ech"),
        reality_pbk: String::new(),
        reality_sid: String::new(),
        reality_spx: String::new(),
        reality_pqv: String::new(),
        host: val_str(&v, "host"),
        path: val_str(&v, "path"),
        service_name: val_str(&v, "path"),
        xhttp_mode: val_str(&v, "type"),
        xhttp_extra: None,
        obfs: String::new(),
        obfs_password: String::new(),
        ssv_mode: String::new(),
        ssv_shaping: String::new(),
        ssv_crypto: String::new(),
        fragment: false,
        raw_uri: Some(uri.to_string()),
        raw_outbound: None,
        extra: Map::new(),
    })
}

fn parse_shadowsocks(uri: &str, sub_id: Option<&str>) -> Result<ProxyNode, String> {
    let without_scheme = &uri[5..];
    let (main_and_query, fragment) = match without_scheme.split_once('#') {
        Some((m, f)) => (
            m,
            urlencoding::decode(f)
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| f.to_string()),
        ),
        None => (without_scheme, String::new()),
    };

    let (main_part, query_str) = match main_and_query.split_once('?') {
        Some((m, q)) => (m, q),
        None => (main_and_query, ""),
    };

    if query_str.contains("plugin=") {
        return Err("暂不支持带外部 SIP003 plugin 的 Shadowsocks 节点".to_string());
    }

    let (userinfo, hostport) = if let Some((u, hp)) = main_part.rsplit_once('@') {
        let decoded_u = decode_b64_flexible(u).unwrap_or_else(|| {
            urlencoding::decode(u)
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| u.to_string())
        });
        (decoded_u, hp.to_string())
    } else {
        let decoded_all =
            decode_b64_flexible(main_part).ok_or_else(|| "SS Base64 解码失败".to_string())?;
        let (u, hp) = decoded_all
            .rsplit_once('@')
            .ok_or_else(|| "SS 缺少 @ 服务器分隔符".to_string())?;
        (u.to_string(), hp.to_string())
    };

    let (method, password) = userinfo
        .split_once(':')
        .ok_or_else(|| "SS 加密方式与密码格式无效".to_string())?;

    let parsed_hp = Url::parse(&format!("http://{hostport}"))
        .map_err(|e| format!("SS 服务器地址解析失败: {e}"))?;
    let host = parsed_hp
        .host_str()
        .ok_or_else(|| "SS 缺少地址".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed_hp.port().ok_or_else(|| "SS 缺少端口".to_string())?;
    let name = if fragment.trim().is_empty() {
        format!("ss-{host}:{port}")
    } else {
        fragment
    };

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        sub_id: sub_id.map(|s| s.to_string()),
        name,
        protocol: "shadowsocks".to_string(),
        address: host,
        port,
        credential: password.to_string(),
        cipher: method.to_string(),
        flow: String::new(),
        vless_encryption: String::new(),
        network: "tcp".to_string(),
        security: "none".to_string(),
        sni: String::new(),
        fingerprint: String::new(),
        alpn: String::new(),
        allow_insecure: false,
        tls_pcs: String::new(),
        tls_vcn: String::new(),
        tls_ech: String::new(),
        reality_pbk: String::new(),
        reality_sid: String::new(),
        reality_spx: String::new(),
        reality_pqv: String::new(),
        host: String::new(),
        path: String::new(),
        service_name: String::new(),
        xhttp_mode: String::new(),
        xhttp_extra: None,
        obfs: String::new(),
        obfs_password: String::new(),
        ssv_mode: String::new(),
        ssv_shaping: String::new(),
        ssv_crypto: String::new(),
        fragment: false,
        raw_uri: Some(uri.to_string()),
        raw_outbound: None,
        extra: Map::new(),
    })
}

fn parse_ssveil(uri: &str, sub_id: Option<&str>) -> Result<ProxyNode, String> {
    let normalized = if uri.to_ascii_lowercase().starts_with("ssveil://") {
        format!("ssv://{}", &uri[9..])
    } else {
        uri.to_string()
    };
    let parsed = Url::parse(&normalized).map_err(|e| format!("SS-Veil 链接解析失败: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "SS-Veil 缺少服务器地址".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed.port().unwrap_or(443);

    let raw_user = match parsed.password() {
        Some(pw) => format!("{}:{pw}", parsed.username()),
        None => urlencoding::decode(parsed.username())
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| parsed.username().to_string()),
    };
    if raw_user.trim().is_empty() {
        return Err("SS-Veil 缺少 iPSK 预共享密钥".to_string());
    }

    let credential = if crate::ssveil::crypto::parse_credential_pair(&raw_user).is_ok() {
        raw_user
    } else if let Some(decoded) = decode_b64_flexible(&raw_user) {
        if crate::ssveil::crypto::parse_credential_pair(&decoded).is_ok() {
            decoded
        } else {
            return Err("SS-Veil 密钥解码后格式无效（需 32 字节 Base64 iPSK 或 iPSK:uPSK）".to_string());
        }
    } else {
        return Err("SS-Veil 密钥格式无效（需 32 字节 Base64 iPSK 或 iPSK:uPSK）".to_string());
    };

    let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let remark = parsed
        .fragment()
        .and_then(|f| urlencoding::decode(f).ok().map(|s| s.into_owned()))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ssv-{host}:{port}"));

    let sni = q.get("sni").cloned().unwrap_or_default();
    let mode = q
        .get("mode")
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| matches!(m.as_str(), "web" | "shadow" | "cdn"))
        .unwrap_or_else(|| {
            if !sni.is_empty() && !sni.eq_ignore_ascii_case(&host) {
                "shadow".to_string()
            } else {
                "web".to_string()
            }
        });
    let fp = q
        .get("fp")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "chrome".to_string());
    let alpn = q
        .get("alpn")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if mode == "web" {
                "h2,h3".to_string()
            } else {
                "h2".to_string()
            }
        });
    let shaping = q
        .get("shaping")
        .or_else(|| q.get("profile"))
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "balanced".to_string());
    let crypto = q.get("crypto").cloned().unwrap_or_default();

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        sub_id: sub_id.map(|s| s.to_string()),
        name: remark,
        protocol: "ssveil".to_string(),
        address: host,
        port,
        credential,
        cipher: String::new(),
        flow: String::new(),
        vless_encryption: String::new(),
        network: "tcp".to_string(),
        security: "tls".to_string(),
        sni,
        fingerprint: fp,
        alpn,
        allow_insecure: false,
        tls_pcs: q
            .get("pcs")
            .or_else(|| q.get("pin"))
            .cloned()
            .unwrap_or_default(),
        tls_vcn: q.get("vcn").cloned().unwrap_or_default(),
        tls_ech: q.get("ech").cloned().unwrap_or_default(),
        reality_pbk: String::new(),
        reality_sid: String::new(),
        reality_spx: String::new(),
        reality_pqv: String::new(),
        host: String::new(),
        path: String::new(),
        service_name: String::new(),
        xhttp_mode: String::new(),
        xhttp_extra: None,
        obfs: String::new(),
        obfs_password: String::new(),
        ssv_mode: mode,
        ssv_shaping: shaping,
        ssv_crypto: crypto,
        fragment: false,
        raw_uri: Some(uri.to_string()),
        raw_outbound: None,
        extra: Map::new(),
    })
}

fn parse_hysteria2(uri: &str, sub_id: Option<&str>) -> Result<ProxyNode, String> {
    let normalized = if uri.to_ascii_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &uri[6..])
    } else {
        uri.to_string()
    };
    let parsed = Url::parse(&normalized).map_err(|e| format!("Hysteria2 解析失败: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "Hysteria2 缺少服务器地址".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let auth = match parsed.password() {
        Some(pw) => format!("{}:{pw}", parsed.username()),
        None => urlencoding::decode(parsed.username())
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| parsed.username().to_string()),
    };
    let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let remark = parsed
        .fragment()
        .and_then(|f| urlencoding::decode(f).ok().map(|s| s.into_owned()))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("hy2-{host}:{port}"));

    let allow_insecure = matches!(
        q.get("insecure")
            .or_else(|| q.get("allowInsecure"))
            .map(|s| s.as_str()),
        Some("1" | "true")
    );

    Ok(ProxyNode {
        id: Uuid::new_v4().to_string(),
        sub_id: sub_id.map(|s| s.to_string()),
        name: remark,
        protocol: "hysteria2".to_string(),
        address: host,
        port,
        credential: auth,
        cipher: String::new(),
        flow: String::new(),
        vless_encryption: String::new(),
        network: "quic".to_string(),
        security: "tls".to_string(),
        sni: q.get("sni").cloned().unwrap_or_default(),
        fingerprint: "chrome".to_string(),
        alpn: q.get("alpn").cloned().unwrap_or_else(|| "h3".to_string()),
        allow_insecure,
        tls_pcs: q.get("pcs").or_else(|| q.get("pinSHA256")).cloned().unwrap_or_default(),
        tls_vcn: q.get("vcn").cloned().unwrap_or_default(),
        tls_ech: q.get("ech").cloned().unwrap_or_default(),
        reality_pbk: String::new(),
        reality_sid: String::new(),
        reality_spx: String::new(),
        reality_pqv: String::new(),
        host: String::new(),
        path: String::new(),
        service_name: String::new(),
        xhttp_mode: String::new(),
        xhttp_extra: None,
        obfs: q.get("obfs").cloned().unwrap_or_default(),
        obfs_password: q.get("obfs-password").cloned().unwrap_or_default(),
        ssv_mode: String::new(),
        ssv_shaping: String::new(),
        ssv_crypto: String::new(),
        fragment: false,
        raw_uri: Some(uri.to_string()),
        raw_outbound: None,
        extra: Map::new(),
    })
}

pub fn export_share_link(n: &ProxyNode) -> String {
    if let Some(raw) = &n.raw_uri {
        if !raw.is_empty() {
            return raw.clone();
        }
    }
    let name_enc = urlencoding::encode(&n.name);
    let addr = if n.address.contains(':') && !n.address.starts_with('[') {
        format!("[{}]", n.address)
    } else {
        n.address.clone()
    };

    match n.protocol.as_str() {
        "vless" | "trojan" => {
            let mut params = vec![
                format!("type={}", if n.network.is_empty() { "tcp" } else { &n.network }),
                format!("security={}", if n.security.is_empty() { "none" } else { &n.security }),
            ];
            if n.protocol == "vless" {
                let enc = if n.vless_encryption.is_empty() {
                    "none"
                } else {
                    &n.vless_encryption
                };
                params.push(format!("encryption={}", urlencoding::encode(enc)));
                if !n.flow.is_empty() {
                    params.push(format!("flow={}", urlencoding::encode(&n.flow)));
                }
            }
            if !n.sni.is_empty() {
                params.push(format!("sni={}", urlencoding::encode(&n.sni)));
            }
            if !n.fingerprint.is_empty() {
                params.push(format!("fp={}", urlencoding::encode(&n.fingerprint)));
            }
            if n.security == "reality" {
                if !n.reality_pbk.is_empty() {
                    params.push(format!("pbk={}", urlencoding::encode(&n.reality_pbk)));
                }
                if !n.reality_sid.is_empty() {
                    params.push(format!("sid={}", urlencoding::encode(&n.reality_sid)));
                }
                if !n.reality_spx.is_empty() {
                    params.push(format!("spx={}", urlencoding::encode(&n.reality_spx)));
                }
                if !n.reality_pqv.is_empty() {
                    params.push(format!("pqv={}", urlencoding::encode(&n.reality_pqv)));
                }
            }
            if !n.tls_pcs.is_empty() {
                params.push(format!("pcs={}", urlencoding::encode(&n.tls_pcs)));
            }
            if !n.tls_ech.is_empty() {
                params.push(format!("ech={}", urlencoding::encode(&n.tls_ech)));
            }
            if !n.path.is_empty() {
                params.push(format!("path={}", urlencoding::encode(&n.path)));
            }
            if !n.host.is_empty() {
                params.push(format!("host={}", urlencoding::encode(&n.host)));
            }
            if !n.service_name.is_empty() {
                params.push(format!(
                    "serviceName={}",
                    urlencoding::encode(&n.service_name)
                ));
            }
            if !n.xhttp_mode.is_empty() {
                params.push(format!("mode={}", urlencoding::encode(&n.xhttp_mode)));
            }
            if let Some(extra) = &n.xhttp_extra {
                if let Ok(s) = serde_json::to_string(extra) {
                    params.push(format!("extra={}", urlencoding::encode(&s)));
                }
            }
            format!(
                "{}://{}@{}:{}?{}#{}",
                n.protocol,
                urlencoding::encode(&n.credential),
                addr,
                n.port,
                params.join("&"),
                name_enc
            )
        }
        "shadowsocks" => {
            let b64 = URL_SAFE_NO_PAD.encode(format!("{}:{}", n.cipher, n.credential));
            format!("ss://{b64}@{addr}:{}#{name_enc}", n.port)
        }
        "ssveil" => {
            let user_b64 = URL_SAFE_NO_PAD.encode(n.credential.trim());
            let mode = n.effective_ssv_mode();
            let mut params = vec![format!("mode={mode}")];
            if !n.sni.trim().is_empty() {
                params.push(format!("sni={}", urlencoding::encode(n.sni.trim())));
            }
            let fp = if n.fingerprint.trim().is_empty() {
                "chrome"
            } else {
                n.fingerprint.trim()
            };
            params.push(format!("fp={}", urlencoding::encode(fp)));
            let alpn = if n.alpn.trim().is_empty() {
                if mode == "web" { "h2,h3" } else { "h2" }
            } else {
                n.alpn.trim()
            };
            params.push(format!("alpn={}", urlencoding::encode(alpn)));
            let shaping = if n.ssv_shaping.trim().is_empty() {
                "balanced"
            } else {
                n.ssv_shaping.trim()
            };
            params.push(format!("shaping={}", urlencoding::encode(shaping)));
            if !n.ssv_crypto.trim().is_empty() {
                params.push(format!("crypto={}", urlencoding::encode(n.ssv_crypto.trim())));
            }
            if !n.tls_pcs.trim().is_empty() {
                params.push(format!("pcs={}", urlencoding::encode(n.tls_pcs.trim())));
            }
            if !n.tls_vcn.trim().is_empty() {
                params.push(format!("vcn={}", urlencoding::encode(n.tls_vcn.trim())));
            }
            if !n.tls_ech.trim().is_empty() {
                params.push(format!("ech={}", urlencoding::encode(n.tls_ech.trim())));
            }
            format!(
                "ssv://{user_b64}@{addr}:{}/?{}#{name_enc}",
                n.port,
                params.join("&")
            )
        }
        "vmess" => {
            let obj = serde_json::json!({
                "v": "2",
                "ps": n.name,
                "add": n.address,
                "port": n.port.to_string(),
                "id": n.credential,
                "aid": "0",
                "scy": if n.cipher.is_empty() { "auto" } else { &n.cipher },
                "net": n.network,
                "type": "none",
                "host": n.host,
                "path": n.path,
                "tls": if n.security == "tls" { "tls" } else { "" },
                "sni": n.sni,
                "fp": n.fingerprint,
            });
            format!("vmess://{}", STANDARD.encode(obj.to_string()))
        }
        "hysteria2" => {
            let mut params = Vec::new();
            if !n.sni.is_empty() {
                params.push(format!("sni={}", urlencoding::encode(&n.sni)));
            }
            if !n.alpn.is_empty() {
                params.push(format!("alpn={}", urlencoding::encode(&n.alpn)));
            }
            if !n.tls_ech.is_empty() {
                params.push(format!("ech={}", urlencoding::encode(&n.tls_ech)));
            }
            if !n.tls_pcs.is_empty() {
                params.push(format!("pcs={}", urlencoding::encode(&n.tls_pcs)));
            }
            if n.allow_insecure {
                params.push("insecure=1".to_string());
            }
            if !n.obfs.is_empty() {
                params.push(format!("obfs={}", urlencoding::encode(&n.obfs)));
                params.push(format!(
                    "obfs-password={}",
                    urlencoding::encode(&n.obfs_password)
                ));
            }
            let qs = if params.is_empty() {
                String::new()
            } else {
                format!("?{}", params.join("&"))
            };
            format!(
                "hysteria2://{}@{addr}:{}{qs}#{name_enc}",
                urlencoding::encode(&n.credential),
                n.port
            )
        }
        _ => serde_json::to_string(&n.raw_outbound).unwrap_or_default(),
    }
}

fn decode_b64_flexible(input: &str) -> Option<String> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    let padded = match clean.len() % 4 {
        2 => format!("{clean}=="),
        3 => format!("{clean}="),
        _ => clean.clone(),
    };
    STANDARD
        .decode(&padded)
        .or_else(|_| URL_SAFE.decode(&padded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&clean))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

fn val_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn truncate_preview(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > 42 {
        let head: String = chars.into_iter().take(42).collect();
        format!("{head}...")
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_multi_protocol_and_skips() {
        let sample = r#"
vless://b831381d-6324-4d53-ad4f-8cda48b30811@hk.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=testPublicKey123&sid=01ab&type=tcp#HK-Reality
ss://YWVzLTI1Ni1nY206c2hlbGx4cmF5LXBhc3N3b3JkLTIwMjY=@172.30.0.100:10444#Docker-SS
hy2://mypass@jp.example.com:8443?sni=jp.example.com&insecure=1#JP-Hy2
ssr://unsupported_legacy_link
"#;
        let res = parse_import_text(sample, None);
        assert_eq!(res.imported.len(), 3);
        assert_eq!(res.skipped.len(), 1);
        assert_eq!(res.imported[0].protocol, "vless");
        assert_eq!(res.imported[0].security, "reality");
        assert_eq!(res.imported[0].flow, "xtls-rprx-vision");
        assert_eq!(res.imported[0].reality_pbk, "testPublicKey123");
        assert_eq!(res.imported[1].protocol, "shadowsocks");
        assert_eq!(res.imported[1].cipher, "aes-256-gcm");
        assert_eq!(res.imported[2].protocol, "hysteria2");
    }

    #[test]
    fn test_ssveil_uri_parse_and_export_roundtrip() {
        let key = crate::ssveil::crypto::generate_psk_base64();
        let user_b64 = URL_SAFE_NO_PAD.encode(&key);
        let uri = format!(
            "ssv://{user_b64}@203.0.113.88:9443/?mode=shadow&sni=www.microsoft.com&fp=chrome&alpn=h2&shaping=balanced#TW-Veil-Shadow"
        );
        let mut node = parse_single_uri(&uri, None).expect("ssv:// 解析必须成功");
        assert_eq!(node.protocol, "ssveil");
        assert_eq!(node.address, "203.0.113.88");
        assert_eq!(node.port, 9443);
        assert_eq!(node.credential, key);
        assert_eq!(node.ssv_mode, "shadow");
        assert_eq!(node.sni, "www.microsoft.com");

        node.raw_uri = None;
        let exported = export_share_link(&node);
        let reparsed = parse_single_uri(&exported, None).expect("导出的 ssv:// 再次解析必须成功");
        assert_eq!(reparsed.credential, key);
        assert_eq!(reparsed.ssv_mode, "shadow");
        assert_eq!(reparsed.sni, "www.microsoft.com");
    }
}
