use crate::firewall::collect_upstream_endpoints;
use crate::models::{AppConfig, DeviceAction, ProxyNode, RoutingMode};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

pub fn build_node_outbound(node: &ProxyNode, tag: &str, mark: Option<u32>) -> Value {
    // If raw_outbound override is provided, clone & inject tag + sockopt mark
    if let Some(raw) = &node.raw_outbound {
        let mut out = raw.clone();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("tag".to_string(), Value::String(tag.to_string()));
            if let Some(m) = mark {
                inject_sockopt_mark(obj, m);
            }
        }
        return out;
    }

    let proto = node.protocol.to_lowercase();
    let use_fragment = node.needs_fragment();

    let mut stream_settings = build_stream_settings(node, mark, use_fragment);

    let (xray_proto, settings) = match proto.as_str() {
        "vless" => {
            let mut user = json!({
                "id": node.credential,
                "encryption": if node.vless_encryption.is_empty() { "none" } else { &node.vless_encryption },
            });
            if !node.flow.is_empty() {
                user["flow"] = Value::String(node.flow.clone());
            }
            (
                "vless",
                json!({
                    "vnext": [{
                        "address": node.address,
                        "port": node.port,
                        "users": [user]
                    }]
                }),
            )
        }
        "vmess" => (
            "vmess",
            json!({
                "vnext": [{
                    "address": node.address,
                    "port": node.port,
                    "users": [{
                        "id": node.credential,
                        "alterId": 0,
                        "security": if node.cipher.is_empty() { "auto" } else { &node.cipher }
                    }]
                }]
            }),
        ),
        "trojan" => (
            "trojan",
            json!({
                "servers": [{
                    "address": node.address,
                    "port": node.port,
                    "password": node.credential
                }]
            }),
        ),
        "shadowsocks" => (
            "shadowsocks",
            json!({
                "servers": [{
                    "address": node.address,
                    "port": node.port,
                    "method": if node.cipher.is_empty() { "aes-256-gcm" } else { &node.cipher },
                    "password": node.credential
                }]
            }),
        ),
        "ssveil" => {
            // 供界面「查看 JSON」与参数变更比对使用的结构化描述（运行时由内置原生 SS-Veil 引擎接管本地 SOCKS5 桥）
            let mode = node.effective_ssv_mode();
            let pcs = normalize_pcs(&node.tls_pcs);
            return json!({
                "tag": tag,
                "protocol": "ssveil (ShellXray Native Engine -> Local SOCKS5 Bridge)",
                "settings": {
                    "address": node.address,
                    "port": node.port,
                    "password": node.credential,
                    "mode": mode,
                    "sni": if node.sni.is_empty() { &node.address } else { &node.sni },
                    "fingerprint": if node.fingerprint.is_empty() { "chrome" } else { &node.fingerprint },
                    "alpn": if node.alpn.is_empty() { if mode == "web" { "h2,h3" } else { "h2" } } else { &node.alpn },
                    "shaping": if node.ssv_shaping.is_empty() { "balanced" } else { &node.ssv_shaping },
                    "crypto": if node.ssv_crypto.is_empty() { "auto" } else { &node.ssv_crypto },
                    "pinnedPeerCertSha256": pcs,
                    "sockoptMark": mark
                }
            });
        }
        "hysteria2" => {
            // Xray native hysteria2 outbound uses protocol "hysteria" (v2) + hysteriaSettings stream
            let hy_stream = json!({
                "version": 2,
                "auth": node.credential,
            });
            if let Some(ss) = stream_settings.as_object_mut() {
                ss.insert("network".to_string(), Value::String("hysteria".to_string()));
                ss.insert("hysteriaSettings".to_string(), hy_stream);
                // Salamander 混淆在 Xray 26+ 中属于 finalmask.udp（此前误写成 udphop 且丢失了混淆密码，
                // 导致启用混淆的 Hysteria2 节点永远握手失败）
                if !node.obfs.trim().is_empty() {
                    ss.insert(
                        "finalmask".to_string(),
                        json!({
                            "udp": [{
                                "type": node.obfs.trim().to_lowercase(),
                                "settings": { "password": node.obfs_password }
                            }]
                        }),
                    );
                }
            }
            (
                "hysteria",
                json!({
                    "version": 2,
                    "address": node.address,
                    "port": node.port
                }),
            )
        }
        _ => (proto.as_str(), json!({})),
    };

    json!({
        "tag": tag,
        "protocol": xray_proto,
        "settings": settings,
        "streamSettings": stream_settings
    })
}

fn build_stream_settings(node: &ProxyNode, mark: Option<u32>, use_fragment: bool) -> Value {
    let net = if node.network.is_empty() {
        "tcp"
    } else {
        node.network.as_str()
    };
    let sec = if node.security.is_empty() {
        "none"
    } else {
        node.security.as_str()
    };

    let mut ss = Map::new();
    ss.insert("network".to_string(), Value::String(net.to_string()));
    ss.insert("security".to_string(), Value::String(sec.to_string()));

    let sni = if node.sni.is_empty() {
        node.address.clone()
    } else {
        node.sni.clone()
    };
    let fp = if node.fingerprint.is_empty() {
        "chrome"
    } else {
        node.fingerprint.as_str()
    };

    match sec {
        "tls" => {
            let mut tls = json!({
                "serverName": sni,
                "fingerprint": fp,
            });
            let pcs = normalize_pcs(&node.tls_pcs);
            if !pcs.is_empty() {
                tls["pinnedPeerCertSha256"] = Value::String(pcs);
            }
            if !node.tls_vcn.is_empty() {
                tls["verifyPeerCertByName"] = Value::String(node.tls_vcn.clone());
            }
            if !node.tls_ech.trim().is_empty() {
                tls["echConfigList"] = Value::String(node.tls_ech.trim().to_string());
            }
            if !node.alpn.is_empty() {
                let alpn_vec: Vec<String> = node
                    .alpn
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                tls["alpn"] = json!(alpn_vec);
            }
            ss.insert("tlsSettings".to_string(), tls);
        }
        "reality" => {
            let mut reality = json!({
                "serverName": sni,
                "fingerprint": fp,
                "publicKey": node.reality_pbk,
                "shortId": node.reality_sid,
                "spiderX": if node.reality_spx.is_empty() { "/" } else { &node.reality_spx },
            });
            if !node.reality_pqv.is_empty() {
                reality["mldsa65Verify"] = Value::String(node.reality_pqv.clone());
            }
            ss.insert("realitySettings".to_string(), reality);
        }
        _ => {}
    }

    match net {
        "ws" => {
            let mut ws = json!({
                "path": if node.path.is_empty() { "/" } else { &node.path }
            });
            if !node.host.is_empty() {
                ws["host"] = Value::String(node.host.clone());
            }
            ss.insert("wsSettings".to_string(), ws);
        }
        "grpc" => {
            ss.insert(
                "grpcSettings".to_string(),
                json!({
                    "serviceName": node.service_name,
                    "authority": node.host
                }),
            );
        }
        "xhttp" => {
            let mut xhttp = json!({
                "path": if node.path.is_empty() { "/" } else { &node.path },
                "mode": if node.xhttp_mode.is_empty() { "auto" } else { &node.xhttp_mode }
            });
            if !node.host.is_empty() {
                xhttp["host"] = Value::String(node.host.clone());
            }
            if let Some(extra) = &node.xhttp_extra {
                if extra.is_object() {
                    xhttp["extra"] = extra.clone();
                }
            }
            ss.insert("xhttpSettings".to_string(), xhttp);
        }
        "httpupgrade" => {
            let mut hu = json!({
                "path": if node.path.is_empty() { "/" } else { &node.path }
            });
            if !node.host.is_empty() {
                hu["host"] = Value::String(node.host.clone());
            }
            ss.insert("httpupgradeSettings".to_string(), hu);
        }
        _ => {}
    }

    let mut sockopt = Map::new();
    if let Some(m) = mark {
        sockopt.insert("mark".to_string(), json!(m));
    }
    if use_fragment {
        sockopt.insert("dialerProxy".to_string(), json!("fragment-out"));
    }
    if !sockopt.is_empty() {
        ss.insert("sockopt".to_string(), Value::Object(sockopt));
    }

    Value::Object(ss)
}

/// 规范化证书指纹：Hysteria2 的 `pinSHA256`、openssl 输出等常见写法带冒号/大写，
/// 而 Xray 要求无分隔符的小写 hex（多个以逗号分隔）
pub fn normalize_pcs(raw: &str) -> String {
    raw.split(',')
        .map(|s| s.trim().replace([':', ' '], "").to_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

fn inject_sockopt_mark(outbound_obj: &mut Map<String, Value>, mark: u32) {
    let ss = outbound_obj
        .entry("streamSettings")
        .or_insert_with(|| json!({}));
    if let Some(ss_obj) = ss.as_object_mut() {
        let so = ss_obj.entry("sockopt").or_insert_with(|| json!({}));
        if let Some(so_obj) = so.as_object_mut() {
            so_obj.insert("mark".to_string(), json!(mark));
        }
    }
}

/// 生成实际写入 Xray `config.running.json` 的出站对象：
/// 对 `ssveil` 节点自动指向 `ProcessManager` 在本机 `127.0.0.1:<veil_port>` 拉起的原生 `SS-Veil` SOCKS5(TCP+UDP) 桥。
pub fn build_runtime_outbound(
    node: &ProxyNode,
    tag: &str,
    mark: Option<u32>,
    veil_ports: &HashMap<String, u16>,
) -> Result<Value, String> {
    if node.is_ssveil() && node.raw_outbound.is_none() {
        let port = veil_ports
            .get(&node.id)
            .copied()
            .ok_or_else(|| format!("SS-Veil 节点 [{}] 本地桥接端口尚未就绪", node.name))?;
        return Ok(json!({
            "tag": tag,
            "protocol": "socks",
            "settings": {
                "servers": [{
                    "address": "127.0.0.1",
                    "port": port
                }]
            }
        }));
    }
    Ok(build_node_outbound(node, tag, mark))
}

#[allow(dead_code)]
pub fn generate_runtime_config(
    cfg: &AppConfig,
    has_geo: bool,
    mac_to_ip: &HashMap<String, String>,
) -> Result<Value, String> {
    generate_runtime_config_with_veil(cfg, has_geo, mac_to_ip, &HashMap::new())
}

pub fn generate_runtime_config_with_veil(
    cfg: &AppConfig,
    has_geo: bool,
    mac_to_ip: &HashMap<String, String>,
    veil_ports: &HashMap<String, u16>,
) -> Result<Value, String> {
    let active_id = cfg
        .active_node_id
        .as_deref()
        .ok_or_else(|| "尚未选择活动节点".to_string())?;
    let active_node = cfg
        .nodes
        .iter()
        .find(|n| n.id == active_id)
        .ok_or_else(|| "所选活动节点不存在".to_string())?;

    let mut outbounds = Vec::new();
    outbounds.push(build_runtime_outbound(
        active_node,
        "proxy",
        Some(255),
        veil_ports,
    )?);

    let mut need_fragment = active_node.needs_fragment();

    // Add per-device dedicated node outbounds if configured
    let mut device_rules = Vec::new();
    for dp in &cfg.device_policies {
        if !dp.enabled {
            continue;
        }
        if let DeviceAction::Node(node_id) = &dp.action {
            if let Some(ip) = mac_to_ip.get(&dp.mac.to_lowercase()) {
                if let Some(dev_node) = cfg.nodes.iter().find(|n| &n.id == node_id) {
                    let tag = format!("dev-{}", &dev_node.id[..8.min(dev_node.id.len())]);
                    if !outbounds
                        .iter()
                        .any(|o| o.get("tag").and_then(|t| t.as_str()) == Some(tag.as_str()))
                    {
                        if dev_node.needs_fragment() {
                            need_fragment = true;
                        }
                        outbounds.push(build_runtime_outbound(
                            dev_node,
                            &tag,
                            Some(255),
                            veil_ports,
                        )?);
                    }
                    device_rules.push(json!({
                        "type": "field",
                        "source": [ip],
                        "outboundTag": tag
                    }));
                }
            }
        }
    }

    if need_fragment {
        outbounds.push(json!({
            "tag": "fragment-out",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": "tlshello",
                    "length": "100-200",
                    "interval": "10-20"
                }
            },
            "streamSettings": {
                "sockopt": { "mark": 255 }
            }
        }));
    }

    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom",
        "settings": { "domainStrategy": "UseIP" },
        "streamSettings": { "sockopt": { "mark": 255 } }
    }));

    outbounds.push(json!({
        "tag": "block",
        "protocol": "blackhole"
    }));

    let non_ip_query = if cfg.disable_ech { "reject" } else { "skip" };
    outbounds.push(json!({
        "tag": "dns-out",
        "protocol": "dns",
        "settings": {
            "nonIPQuery": non_ip_query
        }
    }));

    let mut rules = Vec::new();
    // 1. Local DNS tunnel -> dns-out
    rules.push(json!({
        "type": "field",
        "inboundTag": ["dns-in"],
        "outboundTag": "dns-out"
    }));

    // 2. BitTorrent protection guard -> direct
    if cfg.bt_direct {
        rules.push(json!({
            "type": "field",
            "protocol": ["bittorrent"],
            "outboundTag": "direct"
        }));
    }

    // 3. Always bypass private RFC1918 LAN/loopback IPs
    if has_geo {
        rules.push(json!({
            "type": "field",
            "ip": ["geoip:private"],
            "outboundTag": "direct"
        }));
    } else {
        rules.push(json!({
            "type": "field",
            "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"],
            "outboundTag": "direct"
        }));
    }

    // 4. Per-device custom node rules
    rules.extend(device_rules);

    // 4b. Remote DNS upstream (tcp://8.8.8.8:53) MUST always traverse "proxy" unless in Direct mode,
    //     otherwise GfwList mode's default "direct" rule would send 8.8.8.8:53 naked into GFW blackhole!
    if cfg.routing_mode != RoutingMode::Direct {
        rules.push(json!({
            "type": "field",
            "ip": ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"],
            "port": 53,
            "outboundTag": "proxy"
        }));
    }

    // 5. Routing mode rules
    match cfg.routing_mode {
        RoutingMode::Direct => {
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "direct"
            }));
        }
        RoutingMode::Global => {
            if cfg.block_quic_foreign {
                rules.push(json!({
                    "type": "field",
                    "network": "udp",
                    "port": 443,
                    "outboundTag": "block"
                }));
            }
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "proxy"
            }));
        }
        RoutingMode::BypassCn => {
            if has_geo {
                rules.push(json!({
                    "type": "field",
                    "domain": ["geosite:cn"],
                    "outboundTag": "direct"
                }));
                rules.push(json!({
                    "type": "field",
                    "ip": ["geoip:cn"],
                    "outboundTag": "direct"
                }));
            }
            if cfg.block_quic_foreign {
                rules.push(json!({
                    "type": "field",
                    "network": "udp",
                    "port": 443,
                    "outboundTag": "block"
                }));
            }
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "proxy"
            }));
        }
        RoutingMode::GfwList => {
            if has_geo {
                if cfg.block_quic_foreign {
                    rules.push(json!({
                        "type": "field",
                        "network": "udp",
                        "port": 443,
                        "domain": ["geosite:geolocation-!cn"],
                        "outboundTag": "block"
                    }));
                }
                rules.push(json!({
                    "type": "field",
                    "domain": ["geosite:geolocation-!cn"],
                    "outboundTag": "proxy"
                }));
            }
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "direct"
            }));
        }
    }

    let query_strategy = if cfg.block_ipv6_leak {
        "UseIPv4"
    } else {
        "UseIP"
    };

    let (_, bootstrap_domains) = collect_upstream_endpoints(cfg);
    let mut dns_servers = vec![json!("https+local://223.5.5.5/dns-query")];
    if has_geo {
        dns_servers.insert(
            0,
            json!({
                "address": "tcp://8.8.8.8",
                "domains": ["geosite:geolocation-!cn"]
            }),
        );
    } else {
        dns_servers.insert(0, json!("tcp://8.8.8.8"));
    }
    if !bootstrap_domains.is_empty() {
        let full_doms: Vec<String> = bootstrap_domains
            .iter()
            .map(|d| format!("full:{d}"))
            .collect();
        dns_servers.insert(
            0,
            json!({
                "address": "https+local://223.5.5.5/dns-query",
                "domains": full_doms
            }),
        );
    }

    Ok(json!({
        "log": {
            "access": "none",
            "loglevel": "warning"
        },
        "metrics": {
            "tag": "metrics_out",
            "listen": format!("127.0.0.1:{}", cfg.metrics_port)
        },
        "stats": {},
        "policy": {
            "levels": {
                "0": {
                    "handshake": 4,
                    "connIdle": 300,
                    "uplinkOnly": 2,
                    "downlinkOnly": 5
                }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "dns": {
            "queryStrategy": query_strategy,
            "servers": dns_servers
        },
        "inbounds": [
            {
                "tag": "tproxy-in",
                "port": cfg.tproxy_port,
                "protocol": "tunnel",
                "settings": {
                    "network": "tcp,udp",
                    "followRedirect": true
                },
                "streamSettings": {
                    "sockopt": { "tproxy": "tproxy" }
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": true,
                    "domainsExcluded": [
                        "courier.push.apple.com",
                        "push.apple.com",
                        "dlg.io.mi.com"
                    ]
                }
            },
            {
                "tag": "mixed-in",
                // 默认只对本机开放(订阅拉取走它)；用户明确开启「允许局域网使用」才监听所有地址
                "listen": if cfg.mixed_allow_lan { "0.0.0.0" } else { "127.0.0.1" },
                "port": cfg.mixed_port,
                "protocol": "mixed",
                "settings": { "udp": true },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls"],
                    "routeOnly": true
                }
            },
            {
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": cfg.dns_port,
                "protocol": "tunnel",
                "settings": {
                    "address": "8.8.8.8",
                    "port": 53,
                    "network": "tcp,udp"
                }
            }
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules
        }
    }))
}

/// Generates an isolated temporary Xray config mapping each tested node to a local HTTP proxy port.
/// `loglevel` 为 "info" 时 Xray 会输出每条连接的出站失败原因，供测速引擎诊断（如证书校验失败）。
pub fn generate_speedtest_config(nodes: &[(u16, ProxyNode)], loglevel: &str) -> Value {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    let mut need_fragment = false;

    for (local_port, node) in nodes {
        let in_tag = format!("in-{local_port}");
        let out_tag = format!("out-{local_port}");
        if node.needs_fragment() {
            need_fragment = true;
        }
        inbounds.push(json!({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "http",
            "settings": {}
        }));
        outbounds.push(build_node_outbound(node, &out_tag, Some(255)));
        rules.push(json!({
            "type": "field",
            "inboundTag": [format!("in-{local_port}")],
            "outboundTag": out_tag
        }));
    }

    if need_fragment {
        outbounds.push(json!({
            "tag": "fragment-out",
            "protocol": "freedom",
            "settings": {
                "fragment": {
                    "packets": "tlshello",
                    "length": "100-200",
                    "interval": "10-20"
                }
            },
            "streamSettings": { "sockopt": { "mark": 255 } }
        }));
    }

    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));

    json!({
        "log": { "access": "none", "loglevel": loglevel },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "rules": rules }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_single_uri;

    #[test]
    fn pcs_is_normalized() {
        assert_eq!(
            normalize_pcs("E4:1F:04:CC, AA:bb"),
            "e41f04cc,aabb"
        );
        assert_eq!(normalize_pcs("  "), "");
    }

    #[test]
    fn hysteria2_obfs_uses_finalmask_with_password() {
        let n = parse_single_uri(
            "hy2://pw@1.2.3.4:443?sni=a.com&obfs=salamander&obfs-password=ob123#x",
            None,
        )
        .unwrap();
        let ob = build_node_outbound(&n, "t", None);
        let fm = ob.pointer("/streamSettings/finalmask/udp/0").expect("finalmask 缺失");
        assert_eq!(fm["type"], "salamander");
        assert_eq!(fm["settings"]["password"], "ob123");
        assert!(ob.pointer("/streamSettings/hysteriaSettings/udphop").is_none());
    }

    #[test]
    fn hysteria2_without_obfs_has_no_finalmask() {
        let n = parse_single_uri("hy2://pw@1.2.3.4:443?sni=a.com#x", None).unwrap();
        let ob = build_node_outbound(&n, "t", None);
        assert!(ob.pointer("/streamSettings/finalmask").is_none());
    }

    #[test]
    fn fragment_only_applies_to_tcp_tls_nodes() {
        // TCP + TLS：勾选分片后，拨号应经 fragment-out
        let mut trojan = parse_single_uri("trojan://pw@1.2.3.4:443?sni=a.com#t", None).unwrap();
        trojan.security = "tls".to_string();
        trojan.fragment = true;
        assert!(trojan.needs_fragment());
        let ob = build_node_outbound(&trojan, "t", None);
        assert_eq!(
            ob.pointer("/streamSettings/sockopt/dialerProxy"),
            Some(&json!("fragment-out"))
        );

        // Hysteria2(UDP)：即使 fragment=true 也必须忽略，否则 UDP 拨号会被指向 TCP 分片出站而连不通
        let mut hy2 = parse_single_uri("hy2://pw@1.2.3.4:443?sni=a.com#h", None).unwrap();
        hy2.fragment = true;
        assert_eq!(hy2.security, "tls");
        assert!(hy2.is_udp_transport());
        assert!(!hy2.needs_fragment());
        let ob = build_node_outbound(&hy2, "t", None);
        assert!(ob.pointer("/streamSettings/sockopt/dialerProxy").is_none());

        // 自定义 JSON 节点不受 fragment 开关影响
        let mut raw = trojan.clone();
        raw.raw_outbound = Some(json!({"protocol": "freedom"}));
        assert!(!raw.needs_fragment());

        // 测速临时配置：只有 TCP/TLS 节点才会带上 fragment-out
        let has_frag = |cfg: &Value| {
            cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == "fragment-out")
        };
        assert!(!has_frag(&generate_speedtest_config(&[(40001, hy2)], "warning")));
        assert!(has_frag(&generate_speedtest_config(&[(40001, trojan)], "warning")));
    }

    #[test]
    fn speedtest_config_maps_each_port_and_honors_loglevel() {
        let a = parse_single_uri(
            "ss://YWVzLTI1Ni1nY206cHc=@1.1.1.1:1000#a",
            None,
        )
        .unwrap();
        let b = parse_single_uri(
            "ss://YWVzLTI1Ni1nY206cHc=@2.2.2.2:2000#b",
            None,
        )
        .unwrap();
        let cfg = generate_speedtest_config(&[(40001, a), (40002, b)], "info");
        assert_eq!(cfg["log"]["loglevel"], "info");
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][1]["port"], 40002);
        assert_eq!(cfg["routing"]["rules"][1]["outboundTag"], "out-40002");
    }

    #[test]
    fn gfwlist_routes_remote_dns_via_proxy_and_bootstraps_node_domain() {
        let mut cfg = AppConfig::default();
        cfg.routing_mode = RoutingMode::GfwList;
        let mut node = parse_single_uri(
            "hy2://pw@node01.example.com:8443?sni=node01.example.com#jp",
            None,
        )
        .unwrap();
        node.id = "jp1".to_string();
        cfg.active_node_id = Some("jp1".to_string());
        cfg.nodes = vec![node];

        let rt = generate_runtime_config(&cfg, true, &HashMap::new()).unwrap();
        let servers = rt["dns"]["servers"].as_array().unwrap();
        assert_eq!(
            servers[0]["domains"][0],
            json!("full:node01.example.com")
        );
        assert_eq!(
            servers[0]["address"],
            json!("https+local://223.5.5.5/dns-query")
        );

        let rules = rt["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r.get("outboundTag") == Some(&json!("proxy"))
                && r.get("port") == Some(&json!(53))
        }));
    }
}
