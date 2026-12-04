//! QUIC / Hysteria2 (+ Salamander UDP 混淆) 服务端叶子证书指纹探测器。
//!
//! 解决两个真实痛点：
//! 1. Hysteria2 基于 UDP/QUIC，不监听 TCP，`xray tls ping` 无法获取其证书；
//! 2. 许多机场/自建 Hysteria2 节点或自签节点只配置了单张叶子证书 `cert.pem` 而漏配 `fullchain.pem`
//!    (例如 Let's Encrypt 新一代 `YE1` 中间证书)：Windows 版客户端靠系统 CryptoAPI 自动追查 AIA 补全证书链，
//!    而 Linux / 路由器上的 Go `Xray-core` 不支持 AIA 追查，会报 `x509: certificate signed by unknown authority`。
//!    通过本模块直接经 UDP(+Salamander) 握手读取叶子证书 SHA256 及是否缺失中间证书链，即可无感补全 `pcs`。

use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
pub struct QuicCertProbeResult {
    pub sha256: String,
    pub has_intermediates: bool,
}

#[derive(Debug)]
struct CaptureVerifier {
    captured: Arc<Mutex<Option<QuicCertProbeResult>>>,
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        let info = QuicCertProbeResult {
            sha256: hex::encode(digest),
            has_intermediates: !intermediates.is_empty(),
        };
        if let Ok(mut g) = self.captured.lock() {
            *g = Some(info);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

/// 探测 QUIC / Hysteria2 服务端当前出示的叶子证书 SHA256（支持可选 Salamander UDP 混淆）
pub async fn probe_quic_cert(
    address: &str,
    port: u16,
    sni: &str,
    obfs: &str,
    obfs_password: &str,
    timeout: Duration,
) -> Result<QuicCertProbeResult, String> {
    let host = address.trim().trim_matches(['[', ']']);
    if host.is_empty() || port == 0 {
        return Err("服务器地址或端口为空".to_string());
    }

    let remote_addr = resolve_udp_target(host, port).await?;
    let use_salamander = obfs.trim().eq_ignore_ascii_case("salamander") && !obfs_password.is_empty();
    if obfs.trim().eq_ignore_ascii_case("salamander") && obfs_password.len() < 4 {
        return Err("salamander 混淆密码至少需要 4 个字符".to_string());
    }

    // 若启用了 Salamander 混淆，则在本地 127.0.0.1:0 起一个轻量一次性 UDP 加解密转发协程
    let (dial_addr, bind_addr, _relay_guard) = if use_salamander {
        let (local_addr, stop_tx) = spawn_salamander_relay(remote_addr, obfs_password.as_bytes()).await?;
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        (local_addr, bind, Some(stop_tx))
    } else {
        let bind: SocketAddr = if remote_addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        (remote_addr, bind, None)
    };

    let captured: Arc<Mutex<Option<QuicCertProbeResult>>> = Arc::new(Mutex::new(None));
    let verifier = Arc::new(CaptureVerifier {
        captured: Arc::clone(&captured),
    });

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("初始化 TLS 失败: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| format!("初始化 QUIC TLS 失败: {e}"))?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let mut endpoint = quinn::Endpoint::client(bind_addr)
        .map_err(|e| format!("绑定本地 UDP 套接字失败: {e}"))?;
    endpoint.set_default_client_config(client_cfg);

    let server_name = {
        let s = sni.trim();
        if !s.is_empty() {
            s
        } else if host.parse::<IpAddr>().is_err() {
            host
        } else {
            "localhost"
        }
    };

    let connecting = endpoint
        .connect(dial_addr, server_name)
        .map_err(|e| format!("发起 QUIC 握手失败: {e}"))?;

    let res = tokio::time::timeout(timeout, connecting).await;
    // 无论后续连接是否因未发送 Hysteria2 认证帧被服务端关闭，只要 TLS ServerHello+Certificate 已到达即可拿到指纹
    if let Some(info) = captured.lock().ok().and_then(|g| g.clone()) {
        if let Ok(Ok(conn)) = res {
            conn.close(0u32.into(), b"done");
        }
        endpoint.close(0u32.into(), b"done");
        return Ok(info);
    }

    endpoint.close(0u32.into(), b"done");
    match res {
        Err(_) => Err("QUIC 握手超时: 请检查服务器 UDP 端口是否可达，或 Salamander 混淆密码是否正确".to_string()),
        Ok(Err(e)) => Err(format!("QUIC 握手失败: {e}")),
        Ok(Ok(_)) => Err("QUIC 握手完成但未捕获到证书".to_string()),
    }
}

async fn resolve_udp_target(host: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("解析域名 {host} 超时"))?
    .map_err(|e| format!("解析域名 {host} 失败: {e}"))?
    .collect();

    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| format!("域名 {host} 未返回可用地址"))
}

fn salamander_key(psk: &[u8], salt: &[u8; 8]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).expect("valid blake2b-256");
    hasher.update(psk);
    hasher.update(salt);
    let mut out = [0u8; 32];
    let _ = hasher.finalize_variable(&mut out);
    out
}

async fn spawn_salamander_relay(
    remote_addr: SocketAddr,
    psk: &[u8],
) -> Result<(SocketAddr, oneshot::Sender<()>), String> {
    let local_sock = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("绑定本地中继失败: {e}"))?,
    );
    let local_addr = local_sock
        .local_addr()
        .map_err(|e| format!("读取本地端口失败: {e}"))?;

    let remote_bind = if remote_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let remote_sock = Arc::new(
        UdpSocket::bind(remote_bind)
            .await
            .map_err(|e| format!("绑定远端 UDP 失败: {e}"))?,
    );
    remote_sock
        .connect(remote_addr)
        .await
        .map_err(|e| format!("连接远端 UDP 失败: {e}"))?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let psk_vec = psk.to_vec();

    tokio::spawn(async move {
        let mut client_peer: Option<SocketAddr> = None;
        let mut lbuf = vec![0u8; 2048];
        let mut rbuf = vec![0u8; 2048];

        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                Ok((n, src)) = local_sock.recv_from(&mut lbuf) => {
                    client_peer = Some(src);
                    let mut salt = [0u8; 8];
                    rand::thread_rng().fill_bytes(&mut salt);
                    let key = salamander_key(&psk_vec, &salt);
                    let mut pkt = Vec::with_capacity(8 + n);
                    pkt.extend_from_slice(&salt);
                    for (i, &b) in lbuf[..n].iter().enumerate() {
                        pkt.push(b ^ key[i % 32]);
                    }
                    let _ = remote_sock.send(&pkt).await;
                }
                Ok(n) = remote_sock.recv(&mut rbuf) => {
                    if n <= 8 {
                        continue;
                    }
                    let Some(peer) = client_peer else {
                        continue;
                    };
                    let mut salt = [0u8; 8];
                    salt.copy_from_slice(&rbuf[..8]);
                    let key = salamander_key(&psk_vec, &salt);
                    let mut plain = Vec::with_capacity(n - 8);
                    for (i, &b) in rbuf[8..n].iter().enumerate() {
                        plain.push(b ^ key[i % 32]);
                    }
                    let _ = local_sock.send_to(&plain, peer).await;
                }
            }
        }
    });

    Ok((local_addr, stop_tx))
}
