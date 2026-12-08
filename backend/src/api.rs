use crate::auth::{LoginGuard, SessionStore};
use crate::firewall::scan_lan_devices;
use crate::models::{
    AppConfig, DevicePolicy, ProxyNode, RoutingMode, SpeedtestMode, SubFetchMode, Subscription,
};
use crate::parser::{export_share_link, parse_import_text};
use crate::process::{now_secs, ProcessManager};
use crate::speedtest::{SpeedtestOptions, SpeedtestStartError};
use crate::store::{
    generate_session_token, hash_password, mask_json_secrets, verify_password, ConfigStore,
};
use crate::xray_gen::build_node_outbound;
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_util::stream::Stream;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use uuid::Uuid;

#[derive(RustEmbed)]
#[folder = "../frontend/dist"]
struct FrontendAssets;

pub struct AppState {
    pub config: RwLock<AppConfig>,
    pub store: ConfigStore,
    pub pm: Arc<ProcessManager>,
    /// 登录会话(带过期与数量上限)。临界区极短且不跨 await，用标准库 Mutex 即可
    pub sessions: StdMutex<SessionStore>,
    /// 登录失败限速(防暴力破解)
    pub login_guard: StdMutex<LoginGuard>,
}

/// 浏览器上传 xray / geoip.dat / geosite.dat 的体积上限。
/// axum 默认只允许 2 MB 请求体，而 xray 核心约 25~35 MB、geoip.dat 约 10 MB，不放宽的话「上传核心」根本用不了
const UPLOAD_LIMIT_BYTES: usize = 64 * 1024 * 1024;
/// 订阅内容体积上限：正常订阅文本远小于 1 MB，设上限防止异常/恶意地址把路由器内存吃光
const SUB_BODY_LIMIT_BYTES: usize = 4 * 1024 * 1024;
/// 管理密码最短长度(只约束新设置/修改，旧密码照常登录)
const MIN_PASSWORD_LEN: usize = 6;

pub fn build_router(state: Arc<AppState>) -> Router {
    let protected_api = Router::new()
        .route("/state", get(get_state))
        .route("/core/toggle", post(toggle_core))
        .route("/core/restart", post(restart_core))
        .route(
            "/core/upload",
            post(upload_core_file).layer(DefaultBodyLimit::max(UPLOAD_LIMIT_BYTES)),
        )
        .route("/settings", put(update_settings))
        .route("/nodes/import", post(import_nodes))
        .route("/nodes", post(create_node))
        .route("/nodes/:id", put(update_node))
        .route("/nodes/:id/preview", get(preview_node_json))
        .route("/nodes/select", post(select_active_node))
        .route("/nodes/batch-delete", post(batch_delete_nodes))
        .route("/nodes/share-links", post(share_links))
        .route("/nodes/speedtest", post(speedtest_nodes))
        .route("/nodes/speedtest/cancel", post(cancel_speedtest))
        .route("/tools/fetch-cert", post(fetch_cert))
        .route("/subscriptions", post(add_subscription))
        .route("/subscriptions/refresh-all", post(refresh_all_subs))
        .route(
            "/subscriptions/:id",
            delete(delete_subscription).post(refresh_one_sub),
        )
        .route("/devices", get(get_devices).put(save_device_policies))
        .route("/logs", get(get_logs).delete(clear_logs))
        .route("/events", get(sse_events))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_middleware,
        ));

    let public_auth = Router::new()
        .route("/status", get(auth_status))
        .route("/setup", post(auth_setup))
        .route("/login", post(auth_login))
        .route("/logout", post(auth_logout))
        // 改密码必须先登录。axum 的嵌套路由不会回退匹配(`/api/auth/*` 已被这个子路由占用)，
        // 所以不能放进 protected_api，而是在这里单独挂上鉴权层
        .route(
            "/password",
            post(auth_change_password).route_layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                auth_middleware,
            )),
        );

    Router::new()
        .nest("/api/auth", public_auth)
        .nest("/api", protected_api)
        .fallback(serve_spa)
        .layer(middleware::from_fn(edge_middleware))
        .with_state(state)
}

/// 页面内容安全策略：只允许同源资源，禁止被嵌入 iframe(防点击劫持)。前端不使用任何外部 CDN / 字体
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// 最外层中间件：
/// 1. `/api/*` 校验 Host 头——DNS rebinding 攻击里浏览器发出的 Host 是攻击者的公网域名，
///    而我们只接受 IP 字面量 / localhost / 路由器本地域名，其余一律拒绝(未设密码时可防止被抢先设置密码)；
/// 2. 统一加安全响应头与缓存策略(接口响应禁止缓存，带 hash 的静态资源长期缓存，页面本身每次校验)。
async fn edge_middleware(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if path.starts_with("/api/") {
        if let Some(host) = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()) {
            if !host_allowed(host) {
                return add_edge_headers(
                    err_resp(
                        StatusCode::FORBIDDEN,
                        "请使用 IP 地址(如 http://192.168.31.1:8090)访问面板",
                    ),
                    &path,
                );
            }
        }
    }
    add_edge_headers(next.run(req).await, &path)
}

fn add_edge_headers(mut resp: Response, path: &str) -> Response {
    use axum::http::HeaderValue;
    let ok = resp.status().is_success();
    let h = resp.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("content-security-policy", HeaderValue::from_static(CSP));
    if path.starts_with("/api/") {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    } else if !h.contains_key(header::CACHE_CONTROL) {
        // 只有成功命中的带 hash 资源才长期缓存；404 等错误响应绝不能被缓存成「永久」
        let policy = if path.starts_with("/assets/") && ok {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static(policy));
    }
    resp
}

/// Host 头是否可接受：IP 字面量、`localhost`、`miwifi.com`、`*.lan` / `*.local` / `*.home.arpa`、
/// 以及不含点的单标签主机名(如 `router`、`openwrt`)。公网风格域名(`evil.com`)一律拒绝。
fn host_allowed(host: &str) -> bool {
    let h = host.trim();
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':').map(|(n, _)| n).unwrap_or(h)
    };
    if name.is_empty() {
        return false;
    }
    if name.parse::<IpAddr>().is_ok() {
        return true;
    }
    let low = name.to_ascii_lowercase();
    if matches!(low.as_str(), "localhost" | "miwifi.com")
        || low.ends_with(".lan")
        || low.ends_with(".local")
        || low.ends_with(".home.arpa")
        || low.ends_with(".localdomain")
    {
        return true;
    }
    !low.contains('.')
}

/// 浏览器发来的 Origin(`http://host:port`)是否与 Host 头一致
fn origin_matches_host(origin: &str, host: &str) -> bool {
    let origin_host = origin
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("");
    !origin_host.is_empty() && !host.is_empty() && origin_host.eq_ignore_ascii_case(host.trim())
}

// ======================= Security & Auth Middleware =======================

async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // 1. CSRF：浏览器发起的写操作一定带 Origin，必须与 Host 一致(跨站页面发来的请求 Origin 是别人的域名)
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    ) {
        if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let host = req
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !origin_matches_host(origin, host) {
                return err_resp(StatusCode::FORBIDDEN, "Origin 与 Host 不匹配，请求被拒绝");
            }
        }
    }

    // 2. If initial setup hasn't set a password yet, require setup first
    let has_pw = state.config.read().await.password_hash.is_some();
    if !has_pw {
        return err_resp(StatusCode::UNAUTHORIZED, "SETUP_REQUIRED");
    }

    // 3. Validate session cookie
    if let Some(token) = extract_session_cookie(req.headers()) {
        if session_valid(&state, &token) {
            return next.run(req).await;
        }
    }

    err_resp(StatusCode::UNAUTHORIZED, "未登录或会话已过期")
}

fn session_valid(state: &AppState, token: &str) -> bool {
    state
        .sessions
        .lock()
        .map(|mut s| s.is_valid(token, Instant::now()))
        .unwrap_or(false)
}

/// 创建新会话并返回 token
fn new_session(state: &AppState) -> String {
    let token = generate_session_token();
    if let Ok(mut s) = state.sessions.lock() {
        s.create(token.clone(), Instant::now());
    }
    token
}

fn peer_ip(peer: Option<ConnectInfo<SocketAddr>>) -> IpAddr {
    peer.map(|ConnectInfo(a)| a.ip())
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]))
}

/// 登录/改密码前的限速检查：仍在冷却期返回 429
fn login_throttled(state: &AppState, ip: IpAddr) -> Option<Response> {
    let verdict = state
        .login_guard
        .lock()
        .map(|mut g| g.check(ip, Instant::now()))
        .unwrap_or(Ok(()));
    verdict.err().map(|secs| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, secs.to_string())],
            Json(ErrorBody {
                error: &format!("尝试次数过多，请 {secs} 秒后再试"),
            }),
        )
            .into_response()
    })
}

fn guard_record(state: &AppState, ip: IpAddr, success: bool) {
    if let Ok(mut g) = state.login_guard.lock() {
        if success {
            g.record_success(ip);
        } else {
            g.record_failure(ip, Instant::now());
        }
    }
}

/// 密码哈希是 6 万轮 SHA-256(CPU 密集)，放到 blocking 线程池里算，不卡住只有 2 个线程的 tokio 运行时
async fn verify_password_off_thread(password: String, stored: String) -> bool {
    tokio::task::spawn_blocking(move || verify_password(&password, &stored))
        .await
        .unwrap_or(false)
}

async fn hash_password_off_thread(password: String) -> String {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .unwrap_or_default()
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k == "sx_session" && !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

fn make_session_cookie(token: &str, max_age: u64) -> String {
    format!(
        "sx_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    )
}

#[derive(Deserialize)]
struct AuthReq {
    password: String,
}

async fn auth_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let setup_required = state.config.read().await.password_hash.is_none();
    let authenticated = if setup_required {
        false
    } else if let Some(tok) = extract_session_cookie(&headers) {
        session_valid(&state, &tok)
    } else {
        false
    };
    Json(json!({
        "setup_required": setup_required,
        "authenticated": authenticated
    }))
}

async fn auth_setup(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AuthReq>,
) -> Response {
    let password = body.password.trim().to_string();
    if password.chars().count() < MIN_PASSWORD_LEN {
        return err_resp(
            StatusCode::BAD_REQUEST,
            &format!("管理密码长度至少需要 {MIN_PASSWORD_LEN} 位"),
        );
    }
    // 先算哈希再拿写锁：6 万轮 SHA-256 不应在持有配置写锁时执行
    let hashed = hash_password_off_thread(password).await;
    if hashed.is_empty() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "密码处理失败，请重试");
    }
    let mut cfg = state.config.write().await;
    if cfg.password_hash.is_some() {
        return err_resp(StatusCode::BAD_REQUEST, "管理密码已设置，请直接登录");
    }
    cfg.password_hash = Some(hashed);
    if let Err(e) = state.store.save(&mut cfg) {
        cfg.password_hash = None;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    drop(cfg);

    let token = new_session(&state);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, make_session_cookie(&token, 86400 * 7))],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

async fn auth_login(
    State(state): State<Arc<AppState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    Json(body): Json<AuthReq>,
) -> Response {
    let ip = peer_ip(peer);
    if let Some(resp) = login_throttled(&state, ip) {
        return resp;
    }
    let hash = state.config.read().await.password_hash.clone();
    let Some(stored) = hash else {
        return err_resp(StatusCode::BAD_REQUEST, "尚未初始化密码");
    };
    if !verify_password_off_thread(body.password.trim().to_string(), stored).await {
        guard_record(&state, ip, false);
        return err_resp(StatusCode::UNAUTHORIZED, "密码错误");
    }
    guard_record(&state, ip, true);
    let token = new_session(&state);

    (
        StatusCode::OK,
        [(header::SET_COOKIE, make_session_cookie(&token, 86400 * 7))],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

async fn auth_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(tok) = extract_session_cookie(&headers) {
        if let Ok(mut s) = state.sessions.lock() {
            s.remove(&tok);
        }
    }
    (
        StatusCode::OK,
        [(header::SET_COOKIE, make_session_cookie("", 0))],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    old_password: String,
    new_password: String,
}

/// 修改管理密码：需要已登录且提供当前密码；成功后其他会话全部退出，只保留当前这个。
/// 同样受登录限速保护(会话被盗时不能拿它无限次猜旧密码)
async fn auth_change_password(
    State(state): State<Arc<AppState>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordReq>,
) -> Response {
    let ip = peer_ip(peer);
    if let Some(resp) = login_throttled(&state, ip) {
        return resp;
    }
    let new_pw = body.new_password.trim().to_string();
    if new_pw.chars().count() < MIN_PASSWORD_LEN {
        return err_resp(
            StatusCode::BAD_REQUEST,
            &format!("新密码长度至少需要 {MIN_PASSWORD_LEN} 位"),
        );
    }
    let Some(stored) = state.config.read().await.password_hash.clone() else {
        return err_resp(StatusCode::BAD_REQUEST, "尚未初始化密码");
    };
    if !verify_password_off_thread(body.old_password.trim().to_string(), stored).await {
        guard_record(&state, ip, false);
        return err_resp(StatusCode::UNAUTHORIZED, "当前密码错误");
    }
    guard_record(&state, ip, true);

    let hashed = hash_password_off_thread(new_pw).await;
    if hashed.is_empty() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "密码处理失败，请重试");
    }
    let mut cfg = state.config.write().await;
    let previous = cfg.password_hash.replace(hashed);
    if let Err(e) = state.store.save(&mut cfg) {
        cfg.password_hash = previous;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    drop(cfg);

    if let (Some(cur), Ok(mut s)) = (extract_session_cookie(&headers), state.sessions.lock()) {
        s.retain_only(&cur);
    }
    state
        .pm
        .push_log("system", "管理密码已修改，其他已登录的设备已退出")
        .await;
    Json(json!({ "ok": true })).into_response()
}

// ======================= State & Core Control =======================

async fn get_state(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut cfg = state.config.read().await.clone();
    cfg.password_hash = None; // Never expose password hash to client
    let running = state.pm.is_running().await;
    let xray_version = state.pm.get_xray_version().await;
    // `ip addr` 是外部命令调用，放到 blocking 线程池，不占用只有 2 个线程的异步运行时
    let fw = state.pm.firewall.clone();
    let (lan_ip, lan_cidrs) = tokio::task::spawn_blocking(move || fw.detect_lan_ipv4())
        .await
        .unwrap_or((None, Vec::new()));
    let delays = state.pm.delays.read().await.clone();
    let delay_errors = state.pm.delay_errors.read().await.clone();
    let delay_modes = state.pm.delay_modes.read().await.clone();
    let speedtest = state.pm.speedtest_status().await;
    let traffic = state.pm.traffic.read().await.clone();

    Json(json!({
        "config": cfg,
        "running": running,
        "xray_version": xray_version,
        "lan_ip": lan_ip,
        "lan_cidrs": lan_cidrs,
        "lan_iface": state.pm.firewall.lan_iface,
        "has_geo": state.pm.has_geo_assets(),
        "cn4_count": state.pm.firewall.cn4_count(),
        "circuit_open": state.pm.firewall.is_circuit_open(),
        "delays": delays,
        "delay_errors": delay_errors,
        "delay_modes": delay_modes,
        "speedtest": speedtest,
        "traffic": traffic
    }))
}

#[derive(Deserialize)]
struct ToggleReq {
    enabled: bool,
}

async fn toggle_core(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ToggleReq>,
) -> Response {
    let mut cfg = state.config.write().await;
    if body.enabled && cfg.active_node_id.is_none() && !cfg.nodes.is_empty() {
        cfg.active_node_id = Some(cfg.nodes[0].id.clone());
    }
    cfg.proxy_enabled = body.enabled;
    let snapshot = cfg.clone();

    if body.enabled {
        if let Err(e) = state.pm.apply_and_start(&snapshot).await {
            cfg.proxy_enabled = false;
            return err_resp(StatusCode::BAD_REQUEST, &e);
        }
    } else {
        state.pm.stop().await;
    }

    if let Err(e) = state.store.save(&mut cfg) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    Json(json!({ "ok": true, "running": state.pm.is_running().await })).into_response()
}

async fn restart_core(State(state): State<Arc<AppState>>) -> Response {
    let snapshot = state.config.read().await.clone();
    if !snapshot.proxy_enabled {
        return err_resp(StatusCode::BAD_REQUEST, "当前未开启代理开关");
    }
    if let Err(e) = state.pm.apply_and_start(&snapshot).await {
        // 重启失败时 apply_and_start 已经回退直连：配置也必须同步成「已关闭」，
        // 否则界面显示「已开启」而实际是直连，两边对不上
        let mut cfg = state.config.write().await;
        if cfg.proxy_enabled {
            cfg.proxy_enabled = false;
            let _ = state.store.save(&mut cfg);
        }
        return err_resp(
            StatusCode::BAD_REQUEST,
            &format!("{e}\n代理已关闭，当前为直连。修正问题后请重新开启"),
        );
    }
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct SettingsUpdateReq {
    routing_mode: RoutingMode,
    tproxy_enabled: bool,
    block_quic_foreign: bool,
    block_ipv6_leak: bool,
    disable_ech: bool,
    bt_direct: bool,
    sub_fetch_mode: SubFetchMode,
    sub_user_agent: String,
    speedtest_url: String,
    /// 旧版前端不会传下面两项：缺省时保持原值
    #[serde(default)]
    speedtest_concurrency: Option<u32>,
    #[serde(default)]
    speedtest_timeout_secs: Option<u32>,
    tproxy_port: u16,
    mixed_port: u16,
    /// 允许局域网内其他设备使用 SOCKS/HTTP 代理端口；旧版前端不会传，缺省时保持原值
    #[serde(default)]
    mixed_allow_lan: Option<bool>,
    dns_port: u16,
}

/// 校验几个本地端口：不能占用特权端口(<1024，会和 dnsmasq 等系统服务冲突)，且互不相同
fn validate_ports(tproxy: u16, mixed: u16, dns: u16, metrics: u16) -> Result<(), String> {
    for (name, p) in [
        ("透明代理端口", tproxy),
        ("SOCKS/HTTP 端口", mixed),
        ("DNS 端口", dns),
    ] {
        if p < 1024 {
            return Err(format!("{name}必须在 1024–65535 之间(当前 {p})"));
        }
    }
    let all = [tproxy, mixed, dns, metrics];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            if all[i] == all[j] {
                return Err(format!(
                    "端口 {} 被重复使用(统计端口固定为 {metrics})，请为各项选择不同的端口",
                    all[i]
                ));
            }
        }
    }
    Ok(())
}

async fn update_settings(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SettingsUpdateReq>,
) -> Response {
    let new_url = req.speedtest_url.trim().to_string();
    if !new_url.is_empty() && !(new_url.starts_with("http://") || new_url.starts_with("https://")) {
        return err_resp(StatusCode::BAD_REQUEST, "测速地址必须以 http:// 或 https:// 开头");
    }

    let mut cfg = state.config.write().await;
    if let Err(e) = validate_ports(req.tproxy_port, req.mixed_port, req.dns_port, cfg.metrics_port) {
        return err_resp(StatusCode::BAD_REQUEST, &e);
    }
    let prev = cfg.clone();

    cfg.routing_mode = req.routing_mode;
    cfg.tproxy_enabled = req.tproxy_enabled;
    cfg.block_quic_foreign = req.block_quic_foreign;
    cfg.block_ipv6_leak = req.block_ipv6_leak;
    cfg.disable_ech = req.disable_ech;
    cfg.bt_direct = req.bt_direct;
    cfg.sub_fetch_mode = req.sub_fetch_mode;
    if !req.sub_user_agent.trim().is_empty() {
        cfg.sub_user_agent = req.sub_user_agent.trim().to_string();
    }
    if !new_url.is_empty() {
        cfg.speedtest_url = new_url;
    }
    if let Some(c) = req.speedtest_concurrency {
        cfg.speedtest_concurrency = c.clamp(1, 32);
    }
    if let Some(t) = req.speedtest_timeout_secs {
        cfg.speedtest_timeout_secs = t.clamp(3, 30);
    }
    cfg.tproxy_port = req.tproxy_port;
    cfg.mixed_port = req.mixed_port;
    if let Some(allow) = req.mixed_allow_lan {
        cfg.mixed_allow_lan = allow;
    }
    cfg.dns_port = req.dns_port;

    // 只有会影响运行中 Xray / 防火墙的设置变化才重载；
    // 单纯修改测速地址、订阅 UA 等不应让正在使用的代理中断一次。
    let runtime_changed = prev.routing_mode != cfg.routing_mode
        || prev.tproxy_enabled != cfg.tproxy_enabled
        || prev.block_quic_foreign != cfg.block_quic_foreign
        || prev.block_ipv6_leak != cfg.block_ipv6_leak
        || prev.disable_ech != cfg.disable_ech
        || prev.bt_direct != cfg.bt_direct
        || prev.tproxy_port != cfg.tproxy_port
        || prev.mixed_port != cfg.mixed_port
        || prev.mixed_allow_lan != cfg.mixed_allow_lan
        || prev.dns_port != cfg.dns_port;

    if cfg.proxy_enabled && runtime_changed {
        let snap = cfg.clone();
        if let Err(e) = state.pm.apply_and_start(&snap).await {
            // 新设置起不来：配置回滚到原样。apply_and_start 失败时已回退直连，
            // 后台自愈会用原设置把核心重新拉起来(通常几秒内)
            *cfg = prev;
            return err_resp(
                StatusCode::BAD_REQUEST,
                &format!("{e}\n设置未生效，已回滚到原有设置，核心将自动恢复运行"),
            );
        }
    }

    if let Err(e) = state.store.save(&mut cfg) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    Json(json!({ "ok": true, "revision": cfg.revision })).into_response()
}

/// Browser upload for `xray`, `geoip.dat`, `geosite.dat` (avoids GitHub deadlock in China)
async fn upload_core_file(
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Response {
    let mut uploaded = Vec::new();
    loop {
        // 以前是 `while let Ok(Some(..))`：读取出错(例如超过体积限制)时循环悄悄结束并返回「成功」，
        // 用户看到的是「上传成功」但文件根本没传上来
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, &format!("读取上传数据失败: {e}")),
        };
        let file_name = field.file_name().unwrap_or("").to_string();
        if !matches!(file_name.as_str(), "xray" | "geoip.dat" | "geosite.dat") {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "仅允许上传名为 xray、geoip.dat 或 geosite.dat 的文件",
            );
        }
        let staging = state.pm.tmp_dir.join(format!("{file_name}.upload"));
        let dest = state.pm.tmp_dir.join(&file_name);

        // 流式写盘：内存峰值只是一个分片，而不是把 30 MB 的 xray 整个读进路由器内存
        let written = match stream_field_to_file(field, &staging, UPLOAD_LIMIT_BYTES).await {
            Ok(n) => n,
            Err(e) => {
                let _ = tokio::fs::remove_file(&staging).await;
                return err_resp(StatusCode::BAD_REQUEST, &e);
            }
        };
        let min_bytes = if file_name == "xray" { 1_000_000 } else { 64 * 1024 };
        if written < min_bytes {
            let _ = tokio::fs::remove_file(&staging).await;
            return err_resp(
                StatusCode::BAD_REQUEST,
                &format!("{file_name} 文件过小({written} 字节)，不是有效文件，请重新选择"),
            );
        }

        // geoip.dat 必须能解析出 CN 网段：既防止传错文件，也保证国内 IP 旁路能正常装载
        if file_name == "geoip.dat" {
            let p = staging.clone();
            let verdict = tokio::task::spawn_blocking(move || crate::geoip::load_country_ipv4(&p, "CN"))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map(|_| ()));
            if let Err(e) = verdict {
                let _ = tokio::fs::remove_file(&staging).await;
                return err_resp(StatusCode::BAD_REQUEST, &format!("上传的不是有效的 geoip.dat: {e}"));
            }
        }

        #[cfg(unix)]
        if file_name == "xray" {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755));
            // Verify uploaded binary is valid & runnable on this CPU architecture.
            // 刚写完的可执行文件偶尔会因为别处 fork 的子进程暂时继承着写句柄而报 ETXTBSY(Text file busy)，
            // 所以失败时稍等重试两次，免得把一个好文件误判成「无法执行」
            let mut runnable = false;
            for attempt in 0..3 {
                let check = tokio::process::Command::new(&staging)
                    .arg("version")
                    .output()
                    .await;
                if matches!(&check, Ok(o) if o.status.success()) {
                    runnable = true;
                    break;
                }
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            if !runnable {
                let _ = tokio::fs::remove_file(&staging).await;
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "上传的 xray 二进制无法在当前架构执行（请确认是 linux-arm64-v8a / 对应架构版本）",
                );
            }
        }

        if let Err(e) = tokio::fs::rename(&staging, &dest).await {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &format!("原子替换失败: {e}"));
        }
        uploaded.push(file_name);
    }

    let ver = state.pm.get_xray_version().await;
    state
        .pm
        .push_log("system", format!("成功上传更新核心组件: {:?}", uploaded))
        .await;
    // 文件已替换，但正在运行的 Xray 仍在用旧文件，需要重启核心才生效
    let needs_restart = !uploaded.is_empty() && state.config.read().await.proxy_enabled;
    Json(json!({
        "ok": true,
        "uploaded": uploaded,
        "xray_version": ver,
        "needs_restart": needs_restart
    }))
    .into_response()
}

/// 把 multipart 的一个文件字段流式写入磁盘并返回字节数
async fn stream_field_to_file(
    mut field: axum::extract::multipart::Field<'_>,
    path: &std::path::Path,
    limit: usize,
) -> Result<usize, String> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::File::create(path)
        .await
        .map_err(|e| format!("创建临时文件失败: {e}"))?;
    let mut total = 0usize;
    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                total += chunk.len();
                if total > limit {
                    return Err(format!("文件超过 {} MB 上限", limit / 1024 / 1024));
                }
                file.write_all(&chunk)
                    .await
                    .map_err(|e| format!("写入失败(/tmp 内存盘空间不足?): {e}"))?;
            }
            Ok(None) => break,
            Err(e) => return Err(format!("读取上传数据失败: {e}")),
        }
    }
    file.flush()
        .await
        .map_err(|e| format!("写入失败: {e}"))?;
    Ok(total)
}

// ======================= Node Management (v2rayN UX) =======================

#[derive(Deserialize)]
struct ImportReq {
    content: String,
}

async fn import_nodes(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportReq>,
) -> Response {
    let mut result = parse_import_text(&req.content, None);
    if result.imported.is_empty() && result.skipped.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "未识别到任何有效节点内容");
    }

    // 对未带 pcs 的 Hysteria2 节点自动探测一次 QUIC(+Salamander) 证书链：
    // 若服务端漏配中间证书(仅下发单张叶子证书)或自签，自动补全 pcs 以兼容 Linux Xray 26+
    auto_resolve_hy2_pcs(&mut result.imported, &state.pm).await;

    let mut cfg = state.config.write().await;
    // 已有节点与本批已加入的节点共同参与去重
    // (此前只比对已有节点，同一批文本里重复出现的链接会被全部加入)
    let mut seen_keys: HashSet<String> = cfg
        .nodes
        .iter()
        .filter(|n| n.raw_outbound.is_none())
        .map(|n| n.fingerprint_key())
        .collect();

    let mut added_count = 0usize;
    let mut dup_count = 0usize;
    let mut warnings: Vec<String> = Vec::new();
    for node in &result.imported {
        if node.raw_outbound.is_none() && !seen_keys.insert(node.fingerprint_key()) {
            dup_count += 1;
            continue;
        }
        if let Some(w) = insecure_tls_warning(node) {
            warnings.push(w);
        }
        cfg.nodes.push(node.clone());
        added_count += 1;
    }

    if cfg.active_node_id.is_none() && !cfg.nodes.is_empty() {
        cfg.active_node_id = Some(cfg.nodes[0].id.clone());
    }

    if let Err(e) = state.store.save(&mut cfg) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }

    state
        .pm
        .push_log(
            "system",
            format!(
                "剪贴板/文本导入完成: 新增 {} 条，去重跳过 {} 条，格式跳过 {} 条",
                added_count,
                dup_count,
                result.skipped.len()
            ),
        )
        .await;

    // 警告同时写入日志：toast 一闪而过，日志面板里可以事后回看
    let warnings = limit_warnings(warnings);
    for w in &warnings {
        state.pm.push_log("system", format!("⚠ {w}")).await;
    }

    Json(json!({
        "ok": true,
        "added_count": added_count,
        "duplicate_count": dup_count,
        "skipped": result.skipped,
        "warnings": warnings,
        "total_nodes": cfg.nodes.len()
    }))
    .into_response()
}

/// 节点要求「跳过证书校验」(allowInsecure)：Xray 26+ 已彻底移除该选项，只能用证书指纹(pcs)固定自签证书。
/// 导入时明确告知，避免用户看到节点「一直超时」却不知道原因。
fn insecure_tls_warning(node: &ProxyNode) -> Option<String> {
    if node.raw_outbound.is_some()
        || !node.allow_insecure
        || !node.tls_pcs.trim().is_empty()
        || !(node.security == "tls" || node.protocol == "hysteria2")
    {
        return None;
    }
    Some(format!(
        "「{}」要求跳过证书校验(allowInsecure)，但 Xray 26+ 已不再支持该选项。若它使用自签证书，请编辑节点并点击「获取证书指纹」后保存，否则会因证书校验失败而无法连接",
        node.name
    ))
}

/// 警告太多时只保留前几条，其余汇总，避免一次订阅刷新弹出几十条提示
fn limit_warnings(mut warnings: Vec<String>) -> Vec<String> {
    const MAX: usize = 5;
    if warnings.len() > MAX {
        let rest = warnings.len() - MAX;
        warnings.truncate(MAX);
        warnings.push(format!("……另有 {rest} 个节点存在同样问题"));
    }
    warnings
}

/// 活动节点失效(被删除/被订阅移除)后：若代理在运行就切换到新活动节点并重载；
/// 重载失败则安全回退为直连，绝不让 Xray 继续指向一个已不存在的节点。
async fn reload_active_or_fail_open(state: &Arc<AppState>, cfg: &mut AppConfig, reason: &str) {
    if !cfg.proxy_enabled {
        return;
    }
    if cfg.active_node_id.is_some() {
        let snap = cfg.clone();
        match state.pm.apply_and_start(&snap).await {
            Ok(()) => {
                state
                    .pm
                    .push_log("system", format!("{reason}，已自动切换并重载 Xray"))
                    .await;
            }
            Err(e) => {
                cfg.proxy_enabled = false;
                state.pm.stop().await;
                state
                    .pm
                    .push_log(
                        "system",
                        format!("{reason}，但重载 Xray 失败，已安全回退为直连: {e}"),
                    )
                    .await;
            }
        }
    } else {
        cfg.proxy_enabled = false;
        state.pm.stop().await;
        state
            .pm
            .push_log("system", format!("{reason}，已没有可用节点，代理已关闭(直连)"))
            .await;
    }
}

/// 节点被删除后顺手清掉内存里的测速结果
async fn forget_delays(state: &Arc<AppState>, ids: &[String]) {
    {
        let mut d = state.pm.delays.write().await;
        for id in ids {
            d.remove(id);
        }
    }
    {
        let mut e = state.pm.delay_errors.write().await;
        for id in ids {
            e.remove(id);
        }
    }
    let mut m = state.pm.delay_modes.write().await;
    for id in ids {
        m.remove(id);
    }
}

async fn create_node(
    State(state): State<Arc<AppState>>,
    Json(mut node): Json<ProxyNode>,
) -> Response {
    node.id = Uuid::new_v4().to_string();
    if node.address.trim().is_empty() && node.raw_outbound.is_none() {
        return err_resp(StatusCode::BAD_REQUEST, "服务器地址不能为空");
    }
    if node.is_ssveil() && node.raw_outbound.is_none() {
        if let Err(e) = crate::ssveil::crypto::parse_credential_pair(&node.credential) {
            return err_resp(StatusCode::BAD_REQUEST, &format!("SS-Veil 密钥无效: {e}"));
        }
    }
    let mut cfg = state.config.write().await;
    if cfg.active_node_id.is_none() {
        cfg.active_node_id = Some(node.id.clone());
    }
    cfg.nodes.push(node.clone());
    if let Err(e) = state.store.save(&mut cfg) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    Json(json!({ "ok": true, "node": node })).into_response()
}

async fn update_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(mut updated): Json<ProxyNode>,
) -> Response {
    let mut cfg = state.config.write().await;
    let Some(pos) = cfg.nodes.iter().position(|n| n.id == id) else {
        return err_resp(StatusCode::NOT_FOUND, "节点不存在");
    };
    if updated.is_ssveil() && updated.raw_outbound.is_none() {
        if let Err(e) = crate::ssveil::crypto::parse_credential_pair(&updated.credential) {
            return err_resp(StatusCode::BAD_REQUEST, &format!("SS-Veil 密钥无效: {e}"));
        }
    }
    updated.id = id.clone();
    let backup = cfg.nodes[pos].clone();
    // 连接参数变了，旧的测速结果(尤其是旧的「失败」，比如刚固定好证书指纹)就不再可信；仅改名则保留
    let params_changed = build_node_outbound(&backup, "proxy", Some(255))
        != build_node_outbound(&updated, "proxy", Some(255));
    cfg.nodes[pos] = updated;

    // If editing active node while proxy is running, preflight & reload safely!
    if cfg.proxy_enabled && cfg.active_node_id.as_deref() == Some(id.as_str()) {
        let snap = cfg.clone();
        if let Err(e) = state.pm.apply_and_start(&snap).await {
            cfg.nodes[pos] = backup;
            return err_resp(StatusCode::BAD_REQUEST, &e);
        }
    }

    if let Err(e) = state.store.save(&mut cfg) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    drop(cfg);
    if params_changed {
        forget_delays(&state, &[id]).await;
    }
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct PreviewQuery {
    #[serde(default)]
    reveal: bool,
}

async fn preview_node_json(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<PreviewQuery>,
) -> Response {
    let cfg = state.config.read().await;
    let Some(node) = cfg.nodes.iter().find(|n| n.id == id) else {
        return err_resp(StatusCode::NOT_FOUND, "节点不存在");
    };
    let mut outbound = build_node_outbound(node, "proxy", Some(255));
    let share_link = export_share_link(node);
    if !q.reveal {
        mask_json_secrets(&mut outbound);
    }
    Json(json!({
        "outbound": outbound,
        "share_link": if q.reveal { share_link } else { String::new() }
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SelectReq {
    id: String,
}

async fn select_active_node(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SelectReq>,
) -> Response {
    let mut cfg = state.config.write().await;
    if !cfg.nodes.iter().any(|n| n.id == req.id) {
        return err_resp(StatusCode::NOT_FOUND, "目标节点不存在");
    }
    let prev_id = cfg.active_node_id.clone();
    cfg.active_node_id = Some(req.id);

    if cfg.proxy_enabled {
        let snap = cfg.clone();
        if let Err(e) = state.pm.apply_and_start(&snap).await {
            cfg.active_node_id = prev_id;
            return err_resp(StatusCode::BAD_REQUEST, &e);
        }
    }

    if let Err(e) = state.store.save(&mut cfg) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    Json(json!({ "ok": true, "active_node_id": cfg.active_node_id })).into_response()
}

#[derive(Deserialize)]
struct BatchDeleteReq {
    ids: Vec<String>,
}

async fn batch_delete_nodes(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BatchDeleteReq>,
) -> Response {
    let del_set: HashSet<String> = req.ids.into_iter().collect();
    let mut cfg = state.config.write().await;
    let before = cfg.nodes.len();
    cfg.nodes.retain(|n| !del_set.contains(&n.id));
    let deleted = before.saturating_sub(cfg.nodes.len());

    let active_removed = cfg
        .active_node_id
        .as_ref()
        .map(|id| del_set.contains(id))
        .unwrap_or(false);

    if active_removed {
        cfg.active_node_id = cfg.nodes.first().map(|n| n.id.clone());
        reload_active_or_fail_open(&state, &mut cfg, "当前活动节点已被删除").await;
    }

    if let Err(e) = state.store.save(&mut cfg) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    let removed_ids: Vec<String> = del_set.into_iter().collect();
    forget_delays(&state, &removed_ids).await;
    Json(json!({
        "ok": true,
        "deleted": deleted,
        "active_node_id": cfg.active_node_id,
        "proxy_enabled": cfg.proxy_enabled
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SpeedtestReq {
    /// 为空/缺省表示测试全部节点
    ids: Option<Vec<String>>,
    /// real = 真连接延迟(默认)；tcp = 仅 TCP 握手(TCPing)
    #[serde(default)]
    mode: SpeedtestMode,
}

/// 启动测速：立即返回，进度与结果通过 SSE(speedtest_start / speedtest / speedtest_done) 推送。
/// 同一时刻只允许一个测速任务，重复发起返回 409。
async fn speedtest_nodes(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SpeedtestReq>,
) -> Response {
    let (targets, opts) = {
        let cfg = state.config.read().await;
        let list: Vec<ProxyNode> = match &req.ids {
            Some(ids) if !ids.is_empty() => {
                let id_set: HashSet<&String> = ids.iter().collect();
                cfg.nodes
                    .iter()
                    .filter(|n| id_set.contains(&n.id))
                    .cloned()
                    .collect()
            }
            _ => cfg.nodes.clone(),
        };
        let url = {
            let u = cfg.speedtest_url.trim();
            if u.starts_with("http://") || u.starts_with("https://") {
                u.to_string()
            } else {
                crate::models::default_speedtest_url()
            }
        };
        let opts = SpeedtestOptions {
            mode: req.mode,
            url,
            concurrency: cfg.speedtest_concurrency.clamp(1, 32) as usize,
            timeout: Duration::from_secs(cfg.speedtest_timeout_secs.clamp(3, 30) as u64),
        };
        (list, opts)
    };

    if targets.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "没有可测速的节点，请先导入或添加节点");
    }

    match state.pm.start_speedtest(targets, opts).await {
        Ok(total) => Json(json!({ "ok": true, "started": true, "total": total })).into_response(),
        Err(SpeedtestStartError::Busy) => err_resp(
            StatusCode::CONFLICT,
            "已有测速任务正在进行，请等待其完成，或先点击「停止测速」",
        ),
        Err(SpeedtestStartError::Other(msg)) => err_resp(StatusCode::BAD_REQUEST, &msg),
    }
}

/// 停止当前测速(幂等：没有任务在跑也返回成功)
async fn cancel_speedtest(State(state): State<Arc<AppState>>) -> Response {
    let was_running = state.pm.cancel_speedtest().await;
    Json(json!({ "ok": true, "was_running": was_running })).into_response()
}

#[derive(Deserialize)]
struct ShareLinksReq {
    ids: Vec<String>,
}

/// 批量导出分享链接(对应 v2rayN 的 Ctrl+C「复制分享链接」)。
/// 链接含明文凭据，仅在已登录会话内、由用户显式点击/快捷键触发时返回。
async fn share_links(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ShareLinksReq>,
) -> Response {
    let cfg = state.config.read().await;
    let links: Vec<Value> = req
        .ids
        .iter()
        .filter_map(|id| cfg.nodes.iter().find(|n| &n.id == id))
        .map(|n| json!({ "id": n.id, "name": n.name, "link": export_share_link(n) }))
        .collect();
    Json(json!({ "ok": true, "links": links })).into_response()
}

#[derive(Deserialize)]
struct FetchCertReq {
    address: String,
    port: u16,
    #[serde(default)]
    sni: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    obfs: String,
    #[serde(default)]
    obfs_password: String,
}

/// 抓取服务器 TLS 叶子证书的 SHA256 指纹，用于自签或漏配中间证书的节点(支持 TCP TLS 及 Hysteria2 QUIC+Salamander)
async fn fetch_cert(
    State(state): State<Arc<AppState>>,
    Json(req): Json<FetchCertReq>,
) -> Response {
    if req.protocol.eq_ignore_ascii_case("hysteria2") {
        match crate::quic_cert::probe_quic_cert(
            &req.address,
            req.port,
            &req.sni,
            &req.obfs,
            &req.obfs_password,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(info) => {
                return Json(json!({
                    "ok": true,
                    "sha256": info.sha256,
                    "domains": "",
                    "tls_version": "QUIC / TLS 1.3"
                }))
                .into_response();
            }
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, &e),
        }
    }

    match state
        .pm
        .fetch_cert_fingerprint(&req.address, req.port, &req.sni)
        .await
    {
        Ok(info) => Json(json!({
            "ok": true,
            "sha256": info.sha256,
            "domains": info.domains,
            "tls_version": info.tls_version
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, &e),
    }
}

/// 并发探测新导入的 Hysteria2 节点：若服务端未下发完整证书链(如漏配中间证书 `YE1`)或声明 `allow_insecure`，
/// 自动将其叶子证书 SHA256 填入 `tls_pcs`，避免在 Linux Xray 上因不支持系统级 AIA 追查而报 x509 错误。
async fn auto_resolve_hy2_pcs(nodes: &mut [ProxyNode], pm: &Arc<ProcessManager>) {
    let sem = Arc::new(tokio::sync::Semaphore::new(6));
    let mut tasks = tokio::task::JoinSet::new();

    for (idx, n) in nodes.iter().enumerate() {
        if n.raw_outbound.is_some()
            || !n.protocol.eq_ignore_ascii_case("hysteria2")
            || !n.tls_pcs.trim().is_empty()
        {
            continue;
        }
        let sem = Arc::clone(&sem);
        let addr = n.address.clone();
        let port = n.port;
        let sni = n.sni.clone();
        let obfs = n.obfs.clone();
        let obfs_pw = n.obfs_password.clone();
        tasks.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let res = crate::quic_cert::probe_quic_cert(
                &addr,
                port,
                &sni,
                &obfs,
                &obfs_pw,
                Duration::from_millis(3200),
            )
            .await;
            (idx, res)
        });
    }

    // 以前这里是 `while let Some(Ok((idx, Ok(probe)))) = join_next()`：只要有一个探测失败(超时、端口不通很常见)，
    // 模式不匹配，循环立刻结束，后面所有已经成功的探测结果全部被丢掉。
    // 另外整体加一个时限：大订阅里有几十个 Hysteria2 节点时，导入请求不能被探测拖住好几分钟，
    // 超时没探测完的节点直接放弃(之后可在节点编辑里手动「获取证书指纹」)。
    let mut results: Vec<(usize, crate::quic_cert::QuicCertProbeResult)> = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(joined) = tasks.join_next().await {
            if let Ok((idx, Ok(probe))) = joined {
                results.push((idx, probe));
            }
        }
    })
    .await;
    drop(tasks); // 丢弃 JoinSet 会中止还没跑完的探测任务

    let mut pinned: Vec<String> = Vec::new();
    for (idx, probe) in results {
        if let Some(node) = nodes.get_mut(idx) {
            if pin_probed_cert(node, &probe) {
                pinned.push(node.name.clone());
            }
        }
    }
    if !pinned.is_empty() {
        let preview: Vec<&str> = pinned.iter().take(3).map(String::as_str).collect();
        pm.push_log(
            "system",
            format!(
                "已自动固定 {} 个 Hysteria2 节点的证书指纹(服务端未附带完整证书链，Linux 版 Xray 无法自行补全)：{}{}。\
                 提示：这类节点的证书续期后指纹会变化，若测速报「证书校验失败」，请在节点编辑里重新「获取证书指纹」",
                pinned.len(),
                preview.join("、"),
                if pinned.len() > 3 { " 等" } else { "" }
            ),
        )
        .await;
    }
}

/// 把探测到的证书落到节点上：服务端没有附带中间证书、或节点原本勾了「跳过证书验证」时，
/// 固定叶子证书指纹(`pcs`)并关闭「跳过验证」。返回是否做了固定
fn pin_probed_cert(node: &mut ProxyNode, probe: &crate::quic_cert::QuicCertProbeResult) -> bool {
    if probe.has_intermediates && !node.allow_insecure {
        return false;
    }
    node.tls_pcs = probe.sha256.clone();
    node.allow_insecure = false;
    true
}

// ======================= Subscription Management (Dual-Path Fallback) =======================

#[derive(Deserialize)]
struct AddSubReq {
    name: String,
    url: String,
}

async fn add_subscription(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AddSubReq>,
) -> Response {
    if !req.url.starts_with("http://") && !req.url.starts_with("https://") {
        return err_resp(StatusCode::BAD_REQUEST, "订阅链接必须以 http:// 或 https:// 开头");
    }
    let sub = Subscription {
        id: Uuid::new_v4().to_string(),
        name: if req.name.trim().is_empty() {
            "默认订阅".to_string()
        } else {
            req.name.trim().to_string()
        },
        url: req.url.trim().to_string(),
        enabled: true,
        last_updated: 0,
        node_count: 0,
    };
    let sub_id = sub.id.clone();
    {
        let mut cfg = state.config.write().await;
        cfg.subscriptions.push(sub);
        let _ = state.store.save(&mut cfg);
    }

    match fetch_and_merge_sub(&state, &sub_id).await {
        Ok(out) => Json(json!({
            "ok": true,
            "id": sub_id,
            "node_count": out.count,
            "skipped": out.skipped,
            "warnings": out.warnings
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, &format!("订阅已保存但拉取失败: {e}")),
    }
}

async fn refresh_one_sub(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    match fetch_and_merge_sub(&state, &id).await {
        Ok(out) => Json(json!({
            "ok": true,
            "node_count": out.count,
            "skipped": out.skipped,
            "warnings": out.warnings
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, &e),
    }
}

async fn refresh_all_subs(State(state): State<Arc<AppState>>) -> Response {
    let ids: Vec<String> = state
        .config
        .read()
        .await
        .subscriptions
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.id.clone())
        .collect();

    let mut summary = Vec::new();
    for id in ids {
        match fetch_and_merge_sub(&state, &id).await {
            Ok(out) => summary.push(json!({
                "id": id,
                "ok": true,
                "count": out.count,
                "warnings": out.warnings
            })),
            Err(e) => summary.push(json!({ "id": id, "ok": false, "error": e })),
        }
    }
    Json(json!({ "ok": true, "results": summary })).into_response()
}

async fn delete_subscription(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let mut cfg = state.config.write().await;
    cfg.subscriptions.retain(|s| s.id != id);
    let removed_ids: Vec<String> = cfg
        .nodes
        .iter()
        .filter(|n| n.sub_id.as_deref() == Some(id.as_str()))
        .map(|n| n.id.clone())
        .collect();
    cfg.nodes.retain(|n| n.sub_id.as_deref() != Some(id.as_str()));
    let active_gone = cfg
        .active_node_id
        .as_ref()
        .map(|aid| !cfg.nodes.iter().any(|n| &n.id == aid))
        .unwrap_or(false);
    if active_gone {
        cfg.active_node_id = cfg.nodes.first().map(|n| n.id.clone());
        // 之前只改了配置里的活动节点，运行中的 Xray 仍指向已删除的节点
        reload_active_or_fail_open(&state, &mut cfg, "当前活动节点随订阅一并被删除").await;
    }
    let _ = state.store.save(&mut cfg);
    forget_delays(&state, &removed_ids).await;
    Json(json!({ "ok": true })).into_response()
}

/// 订阅合并结果
struct MergeOutcome {
    count: usize,
    skipped: Vec<crate::models::SkippedItem>,
    warnings: Vec<String>,
}

async fn fetch_and_merge_sub(
    state: &Arc<AppState>,
    sub_id: &str,
) -> Result<MergeOutcome, String> {
    let (url, mode, ua, mixed_port, running) = {
        let cfg = state.config.read().await;
        let sub = cfg
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| "订阅不存在".to_string())?;
        (
            sub.url.clone(),
            cfg.sub_fetch_mode,
            cfg.sub_user_agent.clone(),
            cfg.mixed_port,
            state.pm.is_running().await,
        )
    };

    let body = fetch_text_dual_path(&url, mode, &ua, mixed_port, running).await?;
    let mut parsed = parse_import_text(&body, Some(sub_id));
    if parsed.imported.is_empty() {
        return Err("订阅返回内容未解析出任何有效节点".to_string());
    }
    auto_resolve_hy2_pcs(&mut parsed.imported, &state.pm).await;

    let mut cfg = state.config.write().await;

    // 旧节点按指纹分桶(同指纹可能不止一个，按出现顺序一一对应)，用来复用节点 ID 与用户改过的名称。
    // 复用 ID 后：测速结果、设备分流策略引用的节点、当前选中状态都不会因订阅刷新而丢失
    // (此前每次刷新都给所有节点换新 ID，刷新后延迟全部清空、设备策略指向失效)。
    let mut old_pool: HashMap<String, VecDeque<ProxyNode>> = HashMap::new();
    for old in cfg
        .nodes
        .iter()
        .filter(|n| n.sub_id.as_deref() == Some(sub_id))
    {
        old_pool
            .entry(old.fingerprint_key())
            .or_default()
            .push_back(old.clone());
    }

    // 记录刷新前活动节点的真实出站配置，用于判断刷新后是否需要重载 Xray
    let outbound_before = cfg
        .active_node_id
        .as_ref()
        .and_then(|aid| cfg.nodes.iter().find(|n| &n.id == aid))
        .map(|n| build_node_outbound(n, "proxy", Some(255)));

    cfg.nodes.retain(|n| n.sub_id.as_deref() != Some(sub_id));
    let new_count = parsed.imported.len();
    let mut warnings: Vec<String> = Vec::new();
    for mut n in parsed.imported {
        if n.raw_outbound.is_none() {
            if let Some(old) = old_pool
                .get_mut(&n.fingerprint_key())
                .and_then(|q| q.pop_front())
            {
                n.inherit_local_settings(&old);
                n.id = old.id;
                n.name = old.name;
            }
        }
        if let Some(w) = insecure_tls_warning(&n) {
            warnings.push(w);
        }
        cfg.nodes.push(n);
    }
    // 没被复用的旧节点 = 已从订阅下架的节点，顺手清掉它们的测速结果
    let removed_ids: Vec<String> = old_pool.into_values().flatten().map(|n| n.id).collect();

    // 活动节点：ID 被复用时依然有效；若已被订阅下架，则回退到第一个节点
    let active_gone = cfg
        .active_node_id
        .as_ref()
        .map(|aid| !cfg.nodes.iter().any(|n| &n.id == aid))
        .unwrap_or(false);
    if active_gone {
        cfg.active_node_id = cfg.nodes.first().map(|n| n.id.clone());
    }
    if cfg.active_node_id.is_none() && !cfg.nodes.is_empty() {
        cfg.active_node_id = Some(cfg.nodes[0].id.clone());
    }

    if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
        sub.last_updated = now_secs();
        sub.node_count = new_count;
    }

    // 运行中的 Xray 要跟上：
    //  * 活动节点被订阅下架 => 必须切换(失败则安全回退直连)
    //  * 仍是原节点但服务商改了它的参数 => 尽力重载，失败则保持原运行状态
    if cfg.proxy_enabled {
        if active_gone {
            reload_active_or_fail_open(state, &mut cfg, "订阅刷新后原活动节点已下架").await;
        } else if let (Some(aid), Some(before)) = (cfg.active_node_id.clone(), outbound_before) {
            let after = cfg
                .nodes
                .iter()
                .find(|n| n.id == aid)
                .map(|n| build_node_outbound(n, "proxy", Some(255)));
            if after.as_ref() != Some(&before) {
                let snap = cfg.clone();
                match state.pm.apply_and_start(&snap).await {
                    Ok(()) => {
                        state
                            .pm
                            .push_log(
                                "system",
                                "订阅刷新后活动节点参数已更新，已自动重载 Xray".to_string(),
                            )
                            .await;
                    }
                    Err(e) => {
                        state
                            .pm
                            .push_log(
                                "system",
                                format!("订阅刷新后重载 Xray 失败(保持原运行状态): {e}"),
                            )
                            .await;
                    }
                }
            }
        }
    }

    state.store.save(&mut cfg)?;
    drop(cfg);
    forget_delays(state, &removed_ids).await;
    state
        .pm
        .push_log("system", format!("订阅刷新成功，同步 {} 个节点", new_count))
        .await;
    let warnings = limit_warnings(warnings);
    for w in &warnings {
        state.pm.push_log("system", format!("⚠ {w}")).await;
    }
    Ok(MergeOutcome {
        count: new_count,
        skipped: parsed.skipped,
        warnings,
    })
}

async fn fetch_text_dual_path(
    url: &str,
    mode: SubFetchMode,
    ua: &str,
    mixed_port: u16,
    xray_running: bool,
) -> Result<String, String> {
    let try_direct = || async {
        let c = reqwest::Client::builder()
            .no_proxy()
            .user_agent(ua)
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|e| e.to_string())?;
        let resp = c
            .get(url)
            .send()
            .await
            .map_err(|e| format!("直连拉取失败: {e}"))?
            .error_for_status()
            .map_err(|e| format!("直连 HTTP 状态异常: {e}"))?;
        read_body_limited(resp, SUB_BODY_LIMIT_BYTES).await
    };

    let try_proxy = || async {
        if !xray_running {
            return Err("当前未运行 Xray 代理核心".to_string());
        }
        let px = reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}"))
            .map_err(|e| e.to_string())?;
        let c = reqwest::Client::builder()
            .proxy(px)
            .user_agent(ua)
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|e| e.to_string())?;
        let resp = c
            .get(url)
            .send()
            .await
            .map_err(|e| format!("代理拉取失败: {e}"))?
            .error_for_status()
            .map_err(|e| format!("代理 HTTP 状态异常: {e}"))?;
        read_body_limited(resp, SUB_BODY_LIMIT_BYTES).await
    };

    match mode {
        SubFetchMode::DirectOnly => try_direct().await,
        SubFetchMode::ProxyOnly => try_proxy().await,
        SubFetchMode::ProxyThenDirect => match try_proxy().await {
            Ok(t) => Ok(t),
            Err(_) => try_direct().await,
        },
        SubFetchMode::DirectThenProxy => match try_direct().await {
            Ok(t) => Ok(t),
            Err(_) => try_proxy().await,
        },
    }
}

/// 读取订阅响应体，累计超过 `limit` 字节就中止。
/// 直接 `.text()` 会把整个响应读进内存，异常/恶意地址返回几百 MB 时路由器会被拖进 OOM
async fn read_body_limited(mut resp: reqwest::Response, limit: usize) -> Result<String, String> {
    let too_big = || format!("订阅内容过大(超过 {} MB)，已拒绝", limit / 1024 / 1024);
    if resp.content_length().map_or(false, |l| l > limit as u64) {
        return Err(too_big());
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取订阅内容失败: {e}"))?
    {
        if buf.len() + chunk.len() > limit {
            return Err(too_big());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

// ======================= LAN Devices & Logs & SSE =======================

async fn get_devices(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let (online, _) = scan_lan_devices();
    let policies = state.config.read().await.device_policies.clone();
    Json(json!({
        "online": online,
        "policies": policies
    }))
}

#[derive(Deserialize)]
struct SavePoliciesReq {
    policies: Vec<DevicePolicy>,
}

async fn save_device_policies(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SavePoliciesReq>,
) -> Response {
    let mut cfg = state.config.write().await;
    // 先替换并保留旧值：应用失败 / 保存失败时要回滚，否则内存里的策略和磁盘、实际生效的规则就对不上了
    let prev_policies = std::mem::replace(&mut cfg.device_policies, req.policies);
    if cfg.proxy_enabled {
        let snap = cfg.clone();
        if let Err(e) = state.pm.apply_and_start(&snap).await {
            cfg.device_policies = prev_policies;
            return err_resp(
                StatusCode::BAD_REQUEST,
                &format!("{e}\n设备策略未生效，已回滚，核心将自动恢复运行"),
            );
        }
    }
    if let Err(e) = state.store.save(&mut cfg) {
        cfg.device_policies = prev_policies;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn get_logs(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({ "logs": state.pm.recent_logs().await }))
}

async fn clear_logs(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.pm.clear_logs().await;
    Json(json!({ "ok": true }))
}

async fn sse_events(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.pm.sse_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(payload) => serde_json::to_string(&payload)
            .ok()
            .map(|data| Ok(Event::default().data(data))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

// ======================= Embedded SPA Static Server =======================

/// 内嵌资源的响应体：优先给接受 gzip 的客户端返回预压缩的 `.gz`；
/// 只内嵌了 `.gz`、而客户端又不接受 gzip 时现场解压(这样构建时可以只保留 `.gz`，二进制更小)。
/// 返回 (响应体, 是否为 gzip 编码)
fn lookup_asset(target: &str, accept_gz: bool) -> Option<(Body, bool)> {
    fn cow_body(data: std::borrow::Cow<'static, [u8]>) -> Body {
        // release 构建下数据是静态借用，直接引用，省掉一次整文件拷贝
        match data {
            std::borrow::Cow::Borrowed(b) => Body::from(b),
            std::borrow::Cow::Owned(v) => Body::from(v),
        }
    }
    let gz = FrontendAssets::get(&format!("{target}.gz"));
    if accept_gz {
        if let Some(f) = gz {
            return Some((cow_body(f.data), true));
        }
        return FrontendAssets::get(target).map(|f| (cow_body(f.data), false));
    }
    if let Some(f) = FrontendAssets::get(target) {
        return Some((cow_body(f.data), false));
    }
    let f = gz?;
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(f.data.as_ref()), &mut out).ok()?;
    Some((Body::from(out), false))
}

fn asset_response(body: Body, mime: &str, gzip: bool) -> Response {
    use axum::http::HeaderValue;
    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(mime) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if gzip {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    resp
}

async fn serve_spa(req: Request<Body>) -> Response {
    // 静态页面只接受读取：其余方法(如对一个不存在的路径 POST)不能被「SPA 回退」当成 200 吞掉
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return err_resp(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
    }
    let path = req.uri().path().trim_start_matches('/');
    let target = if path.is_empty() { "index.html" } else { path };

    let accept_gz = req
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("gzip"))
        .unwrap_or(false);

    if let Some((body, gz)) = lookup_asset(target, accept_gz) {
        let mime = mime_guess::from_path(target).first_or_octet_stream();
        let mime = if mime.essence_str() == "text/html" {
            "text/html; charset=utf-8".to_string()
        } else {
            mime.as_ref().to_string()
        };
        return asset_response(body, &mime, gz);
    }

    // 看起来是静态资源(在 assets/ 下或带扩展名)却不存在：必须返回 404，
    // 不能回退成 index.html——否则浏览器会把 HTML 当 JS/CSS 解析，升级后旧哈希的资源请求还会被误缓存
    let looks_like_file = target.starts_with("assets/")
        || target.rsplit('/').next().map_or(false, |f| f.contains('.'));
    if looks_like_file {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }

    // SPA 前端路由回退到 index.html
    if let Some((body, gz)) = lookup_asset("index.html", accept_gz) {
        return asset_response(body, "text/html; charset=utf-8", gz);
    }

    (StatusCode::NOT_FOUND, "Frontend assets not built").into_response()
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

fn err_resp(code: StatusCode, msg: &str) -> Response {
    (code, Json(ErrorBody { error: msg })).into_response()
}

// ======================= Tests =======================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic_cert::QuicCertProbeResult;
    use tower::ServiceExt;

    const HOST: &str = "192.168.31.1:8090";

    struct Harness {
        app: Router,
        state: Arc<AppState>,
        dir: std::path::PathBuf,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn harness(tag: &str) -> Harness {
        let dir = std::env::temp_dir().join(format!("sx-api-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = dir.join("data");
        let tmp = dir.join("tmp");
        let store = ConfigStore::new(&data);
        let (cfg, _) = store.load_checked();
        let pm = ProcessManager::new(data, tmp, "br-lan".to_string());
        let state = Arc::new(AppState {
            config: RwLock::new(cfg),
            store,
            pm,
            sessions: StdMutex::new(SessionStore::default()),
            login_guard: StdMutex::new(LoginGuard::default()),
        });
        Harness {
            app: build_router(Arc::clone(&state)),
            state,
            dir,
        }
    }

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Reply {
        fn json(&self) -> Value {
            serde_json::from_slice(&self.body).unwrap_or(Value::Null)
        }
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }
        /// 从 Set-Cookie 里取出会话令牌
        fn session_token(&self) -> String {
            let sc = self
                .headers
                .get(header::SET_COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            sc.strip_prefix("sx_session=")
                .and_then(|s| s.split(';').next())
                .unwrap_or_default()
                .to_string()
        }
    }

    async fn call(app: &Router, req: Request<Body>) -> Reply {
        let resp = app.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: bytes.to_vec(),
        }
    }

    fn req(
        method: &str,
        uri: &str,
        host: &str,
        cookie: Option<&str>,
        origin: Option<&str>,
        body: Option<Value>,
    ) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("sx_session={c}"));
        }
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        }
    }

    async fn setup(h: &Harness, password: &str) -> String {
        let r = call(
            &h.app,
            req("POST", "/api/auth/setup", HOST, None, None, Some(json!({ "password": password }))),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "setup: {}", r.text());
        r.session_token()
    }

    async fn login(h: &Harness, password: &str) -> Reply {
        call(
            &h.app,
            req("POST", "/api/auth/login", HOST, None, None, Some(json!({ "password": password }))),
        )
        .await
    }

    fn node(protocol: &str) -> ProxyNode {
        serde_json::from_value(json!({
            "id": "n1", "name": "测试节点", "protocol": protocol,
            "address": "203.0.113.9", "port": 443
        }))
        .unwrap()
    }

    // ---------- 纯函数 ----------

    #[test]
    fn host_header_accepts_lan_forms_and_rejects_public_names() {
        for ok in [
            "192.168.31.1",
            "192.168.31.1:8090",
            "[fe80::1]:8090",
            "localhost:8090",
            "miwifi.com",
            "router.lan:8090",
            "openwrt",
            "nas.local",
        ] {
            assert!(host_allowed(ok), "{ok} 应放行");
        }
        for bad in ["", "evil.com", "evil.com:8090", "a.b.example.org", "192.168.31.1.evil.com"] {
            assert!(!host_allowed(bad), "{bad} 应拒绝");
        }
    }

    #[test]
    fn origin_must_equal_host() {
        assert!(origin_matches_host("http://192.168.31.1:8090", "192.168.31.1:8090"));
        assert!(origin_matches_host("http://Router.lan:8090", "router.lan:8090"));
        assert!(!origin_matches_host("http://evil.com", "192.168.31.1:8090"));
        assert!(!origin_matches_host("http://192.168.31.1:8091", "192.168.31.1:8090"));
        assert!(!origin_matches_host("null", "192.168.31.1:8090"));
        assert!(!origin_matches_host("http://192.168.31.1:8090", ""));
    }

    #[test]
    fn ports_must_be_unprivileged_and_distinct() {
        assert!(validate_ports(12345, 10808, 1053, 11111).is_ok());
        assert!(validate_ports(80, 10808, 1053, 11111).is_err(), "特权端口");
        assert!(validate_ports(12345, 10808, 53, 11111).is_err(), "与 dnsmasq 冲突的 53");
        assert!(validate_ports(12345, 12345, 1053, 11111).is_err(), "重复");
        assert!(validate_ports(12345, 11111, 1053, 11111).is_err(), "与统计端口冲突");
    }

    #[test]
    fn probed_cert_is_pinned_only_when_needed() {
        let sha = "ab".repeat(32);
        // 服务端带了完整证书链且节点没要求跳过校验：不需要固定
        let mut n = node("hysteria2");
        let probe = QuicCertProbeResult { sha256: sha.clone(), has_intermediates: true };
        assert!(!pin_probed_cert(&mut n, &probe));
        assert!(n.tls_pcs.is_empty());

        // 没有中间证书：固定叶子证书
        let probe = QuicCertProbeResult { sha256: sha.clone(), has_intermediates: false };
        assert!(pin_probed_cert(&mut n, &probe));
        assert_eq!(n.tls_pcs, sha);

        // 节点勾了「跳过证书验证」：即使证书链完整也改为固定指纹，并关闭跳过
        let mut n = node("hysteria2");
        n.allow_insecure = true;
        let probe = QuicCertProbeResult { sha256: sha.clone(), has_intermediates: true };
        assert!(pin_probed_cert(&mut n, &probe));
        assert!(!n.allow_insecure);
        assert_eq!(n.tls_pcs, sha);
    }

    #[test]
    fn insecure_tls_warning_only_for_tls_like_nodes_without_pin() {
        let mut n = node("hysteria2");
        n.allow_insecure = true;
        assert!(insecure_tls_warning(&n).is_some());
        n.tls_pcs = "ab".repeat(32);
        assert!(insecure_tls_warning(&n).is_none(), "已固定指纹就不再提示");

        let mut v = node("vless");
        v.allow_insecure = true;
        v.security = "none".into();
        assert!(insecure_tls_warning(&v).is_none(), "没有启用 TLS 就无所谓证书校验");
        v.security = "tls".into();
        assert!(insecure_tls_warning(&v).is_some());
    }

    #[test]
    fn too_many_warnings_are_summarized() {
        let many: Vec<String> = (0..8).map(|i| format!("w{i}")).collect();
        let out = limit_warnings(many);
        assert_eq!(out.len(), 6);
        assert!(out[5].contains("另有 3 个"), "{:?}", out[5]);
        assert_eq!(limit_warnings(vec!["a".into()]).len(), 1);
    }

    // ---------- 认证与会话 ----------

    #[tokio::test]
    async fn first_run_setup_then_authenticated_access() {
        let h = harness("setup");

        // 未设置密码：状态接口提示需要初始化，业务接口一律 401 + SETUP_REQUIRED
        let r = call(&h.app, req("GET", "/api/auth/status", HOST, None, None, None)).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.json()["setup_required"], true);
        let r = call(&h.app, req("GET", "/api/state", HOST, None, None, None)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert!(r.text().contains("SETUP_REQUIRED"));

        // 太短的密码被拒绝
        let r = call(
            &h.app,
            req("POST", "/api/auth/setup", HOST, None, None, Some(json!({ "password": "12345" }))),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);

        let token = setup(&h, "correct-horse").await;
        assert_eq!(token.len() >= 32, true, "令牌要足够长");

        // Cookie 必须带 HttpOnly 与 SameSite=Strict
        let r = login(&h, "correct-horse").await;
        let sc = r.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
        assert!(sc.contains("HttpOnly") && sc.contains("SameSite=Strict"), "{sc}");

        // 密码只能初始化一次
        let r = call(
            &h.app,
            req("POST", "/api/auth/setup", HOST, None, None, Some(json!({ "password": "another-pass" }))),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);

        // 没 Cookie 不行，有 Cookie 可以
        let r = call(&h.app, req("GET", "/api/state", HOST, None, None, None)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let r = call(&h.app, req("GET", "/api/state", HOST, Some(&token), None, None)).await;
        assert_eq!(r.status, StatusCode::OK);
        let j = r.json();
        assert!(j["config"]["password_hash"].is_null(), "绝不能把密码哈希发给前端");
        assert_eq!(j["config"]["mixed_allow_lan"], false, "混合代理端口默认只允许本机");
        assert!(j.get("cn4_count").is_some());

        // 登出后令牌立即失效
        let r = call(&h.app, req("POST", "/api/auth/logout", HOST, Some(&token), None, None)).await;
        assert_eq!(r.status, StatusCode::OK);
        let r = call(&h.app, req("GET", "/api/state", HOST, Some(&token), None, None)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn dns_rebinding_and_cross_site_writes_are_blocked() {
        let h = harness("csrf");
        let token = setup(&h, "secret-pass").await;

        // DNS rebinding：浏览器发出的 Host 是攻击者的域名
        let r = call(&h.app, req("GET", "/api/state", "evil.example.com", Some(&token), None, None)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        let r = call(&h.app, req("GET", "/api/auth/status", "evil.example.com", None, None, None)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);

        // CSRF：Origin 与 Host 不一致的写操作被拒绝
        let evil = Some("http://evil.example.com");
        let r = call(&h.app, req("POST", "/api/nodes/speedtest/cancel", HOST, Some(&token), evil, None)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        let r = call(&h.app, req("DELETE", "/api/logs", HOST, Some(&token), evil, None)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);

        // 同源 Origin、以及不带 Origin 的脚本调用(curl)都正常
        let same = Some("http://192.168.31.1:8090");
        let r = call(&h.app, req("POST", "/api/nodes/speedtest/cancel", HOST, Some(&token), same, None)).await;
        assert_eq!(r.status, StatusCode::OK);
        let r = call(&h.app, req("POST", "/api/nodes/speedtest/cancel", HOST, Some(&token), None, None)).await;
        assert_eq!(r.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn brute_force_is_throttled_even_for_the_right_password() {
        let h = harness("brute");
        setup(&h, "right-pass").await;
        for i in 1..=5 {
            let r = login(&h, "wrong-pass").await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "第 {i} 次错误应是 401");
        }
        let r = login(&h, "wrong-pass").await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(r.headers.get(header::RETRY_AFTER).is_some());
        // 冷却期内即使密码正确也一律拒绝，否则限速形同虚设
        let r = login(&h, "right-pass").await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn change_password_checks_old_one_and_signs_out_other_devices() {
        let h = harness("chpw");
        let t1 = setup(&h, "old-pass-1").await;
        let t2 = login(&h, "old-pass-1").await.session_token();
        assert_ne!(t1, t2);

        let change = |token: Option<&str>, old: &str, new: &str| {
            req(
                "POST",
                "/api/auth/password",
                HOST,
                token,
                None,
                Some(json!({ "old_password": old, "new_password": new })),
            )
        };

        // 没登录不能改
        let r = call(&h.app, change(None, "old-pass-1", "new-pass-2")).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        // 旧密码错误
        let r = call(&h.app, change(Some(&t1), "not-the-old", "new-pass-2")).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        // 新密码太短
        let r = call(&h.app, change(Some(&t1), "old-pass-1", "123")).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        // 正确修改
        let r = call(&h.app, change(Some(&t1), "old-pass-1", "new-pass-2")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());

        // 当前会话保留，其他设备的会话被踢掉
        let r = call(&h.app, req("GET", "/api/state", HOST, Some(&t1), None, None)).await;
        assert_eq!(r.status, StatusCode::OK);
        let r = call(&h.app, req("GET", "/api/state", HOST, Some(&t2), None, None)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);

        // 新密码可登录
        assert_eq!(login(&h, "new-pass-2").await.status, StatusCode::OK);
        // 修改后落盘的哈希确实是新密码的
        let on_disk = h.state.store.load_checked().0;
        assert!(verify_password("new-pass-2", on_disk.password_hash.as_deref().unwrap()));
        assert!(!verify_password("old-pass-1", on_disk.password_hash.as_deref().unwrap()));
    }

    // ---------- 静态资源与响应头 ----------

    #[tokio::test]
    async fn security_headers_and_cache_policy() {
        let h = harness("hdr");

        let r = call(&h.app, req("GET", "/", HOST, None, None, None)).await;
        assert_eq!(r.status, StatusCode::OK);
        let ct = r.headers[header::CONTENT_TYPE].to_str().unwrap().to_string();
        assert!(ct.starts_with("text/html"), "{ct}");
        assert_eq!(r.headers["x-frame-options"], "DENY");
        assert_eq!(r.headers["x-content-type-options"], "nosniff");
        assert!(r.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));
        assert_eq!(r.headers[header::CACHE_CONTROL], "no-cache", "页面本身每次都要校验");

        // 接口响应绝不缓存
        let r = call(&h.app, req("GET", "/api/auth/status", HOST, None, None, None)).await;
        assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");

        // 不存在的静态资源必须 404，而且不能被缓存成「永久」(否则升级后旧哈希资源会被卡死在浏览器里)
        let r = call(&h.app, req("GET", "/assets/not-there-123.js", HOST, None, None, None)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_ne!(
            r.headers[header::CACHE_CONTROL].to_str().unwrap(),
            "public, max-age=31536000, immutable"
        );

        // 前端路由回退到 index.html；对不存在的路径 POST 不能被当成 200 吞掉
        let r = call(&h.app, req("GET", "/some/client/route", HOST, None, None, None)).await;
        assert_eq!(r.status, StatusCode::OK);
        let r = call(&h.app, req("POST", "/whatever", HOST, None, None, None)).await;
        assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn gzip_and_plain_variants_serve_the_same_page() {
        let h = harness("gz");
        let plain = call(&h.app, req("GET", "/", HOST, None, None, None)).await;
        assert_eq!(plain.status, StatusCode::OK);
        assert!(!plain.headers.contains_key(header::CONTENT_ENCODING));

        let mut r = req("GET", "/", HOST, None, None, None);
        r.headers_mut()
            .insert(header::ACCEPT_ENCODING, "gzip, deflate".parse().unwrap());
        let gz = call(&h.app, r).await;
        assert_eq!(gz.status, StatusCode::OK);
        let decoded = if gz.headers.get(header::CONTENT_ENCODING).map(|v| v.as_bytes()) == Some(b"gzip") {
            let mut out = Vec::new();
            std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&gz.body[..]), &mut out).unwrap();
            out
        } else {
            gz.body.clone()
        };
        assert_eq!(plain.body, decoded);
    }

    // ---------- 设置 ----------

    fn settings_body(tproxy: u16, mixed: u16, dns: u16) -> Value {
        json!({
            "routing_mode": "bypass_cn", "tproxy_enabled": true, "block_quic_foreign": true,
            "block_ipv6_leak": true, "disable_ech": true, "bt_direct": true,
            "sub_fetch_mode": "proxy_then_direct", "sub_user_agent": "v2rayN/7.12",
            "speedtest_url": "https://www.google.com/generate_204",
            "tproxy_port": tproxy, "mixed_port": mixed, "dns_port": dns
        })
    }

    #[tokio::test]
    async fn settings_reject_bad_input_and_persist_valid_changes() {
        let h = harness("settings");
        let t = setup(&h, "settings-pass").await;
        let put = |body: Value| req("PUT", "/api/settings", HOST, Some(&t), None, Some(body));

        assert_eq!(call(&h.app, put(settings_body(80, 10808, 1053))).await.status, StatusCode::BAD_REQUEST);
        assert_eq!(call(&h.app, put(settings_body(12345, 12345, 1053))).await.status, StatusCode::BAD_REQUEST);
        assert_eq!(call(&h.app, put(settings_body(12345, 11111, 1053))).await.status, StatusCode::BAD_REQUEST);
        let mut bad_url = settings_body(12345, 10808, 1053);
        bad_url["speedtest_url"] = json!("ftp://example.com/x");
        assert_eq!(call(&h.app, put(bad_url)).await.status, StatusCode::BAD_REQUEST);

        let mut ok = settings_body(23456, 20808, 2053);
        ok["mixed_allow_lan"] = json!(true);
        let r = call(&h.app, put(ok)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());

        let r = call(&h.app, req("GET", "/api/state", HOST, Some(&t), None, None)).await;
        let cfg = &r.json()["config"];
        assert_eq!(cfg["tproxy_port"], 23456);
        assert_eq!(cfg["mixed_port"], 20808);
        assert_eq!(cfg["mixed_allow_lan"], true);
        // 已落盘
        assert_eq!(h.state.store.load_checked().0.tproxy_port, 23456);
    }

    // ---------- 上传 ----------

    fn multipart(file_name: &str, data: &[u8]) -> (String, Vec<u8>) {
        let boundary = "----sxtestboundary7MA4YWxkTrZu0gW";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        (format!("multipart/form-data; boundary={boundary}"), body)
    }

    async fn upload(h: &Harness, token: Option<&str>, file_name: &str, data: &[u8]) -> Reply {
        let (ct, body) = multipart(file_name, data);
        let mut b = Request::builder()
            .method("POST")
            .uri("/api/core/upload")
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, ct);
        if let Some(t) = token {
            b = b.header(header::COOKIE, format!("sx_session={t}"));
        }
        call(&h.app, b.body(Body::from(body)).unwrap()).await
    }

    #[tokio::test]
    async fn upload_requires_login_and_validates_name_size_and_content() {
        let h = harness("upload");
        let tmp = h.state.pm.tmp_dir.clone();

        assert_eq!(upload(&h, None, "xray", &[0u8; 16]).await.status, StatusCode::UNAUTHORIZED);
        let t = setup(&h, "upload-pass").await;

        // 文件名白名单(含路径穿越)
        for bad in ["evil.sh", "../../etc/passwd", "xray.exe", ""] {
            let r = upload(&h, Some(&t), bad, &[1u8; 2048]).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad:?}");
        }
        // 体积明显不对的 xray / geoip.dat
        assert_eq!(upload(&h, Some(&t), "xray", &[1u8; 4096]).await.status, StatusCode::BAD_REQUEST);
        assert_eq!(upload(&h, Some(&t), "geoip.dat", &[1u8; 4096]).await.status, StatusCode::BAD_REQUEST);
        // 体积够但内容不是有效 geoip.dat
        let r = upload(&h, Some(&t), "geoip.dat", &vec![0xFFu8; 100_000]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());

        // 失败的上传不能留下任何残留文件
        for name in ["xray", "xray.upload", "geoip.dat", "geoip.dat.upload", "geosite.dat", "geosite.dat.upload"] {
            assert!(!tmp.join(name).exists(), "{name} 不应残留");
        }
    }

    #[tokio::test]
    async fn real_geoip_dat_upload_is_accepted() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docker/cache/xray-amd64/geoip.dat");
        let Ok(data) = std::fs::read(&src) else {
            eprintln!("跳过：没有 {}", src.display());
            return;
        };
        let h = harness("geoip-up");
        let t = setup(&h, "geoip-pass").await;
        let r = upload(&h, Some(&t), "geoip.dat", &data).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let j = r.json();
        assert_eq!(j["uploaded"], json!(["geoip.dat"]));
        assert_eq!(j["needs_restart"], false, "代理没开启，不需要提示重启");
        assert_eq!(std::fs::metadata(h.state.pm.tmp_dir.join("geoip.dat")).unwrap().len() as usize, data.len());
        assert!(!h.state.pm.tmp_dir.join("geoip.dat.upload").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn upload_accepts_a_runnable_core_and_rejects_a_garbage_one() {
        let h = harness("xray-up");
        let tmp = h.state.pm.tmp_dir.clone();
        let t = setup(&h, "xray-up-pass").await;

        // 体积够大但根本无法执行
        let r = upload(&h, Some(&t), "xray", &vec![0x41u8; 1_200_000]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
        assert!(!tmp.join("xray").exists() && !tmp.join("xray.upload").exists());

        // 能执行并正常回答 `version` 的「核心」
        let mut script = b"#!/bin/sh\necho 'Xray 99.0.0 (shellxray-test)'\nexit 0\n#".to_vec();
        script.resize(1_100_000, b'#');
        let r = upload(&h, Some(&t), "xray", &script).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let j = r.json();
        assert_eq!(j["uploaded"], json!(["xray"]));
        assert!(j["xray_version"].as_str().unwrap().contains("Xray 99.0.0"), "{j}");
        assert!(tmp.join("xray").exists());
    }

    // ---------- 订阅拉取的体积限制 ----------

    /// 起一个只服务一次请求的最小 HTTP 服务器，返回端口
    async fn serve_once(body: Vec<u8>, with_length: bool) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let head = if with_length {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
                let _ = s.shutdown().await;
            }
        });
        port
    }

    #[tokio::test]
    async fn subscription_body_is_size_limited_with_and_without_content_length() {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let port = serve_once(vec![b'a'; 5000], true).await;
        let resp = client.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
        assert!(read_body_limited(resp, 1024).await.is_err(), "声明的长度超限");

        let port = serve_once(vec![b'a'; 5000], false).await;
        let resp = client.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
        assert!(read_body_limited(resp, 1024).await.is_err(), "没有 Content-Length 也要在流式读取时拦住");

        let port = serve_once(vec![b'a'; 5000], true).await;
        let resp = client.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
        assert_eq!(read_body_limited(resp, 10_000).await.unwrap().len(), 5000);
    }

    #[tokio::test]
    async fn dual_path_fetch_falls_back_to_direct_when_core_is_not_running() {
        let port = serve_once(b"vless://x".to_vec(), true).await;
        let url = format!("http://127.0.0.1:{port}/sub");
        // 核心没运行：「先代理后直连」应无缝回退直连
        let got = fetch_text_dual_path(&url, SubFetchMode::ProxyThenDirect, "ua", 10808, false).await;
        assert_eq!(got.unwrap(), "vless://x");
        // 「仅代理」在核心没运行时要明确报错，而不是悄悄直连
        let err = fetch_text_dual_path("http://127.0.0.1:9/", SubFetchMode::ProxyOnly, "ua", 10808, false)
            .await
            .unwrap_err();
        assert!(err.contains("未运行"), "{err}");
    }
}
