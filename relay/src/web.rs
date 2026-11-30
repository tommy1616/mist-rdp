use crate::config::{
    generate_random_hex, hash_password, is_loopback_host, save_config, verify_password,
    PublicConfigView, RelayConfig, APP_VERSION, PROTOCOL_VERSION,
};
use crate::engine::{RelayEngine, RelayRuntimeStatus};
use crate::netinfo::{detect_lan_ips, detect_public_ip};
use crate::protocol::is_valid_device_id_str;
use crate::stats::{now_epoch_ms, MetricsSnapshot};
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::header::{COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

const INDEX_HTML: &str = include_str!("../frontend/index.html");
const FAVICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

const SESSION_COOKIE_NAME: &str = "mist_relay_session";
const SESSION_TTL_MS: u64 = 24 * 3600 * 1000;
const MAX_SESSIONS: usize = 64;
const LOGIN_WINDOW_MS: u64 = 60_000;
const LOGIN_MAX_FAILURES: usize = 5;
const LOGIN_LOCKOUT_MS: u64 = 60_000;
const MAX_LOGIN_TRACKED_IPS: usize = 1024;

#[derive(Default)]
struct LoginAttemptState {
    failures: Vec<u64>,
    locked_until: u64,
}

pub struct AppState {
    pub engine: Arc<RelayEngine>,
    pub config: Mutex<RelayConfig>,
    pub config_path: PathBuf,
    pub active_web_bind: String,
    pub active_web_port: u16,
    pub shutdown_notify: Arc<Notify>,
    sessions: Mutex<HashMap<String, u64>>,
    login_attempts: Mutex<HashMap<IpAddr, LoginAttemptState>>,
    detected_public_ip: Mutex<Option<String>>,
}

impl AppState {
    pub fn new(
        engine: Arc<RelayEngine>,
        config: RelayConfig,
        config_path: PathBuf,
        active_web_bind: String,
        active_web_port: u16,
        shutdown_notify: Arc<Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine,
            config: Mutex::new(config),
            config_path,
            active_web_bind,
            active_web_port,
            shutdown_notify,
            sessions: Mutex::new(HashMap::new()),
            login_attempts: Mutex::new(HashMap::new()),
            detected_public_ip: Mutex::new(None),
        })
    }

    pub fn current_config(&self) -> RelayConfig {
        self.config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn is_authenticated(&self, headers: &HeaderMap) -> bool {
        let cfg = self.current_config();
        if !cfg.password_required() {
            return true;
        }
        let Some(token) = extract_session_cookie(headers) else {
            return false;
        };
        let now = now_epoch_ms();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, exp| *exp > now);
        sessions.contains_key(&token)
    }

    fn create_session(&self) -> Option<String> {
        let token = generate_random_hex(32).ok()?;
        let now = now_epoch_ms();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, exp| *exp > now);
        if sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest);
            }
        }
        sessions.insert(token.clone(), now + SESSION_TTL_MS);
        Some(token)
    }

    fn revoke_session(&self, headers: &HeaderMap) {
        if let Some(token) = extract_session_cookie(headers) {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.remove(&token);
        }
    }

    fn clear_all_sessions(&self) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/favicon.png", get(serve_favicon))
        .route("/api/health", get(api_health))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/status", get(api_status))
        .route("/api/rooms", get(api_rooms))
        .route("/api/owners", get(api_owners))
        .route("/api/relay/start", post(api_relay_start))
        .route("/api/relay/stop", post(api_relay_stop))
        .route("/api/relay/restart", post(api_relay_restart))
        .route("/api/rooms/:id6/kick", post(api_kick_room))
        .route("/api/owners/:id6", delete(api_delete_owner))
        .route("/api/owners/prune", post(api_prune_owners))
        .route("/api/config", post(api_update_config))
        .route("/api/selftest", post(api_self_test))
        .route("/api/detect-public-ip", post(api_detect_public_ip))
        .route("/api/logs/stream", get(api_logs_stream))
        .route("/api/app/shutdown", post(api_app_shutdown))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_and_host_middleware,
        ))
        .with_state(state)
}

fn is_allowed_loopback_host_header(host: &str, expected_port: u16) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (h, p_opt) = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, tail)) => {
                let port = tail.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
                if !tail.is_empty() && port.is_none() {
                    return false;
                }
                (ipv6, port)
            }
            None => return false,
        }
    } else if let Some((name, port_str)) = trimmed.rsplit_once(':') {
        match port_str.parse::<u16>() {
            Ok(p) => (name, Some(p)),
            Err(_) => return false,
        }
    } else {
        (trimmed, None)
    };
    if let Some(p) = p_opt {
        if p != expected_port {
            return false;
        }
    }
    is_loopback_host(h)
}

async fn security_and_host_middleware(
    State(state): State<Arc<AppState>>,
    req: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    let is_api = req.uri().path().starts_with("/api/");

    // DNS rebinding defense: when bound to loopback, reject any non-loopback Host header
    if is_loopback_host(&state.active_web_bind) {
        let host_hdr = req
            .headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !is_allowed_loopback_host_header(host_hdr, state.active_web_port) {
            return err_json(StatusCode::FORBIDDEN, "拒絕未允許的 Host 標頭（防 DNS Rebinding）")
                .into_response();
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    if is_api {
        headers.insert(
            "cache-control",
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
        headers.insert("pragma", HeaderValue::from_static("no-cache"));
    }
    resp
}

fn check_csrf(headers: &HeaderMap) -> Result<(), (StatusCode, Json<ApiError>)> {
    let has_hdr = headers
        .get("x-mist-requested")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "1")
        .unwrap_or(false);
    if !has_hdr {
        return Err(err_json(StatusCode::FORBIDDEN, "缺少安全驗證標頭"));
    }
    if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = headers.get(HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
        let stripped = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap_or(origin);
        if !host.is_empty() && !stripped.eq_ignore_ascii_case(host) {
            return Err(err_json(StatusCode::FORBIDDEN, "拒絕跨來源請求"));
        }
    }
    Ok(())
}

fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<ApiError>)> {
    if !state.is_authenticated(headers) {
        return Err(err_json(StatusCode::UNAUTHORIZED, "請先登入管理密碼"));
    }
    Ok(())
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let cookie_str = headers.get(COOKIE)?.to_str().ok()?;
    for part in cookie_str.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == SESSION_COOKIE_NAME && v.len() == 64 {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

fn err_json(code: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    (code, Json(ApiError { error: msg.into() }))
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_favicon() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/png")],
        FAVICON_PNG,
    )
}

#[derive(Serialize)]
struct HealthResp {
    ok: bool,
    app: &'static str,
    version: &'static str,
    protocol: &'static str,
}

async fn api_health() -> Json<HealthResp> {
    Json(HealthResp {
        ok: true,
        app: "MistRelay",
        version: APP_VERSION,
        protocol: PROTOCOL_VERSION,
    })
}

#[derive(Serialize)]
struct AuthStatusResp {
    password_required: bool,
    authenticated: bool,
    remote_web_enabled: bool,
}

async fn api_auth_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<AuthStatusResp> {
    let cfg = state.current_config();
    Json(AuthStatusResp {
        password_required: cfg.password_required(),
        authenticated: state.is_authenticated(&headers),
        remote_web_enabled: !is_loopback_host(&state.active_web_bind),
    })
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

async fn api_auth_login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginReq>,
) -> Result<Response, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;

    let ip = peer.ip();
    let now = now_epoch_ms();
    {
        let map = state
            .login_attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(st) = map.get(&ip) {
            if st.locked_until > now {
                let remain = (st.locked_until - now + 999) / 1000;
                return Err(err_json(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("登入失敗次數過多，請 {} 秒後再試", remain),
                ));
            }
        }
    }

    let cfg = state.current_config();
    if cfg.admin_password_hash.is_empty() {
        return Err(err_json(StatusCode::BAD_REQUEST, "目前未啟用管理密碼"));
    }

    if !verify_password(&body.password, &cfg.admin_password_hash) {
        let mut map = state
            .login_attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&ip) && map.len() >= MAX_LOGIN_TRACKED_IPS {
            map.retain(|_, v| {
                v.locked_until > now || v.failures.iter().any(|t| now.saturating_sub(*t) < LOGIN_WINDOW_MS)
            });
            if map.len() >= MAX_LOGIN_TRACKED_IPS {
                if let Some(k) = map.keys().next().copied() {
                    map.remove(&k);
                }
            }
        }
        let st = map.entry(ip).or_default();
        st.failures.retain(|t| now.saturating_sub(*t) < LOGIN_WINDOW_MS);
        st.failures.push(now);
        if st.failures.len() >= LOGIN_MAX_FAILURES {
            st.locked_until = now + LOGIN_LOCKOUT_MS;
            state.engine.stats.log(
                "WARN",
                "security",
                format!("管理介面登入連續失敗，已暫時鎖定來源 IP {}", ip),
            );
        }
        return Err(err_json(StatusCode::UNAUTHORIZED, "密碼錯誤"));
    }

    {
        let mut map = state
            .login_attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&ip);
    }

    let Some(token) = state.create_session() else {
        return Err(err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "建立登入工作階段失敗",
        ));
    };
    state
        .engine
        .stats
        .log("INFO", "admin", format!("管理介面登入成功 ({})", ip));

    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_COOKIE_NAME,
        token,
        SESSION_TTL_MS / 1000
    );
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    Ok(resp)
}

async fn api_auth_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    state.revoke_session(&headers);
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static("mist_relay_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    Ok(resp)
}

#[derive(Serialize)]
struct StatusResp {
    app_version: &'static str,
    protocol_version: &'static str,
    os: &'static str,
    arch: &'static str,
    relay: RelayRuntimeStatus,
    metrics: MetricsSnapshot,
    config: PublicConfigView,
    lan_ips: Vec<String>,
    detected_public_ip: Option<String>,
    web_bind_active: String,
    web_port_active: u16,
    web_restart_required: bool,
    owners_path: String,
    config_path: String,
    recent_logs: Vec<crate::stats::LogEntry>,
}

async fn api_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<StatusResp>, (StatusCode, Json<ApiError>)> {
    require_auth(&state, &headers)?;
    let cfg = state.current_config();
    let relay = state.engine.status(&cfg).await;
    let metrics = state.engine.stats.snapshot();
    let lan_ips = detect_lan_ips();
    let detected_public_ip = state
        .detected_public_ip
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let web_restart_required =
        cfg.web_bind != state.active_web_bind || cfg.web_port != state.active_web_port;

    Ok(Json(StatusResp {
        app_version: APP_VERSION,
        protocol_version: PROTOCOL_VERSION,
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        relay,
        metrics,
        config: cfg.to_public_view(),
        lan_ips,
        detected_public_ip,
        web_bind_active: state.active_web_bind.clone(),
        web_port_active: state.active_web_port,
        web_restart_required,
        owners_path: state.engine.current_owners_path().display().to_string(),
        config_path: state.config_path.display().to_string(),
        recent_logs: state.engine.stats.recent_logs(80),
    }))
}

async fn api_rooms(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    require_auth(&state, &headers)?;
    Ok(Json(serde_json::json!({
        "rooms": state.engine.list_rooms()
    })))
}

async fn api_owners(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    require_auth(&state, &headers)?;
    Ok(Json(serde_json::json!({
        "owners": state.engine.list_owners()
    })))
}

async fn api_relay_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    let cfg = state.current_config();
    state
        .engine
        .start(&cfg)
        .await
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_relay_stop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    state.engine.stop().await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_relay_restart(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    let cfg = state.current_config();
    state
        .engine
        .restart(&cfg)
        .await
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_kick_room(
    State(state): State<Arc<AppState>>,
    AxumPath(id6): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    if !is_valid_device_id_str(&id6) {
        return Err(err_json(StatusCode::BAD_REQUEST, "裝置 ID 格式須為 6 或 8 位數字"));
    }
    let kicked = state.engine.kick_room(&id6);
    Ok(Json(serde_json::json!({ "ok": true, "kicked": kicked })))
}

async fn api_delete_owner(
    State(state): State<Arc<AppState>>,
    AxumPath(id6): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    if !is_valid_device_id_str(&id6) {
        return Err(err_json(StatusCode::BAD_REQUEST, "裝置 ID 格式須為 6 或 8 位數字"));
    }
    let deleted = state.engine.delete_owner(&id6);
    Ok(Json(serde_json::json!({ "ok": true, "deleted": deleted })))
}

async fn api_prune_owners(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    let pruned = state.engine.prune_owners();
    Ok(Json(serde_json::json!({ "ok": true, "pruned": pruned })))
}

#[derive(Deserialize)]
struct ConfigUpdateReq {
    udp_bind: Option<String>,
    udp_port: Option<u16>,
    web_bind: Option<String>,
    web_port: Option<u16>,
    public_host: Option<String>,
    auto_start_relay: Option<bool>,
    auto_open_browser: Option<bool>,
    pin_host_heartbeat_ip: Option<bool>,
    max_owners: Option<usize>,
    max_rooms: Option<usize>,
    max_viewers_per_room: Option<usize>,
    max_owners_per_ip: Option<usize>,
    max_new_reg_per_ip: Option<usize>,
    current_password: Option<String>,
    new_password: Option<String>,
    clear_password: Option<bool>,
}

async fn api_update_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfigUpdateReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;

    let old_cfg = state.current_config();
    let mut new_cfg = old_cfg.clone();

    if let Some(v) = req.udp_bind {
        new_cfg.udp_bind = v.trim().to_string();
    }
    if let Some(v) = req.udp_port {
        new_cfg.udp_port = v;
    }
    if let Some(v) = req.web_bind {
        new_cfg.web_bind = v.trim().to_string();
    }
    if let Some(v) = req.web_port {
        new_cfg.web_port = v;
    }
    if let Some(v) = req.public_host {
        new_cfg.public_host = v.trim().to_string();
    }
    if let Some(v) = req.auto_start_relay {
        new_cfg.auto_start_relay = v;
    }
    if let Some(v) = req.auto_open_browser {
        new_cfg.auto_open_browser = v;
    }
    if let Some(v) = req.pin_host_heartbeat_ip {
        new_cfg.pin_host_heartbeat_ip = v;
    }
    if let Some(v) = req.max_owners {
        new_cfg.max_owners = v;
    }
    if let Some(v) = req.max_rooms {
        new_cfg.max_rooms = v;
    }
    if let Some(v) = req.max_viewers_per_room {
        new_cfg.max_viewers_per_room = v;
    }
    if let Some(v) = req.max_owners_per_ip {
        new_cfg.max_owners_per_ip = v;
    }
    if let Some(v) = req.max_new_reg_per_ip {
        new_cfg.max_new_reg_per_ip = v;
    }

    let mut password_changed = false;
    let wants_clear = req.clear_password.unwrap_or(false);
    let wants_new = req
        .new_password
        .as_deref()
        .map(|s| !s.is_empty())
        .unwrap_or(false);

    if wants_clear || wants_new {
        if !old_cfg.admin_password_hash.is_empty() {
            let cur = req.current_password.as_deref().unwrap_or("");
            if !verify_password(cur, &old_cfg.admin_password_hash) {
                return Err(err_json(StatusCode::UNAUTHORIZED, "目前管理密碼驗證失敗"));
            }
        }
        if wants_clear {
            new_cfg.admin_password_hash.clear();
            password_changed = true;
        } else if let Some(np) = req.new_password.as_deref() {
            new_cfg.admin_password_hash = hash_password(np)
                .map_err(|e| err_json(StatusCode::BAD_REQUEST, e.to_string()))?;
            password_changed = true;
        }
    }

    if let Err(e) = new_cfg.validate() {
        return Err(err_json(StatusCode::BAD_REQUEST, e.to_string()));
    }

    if let Err(e) = save_config(&state.config_path, &new_cfg) {
        return Err(err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("儲存設定檔失敗: {}", e),
        ));
    }

    {
        let mut guard = state.config.lock().unwrap_or_else(|e| e.into_inner());
        *guard = new_cfg.clone();
    }

    if password_changed {
        state.clear_all_sessions();
        if let Some(dir) = state.config_path.parent() {
            let _ = std::fs::remove_file(dir.join("initial-admin-password.txt"));
        }
    }

    let udp_changed = old_cfg.udp_bind != new_cfg.udp_bind || old_cfg.udp_port != new_cfg.udp_port;
    let was_running = state.engine.status(&old_cfg).await.running;
    state.engine.apply_config_limits(&new_cfg);
    if udp_changed && was_running {
        if let Err(e) = state.engine.restart(&new_cfg).await {
            return Err(err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("設定已儲存，但重啟 UDP 中繼失敗: {}", e),
            ));
        }
    }

    state.engine.stats.log("INFO", "admin", "已更新中繼設定");

    let web_restart_required =
        new_cfg.web_bind != state.active_web_bind || new_cfg.web_port != state.active_web_port;

    Ok(Json(serde_json::json!({
        "ok": true,
        "udp_restarted": udp_changed && was_running,
        "web_restart_required": web_restart_required,
        "reauth_required": password_changed && new_cfg.password_required(),
        "config": new_cfg.to_public_view(),
    })))
}

async fn api_self_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<crate::engine::SelfTestResult>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    let res = state
        .engine
        .run_self_test()
        .await
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(res))
}

async fn api_detect_public_ip(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    match detect_public_ip().await {
        Ok(ip) => {
            *state
                .detected_public_ip
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(ip.clone());
            state
                .engine
                .stats
                .log("INFO", "network", format!("偵測到公網 IP: {}", ip));
            Ok(Json(serde_json::json!({ "ok": true, "ip": ip })))
        }
        Err(e) => Err(err_json(StatusCode::BAD_GATEWAY, e.to_string())),
    }
}

async fn api_logs_stream(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>>, (StatusCode, Json<ApiError>)>
{
    require_auth(&state, &headers)?;
    let rx = state.engine.stats.subscribe_logs();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(entry) => {
            let data = serde_json::to_string(&entry).unwrap_or_else(|_| "{}".to_string());
            Some(Ok(Event::default().data(data)))
        }
        Err(_) => None,
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

async fn api_app_shutdown(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    check_csrf(&headers)?;
    require_auth(&state, &headers)?;
    state
        .engine
        .stats
        .log("INFO", "system", "收到管理介面關閉指令，即將安全結束 MistRelay");
    let notify = Arc::clone(&state.shutdown_notify);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        notify.notify_one();
    });
    Ok(Json(serde_json::json!({ "ok": true })))
}
