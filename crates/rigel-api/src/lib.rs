//! Control-plane HTTP/JSON/SSE API & embedded WebUI server for Rigel 0.1.0.

mod auth;

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query as AxumQuery, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use futures::stream;
use rigel_core::{
    ApiAuthConfig, ApiConfig, ApiTokenConfig, IngressMeta, LogBuffer, Protocol, QueryContext,
    Result, RigelConfig, RigelError, RuntimeManager, build_schema_catalog,
};
use rigel_engine::{
    AuthRrRow, AuthTsigKeyRow, AuthZoneRow, ClassifierOverrides, RecordQueryFilter, RigelEngine,
};
use rigel_net::ListenerHost;
use rigel_proto::{
    Edns, Message, Query, RecordType, extract_answer_ips, finalize_response, get_ede_codes,
    parse_fqdn,
};
use rust_embed::RustEmbed;
use serde::Deserialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::{info, warn};

use crate::auth::{
    AuthManager, ct_eq_str, extract_session_cookie, format_clear_session_cookie,
    format_session_cookie, generate_random_hex, hash_password_pbkdf2, sha256_hex, unix_now,
    verify_password_pbkdf2,
};

const MAX_API_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_WEBUI_DISK_ASSET_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONCURRENT_SSE: usize = 64;

#[derive(RustEmbed)]
#[folder = "../../webui/dist"]
struct EmbeddedWebUi;

struct CachedSysMetrics {
    updated_at: Instant,
    value: serde_json::Value,
}

pub struct ApiState {
    pub manager: Arc<RuntimeManager>,
    pub listeners: Arc<ListenerHost>,
    pub log_buffer: Arc<LogBuffer>,
    pub auth: AuthManager,
    sys: Arc<Mutex<System>>,
    sys_cache: Mutex<CachedSysMetrics>,
    pid: Pid,
    sse_sem: Arc<Semaphore>,
}

impl ApiState {
    pub fn new(
        manager: Arc<RuntimeManager>,
        listeners: Arc<ListenerHost>,
        log_buffer: Arc<LogBuffer>,
    ) -> Arc<Self> {
        let mut sys = System::new();
        sys.refresh_memory();
        let pid = Pid::from_u32(std::process::id());
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing().with_memory().with_cpu(),
        );
        let initial = read_sys_metrics_value(&sys, pid);
        Arc::new(Self {
            manager,
            listeners,
            log_buffer,
            auth: AuthManager::new(),
            sys: Arc::new(Mutex::new(sys)),
            sys_cache: Mutex::new(CachedSysMetrics {
                updated_at: Instant::now(),
                value: initial,
            }),
            pid,
            sse_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SSE)),
        })
    }

    /// Non-blocking cached system metrics (refreshed via `spawn_blocking` at most every 2s).
    async fn system_metrics(&self) -> serde_json::Value {
        {
            let guard = self.sys_cache.lock().unwrap_or_else(|e| e.into_inner());
            if guard.updated_at.elapsed() < Duration::from_secs(2) {
                return guard.value.clone();
            }
        }
        let sys = self.sys.clone();
        let pid = self.pid;
        let fresh = tokio::task::spawn_blocking(move || {
            let mut g = sys.lock().unwrap_or_else(|e| e.into_inner());
            g.refresh_memory();
            g.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                true,
                ProcessRefreshKind::nothing().with_memory().with_cpu(),
            );
            read_sys_metrics_value(&g, pid)
        })
        .await
        .unwrap_or_else(|_| serde_json::json!({}));

        let mut cache = self.sys_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.updated_at = Instant::now();
        cache.value = fresh.clone();
        fresh
    }
}

fn read_sys_metrics_value(sys: &System, pid: Pid) -> serde_json::Value {
    let (rss_bytes, cpu_pct) = sys
        .process(pid)
        .map(|p| (p.memory(), p.cpu_usage()))
        .unwrap_or((0, 0.0));
    serde_json::json!({
        "process_rss_bytes": rss_bytes,
        "process_cpu_percent": (cpu_pct * 10.0).round() / 10.0,
        "total_memory_bytes": sys.total_memory(),
        "used_memory_bytes": sys.used_memory(),
    })
}

fn engine_ref(rt: &rigel_core::Runtime) -> Option<&RigelEngine> {
    rt.engine.as_any().downcast_ref::<RigelEngine>()
}

pub fn build_router(state: Arc<ApiState>) -> Router {
    let api_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/auth/status", get(auth_status))
        .route("/auth/setup", post(auth_setup))
        .route("/auth/login", post(auth_login))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/password", post(auth_change_password))
        .route("/auth/tokens", get(auth_list_tokens).post(auth_create_token))
        .route("/auth/tokens/{id}", delete(auth_delete_token))
        .route("/overview", get(overview))
        .route("/stats/timeseries", get(stats_timeseries))
        .route("/summary", get(summary))
        .route("/schema", get(schema_catalog))
        .route("/config", get(get_config).put(put_config))
        .route("/config/validate", post(validate_config))
        .route("/reload", post(trigger_reload))
        .route("/reload/status", get(reload_status))
        .route("/metrics", get(metrics))
        .route("/logs", get(get_logs))
        .route("/logs/stream", get(stream_logs))
        .route("/dns/test", post(dns_test))
        // Resource & workflow runtime control routes
        .route(
            "/resources/upstreams/{id}/egress",
            get(upstream_egress_get).post(upstream_egress_post),
        )
        .route("/resources/egress-probes", get(egress_probes_list))
        .route(
            "/resources/egress-probes/{id}/refresh",
            post(egress_probe_refresh),
        )
        .route(
            "/resources/egress-probes/{id}/override",
            post(egress_probe_override),
        )
        .route(
            "/workflows/{wf}/nodes/{node}/failover",
            post(workflow_node_failover),
        )
        .route(
            "/resources/rulesets/{kind}/{id}/sync",
            post(ruleset_sync),
        )
        .route(
            "/resources/rulesets/{kind}/{id}/test",
            post(ruleset_test),
        )
        .route(
            "/resources/domain-sets/{id}/overrides",
            get(domain_set_overrides_get).put(domain_set_overrides_put),
        )
        .route(
            "/resources/domain-sets/{id}/learned",
            get(domain_set_learned_get),
        )
        .route(
            "/resources/domain-sets/{id}/history",
            get(domain_set_history_get),
        )
        .route(
            "/resources/domain-sets/{id}/learned/clear",
            post(domain_set_learned_clear),
        )
        .route("/resources/adblocks/{id}/pause", post(adblock_pause))
        .route(
            "/resources/local-dns/{id}/devices",
            get(local_dns_devices),
        )
        .route("/resources/caches/{id}/entries", get(cache_entries))
        .route("/resources/caches/{id}/flush", post(cache_flush))
        .route("/resources/optimizers/{id}/probes", get(optimizer_probes))
        .route("/resources/optimizers/{id}/flush", post(optimizer_flush))
        .route(
            "/resources/log-stores/{id}/records",
            get(log_store_records),
        )
        .route(
            "/resources/log-stores/{id}/stream",
            get(log_store_stream),
        )
        // Authoritative DNS zones & TSIG management
        .route("/auth-zones", get(auth_zones_list).post(auth_zones_upsert))
        .route("/auth-zones/{id}", delete(auth_zones_delete))
        .route("/auth-zones/{id}/records", put(auth_zones_replace_records))
        .route("/auth-zones/{id}/import", post(auth_zones_import))
        .route("/auth-zones/{id}/export", get(auth_zones_export))
        .route("/auth-zones/{id}/revisions", get(auth_zones_revisions))
        .route("/auth-zones/{id}/rollback", post(auth_zones_rollback))
        .route("/auth-zones/{id}/notify", post(auth_zones_notify))
        .route("/auth-zones/{id}/refresh", post(auth_zones_refresh))
        .route(
            "/auth-tsig-keys",
            get(auth_tsig_list).post(auth_tsig_upsert),
        )
        .route("/auth-tsig-keys/{name}", delete(auth_tsig_delete))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::from_fn(no_store_middleware))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    // Same-origin default CORS; honor explicit `api.cors_origins` whitelist when configured.
    let allowed_origins: Vec<HeaderValue> = state
        .manager
        .current()
        .config
        .api
        .as_ref()
        .map(|a| {
            a.cors_origins
                .iter()
                .filter_map(|s| HeaderValue::from_str(s.trim()).ok())
                .collect()
        })
        .unwrap_or_default();

    let mut router = Router::new()
        .nest("/api", api_routes)
        .fallback(get(serve_webui));

    if !allowed_origins.is_empty() {
        let cors = CorsLayer::new()
            .allow_origin(AllowOrigin::list(allowed_origins))
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT])
            .allow_credentials(true);
        router = router.layer(cors);
    }

    router.with_state(state)
}

pub async fn serve_api(
    listen: &str,
    state: Arc<ApiState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let addr: SocketAddr = listen
        .parse()
        .map_err(|_| RigelError::Config(format!("invalid api.listen '{listen}'")))?;
    let listener = TcpListener::bind(addr).await?;
    info!(listen = %addr, "Rigel control-plane API & WebUI listening");
    let app = build_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("API server failed: {e}")))
}

async fn no_store_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    if !resp.headers().contains_key(header::CACHE_CONTROL) {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
    }
    resp
}

fn verify_credentials(auth_cfg: &ApiAuthConfig, username: &str, password: &str) -> bool {
    match auth_cfg {
        ApiAuthConfig::Password {
            username: u,
            password_hash,
            ..
        } => ct_eq_str(username, u) && verify_password_pbkdf2(password, password_hash),
        ApiAuthConfig::Basic {
            username: u,
            password: p,
        } => {
            !u.trim().is_empty()
                && !p.is_empty()
                && ct_eq_str(username, u)
                && ct_eq_str(password, p)
        }
    }
}

fn auth_session_ttl(auth_cfg: &ApiAuthConfig) -> u64 {
    match auth_cfg {
        ApiAuthConfig::Password {
            session_ttl_secs, ..
        } => *session_ttl_secs,
        ApiAuthConfig::Basic { .. } => 86400,
    }
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.eq_ignore_ascii_case("https"))
}

fn throttle_key(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "direct".into())
}

async fn auth_middleware(
    State(state): State<Arc<ApiState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if matches!(
        path,
        "/healthz" | "/auth/status" | "/auth/setup" | "/auth/login" | "/auth/logout"
    ) {
        return next.run(req).await;
    }

    let rt = state.manager.current();
    let api_cfg = rt.config.api.as_ref();
    let Some(auth_cfg) = api_cfg.and_then(|a| a.auth.as_ref()) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "需要完成初始管理员账户配置",
                "setup_required": true,
            })),
        )
            .into_response();
    };

    // 1. Check HttpOnly session cookie (full admin).
    if let Some(cookie_tok) = extract_session_cookie(req.headers())
        && state.auth.validate_session(&cookie_tok).is_some()
    {
        return next.run(req).await;
    }

    // 2. Check Authorization: Bearer <token> against configured SHA-256 token hashes.
    if let Some(raw_bearer) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let digest = sha256_hex(raw_bearer);
        if let Some(tok_cfg) = api_cfg
            .map(|a| a.tokens.as_slice())
            .unwrap_or(&[])
            .iter()
            .find(|t| ct_eq_str(&t.token_hash, &digest))
        {
            if tok_cfg.scope == "admin" {
                return next.run(req).await;
            }
            if tok_cfg.scope == "metrics_readonly" {
                if req.method() == Method::GET && matches!(path, "/metrics" | "/summary") {
                    return next.run(req).await;
                }
                return json_err(
                    StatusCode::FORBIDDEN,
                    "该只读监控令牌仅允许访问 /api/metrics 与 /api/summary",
                );
            }
        }
    }

    // 3. Check Authorization: Basic <b64> (for CLI/scripts/Prometheus compatibility).
    let basic_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|pair| {
            let (u, p) = pair.split_once(':')?;
            Some(verify_credentials(auth_cfg, u, p))
        })
        .unwrap_or(false);

    if basic_ok {
        return next.run(req).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "请先登录",
            "setup_required": false,
        })),
    )
        .into_response()
}

async fn persist_config_mutation(
    state: &ApiState,
    mutator: impl FnOnce(&mut RigelConfig) -> std::result::Result<(), (StatusCode, String)>,
) -> std::result::Result<(), (StatusCode, String)> {
    let _reload_guard = state.manager.lock_reload().await;
    let mut cfg = state.manager.current().config.clone();
    mutator(&mut cfg)?;
    let raw = serde_json::to_string_pretty(&cfg)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let prepared_rt = state
        .manager
        .prepare_reload_locked(raw.clone())
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let path = state.manager.config_path();
    if let Err(e) = write_config_safe(path, &raw) {
        state
            .manager
            .abort_reload_locked(prepared_rt, &e.to_string())
            .await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("写入配置文件失败: {e}"),
        ));
    }
    let _ = state.manager.commit_reload_locked(prepared_rt).await;
    Ok(())
}

async fn auth_status(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    let auth_cfg = rt.config.api.as_ref().and_then(|a| a.auth.as_ref());
    let setup_required = auth_cfg.is_none();
    let auth_type = match auth_cfg {
        None => "none",
        Some(ApiAuthConfig::Password { .. }) => "password",
        Some(ApiAuthConfig::Basic { .. }) => "basic",
    };
    let username = if setup_required {
        None
    } else {
        extract_session_cookie(&headers).and_then(|tok| state.auth.validate_session(&tok))
    };
    Json(serde_json::json!({
        "setup_required": setup_required,
        "authenticated": username.is_some(),
        "username": username,
        "auth_type": auth_type,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

#[derive(Deserialize)]
struct AuthCredentialsBody {
    username: String,
    password: String,
}

async fn auth_setup(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<AuthCredentialsBody>,
) -> Response {
    let username = body.username.trim().to_string();
    if username.is_empty() || username.len() > 64 {
        return json_err(StatusCode::BAD_REQUEST, "用户名长度需在 1 至 64 个字符之间");
    }
    if body.password.len() < 6 {
        return json_err(StatusCode::BAD_REQUEST, "密码长度至少需要 6 位");
    }
    let hash = match hash_password_pbkdf2(&body.password) {
        Ok(h) => h,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let res = persist_config_mutation(&state, |cfg| {
        if cfg.api.as_ref().and_then(|a| a.auth.as_ref()).is_some() {
            return Err((StatusCode::CONFLICT, "管理员账户已完成初始化，请直接登录".into()));
        }
        let api = cfg.api.get_or_insert_with(|| ApiConfig {
            listen: "127.0.0.1:9090".into(),
            auth: None,
            tokens: Vec::new(),
            webui_root: None,
            cors_origins: Vec::new(),
        });
        api.auth = Some(ApiAuthConfig::Password {
            username: username.clone(),
            password_hash: hash,
            session_ttl_secs: 86400,
        });
        Ok(())
    })
    .await;

    if let Err((status, msg)) = res {
        return json_err(status, msg);
    }

    let token = match state.auth.create_session(&username, 86400) {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut resp = Json(serde_json::json!({
        "ok": true,
        "username": username,
    }))
    .into_response();
    if let Ok(cookie) = HeaderValue::from_str(&format_session_cookie(
        &token,
        86400,
        is_https_request(&headers),
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

async fn auth_login(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<AuthCredentialsBody>,
) -> Response {
    let key = throttle_key(&headers);
    if state.auth.is_throttled(&key) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "登录失败次数过多，请 5 分钟后再试",
        );
    }

    let rt = state.manager.current();
    let Some(auth_cfg) = rt.config.api.as_ref().and_then(|a| a.auth.as_ref()) else {
        return json_err(StatusCode::PRECONDITION_REQUIRED, "请先完成初始管理员配置");
    };

    let username = body.username.trim();
    if !verify_credentials(auth_cfg, username, &body.password) {
        state.auth.record_login_failure(&key);
        return json_err(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    }

    state.auth.clear_login_failures(&key);
    let ttl = auth_session_ttl(auth_cfg);
    let token = match state.auth.create_session(username, ttl) {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let mut resp = Json(serde_json::json!({
        "ok": true,
        "username": username,
    }))
    .into_response();
    if let Ok(cookie) = HeaderValue::from_str(&format_session_cookie(
        &token,
        ttl,
        is_https_request(&headers),
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

async fn auth_logout(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Response {
    if let Some(tok) = extract_session_cookie(&headers) {
        state.auth.remove_session(&tok);
    }
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&format_clear_session_cookie()) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

#[derive(Deserialize)]
struct ChangePasswordBody {
    current_password: String,
    #[serde(default)]
    new_username: Option<String>,
    new_password: String,
}

async fn auth_change_password(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordBody>,
) -> Response {
    if body.new_password.len() < 6 {
        return json_err(StatusCode::BAD_REQUEST, "新密码长度至少需要 6 位");
    }
    let rt = state.manager.current();
    let Some(auth_cfg) = rt.config.api.as_ref().and_then(|a| a.auth.as_ref()) else {
        return json_err(StatusCode::BAD_REQUEST, "尚未初始化认证配置");
    };
    let cur_user = match auth_cfg {
        ApiAuthConfig::Password { username, .. } | ApiAuthConfig::Basic { username, .. } => {
            username.clone()
        }
    };
    if !verify_credentials(auth_cfg, &cur_user, &body.current_password) {
        return json_err(StatusCode::UNAUTHORIZED, "当前密码不正确");
    }
    let target_user = body
        .new_username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cur_user)
        .to_string();
    let new_hash = match hash_password_pbkdf2(&body.new_password) {
        Ok(h) => h,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let ttl = auth_session_ttl(auth_cfg);

    if let Err((status, msg)) = persist_config_mutation(&state, |cfg| {
        if let Some(api) = cfg.api.as_mut() {
            api.auth = Some(ApiAuthConfig::Password {
                username: target_user.clone(),
                password_hash: new_hash,
                session_ttl_secs: ttl,
            });
        }
        Ok(())
    })
    .await
    {
        return json_err(status, msg);
    }

    let keep = extract_session_cookie(&headers);
    state.auth.invalidate_all_except(keep.as_deref());
    Json(serde_json::json!({ "ok": true, "username": target_user })).into_response()
}

async fn auth_list_tokens(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    let items: Vec<serde_json::Value> = rt
        .config
        .api
        .as_ref()
        .map(|a| a.tokens.as_slice())
        .unwrap_or(&[])
        .iter()
        .map(|t| {
            serde_json::json!({
                "id": t.id,
                "name": t.name,
                "scope": t.scope,
                "created_at_unix": t.created_at_unix,
            })
        })
        .collect();
    Json(serde_json::json!({ "items": items }))
}

#[derive(Deserialize)]
struct CreateTokenBody {
    name: String,
    #[serde(default = "default_readonly_scope")]
    scope: String,
}
fn default_readonly_scope() -> String {
    "metrics_readonly".into()
}

async fn auth_create_token(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<CreateTokenBody>,
) -> Response {
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "令牌名称不能为空");
    }
    let scope = match body.scope.trim() {
        "metrics_readonly" => "metrics_readonly".to_string(),
        "admin" => "admin".to_string(),
        other => return json_err(StatusCode::BAD_REQUEST, format!("不支持的权限范围 '{other}'")),
    };
    let secret = match generate_random_hex(24) {
        Ok(h) => format!("rgl_{h}"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let id = match generate_random_hex(6) {
        Ok(h) => format!("tok_{h}"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let created = unix_now();
    let entry = ApiTokenConfig {
        id: id.clone(),
        name: name.clone(),
        token_hash: sha256_hex(&secret),
        scope: scope.clone(),
        created_at_unix: created,
    };

    if let Err((status, msg)) = persist_config_mutation(&state, |cfg| {
        let api = cfg.api.get_or_insert_with(|| ApiConfig {
            listen: "127.0.0.1:9090".into(),
            auth: None,
            tokens: Vec::new(),
            webui_root: None,
            cors_origins: Vec::new(),
        });
        api.tokens.push(entry);
        Ok(())
    })
    .await
    {
        return json_err(status, msg);
    }

    Json(serde_json::json!({
        "ok": true,
        "id": id,
        "name": name,
        "scope": scope,
        "created_at_unix": created,
        "token": secret,
    }))
    .into_response()
}

async fn auth_delete_token(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err((status, msg)) = persist_config_mutation(&state, |cfg| {
        if let Some(api) = cfg.api.as_mut() {
            let before = api.tokens.len();
            api.tokens.retain(|t| t.id != id);
            if api.tokens.len() == before {
                return Err((StatusCode::NOT_FOUND, "令牌不存在".into()));
            }
        }
        Ok(())
    })
    .await
    {
        return json_err(status, msg);
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

/// Safe atomic config writer:
/// - Resolves symlinks to the real target path
/// - Preserves existing Unix file mode (defaults to `0600`)
/// - Writes unique temp file in same directory + atomic rename
/// - Falls back to in-place write on `EBUSY`/`EXDEV` (container bind mounts)
fn write_config_safe(path: &Path, content: &str) -> std::io::Result<()> {
    let target: PathBuf = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(unix)]
    let orig_mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&target)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600)
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rigel.json"),
        std::process::id(),
        nanos
    );
    let tmp = target.with_file_name(tmp_name);

    std::fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(orig_mode));
    }

    match std::fs::rename(&tmp, &target) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            #[cfg(unix)]
            let is_mount_busy = matches!(e.raw_os_error(), Some(libc::EBUSY | libc::EXDEV));
            #[cfg(not(unix))]
            let is_mount_busy = false;

            if is_mount_busy {
                std::fs::write(&target, content)
            } else {
                Err(e)
            }
        }
    }
}

// ============================================================================
// Core control-plane endpoints
// ============================================================================

async fn healthz(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "config_version": rt.version,
        "uptime_secs": state.manager.uptime_secs(),
    }))
}

async fn overview(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    let stats = rt.stats.snapshot();
    let resources = rt.engine.overview_json();
    let system = state.system_metrics().await;

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.manager.uptime_secs(),
        "reload": state.manager.reload_state(),
        "system": system,
        "stats": stats,
        "listeners": state.listeners.snapshots().await,
        "resources": resources,
    }))
}

#[derive(Deserialize)]
struct TimeSeriesQuery {
    #[serde(default = "default_ts_range")]
    range: String,
}
fn default_ts_range() -> String {
    "24h".into()
}

async fn stats_timeseries(
    State(state): State<Arc<ApiState>>,
    AxumQuery(q): AxumQuery<TimeSeriesQuery>,
) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    let range = q.range.trim().to_ascii_lowercase();
    let points = match range.as_str() {
        "1h" | "60m" => rt.stats.snapshot().timeseries.minutely_60m,
        "24h" => rt.stats.snapshot().timeseries.hourly_24h,
        "7d" | "30d" => {
            let days = if range == "30d" { 30 } else { 7 };
            if let Some(engine) = engine_ref(&rt)
                && let Some(store) = engine.resources.log_stores.values().next().cloned()
            {
                store.query_daily_timeseries(days).await
            } else {
                Vec::new()
            }
        }
        _ => rt.stats.snapshot().timeseries.hourly_24h,
    };
    Json(serde_json::json!({
        "range": range,
        "points": points,
    }))
}

/// Concise summary endpoint tailored for Home Assistant & external monitors.
async fn summary(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    let mut val = rt.engine.summary_json();
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "version".into(),
            serde_json::json!(env!("CARGO_PKG_VERSION")),
        );
        obj.insert(
            "uptime_secs".into(),
            serde_json::json!(state.manager.uptime_secs()),
        );
        obj.insert("config_version".into(), serde_json::json!(rt.version));
    }
    Json(val)
}

async fn schema_catalog() -> Json<serde_json::Value> {
    Json(serde_json::to_value(build_schema_catalog()).unwrap_or_default())
}

async fn get_config(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    Json(serde_json::json!({
        "path": state.manager.config_path().display().to_string(),
        "version": rt.version,
        "raw": rt.raw_config,
        "config": rt.config,
        "validation": rt.validation,
    }))
}

#[derive(Deserialize)]
struct PutConfigBody {
    raw: Option<String>,
    config: Option<serde_json::Value>,
    #[serde(default = "default_reload_true")]
    reload: bool,
}
fn default_reload_true() -> bool {
    true
}

async fn put_config(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<PutConfigBody>,
) -> Response {
    let raw = match (body.raw, body.config) {
        (Some(r), _) => r,
        (None, Some(cfg_val)) => match serde_json::to_string_pretty(&cfg_val) {
            Ok(s) => s,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        },
        (None, None) => return json_err(StatusCode::BAD_REQUEST, "missing raw or config payload"),
    };

    let (_parsed, validation) = match state.manager.validate_raw(&raw) {
        Ok(ok) => ok,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let _reload_guard = state.manager.lock_reload().await;
    let path = state.manager.config_path();

    if !body.reload {
        if let Err(e) = write_config_safe(path, &raw) {
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("write config failed: {e}"),
            );
        }
        return Json(serde_json::json!({
            "ok": true,
            "reloaded": false,
            "validation": validation,
        }))
        .into_response();
    }

    // 2-phase transactional hot reload:
    // 1. Prepare candidate runtime (preserving live caches & stateful health/ECS/pause stash).
    let prepared_rt = match state.manager.prepare_reload_locked(raw.clone()).await {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    // 2. Validate & pre-bind changed listeners BEFORE touching disk or live runtime.
    let prepared_listeners = match state
        .listeners
        .prepare_sync(&prepared_rt.runtime.config.listeners)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            state
                .manager
                .abort_reload_locked(prepared_rt, &e.to_string())
                .await;
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("listener validation/bind failed: {e}"),
            );
        }
    };

    // 3. Persist validated config to disk (backup previous contents for rollback).
    let prev_disk = std::fs::read_to_string(path).ok();
    if let Err(e) = write_config_safe(path, &raw) {
        state.listeners.abort_sync(prepared_listeners).await;
        state
            .manager
            .abort_reload_locked(prepared_rt, &e.to_string())
            .await;
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("write config failed: {e}"),
        );
    }

    // 4. Commit listener switch; rollback disk + candidate runtime if rebind fails.
    if let Err(e) = state.listeners.commit_sync(prepared_listeners).await {
        if let Some(old_raw) = prev_disk {
            let _ = write_config_safe(path, &old_raw);
        }
        state
            .manager
            .abort_reload_locked(prepared_rt, &e.to_string())
            .await;
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("listener sync failed (rolled back): {e}"),
        );
    }

    // 5. Refresh TLS certs on unchanged TLS listeners (zero-disconnect).
    state.listeners.reload_tls_certs().await;

    // 6. Atomically swap runtime & retire old background tasks.
    let st = state.manager.commit_reload_locked(prepared_rt).await;
    Json(serde_json::json!({
        "ok": true,
        "reloaded": true,
        "reload": st,
        "validation": validation,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ValidateBody {
    raw: Option<String>,
    config: Option<serde_json::Value>,
}

async fn validate_config(
    State(state): State<Arc<ApiState>>,
    Json(body): Json<ValidateBody>,
) -> Json<serde_json::Value> {
    let raw = match (body.raw, body.config) {
        (Some(r), _) => r,
        (None, Some(v)) => serde_json::to_string(&v).unwrap_or_default(),
        (None, None) => {
            return Json(serde_json::json!({ "valid": false, "error": "empty payload" }));
        }
    };
    match state.manager.validate_raw(&raw) {
        Ok((_cfg, validation)) => Json(serde_json::json!({
            "valid": true,
            "validation": validation,
        })),
        Err(e) => Json(serde_json::json!({
            "valid": false,
            "error": e.to_string(),
        })),
    }
}

async fn trigger_reload(State(state): State<Arc<ApiState>>) -> Response {
    let _reload_guard = state.manager.lock_reload().await;
    let raw = match std::fs::read_to_string(state.manager.config_path()) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let prepared_rt = match state.manager.prepare_reload_locked(raw).await {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let prepared_listeners = match state
        .listeners
        .prepare_sync(&prepared_rt.runtime.config.listeners)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            state
                .manager
                .abort_reload_locked(prepared_rt, &e.to_string())
                .await;
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("listener validation/bind failed: {e}"),
            );
        }
    };
    if let Err(e) = state.listeners.commit_sync(prepared_listeners).await {
        state
            .manager
            .abort_reload_locked(prepared_rt, &e.to_string())
            .await;
        return json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("listener sync failed: {e}"),
        );
    }
    state.listeners.reload_tls_certs().await;
    let st = state.manager.commit_reload_locked(prepared_rt).await;
    Json(serde_json::json!({ "ok": true, "reload": st })).into_response()
}

async fn reload_status(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    Json(serde_json::to_value(state.manager.reload_state()).unwrap_or_default())
}

async fn metrics(State(state): State<Arc<ApiState>>) -> Response {
    let rt = state.manager.current();
    let mut out = String::with_capacity(4096);
    rt.stats.render_prometheus(&mut out);
    rt.engine.collect_metrics(&mut out);
    let mut resp = out.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

#[derive(Deserialize)]
struct LogsQuery {
    #[serde(default = "default_log_limit")]
    limit: usize,
}
fn default_log_limit() -> usize {
    200
}

async fn get_logs(
    State(state): State<Arc<ApiState>>,
    AxumQuery(q): AxumQuery<LogsQuery>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "items": state.log_buffer.recent(q.limit) }))
}

async fn stream_logs(State(state): State<Arc<ApiState>>) -> Response {
    let Ok(permit) = state.sse_sem.clone().try_acquire_owned() else {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent SSE streams",
        );
    };
    let rx = state.log_buffer.subscribe();
    let stream = stream::unfold((rx, permit), |(mut rx, permit)| async move {
        match rx.recv().await {
            Ok(entry) => {
                let data = serde_json::to_string(&*entry).unwrap_or_default();
                let ev = Event::default().event("log").data(data);
                Some((Ok::<Event, Infallible>(ev), (rx, permit)))
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                let ev = Event::default()
                    .event("lagged")
                    .data(format!("{{\"missed\":{n}}}"));
                Some((Ok::<Event, Infallible>(ev), (rx, permit)))
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

#[derive(Deserialize)]
struct DnsTestBody {
    domain: String,
    #[serde(default = "default_a_qtype")]
    qtype: String,
    #[serde(default)]
    workflow: Option<String>,
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
}
fn default_a_qtype() -> String {
    "A".into()
}

fn parse_test_protocol(raw: Option<&str>) -> Protocol {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("tcp") => Protocol::Tcp,
        Some("dot") => Protocol::Dot,
        Some("doh") => Protocol::Doh,
        Some("doh3") => Protocol::Doh3,
        Some("doq") => Protocol::Doq,
        _ => Protocol::Udp,
    }
}

async fn dns_test(State(state): State<Arc<ApiState>>, Json(body): Json<DnsTestBody>) -> Response {
    let rt = state.manager.current();
    let workflow_id = body
        .workflow
        .filter(|s| !s.trim().is_empty())
        .or_else(|| rt.config.listeners.first().map(|l| l.workflow.clone()))
        .or_else(|| rt.config.workflows.first().map(|w| w.id.clone()))
        .unwrap_or_else(|| "main".into());

    if !rt.config.workflows.iter().any(|w| w.id == workflow_id) {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("workflow '{workflow_id}' not found"),
        );
    }

    let qname = match parse_fqdn(&body.domain) {
        Ok(n) => n,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let qtype = body
        .qtype
        .to_ascii_uppercase()
        .parse::<RecordType>()
        .unwrap_or(RecordType::A);
    let mut req = Message::new();
    req.set_id(0x1111);
    req.set_recursion_desired(true);
    req.add_query(Query::query(qname, qtype));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    req.set_edns(edns);

    let peer: SocketAddr = body
        .client_ip
        .as_deref()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53000))
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 53000)));
    let proto = parse_test_protocol(body.protocol.as_deref());
    let ingress = IngressMeta::simple("diagnostic", peer, proto);
    let mut ctx = QueryContext::new(ingress, req.clone());
    ctx.trace_enabled = true;
    if let Some(dev) = rt.stats.resolve_device_name(ctx.ingress.client_ip()) {
        ctx.device_name = Some(Arc::from(dev.as_str()));
    }

    let res = rt.engine.execute_workflow(&workflow_id, &mut ctx).await;
    let latency_ms = (ctx.started_at.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

    match res {
        Ok(()) => {
            if ctx.drop_response {
                return Json(serde_json::json!({
                    "ok": true,
                    "workflow": workflow_id,
                    "dropped": true,
                    "rcode": "DROP",
                    "answers": [],
                    "ips": [],
                    "upstream": ctx.upstream_id.as_deref(),
                    "route": ctx.route_label,
                    "cache_hit": ctx.cache_hit,
                    "blocked": ctx.blocked,
                    "device_name": ctx.device_name.as_deref(),
                    "ede_codes": [],
                    "latency_ms": latency_ms,
                    "trace": ctx.trace,
                }))
                .into_response();
            }
            let mut resp = ctx.response.unwrap_or_else(|| {
                rigel_proto::make_response(&req, rigel_proto::ResponseCode::NoError)
            });
            finalize_response(&req, &mut resp);
            if let Some((aa, ra)) = ctx.authoritative_flags {
                resp.set_authoritative(aa);
                resp.set_recursion_available(ra);
            }
            let answers: Vec<serde_json::Value> = resp
                .answers()
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "name": r.name().to_ascii(),
                        "type": r.record_type().to_string(),
                        "ttl": r.ttl(),
                        "data": r.data().to_string(),
                    })
                })
                .collect();
            Json(serde_json::json!({
                "ok": true,
                "workflow": workflow_id,
                "dropped": false,
                "rcode": rigel_proto::response_code_mnemonic(resp.response_code()),
                "aa": resp.authoritative(),
                "ra": resp.recursion_available(),
                "answers": answers,
                "ips": extract_answer_ips(&resp).into_iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                "upstream": ctx.upstream_id.as_deref(),
                "route": ctx.route_label,
                "cache_hit": ctx.cache_hit,
                "blocked": ctx.blocked,
                "device_name": ctx.device_name.as_deref(),
                "ede_codes": get_ede_codes(&resp),
                "latency_ms": latency_ms,
                "trace": ctx.trace,
            }))
            .into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ============================================================================
// Resource & workflow runtime control endpoints
// ============================================================================

async fn upstream_egress_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(up) = engine.resources.upstreams.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("upstream '{id}' not found"));
    };
    Json(up.egress_status()).into_response()
}

#[derive(Deserialize)]
struct EgressPostBody {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
}

async fn upstream_egress_post(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<EgressPostBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(up) = engine.resources.upstreams.get(&id).cloned() else {
        return json_err(StatusCode::NOT_FOUND, format!("upstream '{id}' not found"));
    };

    if body.action.as_deref() == Some("refresh")
        || (body.server_id.is_none()
            && body.ip.is_none()
            && body.ipv4.is_none()
            && body.ipv6.is_none())
    {
        let status = up.trigger_egress_refresh().await;
        return Json(serde_json::json!({ "ok": true, "egress": status })).into_response();
    }

    let Some(server_id) = body.server_id else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "provide either action='refresh' or server_id with ip/ipv4/ipv6",
        );
    };
    let res = if body.ipv4.is_some() || body.ipv6.is_some() {
        up.set_egress_override_dual(&server_id, body.ipv4.as_deref(), body.ipv6.as_deref())
    } else if let Some(ip) = body.ip.as_deref() {
        up.set_egress_override(&server_id, ip)
    } else {
        return json_err(StatusCode::BAD_REQUEST, "missing ip, ipv4, or ipv6");
    };
    match res {
        Ok(st) => Json(serde_json::json!({ "ok": true, "state": st })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn egress_probes_list(State(state): State<Arc<ApiState>>) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let mut items: Vec<_> = engine
        .resources
        .egress_probes
        .values()
        .map(|p| p.status_json())
        .collect();
    items.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Json(serde_json::json!({ "items": items })).into_response()
}

async fn egress_probe_refresh(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(probe) = engine.resources.egress_probes.get(&id).cloned() else {
        return json_err(StatusCode::NOT_FOUND, format!("egress_probe '{id}' not found"));
    };
    let status = probe.trigger_refresh().await;
    Json(serde_json::json!({ "ok": true, "status": status })).into_response()
}

#[derive(Deserialize)]
struct EgressProbeOverrideBody {
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
}

async fn egress_probe_override(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<EgressProbeOverrideBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(probe) = engine.resources.egress_probes.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("egress_probe '{id}' not found"));
    };
    match probe.set_override(body.ipv4.as_deref(), body.ipv6.as_deref()) {
        Ok(status) => Json(serde_json::json!({ "ok": true, "status": status })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct FailoverModeBody {
    mode: String,
}

async fn workflow_node_failover(
    State(state): State<Arc<ApiState>>,
    AxumPath((wf, node)): AxumPath<(String, String)>,
    Json(body): Json<FailoverModeBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let key = format!("{wf}:{node}");
    let Some(qh) = engine.resources.query_healths.get(&key) else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("failover health tracker '{key}' not found"),
        );
    };
    match qh.set_mode(&body.mode) {
        Ok(status) => Json(serde_json::json!({ "ok": true, "status": status })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
struct SyncBody {
    #[serde(default)]
    url: Option<String>,
}

async fn ruleset_sync(
    State(state): State<Arc<ApiState>>,
    AxumPath((kind, id)): AxumPath<(String, String)>,
    body: Option<Json<SyncBody>>,
) -> Response {
    let filter_url = body.and_then(|b| b.0.url).filter(|s| !s.trim().is_empty());
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match kind.as_str() {
        "domain_set" | "domain_sets" => {
            let Some(ds) = engine.resources.domain_sets.get(&id).cloned() else {
                return json_err(StatusCode::NOT_FOUND, format!("domain_set '{id}' not found"));
            };
            let res = ds.sync_subscriptions(filter_url.as_deref()).await;
            Json(serde_json::json!({ "ok": true, "result": res })).into_response()
        }
        "ip_set" | "ip_sets" => {
            let Some(is) = engine.resources.ip_sets.get(&id).cloned() else {
                return json_err(StatusCode::NOT_FOUND, format!("ip_set '{id}' not found"));
            };
            let res = is.sync_subscriptions(filter_url.as_deref()).await;
            Json(serde_json::json!({ "ok": true, "result": res })).into_response()
        }
        "adblock" | "adblocks" => {
            let Some(ab) = engine.resources.adblocks.get(&id).cloned() else {
                return json_err(StatusCode::NOT_FOUND, format!("adblock '{id}' not found"));
            };
            let res = ab.sync_subscriptions(filter_url.as_deref()).await;
            Json(serde_json::json!({ "ok": true, "result": res })).into_response()
        }
        _ => json_err(
            StatusCode::BAD_REQUEST,
            format!("unknown ruleset kind '{kind}' (expected domain_set, ip_set, or adblock)"),
        ),
    }
}

#[derive(Deserialize)]
struct RulesetTestBody {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    qtype: Option<String>,
}

async fn ruleset_test(
    State(state): State<Arc<ApiState>>,
    AxumPath((kind, id)): AxumPath<(String, String)>,
    Json(body): Json<RulesetTestBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match kind.as_str() {
        "adblock" | "adblocks" => {
            let Some(ab) = engine.resources.adblocks.get(&id) else {
                return json_err(StatusCode::NOT_FOUND, format!("adblock '{id}' not found"));
            };
            let Some(domain) = body.domain.as_deref().filter(|s| !s.trim().is_empty()) else {
                return json_err(StatusCode::BAD_REQUEST, "domain is required");
            };
            let qt = body
                .qtype
                .as_deref()
                .and_then(|s| s.to_ascii_uppercase().parse::<RecordType>().ok());
            let (matched, reason) = ab.evaluate(domain, qt);
            Json(serde_json::json!({
                "domain": domain,
                "matched": matched,
                "reason": reason,
                "paused_remaining_secs": ab.paused_remaining_secs(),
            }))
            .into_response()
        }
        "domain_set" | "domain_sets" => {
            let Some(ds) = engine.resources.domain_sets.get(&id) else {
                return json_err(StatusCode::NOT_FOUND, format!("domain_set '{id}' not found"));
            };
            let Some(domain) = body.domain.as_deref().filter(|s| !s.trim().is_empty()) else {
                return json_err(StatusCode::BAD_REQUEST, "domain is required");
            };
            if let Some((group, source, matched_rule)) = ds.classify(domain) {
                return Json(serde_json::json!({
                    "domain": domain,
                    "group": group,
                    "source": source,
                    "rule": matched_rule,
                }))
                .into_response();
            }
            Json(serde_json::json!({
                "domain": domain,
                "matched": ds.matches(domain),
            }))
            .into_response()
        }
        "ip_set" | "ip_sets" => {
            let Some(is) = engine.resources.ip_sets.get(&id) else {
                return json_err(StatusCode::NOT_FOUND, format!("ip_set '{id}' not found"));
            };
            let Some(ip_str) = body.ip.as_deref().filter(|s| !s.trim().is_empty()) else {
                return json_err(StatusCode::BAD_REQUEST, "ip is required");
            };
            let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
                return json_err(StatusCode::BAD_REQUEST, format!("invalid IP '{ip_str}'"));
            };
            Json(serde_json::json!({
                "ip": ip.to_string(),
                "matched": is.contains(ip),
                "asn": is.lookup_asn(ip),
                "matches_target_asn": is.matches_target_asn(ip),
            }))
            .into_response()
        }
        _ => json_err(
            StatusCode::BAD_REQUEST,
            format!("unknown ruleset kind '{kind}'"),
        ),
    }
}

async fn domain_set_overrides_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(ds) = engine.resources.domain_sets.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("domain_set '{id}' not found"));
    };
    match ds.read_overrides() {
        Ok(ov) => Json(ov).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn domain_set_overrides_put(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Json(ov): Json<ClassifierOverrides>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(ds) = engine.resources.domain_sets.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("domain_set '{id}' not found"));
    };
    match ds.save_overrides(ov) {
        Ok(saved) => Json(saved).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct RouteHistoryQuery {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default = "default_history_limit")]
    limit: usize,
}

fn default_history_limit() -> usize {
    100
}

async fn domain_set_history_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    AxumQuery(q): AxumQuery<RouteHistoryQuery>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(ds) = engine.resources.domain_sets.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("domain_set '{id}' not found"));
    };
    let items = ds
        .route_history(q.domain.as_deref(), q.limit.clamp(1, 500))
        .await;
    Json(serde_json::json!({ "items": items })).into_response()
}

async fn domain_set_learned_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(ds) = engine.resources.domain_sets.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("domain_set '{id}' not found"));
    };
    Json(serde_json::json!({ "items": ds.list_learned() })).into_response()
}

#[derive(Deserialize, Default)]
struct FlushBody {
    #[serde(default)]
    domain: Option<String>,
}

/// Validates optional flush domain:
/// - `None` => full flush
/// - `Some(non_empty)` => flush that specific domain
/// - `Some("")` / whitespace-only => reject with 400 (prevents accidental full wipe)
fn validate_flush_domain(domain: Option<String>) -> std::result::Result<Option<String>, &'static str> {
    match domain {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Err("domain cannot be empty string; omit domain to flush all entries")
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
    }
}

async fn domain_set_learned_clear(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<FlushBody>>,
) -> Response {
    let domain = match validate_flush_domain(body.and_then(|b| b.0.domain)) {
        Ok(d) => d,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(ds) = engine.resources.domain_sets.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("domain_set '{id}' not found"));
    };
    let cleared = ds.clear_learned(domain.as_deref());
    Json(serde_json::json!({ "ok": true, "cleared": cleared })).into_response()
}

#[derive(Deserialize)]
struct PauseBody {
    /// Duration in seconds; `0` resumes adblock immediately.
    duration_secs: u64,
}

async fn adblock_pause(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<PauseBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(ab) = engine.resources.adblocks.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("adblock '{id}' not found"));
    };
    let until_ms = ab.pause(body.duration_secs);
    Json(serde_json::json!({
        "ok": true,
        "id": id,
        "paused_until_ms": until_ms,
        "paused_remaining_secs": ab.paused_remaining_secs(),
    }))
    .into_response()
}

async fn local_dns_devices(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(ld) = engine.resources.local_dns.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("local_dns '{id}' not found"));
    };
    Json(serde_json::json!({
        "id": id,
        "items": ld.list_devices(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CacheEntriesQuery {
    #[serde(default = "default_cache_limit")]
    limit: usize,
    #[serde(default)]
    filter: Option<String>,
}
fn default_cache_limit() -> usize {
    100
}

async fn cache_entries(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    AxumQuery(q): AxumQuery<CacheEntriesQuery>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(cache) = engine.resources.caches.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("cache '{id}' not found"));
    };
    let items = cache.list_entries(q.limit.min(2000), q.filter.as_deref());
    Json(serde_json::json!({
        "stats": cache.stats_json(),
        "items": items,
    }))
    .into_response()
}

async fn cache_flush(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<FlushBody>>,
) -> Response {
    let domain = match validate_flush_domain(body.and_then(|b| b.0.domain)) {
        Ok(d) => d,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(cache) = engine.resources.caches.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("cache '{id}' not found"));
    };
    let removed = match domain {
        Some(d) => cache.flush_domain(&d),
        None => cache.flush_all(),
    };
    Json(serde_json::json!({ "ok": true, "removed": removed })).into_response()
}

#[derive(Deserialize)]
struct LimitQuery {
    #[serde(default = "default_cache_limit")]
    limit: usize,
}

async fn optimizer_probes(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    AxumQuery(q): AxumQuery<LimitQuery>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(opt) = engine.resources.optimizers.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("optimizer '{id}' not found"));
    };
    Json(serde_json::json!({
        "stats": opt.stats_json(),
        "items": opt.list_probes(q.limit.min(2000)),
    }))
    .into_response()
}

async fn optimizer_flush(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(opt) = engine.resources.optimizers.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("optimizer '{id}' not found"));
    };
    let removed = opt.flush();
    Json(serde_json::json!({ "ok": true, "removed": removed })).into_response()
}

#[derive(Deserialize)]
struct LogRecordsQuery {
    #[serde(default = "default_source_memory")]
    source: String,
    #[serde(default = "default_records_limit")]
    limit: usize,
    #[serde(default)]
    cursor_id: Option<u64>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    until: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    qtype: Option<String>,
    #[serde(default)]
    rcode: Option<String>,
    #[serde(default)]
    only_blocked: bool,
}
fn default_source_memory() -> String {
    "memory".into()
}
fn default_records_limit() -> usize {
    100
}

async fn log_store_records(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    AxumQuery(q): AxumQuery<LogRecordsQuery>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(store) = engine.resources.log_stores.get(&id).cloned() else {
        return json_err(StatusCode::NOT_FOUND, format!("log_store '{id}' not found"));
    };
    let filter = RecordQueryFilter {
        source: q.source,
        limit: q.limit.clamp(1, 500),
        cursor_id: q.cursor_id,
        since: q.since,
        until: q.until,
        domain: q.domain,
        client: q.client,
        qtype: q.qtype,
        rcode: q.rcode,
        only_blocked: q.only_blocked,
    };
    let page = store.query_records(filter).await;
    Json(page).into_response()
}

async fn log_store_stream(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(permit) = state.sse_sem.clone().try_acquire_owned() else {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many concurrent SSE streams",
        );
    };
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    let Some(store) = engine.resources.log_stores.get(&id) else {
        return json_err(StatusCode::NOT_FOUND, format!("log_store '{id}' not found"));
    };
    let rx = store.subscribe();
    let stream = stream::unfold((rx, permit), |(mut rx, permit)| async move {
        match rx.recv().await {
            Ok(rec) => {
                let data = serde_json::to_string(&*rec).unwrap_or_default();
                let ev = Event::default().event("query").data(data);
                Some((Ok::<Event, Infallible>(ev), (rx, permit)))
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                let ev = Event::default()
                    .event("lagged")
                    .data(format!("{{\"missed\":{n}}}"));
                Some((Ok::<Event, Infallible>(ev), (rx, permit)))
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

// ============================================================================
// Authoritative DNS Zones & TSIG Management API
// ============================================================================

async fn auth_zones_list(State(state): State<Arc<ApiState>>) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    if !engine.resources.auth_zones.has_store() {
        return Json(serde_json::json!({ "storage_ready": false, "items": [] })).into_response();
    }
    match engine.resources.auth_zones.list_bundles().await {
        Ok(items) => Json(serde_json::json!({ "storage_ready": true, "items": items })).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn auth_zones_upsert(
    State(state): State<Arc<ApiState>>,
    Json(zone): Json<AuthZoneRow>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine.resources.auth_zones.upsert_zone(&zone).await {
        Ok(saved) => Json(serde_json::json!({ "ok": true, "zone": saved })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn auth_zones_delete(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine.resources.auth_zones.delete_zone(&id).await {
        Ok(deleted) => Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AuthRecordsPutBody {
    records: Vec<AuthRrRow>,
}

async fn auth_zones_replace_records(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<AuthRecordsPutBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine
        .resources
        .auth_zones
        .replace_records(&id, &body.records, "api", "admin")
        .await
    {
        Ok(serial) => Json(serde_json::json!({
            "ok": true,
            "serial": serial,
            "count": body.records.len(),
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AuthImportBody {
    zone_text: String,
}

async fn auth_zones_import(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<AuthImportBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine
        .resources
        .auth_zones
        .import_bind_zone(&id, &body.zone_text, "admin")
        .await
    {
        Ok((serial, count)) => Json(serde_json::json!({
            "ok": true,
            "serial": serial,
            "imported": count,
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn auth_zones_export(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine.resources.auth_zones.export_bind_zone(&id).await {
        Ok(text) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response(),
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn auth_zones_revisions(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    AxumQuery(q): AxumQuery<LimitQuery>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine
        .resources
        .auth_zones
        .list_revisions(&id, q.limit.clamp(1, 200))
        .await
    {
        Ok(items) => Json(serde_json::json!({ "items": items })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AuthRollbackBody {
    serial: u32,
}

async fn auth_zones_rollback(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<AuthRollbackBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine
        .resources
        .auth_zones
        .rollback_zone(&id, body.serial, "admin")
        .await
    {
        Ok(new_serial) => Json(serde_json::json!({ "ok": true, "serial": new_serial })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn auth_zones_notify(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine.resources.auth_zones.notify_zone_now(&id).await {
        Ok(sent) => Json(serde_json::json!({ "ok": true, "notified": sent })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn auth_zones_refresh(
    State(state): State<Arc<ApiState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine.resources.auth_zones.pull_secondary_zone(&id).await {
        Ok((serial, count)) => Json(serde_json::json!({
            "ok": true,
            "serial": serial,
            "records": count,
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn auth_tsig_list(State(state): State<Arc<ApiState>>) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    if !engine.resources.auth_zones.has_store() {
        return Json(serde_json::json!({ "items": [] })).into_response();
    }
    match engine.resources.auth_zones.list_tsig_keys().await {
        Ok(items) => Json(serde_json::json!({ "items": items })).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn auth_tsig_upsert(
    State(state): State<Arc<ApiState>>,
    Json(key): Json<AuthTsigKeyRow>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine.resources.auth_zones.upsert_tsig_key(&key).await {
        Ok(saved) => Json(serde_json::json!({ "ok": true, "key": saved })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn auth_tsig_delete(
    State(state): State<Arc<ApiState>>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(engine) = engine_ref(&rt) else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "engine unavailable");
    };
    match engine.resources.auth_zones.delete_tsig_key(&name).await {
        Ok(deleted) => Json(serde_json::json!({ "ok": true, "deleted": deleted })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// ============================================================================
// Embedded & hardened optional disk-override WebUI serving
// ============================================================================

fn sanitize_relative_path(raw: &str) -> Option<PathBuf> {
    if raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(clean)
}

async fn serve_webui(State(state): State<Arc<ApiState>>, uri: axum::http::Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let rel = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    let Some(safe_rel) = sanitize_relative_path(rel) else {
        return (StatusCode::BAD_REQUEST, "invalid asset path").into_response();
    };
    let safe_rel_str = safe_rel.to_string_lossy();

    let disk_root = state
        .manager
        .current()
        .config
        .api
        .as_ref()
        .and_then(|a| a.webui_root.clone())
        .filter(|s| !s.trim().is_empty());

    if let Some(root) = disk_root {
        if let Ok(root_canon) = tokio::fs::canonicalize(&root).await {
            let candidate = root_canon.join(&safe_rel);
            let target = match tokio::fs::canonicalize(&candidate).await {
                Ok(c) if c.starts_with(&root_canon) && c.is_file() => {
                    Some((safe_rel_str.as_ref(), c))
                }
                _ => {
                    let idx = root_canon.join("index.html");
                    match tokio::fs::canonicalize(&idx).await {
                        Ok(c) if c.starts_with(&root_canon) && c.is_file() => {
                            Some(("index.html", c))
                        }
                        _ => None,
                    }
                }
            };
            if let Some((mime_key, file_path)) = target
                && let Ok(meta) = tokio::fs::metadata(&file_path).await
                && meta.len() <= MAX_WEBUI_DISK_ASSET_BYTES
                && let Ok(bytes) = tokio::fs::read(&file_path).await
            {
                return build_static_response(mime_key, bytes);
            }
        } else {
            warn!(webui_root = %root, "configured webui_root does not exist");
        }
    }

    if let Some(file) = EmbeddedWebUi::get(safe_rel_str.as_ref()) {
        return build_static_response(safe_rel_str.as_ref(), file.data.into_owned());
    }
    if let Some(index) = EmbeddedWebUi::get("index.html") {
        return build_static_response("index.html", index.data.into_owned());
    }
    (StatusCode::NOT_FOUND, "WebUI asset not found").into_response()
}

fn build_static_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = guess_mime(path);
    let cache_ctrl = if path.starts_with("assets/") || path.starts_with("fonts/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, cache_ctrl)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn guess_mime(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".woff2") {
        "font/woff2"
    } else if lower.ends_with(".woff") {
        "font/woff"
    } else if lower.ends_with(".ttf") {
        "font/ttf"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_relative_path_blocks_traversal_and_absolute_paths() {
        assert!(sanitize_relative_path("../../etc/passwd").is_none());
        assert!(sanitize_relative_path("assets/../../../etc/shadow").is_none());
        assert!(sanitize_relative_path("/etc/passwd").is_none());
        assert!(sanitize_relative_path("foo\\bar").is_none());
        assert!(sanitize_relative_path("bad\0name").is_none());
        assert_eq!(
            sanitize_relative_path("assets/index.js").unwrap(),
            PathBuf::from("assets/index.js")
        );
    }

    #[test]
    fn constant_time_str_eq_works() {
        assert!(ct_eq_str("admin", "admin"));
        assert!(!ct_eq_str("admin", "admin2"));
        assert!(!ct_eq_str("", "x"));
    }

    #[test]
    fn flush_domain_rejects_empty_string_and_allows_none_or_domain() {
        assert_eq!(validate_flush_domain(None), Ok(None));
        assert_eq!(
            validate_flush_domain(Some("example.com".into())),
            Ok(Some("example.com".into()))
        );
        assert!(validate_flush_domain(Some("".into())).is_err());
        assert!(validate_flush_domain(Some("   ".into())).is_err());
    }
}
