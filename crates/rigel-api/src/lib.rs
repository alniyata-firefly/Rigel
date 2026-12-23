//! Control-plane HTTP/JSON/SSE API & embedded WebUI server for Rigel.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query as AxumQuery, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use futures::stream;
use rigel_core::{
    ApiAuthConfig, IngressMeta, LogBuffer, Protocol, QueryContext, Result, RigelError,
    RuntimeManager,
};
use rigel_net::ListenerHost;
use rigel_plugins::{
    AdGuardRulePlugin, CacheAction, ClassifierOverrides, DomainClassifierRule,
    DynamicDomainSetRule, ForwardAction, HealthFallbackAction, IpSelectorAction,
    QueryRecorderAction, SmartDualstackAction,
};
use rigel_proto::{
    Edns, Message, Query, RecordType, extract_answer_ips, finalize_response, get_ede_codes,
    parse_fqdn,
};
use rust_embed::RustEmbed;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::{info, warn};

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

pub fn build_router(state: Arc<ApiState>) -> Router {
    let api_routes = Router::new()
        .route("/healthz", get(healthz))
        .route("/overview", get(overview))
        .route("/catalog", get(catalog))
        .route("/config", get(get_config).put(put_config))
        .route("/config/validate", post(validate_config))
        .route("/reload", post(trigger_reload))
        .route("/reload/status", get(reload_status))
        .route("/metrics", get(metrics))
        .route("/logs", get(get_logs))
        .route("/logs/stream", get(stream_logs))
        .route("/dns/test", post(dns_test))
        .route("/plugins", get(list_plugins))
        .route("/plugins/{tag}/status", get(plugin_status))
        .route(
            "/plugins/{tag}/health",
            get(plugin_health_get).post(plugin_health_set),
        )
        .route(
            "/plugins/{tag}/egress",
            get(plugin_egress_get).post(plugin_egress_post),
        )
        .route("/plugins/{tag}/cache", get(plugin_cache_get))
        .route("/plugins/{tag}/cache/flush", post(plugin_cache_flush))
        .route("/plugins/{tag}/stats", get(plugin_stats))
        .route("/plugins/{tag}/records", get(plugin_records))
        .route("/plugins/{tag}/stream", get(plugin_records_stream))
        .route("/plugins/{tag}/subscriptions", get(plugin_subscriptions))
        .route("/plugins/{tag}/sync", post(plugin_sync))
        .route("/plugins/{tag}/test", post(plugin_rule_test))
        .route(
            "/plugins/{tag}/overrides",
            get(plugin_overrides_get).put(plugin_overrides_put),
        )
        .route("/plugins/{tag}/learned", get(plugin_learned_get))
        .route("/plugins/{tag}/learned/clear", post(plugin_learned_clear))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::from_fn(no_store_middleware))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    // Same-origin default CORS; honor explicit `api.cors_origins` whitelist when configured (`B15`).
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
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS])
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

fn ct_eq_str(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.as_slice().ct_eq(db.as_slice()))
}

async fn auth_middleware(
    State(state): State<Arc<ApiState>>,
    req: Request,
    next: Next,
) -> Response {
    // Exact path match inside nested `/api` router (`F06`).
    if req.uri().path() == "/healthz" {
        return next.run(req).await;
    }
    let rt = state.manager.current();
    let Some(ApiAuthConfig::Basic { username, password }) =
        rt.config.api.as_ref().and_then(|a| a.auth.as_ref())
    else {
        return next.run(req).await;
    };

    if username.trim().is_empty() || password.is_empty() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Invalid server auth configuration",
        )
            .into_response();
    }

    let authorized = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|pair| {
            let (u, p) = pair.split_once(':')?;
            Some(ct_eq_str(u, username) & ct_eq_str(p, password))
        })
        .unwrap_or(false);

    if !authorized {
        let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"Rigel\""),
        );
        return resp;
    }
    next.run(req).await
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

/// Safe atomic config writer:
/// - Resolves symlinks to the real target path
/// - Preserves existing Unix file mode (defaults to `0600`)
/// - Writes unique temp file in same directory + atomic rename
/// - Falls back to in-place write on `EBUSY`/`EXDEV` (container bind mounts, `E01`)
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
    let mut failovers = Vec::new();
    let mut forwards = Vec::new();
    let mut caches = Vec::new();
    let mut selectors = Vec::new();
    let mut dualstacks = Vec::new();
    let mut recorders = Vec::new();

    for (tag, act) in &rt.actions {
        if let Some(hf) = act.as_any().downcast_ref::<HealthFallbackAction>() {
            failovers.push(hf.status());
        } else if let Some(fwd) = act.as_any().downcast_ref::<ForwardAction>() {
            forwards.push(serde_json::json!({
                "tag": tag,
                "upstreams": fwd.metrics_snapshot(),
                "egress": fwd.egress_status(),
            }));
        } else if let Some(c) = act.as_any().downcast_ref::<CacheAction>() {
            caches.push(c.stats());
        } else if let Some(sel) = act.as_any().downcast_ref::<IpSelectorAction>() {
            selectors.push(sel.stats());
        } else if let Some(ds) = act.as_any().downcast_ref::<SmartDualstackAction>() {
            dualstacks.push(ds.stats());
        } else if let Some(rec) = act.as_any().downcast_ref::<QueryRecorderAction>() {
            recorders.push(rec.status());
        }
    }

    let mut adguards = Vec::new();
    let mut classifiers = Vec::new();
    let mut dynamic_sets = Vec::new();
    for (tag, rule) in &rt.rules {
        if let Some(ag) = rule.as_any().downcast_ref::<AdGuardRulePlugin>() {
            adguards.push(ag.summary());
        } else if let Some(cls) = rule.as_any().downcast_ref::<DomainClassifierRule>() {
            classifiers.push(cls.summary());
        } else if let Some(ds) = rule.as_any().downcast_ref::<DynamicDomainSetRule>() {
            dynamic_sets.push(serde_json::json!({
                "tag": tag,
                "entries": ds.list().len(),
            }));
        }
    }

    let system = state.system_metrics().await;

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.manager.uptime_secs(),
        "reload": state.manager.reload_state(),
        "system": system,
        "stats": stats,
        "listeners": state.listeners.snapshots().await,
        "failovers": failovers,
        "forwards": forwards,
        "caches": caches,
        "selectors": selectors,
        "dualstacks": dualstacks,
        "recorders": recorders,
        "adguards": adguards,
        "classifiers": classifiers,
        "dynamic_sets": dynamic_sets,
    }))
}

async fn catalog(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let items = state.manager.registry().catalog();
    Json(serde_json::json!({ "plugins": items }))
}

async fn get_config(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    Json(serde_json::json!({
        "path": state.manager.config_path().display().to_string(),
        "version": rt.version,
        "raw": rt.raw_config,
        "config": rt.config,
        "graph": rt.graph,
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

    let (_parsed, graph) = match state.manager.validate_raw(&raw) {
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
        return Json(serde_json::json!({ "ok": true, "reloaded": false, "graph": graph }))
            .into_response();
    }

    // 2-phase transactional hot reload (`E04`, `B15`):
    // 1. Prepare candidate runtime (reusing live caches & stashed state).
    let prepared_rt = match state.manager.prepare_reload_locked(raw.clone()).await {
        Ok(p) => p,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    // 2. Validate & pre-bind any changed listeners BEFORE touching disk or live runtime.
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

    // 5. Atomically swap runtime & retire old tasks.
    let st = state.manager.commit_reload_locked(prepared_rt).await;
    Json(serde_json::json!({
        "ok": true,
        "reloaded": true,
        "reload": st,
        "graph": graph,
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
        Ok((_cfg, graph)) => Json(serde_json::json!({
            "valid": true,
            "dependency_graph": graph,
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
    for act in rt.actions.values() {
        act.collect_metrics(&mut out);
    }
    for rule in rt.rules.values() {
        rule.collect_metrics(&mut out);
    }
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
        return json_err(StatusCode::TOO_MANY_REQUESTS, "too many concurrent SSE streams");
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
    entry: Option<String>,
    #[serde(default)]
    client_ip: Option<String>,
}
fn default_a_qtype() -> String {
    "A".into()
}

async fn dns_test(State(state): State<Arc<ApiState>>, Json(body): Json<DnsTestBody>) -> Response {
    let rt = state.manager.current();
    let entry_tag = body
        .entry
        .or_else(|| rt.config.listeners.first().map(|l| l.entry.clone()))
        .unwrap_or_else(|| "main".into());
    let Some(entry) = rt.actions.get(&entry_tag) else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("entry action '{entry_tag}' not found"),
        );
    };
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
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53000))
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 53000)));
    let ingress = IngressMeta::simple("diagnostic", peer, Protocol::Udp);
    let mut ctx = QueryContext::new(ingress, req.clone());
    ctx.trace_enabled = true;

    let res = entry.execute(&mut ctx, None).await;
    let latency_ms = (ctx.started_at.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

    match res {
        Ok(_) => {
            let mut resp = ctx.response.unwrap_or_else(|| {
                rigel_proto::make_response(&req, rigel_proto::ResponseCode::NoError)
            });
            finalize_response(&req, &mut resp);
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
                "entry": entry_tag,
                "rcode": resp.response_code().to_string(),
                "answers": answers,
                "ips": extract_answer_ips(&resp).into_iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                "upstream": ctx.upstream_tag.as_deref(),
                "route": ctx.route_label,
                "cache_hit": ctx.cache_hit,
                "blocked": ctx.blocked,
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
// Plugin runtime control endpoints
// ============================================================================

async fn list_plugins(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rt = state.manager.current();
    let mut items = Vec::new();
    for spec in &rt.config.plugins {
        let status = rt
            .actions
            .get(&spec.tag)
            .and_then(|a| a.status_json())
            .or_else(|| {
                rt.rules.get(&spec.tag).and_then(|r| {
                    if let Some(ag) = r.as_any().downcast_ref::<AdGuardRulePlugin>() {
                        Some(ag.summary())
                    } else if let Some(cls) = r.as_any().downcast_ref::<DomainClassifierRule>() {
                        Some(cls.summary())
                    } else if let Some(dyn_s) = r.as_any().downcast_ref::<DynamicDomainSetRule>() {
                        Some(serde_json::json!({ "entries": dyn_s.list().len() }))
                    } else {
                        None
                    }
                })
            });
        let category = if rt.rules.contains_key(&spec.tag) {
            "rule"
        } else {
            "action"
        };
        items.push(serde_json::json!({
            "tag": spec.tag,
            "type": spec.plugin_type,
            "category": category,
            "args": spec.args,
            "status": status,
        }));
    }
    Json(serde_json::json!({ "plugins": items }))
}

async fn plugin_status(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    if let Some(act) = rt.actions.get(&tag) {
        return Json(serde_json::json!({
            "tag": tag,
            "type": act.plugin_type(),
            "status": act.status_json(),
        }))
        .into_response();
    }
    if let Some(rule) = rt.rules.get(&tag) {
        let status = if let Some(ag) = rule.as_any().downcast_ref::<AdGuardRulePlugin>() {
            Some(ag.summary())
        } else if let Some(cls) = rule.as_any().downcast_ref::<DomainClassifierRule>() {
            Some(cls.summary())
        } else {
            None
        };
        return Json(serde_json::json!({
            "tag": tag,
            "type": rule.plugin_type(),
            "status": status,
        }))
        .into_response();
    }
    json_err(StatusCode::NOT_FOUND, format!("plugin '{tag}' not found"))
}

async fn plugin_health_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(hf) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<HealthFallbackAction>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("health_fallback '{tag}' not found"),
        );
    };
    Json(hf.status()).into_response()
}

#[derive(Deserialize)]
struct HealthModeBody {
    mode: String,
}

async fn plugin_health_set(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    Json(body): Json<HealthModeBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(hf) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<HealthFallbackAction>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("health_fallback '{tag}' not found"),
        );
    };
    match hf.set_mode(&body.mode) {
        Ok(st) => Json(st).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn plugin_egress_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(fwd) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<ForwardAction>())
    else {
        return json_err(StatusCode::NOT_FOUND, format!("forward '{tag}' not found"));
    };
    Json(fwd.egress_status()).into_response()
}

#[derive(Deserialize)]
struct EgressPostBody {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    upstream_tag: Option<String>,
    #[serde(default)]
    cidr: Option<String>,
}

async fn plugin_egress_post(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    Json(body): Json<EgressPostBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(fwd) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<ForwardAction>())
    else {
        return json_err(StatusCode::NOT_FOUND, format!("forward '{tag}' not found"));
    };
    if body.action.as_deref() == Some("refresh") {
        return Json(fwd.trigger_egress_refresh().await).into_response();
    }
    if let (Some(u), Some(c)) = (body.upstream_tag.as_deref(), body.cidr.as_deref()) {
        return match fwd.set_egress_override(u, c) {
            Ok(st) => Json(serde_json::json!({ "ok": true, "item": st })).into_response(),
            Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
    }
    json_err(
        StatusCode::BAD_REQUEST,
        "specify { action: 'refresh' } or { upstream_tag, cidr }",
    )
}

#[derive(Deserialize)]
struct CacheListQuery {
    #[serde(default = "default_cache_limit")]
    limit: usize,
    #[serde(default)]
    filter: Option<String>,
}
fn default_cache_limit() -> usize {
    100
}

async fn plugin_cache_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    AxumQuery(q): AxumQuery<CacheListQuery>,
) -> Response {
    let rt = state.manager.current();
    if let Some(cache) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<CacheAction>())
    {
        return Json(serde_json::json!({
            "stats": cache.stats(),
            "entries": cache.list_entries(q.limit, q.filter.as_deref()),
        }))
        .into_response();
    }
    if let Some(sel) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<IpSelectorAction>())
    {
        return Json(serde_json::json!({
            "stats": sel.stats(),
            "entries": sel.list_cache(q.limit),
        }))
        .into_response();
    }
    json_err(
        StatusCode::NOT_FOUND,
        format!("cache/selector '{tag}' not found"),
    )
}

#[derive(Deserialize, Default)]
struct FlushBody {
    #[serde(default)]
    domain: Option<String>,
}

async fn plugin_cache_flush(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    body: Option<Json<FlushBody>>,
) -> Response {
    let domain = body.and_then(|b| b.0.domain);
    // Reject explicit empty/whitespace domain string so callers never accidentally wipe the whole cache (`H03`).
    if let Some(ref d) = domain
        && d.trim().is_empty()
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            "domain cannot be empty; omit domain field to flush all entries",
        );
    }

    let rt = state.manager.current();
    if let Some(cache) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<CacheAction>())
    {
        let cleared = match domain.as_deref() {
            Some(d) => cache.flush_domain(d),
            None => cache.flush_all(),
        };
        return Json(serde_json::json!({ "ok": true, "cleared": cleared })).into_response();
    }
    if let Some(sel) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<IpSelectorAction>())
    {
        let cleared = sel.flush_cache();
        return Json(serde_json::json!({ "ok": true, "cleared": cleared })).into_response();
    }
    json_err(
        StatusCode::NOT_FOUND,
        format!("cache/selector '{tag}' not found"),
    )
}

async fn plugin_stats(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    if let Some(act) = rt.actions.get(&tag) {
        if let Some(s) = act.status_json() {
            return Json(s).into_response();
        }
        return Json(serde_json::json!({ "tag": tag, "type": act.plugin_type() })).into_response();
    }
    if let Some(rule) = rt.rules.get(&tag) {
        if let Some(ag) = rule.as_any().downcast_ref::<AdGuardRulePlugin>() {
            return Json(ag.summary()).into_response();
        }
        if let Some(cls) = rule.as_any().downcast_ref::<DomainClassifierRule>() {
            return Json(cls.summary()).into_response();
        }
    }
    json_err(StatusCode::NOT_FOUND, format!("plugin '{tag}' not found"))
}

#[derive(Deserialize)]
struct RecordsQuery {
    #[serde(default = "default_rec_limit")]
    limit: usize,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    only_blocked: bool,
}
fn default_rec_limit() -> usize {
    200
}

async fn plugin_records(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    AxumQuery(q): AxumQuery<RecordsQuery>,
) -> Response {
    let rt = state.manager.current();
    let Some(rec) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<QueryRecorderAction>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("query_recorder '{tag}' not found"),
        );
    };
    Json(serde_json::json!({
        "status": rec.status(),
        "items": rec.recent(q.limit, q.domain.as_deref(), q.client.as_deref(), q.only_blocked),
    }))
    .into_response()
}

async fn plugin_records_stream(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let Ok(permit) = state.sse_sem.clone().try_acquire_owned() else {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "too many concurrent SSE streams");
    };
    let rt = state.manager.current();
    let Some(rec) = rt
        .actions
        .get(&tag)
        .and_then(|a| a.as_any().downcast_ref::<QueryRecorderAction>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("query_recorder '{tag}' not found"),
        );
    };
    let rx = rec.subscribe();
    let stream = stream::unfold((rx, permit), |(mut rx, permit)| async move {
        match rx.recv().await {
            Ok(record) => {
                let data = serde_json::to_string(&*record).unwrap_or_default();
                let ev = Event::default().event("record").data(data);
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

async fn plugin_subscriptions(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(ag) = rt
        .rules
        .get(&tag)
        .and_then(|r| r.as_any().downcast_ref::<AdGuardRulePlugin>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("adguard_rule '{tag}' not found"),
        );
    };
    Json(serde_json::json!({
        "summary": ag.summary(),
        "subscriptions": ag.subscriptions_view(),
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct SyncBody {
    #[serde(default)]
    url: Option<String>,
}

async fn plugin_sync(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    body: Option<Json<SyncBody>>,
) -> Response {
    let url = body.and_then(|b| b.0.url);
    let rt = state.manager.current();
    let Some(ag) = rt
        .rules
        .get(&tag)
        .and_then(|r| r.as_any().downcast_ref::<AdGuardRulePlugin>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("adguard_rule '{tag}' not found"),
        );
    };
    Json(ag.sync_subscriptions(url.as_deref()).await).into_response()
}

#[derive(Deserialize)]
struct RuleTestBody {
    domain: String,
    #[serde(default)]
    qtype: Option<String>,
}

async fn plugin_rule_test(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    Json(body): Json<RuleTestBody>,
) -> Response {
    let rt = state.manager.current();
    let Some(rule) = rt.rules.get(&tag) else {
        return json_err(StatusCode::NOT_FOUND, format!("rule '{tag}' not found"));
    };
    if let Some(ag) = rule.as_any().downcast_ref::<AdGuardRulePlugin>() {
        let qt = body
            .qtype
            .as_deref()
            .and_then(|s| s.to_ascii_uppercase().parse::<RecordType>().ok());
        let (matched, reason) = ag.evaluate(&body.domain, qt);
        return Json(serde_json::json!({
            "domain": body.domain,
            "matched": matched,
            "reason": reason,
        }))
        .into_response();
    }
    if let Some((group, source, matched_rule)) = rule.classify_group(&body.domain) {
        return Json(serde_json::json!({
            "domain": body.domain,
            "group": if group == 2 { "foreign" } else { "cn" },
            "source": source,
            "rule": matched_rule,
        }))
        .into_response();
    }
    Json(serde_json::json!({
        "domain": body.domain,
        "matched": rule.matches_domain(&body.domain),
    }))
    .into_response()
}

async fn plugin_overrides_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(cls) = rt
        .rules
        .get(&tag)
        .and_then(|r| r.as_any().downcast_ref::<DomainClassifierRule>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("domain_classifier '{tag}' not found"),
        );
    };
    match cls.read_overrides() {
        Ok(ov) => Json(ov).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn plugin_overrides_put(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    Json(ov): Json<ClassifierOverrides>,
) -> Response {
    let rt = state.manager.current();
    let Some(cls) = rt
        .rules
        .get(&tag)
        .and_then(|r| r.as_any().downcast_ref::<DomainClassifierRule>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("domain_classifier '{tag}' not found"),
        );
    };
    match cls.save_overrides(ov) {
        Ok(saved) => Json(saved).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn plugin_learned_get(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
) -> Response {
    let rt = state.manager.current();
    let Some(dyn_set) = rt
        .rules
        .get(&tag)
        .and_then(|r| r.as_any().downcast_ref::<DynamicDomainSetRule>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("dynamic_domain_set '{tag}' not found"),
        );
    };
    Json(serde_json::json!({ "items": dyn_set.list() })).into_response()
}

async fn plugin_learned_clear(
    State(state): State<Arc<ApiState>>,
    AxumPath(tag): AxumPath<String>,
    body: Option<Json<FlushBody>>,
) -> Response {
    let domain = body.and_then(|b| b.0.domain);
    let rt = state.manager.current();
    let Some(dyn_set) = rt
        .rules
        .get(&tag)
        .and_then(|r| r.as_any().downcast_ref::<DynamicDomainSetRule>())
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            format!("dynamic_domain_set '{tag}' not found"),
        );
    };
    let cleared = dyn_set.clear(domain.as_deref());
    Json(serde_json::json!({ "ok": true, "cleared": cleared })).into_response()
}

// ============================================================================
// Embedded & hardened optional disk-override WebUI serving (`A02`)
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

    // Optional disk webui_root override for development (strictly confined via canonicalize).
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
                Ok(c) if c.starts_with(&root_canon) && c.is_file() => Some((safe_rel_str.as_ref(), c)),
                _ => {
                    let idx = root_canon.join("index.html");
                    match tokio::fs::canonicalize(&idx).await {
                        Ok(c) if c.starts_with(&root_canon) && c.is_file() => Some(("index.html", c)),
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
}
