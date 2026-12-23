use std::any::Any;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use ipnet::IpNet;
use rigel_core::{
    ActionPlugin, BuiltPlugin, CatalogField, ExecStep, NextStep, PluginCategory, PluginFactory,
    PluginInitCtx, PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result, RigelError,
    TraceEvent,
};
use rigel_proto::{canonicalize_ip, extract_answer_ips, get_ede_codes};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryRecord {
    pub id: u64,
    pub timestamp: String,
    pub client_ip: String,
    pub protocol: String,
    pub listen_tag: String,
    pub domain: String,
    pub qtype: String,
    pub rcode: String,
    pub answers: Vec<String>,
    pub upstream: Option<String>,
    pub route: Option<String>,
    pub cache_hit: bool,
    pub blocked: bool,
    pub latency_ms: f64,
    pub ede_codes: Vec<u16>,
    #[serde(default)]
    pub trace: Vec<TraceEvent>,
}

#[derive(Debug, Deserialize)]
struct QueryRecorderArgs {
    /// "memory" | "sqlite" | "remote"
    #[serde(default = "default_storage")]
    storage: String,
    #[serde(default = "default_ring_size")]
    ring_size: usize,
    #[serde(default)]
    sqlite_path: Option<String>,
    #[serde(default = "default_retention_days")]
    retention_days: u32,
    #[serde(default)]
    remote_url: Option<String>,
    #[serde(default)]
    remote_token: Option<String>,
    #[serde(default = "default_batch_size")]
    remote_batch_size: usize,
    #[serde(default = "default_flush_ms")]
    remote_flush_ms: u64,
    #[serde(default = "default_max_retries")]
    remote_max_retries: u32,
    #[serde(default = "default_true")]
    enable_trace: bool,
}

fn default_storage() -> String {
    "memory".into()
}
fn default_ring_size() -> usize {
    2000
}
fn default_retention_days() -> u32 {
    90
}
fn default_batch_size() -> usize {
    100
}
fn default_flush_ms() -> u64 {
    2000
}
fn default_max_retries() -> u32 {
    3
}
fn default_true() -> bool {
    true
}

#[derive(Debug)]
pub struct QueryRecorderAction {
    tag: String,
    storage: String,
    ring_size: usize,
    sqlite_path: Option<String>,
    retention_days: u32,
    remote_url: Option<String>,
    remote_token: Option<String>,
    remote_batch_size: usize,
    remote_flush_ms: u64,
    remote_max_retries: u32,
    enable_trace: bool,
    seq: AtomicU64,
    ring: Arc<Mutex<VecDeque<Arc<QueryRecord>>>>,
    sse_tx: broadcast::Sender<Arc<QueryRecord>>,
    export_tx: Mutex<Option<mpsc::Sender<Arc<QueryRecord>>>>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
    exported_total: Arc<AtomicU64>,
    dropped_total: Arc<AtomicU64>,
    export_errors: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
}

enum ClientMatcher {
    None,
    Net(IpNet),
    ExactIp(IpAddr),
    Substring(String),
}

impl ClientMatcher {
    fn from_filter(filter: Option<&str>) -> Self {
        let Some(raw) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::None;
        };
        if let Ok(net) = raw.parse::<IpNet>() {
            return Self::Net(net);
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return Self::ExactIp(canonicalize_ip(ip));
        }
        Self::Substring(raw.to_ascii_lowercase())
    }

    fn matches(&self, client_ip_str: &str) -> bool {
        match self {
            Self::None => true,
            Self::Net(net) => client_ip_str
                .parse::<IpAddr>()
                .ok()
                .is_some_and(|ip| net.contains(&canonicalize_ip(ip))),
            Self::ExactIp(want) => client_ip_str
                .parse::<IpAddr>()
                .ok()
                .is_some_and(|ip| canonicalize_ip(ip) == *want),
            Self::Substring(sub) => client_ip_str.to_ascii_lowercase().contains(sub),
        }
    }
}

impl QueryRecorderAction {
    pub fn recent(
        &self,
        limit: usize,
        domain_filter: Option<&str>,
        client_filter: Option<&str>,
        only_blocked: bool,
    ) -> Vec<QueryRecord> {
        let dom = domain_filter.map(|s| s.trim().to_ascii_lowercase());
        let client_matcher = ClientMatcher::from_filter(client_filter);
        let guard = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let take = limit.clamp(1, self.ring_size);
        guard
            .iter()
            .rev()
            .filter(|r| !only_blocked || r.blocked)
            .filter(|r| {
                dom.as_deref()
                    .filter(|s| !s.is_empty())
                    .is_none_or(|d| r.domain.contains(d))
            })
            .filter(|r| client_matcher.matches(&r.client_ip))
            .take(take)
            .map(|r| (**r).clone())
            .collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<QueryRecord>> {
        self.sse_tx.subscribe()
    }

    pub fn export_stash(&self) -> serde_json::Value {
        let guard = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let tail: Vec<QueryRecord> = guard
            .iter()
            .rev()
            .take(200)
            .rev()
            .map(|r| (**r).clone())
            .collect();
        serde_json::to_value(tail).unwrap_or(serde_json::Value::Null)
    }

    pub fn status(&self) -> serde_json::Value {
        let ring_len = self.ring.lock().map(|g| g.len()).unwrap_or(0);
        serde_json::json!({
            "tag": self.tag,
            "storage": self.storage,
            "ring_len": ring_len,
            "ring_size": self.ring_size,
            "exported_total": self.exported_total.load(Ordering::Relaxed),
            "dropped_total": self.dropped_total.load(Ordering::Relaxed),
            "export_errors": self.export_errors.load(Ordering::Relaxed),
        })
    }

    fn spawn_remote_worker(&self, mut rx: mpsc::Receiver<Arc<QueryRecord>>, url: String) -> JoinHandle<()> {
        let token = self.remote_token.clone();
        let batch_size = self.remote_batch_size.clamp(1, 2000);
        let flush_interval = Duration::from_millis(self.remote_flush_ms.clamp(200, 60_000));
        let max_retries = self.remote_max_retries.clamp(1, 10);
        let exported = self.exported_total.clone();
        let dropped = self.dropped_total.clone();
        let errors = self.export_errors.clone();
        let running = self.running.clone();
        let tag = self.tag.clone();

        tokio::spawn(async move {
            let Ok(client) = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(5))
                .use_rustls_tls()
                .build()
            else {
                return;
            };
            let mut batch: Vec<Arc<QueryRecord>> = Vec::with_capacity(batch_size);
            let mut ticker = tokio::time::interval(flush_interval);

            loop {
                tokio::select! {
                    maybe = rx.recv() => {
                        match maybe {
                            Some(rec) => {
                                batch.push(rec);
                                if batch.len() >= batch_size {
                                    Self::flush_remote(&client, &url, token.as_deref(), &mut batch, max_retries, &exported, &dropped, &errors, &tag).await;
                                }
                            }
                            None => {
                                if !batch.is_empty() {
                                    Self::flush_remote(&client, &url, token.as_deref(), &mut batch, max_retries, &exported, &dropped, &errors, &tag).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !batch.is_empty() {
                            Self::flush_remote(&client, &url, token.as_deref(), &mut batch, max_retries, &exported, &dropped, &errors, &tag).await;
                        }
                        if !running.load(Ordering::Acquire) && rx.is_closed() {
                            break;
                        }
                    }
                }
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn flush_remote(
        client: &reqwest::Client,
        url: &str,
        token: Option<&str>,
        batch: &mut Vec<Arc<QueryRecord>>,
        max_retries: u32,
        exported: &AtomicU64,
        dropped: &AtomicU64,
        errors: &AtomicU64,
        tag: &str,
    ) {
        let payload: Vec<&QueryRecord> = batch.iter().map(|r| r.as_ref()).collect();
        let mut backoff_ms = 300u64;
        for attempt in 0..max_retries {
            let mut req = client.post(url).json(&payload);
            if let Some(tok) = token.filter(|s| !s.trim().is_empty()) {
                req = req.bearer_auth(tok);
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    exported.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    batch.clear();
                    return;
                }
                Ok(resp) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                    let status = resp.status();
                    debug!(recorder = %tag, attempt, %status, "remote collector HTTP failure");
                    // Do NOT waste retries on permanent 4xx client errors (except 429 rate-limit).
                    if status.is_client_error() && status.as_u16() != 429 {
                        break;
                    }
                }
                Err(e) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                    debug!(recorder = %tag, attempt, error = %e, "remote collector send failed");
                }
            }
            if attempt + 1 < max_retries {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(5000);
            }
        }
        dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
        warn!(recorder = %tag, count = batch.len(), "dropped remote audit batch");
        batch.clear();
    }

    fn spawn_sqlite_worker(&self, mut rx: mpsc::Receiver<Arc<QueryRecord>>, path: String) -> JoinHandle<()> {
        let exported = self.exported_total.clone();
        let errors = self.export_errors.clone();
        let retention_days = self.retention_days.clamp(1, 3650);
        let tag = self.tag.clone();

        tokio::task::spawn_blocking(move || {
            if let Some(parent) = Path::new(&path).parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            let Ok(mut conn) = rusqlite::Connection::open(&path) else {
                warn!(recorder = %tag, path, "failed to open sqlite query log db");
                return;
            };
            let _ = conn.execute_batch(
                "PRAGMA busy_timeout=5000;
                 PRAGMA auto_vacuum=INCREMENTAL;
                 PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=NORMAL;
                 CREATE TABLE IF NOT EXISTS query_logs (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts TEXT NOT NULL,
                   client_ip TEXT NOT NULL,
                   protocol TEXT NOT NULL,
                   domain TEXT NOT NULL,
                   qtype TEXT NOT NULL,
                   rcode TEXT NOT NULL,
                   answers TEXT NOT NULL,
                   upstream TEXT,
                   cache_hit INTEGER NOT NULL,
                   blocked INTEGER NOT NULL,
                   latency_ms REAL NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_query_logs_ts ON query_logs(ts);",
            );

            let mut counter = 0u64;
            while let Some(rec) = rx.blocking_recv() {
                let mut batch = vec![rec];
                while batch.len() < 100 {
                    match rx.try_recv() {
                        Ok(item) => batch.push(item),
                        Err(_) => break,
                    }
                }
                if let Ok(tx) = conn.transaction() {
                    let mut ok = true;
                    for item in &batch {
                        let ans = item.answers.join(",");
                        if tx
                            .execute(
                                "INSERT INTO query_logs (ts, client_ip, protocol, domain, qtype, rcode, answers, upstream, cache_hit, blocked, latency_ms)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                                rusqlite::params![
                                    item.timestamp,
                                    item.client_ip,
                                    item.protocol,
                                    item.domain,
                                    item.qtype,
                                    item.rcode,
                                    ans,
                                    item.upstream,
                                    i32::from(item.cache_hit),
                                    i32::from(item.blocked),
                                    item.latency_ms,
                                ],
                            )
                            .is_err()
                        {
                            ok = false;
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if ok && tx.commit().is_ok() {
                        exported.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    }
                }
                counter += batch.len() as u64;
                if counter >= 5000 {
                    counter = 0;
                    // Canonical UTC Z timestamp matches inserted `to_rfc3339_opts(..., true)`.
                    let cutoff = (Utc::now() - chrono::Duration::days(retention_days as i64))
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                    // Batched delete avoids holding SQLite write lock for long stretches.
                    for _ in 0..5 {
                        match conn.execute(
                            "DELETE FROM query_logs WHERE id IN (SELECT id FROM query_logs WHERE ts < ?1 LIMIT 2000)",
                            [&cutoff],
                        ) {
                            Ok(n) if n < 2000 => break,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                    let _ = conn.execute_batch(
                        "PRAGMA incremental_vacuum(200); PRAGMA wal_checkpoint(PASSIVE);",
                    );
                }
            }
        })
    }
}

#[async_trait]
impl ActionPlugin for QueryRecorderAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "query_recorder"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn wraps_next(&self) -> bool {
        true
    }

    async fn start(&self) -> Result<()> {
        self.running.store(true, Ordering::Release);
        match self.storage.as_str() {
            "remote" => {
                if let Some(url) = self.remote_url.clone().filter(|s| !s.trim().is_empty()) {
                    let (tx, rx) = mpsc::channel(4096);
                    if let Ok(mut g) = self.export_tx.lock() {
                        *g = Some(tx);
                    }
                    let h = self.spawn_remote_worker(rx, url);
                    if let Ok(mut g) = self.worker_handle.lock() {
                        *g = Some(h);
                    }
                }
            }
            "sqlite" => {
                if let Some(path) = self.sqlite_path.clone().filter(|s| !s.trim().is_empty()) {
                    let (tx, rx) = mpsc::channel(4096);
                    if let Ok(mut g) = self.export_tx.lock() {
                        *g = Some(tx);
                    }
                    let h = self.spawn_sqlite_worker(rx, path);
                    if let Ok(mut g) = self.worker_handle.lock() {
                        *g = Some(h);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn stop(&self) {
        self.running.store(false, Ordering::Release);
        // Close sender first so worker drains pending batch and exits cleanly.
        if let Ok(mut g) = self.export_tx.lock() {
            *g = None;
        }
        let handle = self.worker_handle.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
        }
    }

    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep> {
        if self.enable_trace {
            ctx.trace_enabled = true;
        }
        let outcome = match next {
            Some(n) => n.run(ctx).await,
            None => Ok(ExecStep::Next),
        };

        let latency_ms = ctx.started_at.elapsed().as_secs_f64() * 1000.0;
        let domain = ctx.qname_normalized().to_string();
        let qtype = ctx
            .first_qtype()
            .map(|t| t.to_string())
            .unwrap_or_else(|| "UNKNOWN".into());
        let (rcode, answers, ede_codes) = if let Some(resp) = ctx.response.as_ref() {
            (
                resp.response_code().to_string(),
                extract_answer_ips(resp)
                    .into_iter()
                    .map(|ip| ip.to_string())
                    .collect(),
                get_ede_codes(resp),
            )
        } else if let Some(rc) = ctx.wire_rcode {
            let ans = ctx
                .wire_answer_summary
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| s.split(", ").map(ToOwned::to_owned).collect())
                .unwrap_or_default();
            (rc.to_string(), ans, Vec::new())
        } else {
            ("NO_RESP".into(), Vec::new(), Vec::new())
        };

        let rec = Arc::new(QueryRecord {
            id: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            client_ip: ctx.ingress.client_ip().to_string(),
            protocol: ctx.ingress.protocol.as_str().to_string(),
            listen_tag: ctx.ingress.listen_tag.to_string(),
            domain,
            qtype,
            rcode,
            answers,
            upstream: ctx.upstream_tag.as_ref().map(|s| s.to_string()),
            route: ctx.route_label.clone(),
            cache_hit: ctx.cache_hit,
            blocked: ctx.blocked,
            latency_ms: (latency_ms * 100.0).round() / 100.0,
            ede_codes,
            trace: ctx.trace.clone(),
        });

        {
            let mut g = self.ring.lock().unwrap_or_else(|e| e.into_inner());
            while g.len() >= self.ring_size {
                g.pop_front();
            }
            g.push_back(rec.clone());
        }
        let _ = self.sse_tx.send(rec.clone());

        if let Ok(g) = self.export_tx.lock()
            && let Some(tx) = g.as_ref()
            && tx.try_send(rec).is_err()
        {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }

        outcome
    }

    fn status_json(&self) -> Option<serde_json::Value> {
        Some(self.status())
    }
}

struct QueryRecorderFactory;
impl PluginFactory for QueryRecorderFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "query_recorder".into(),
            name_zh: "查询审计与实时日志 (query_recorder)".into(),
            category: PluginCategory::Action,
            group_zh: "审计与观测".into(),
            description_zh: "记录请求明细、命中轨迹与延迟；内置内存环形缓冲与 SSE 实时推送，可选非阻塞 SQLite（增量回收）或远端 HTTP 批量上报。".into(),
            default_args: serde_json::json!({
                "storage": "memory",
                "ring_size": 2000,
                "retention_days": 90,
                "enable_trace": true
            }),
            fields: vec![
                CatalogField {
                    key: "storage".into(),
                    label: "持久化模式".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("memory".into(), "仅内存环形缓冲 (memory)".into()),
                        ("sqlite".into(), "本地 SQLite (sqlite)".into()),
                        ("remote".into(), "远端 HTTP 收集器 (remote)".into()),
                    ],
                    placeholder: None,
                },
                CatalogField {
                    key: "ring_size".into(),
                    label: "内存环形容量".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("2000".into()),
                },
                CatalogField {
                    key: "remote_url".into(),
                    label: "远端上报 URL".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("http://192.168.1.10:9095/ingest".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: QueryRecorderArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("query_recorder '{}': {e}", spec.tag)))?;
        let ring_size = args.ring_size.clamp(64, 50_000);
        let mut ring = VecDeque::with_capacity(ring_size.min(4096));
        let mut max_id = 0u64;
        if let Some(stashed) = ctx.reload_stash.audit_tails.get(&spec.tag)
            && let Ok(items) = serde_json::from_value::<Vec<QueryRecord>>(stashed.clone())
        {
            for item in items {
                max_id = max_id.max(item.id);
                ring.push_back(Arc::new(item));
            }
        }
        let (sse_tx, _) = broadcast::channel(512);
        Ok(BuiltPlugin::Action(Arc::new(QueryRecorderAction {
            tag: spec.tag.clone(),
            storage: args.storage.trim().to_ascii_lowercase(),
            ring_size,
            sqlite_path: args.sqlite_path,
            retention_days: args.retention_days,
            remote_url: args.remote_url,
            remote_token: args.remote_token,
            remote_batch_size: args.remote_batch_size,
            remote_flush_ms: args.remote_flush_ms,
            remote_max_retries: args.remote_max_retries,
            enable_trace: args.enable_trace,
            seq: AtomicU64::new(max_id),
            ring: Arc::new(Mutex::new(ring)),
            sse_tx,
            export_tx: Mutex::new(None),
            worker_handle: Mutex::new(None),
            exported_total: Arc::new(AtomicU64::new(0)),
            dropped_total: Arc::new(AtomicU64::new(0)),
            export_errors: Arc::new(AtomicU64::new(0)),
            running: Arc::new(AtomicBool::new(false)),
        })))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(QueryRecorderFactory));
}
