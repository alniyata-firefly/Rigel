//! Query log store supporting:
//! - Live bounded memory ring + SSE broadcast
//! - Non-blocking SQLite WAL storage with composite indexes, multi-filter cursor pagination,
//!   batched retention pruning + incremental vacuum, and startup 24h summary recovery
//! - Non-blocking batched remote HTTP collector with exponential backoff

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use ipnet::IpNet;
use rigel_core::{
    LogStoreConfig, QueryContext, ReloadStash, RemoteLogTargetConfig, ServerStats, TimeSeriesPoint,
    TraceHop,
};
pub use rigel_core::QueryRecord;
use rigel_proto::{canonicalize_ip, extract_answer_ips, get_ede_codes};
use rigel_storage::{
    CompactLogRow, HourlyStatDelta, LogQueryFilter, QueryLogBackend, RemoteLogReaderSpec,
    SqliteMonthlyLogStore, SqliteStateStore, StateStore, VictoriaLogsClient, resolve_storage_dir,
};
use serde::Serialize;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

#[derive(Debug, Default)]
pub struct RecordQueryFilter {
    pub source: String, // "memory" | "sqlite"
    pub limit: usize,
    pub cursor_id: Option<u64>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub domain: Option<String>,
    pub client: Option<String>,
    pub qtype: Option<String>,
    pub rcode: Option<String>,
    pub only_blocked: bool,
}

#[derive(Debug, Serialize)]
pub struct RecordQueryPage {
    pub source: String,
    pub items: Vec<QueryRecord>,
    pub next_cursor_id: Option<u64>,
    pub total_hint: Option<u64>,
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

    fn matches(&self, client_ip_str: &str, device_name: Option<&str>) -> bool {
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
            Self::Substring(sub) => {
                client_ip_str.to_ascii_lowercase().contains(sub)
                    || device_name.is_some_and(|d| d.to_ascii_lowercase().contains(sub))
            }
        }
    }
}

#[derive(Debug)]
pub struct LogStoreResource {
    pub id: String,
    pub storage: String,
    pub local_mode: String,
    pub ring_size: usize,
    pub sqlite_path: Option<String>,
    pub retention_days: u32,
    pub restore_stats_on_start: bool,
    pub trace_persist_mode: String,
    pub slow_query_ms: f64,
    state_store: Option<Arc<SqliteStateStore>>,
    monthly_logs: Option<Arc<SqliteMonthlyLogStore>>,
    remote_reader: Option<Arc<VictoriaLogsClient>>,
    remote_targets: Vec<RemoteLogTargetConfig>,
    remote_url: Option<String>,
    remote_token: Option<String>,
    remote_batch_size: usize,
    remote_flush_ms: u64,
    remote_max_retries: u32,
    pub enable_trace: bool,
    seq: AtomicU64,
    ring: Arc<Mutex<VecDeque<Arc<QueryRecord>>>>,
    sse_tx: broadcast::Sender<Arc<QueryRecord>>,
    export_txs: Mutex<Vec<mpsc::Sender<Arc<QueryRecord>>>>,
    worker_handles: Mutex<Vec<JoinHandle<()>>>,
    exported_total: Arc<AtomicU64>,
    dropped_total: Arc<AtomicU64>,
    export_errors: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
}

impl LogStoreResource {
    pub fn build(cfg: &LogStoreConfig, stash: &ReloadStash) -> Self {
        let ring_size = cfg.ring_size.clamp(64, 50_000);
        let mut ring = VecDeque::with_capacity(ring_size.min(4096));
        let mut max_id = 0u64;
        if let Some(stashed) = stash.audit_tails.get(&cfg.id)
            && let Ok(items) = serde_json::from_value::<Vec<QueryRecord>>(stashed.clone())
        {
            for item in items {
                max_id = max_id.max(item.id);
                ring.push_back(Arc::new(item));
            }
        }
        let (sse_tx, _) = broadcast::channel(512);
        let local_mode = cfg.local_mode.trim().to_ascii_lowercase();
        let effective_sqlite = cfg
            .sqlite_path
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                if cfg.storage.eq_ignore_ascii_case("memory") || local_mode == "memory_only" {
                    None
                } else {
                    Some("data/queries.db".into())
                }
            });

        let (state_store, monthly_logs) = if let Some(ref p) = effective_sqlite {
            let (dir, legacy_file) = resolve_storage_dir(p);
            let st = match SqliteStateStore::open(&dir) {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    warn!(log_store = %cfg.id, error = %e, "failed to open state.db");
                    None
                }
            };
            let ml = if local_mode == "memory_only" {
                None
            } else {
                match SqliteMonthlyLogStore::open(&dir, legacy_file) {
                    Ok(s) => Some(Arc::new(s)),
                    Err(e) => {
                        warn!(log_store = %cfg.id, error = %e, "failed to open monthly logs db");
                        None
                    }
                }
            };
            (st, ml)
        } else {
            (None, None)
        };

        let remote_reader = cfg
            .remote_reader
            .as_ref()
            .filter(|r| !r.endpoint.trim().is_empty())
            .map(|r| {
                Arc::new(VictoriaLogsClient::new(
                    RemoteLogReaderSpec {
                        kind: r.kind.clone(),
                        endpoint: r.endpoint.clone(),
                        token: r.token.clone(),
                        headers: r.headers.clone(),
                        site: r.site.clone(),
                        node_id: r.node_id.clone(),
                    },
                    None,
                    4 * 1024 * 1024,
                ))
            });

        Self {
            id: cfg.id.clone(),
            storage: cfg.storage.trim().to_ascii_lowercase(),
            local_mode: if local_mode.is_empty() {
                "monthly_sqlite".into()
            } else {
                local_mode
            },
            ring_size,
            sqlite_path: effective_sqlite,
            retention_days: cfg.retention_days.clamp(1, 3650),
            restore_stats_on_start: cfg.restore_stats_on_start,
            trace_persist_mode: cfg.trace_persist_mode.trim().to_ascii_lowercase(),
            slow_query_ms: cfg.slow_query_ms.max(0.0),
            state_store,
            monthly_logs,
            remote_reader,
            remote_targets: cfg.remote_targets.clone(),
            remote_url: cfg.remote_url.clone(),
            remote_token: cfg.remote_token.clone(),
            remote_batch_size: cfg.remote_batch_size,
            remote_flush_ms: cfg.remote_flush_ms,
            remote_max_retries: cfg.remote_max_retries,
            enable_trace: cfg.enable_trace,
            seq: AtomicU64::new(max_id),
            ring: Arc::new(Mutex::new(ring)),
            sse_tx,
            export_txs: Mutex::new(Vec::new()),
            worker_handles: Mutex::new(Vec::new()),
            exported_total: Arc::new(AtomicU64::new(0)),
            dropped_total: Arc::new(AtomicU64::new(0)),
            export_errors: Arc::new(AtomicU64::new(0)),
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn state_store(&self) -> Option<Arc<dyn StateStore>> {
        self.state_store
            .as_ref()
            .map(|s| s.clone() as Arc<dyn StateStore>)
    }

    pub fn record(&self, ctx: &QueryContext) {
        let latency_ms = ctx.started_at.elapsed().as_secs_f64() * 1000.0;
        let domain = ctx.qname_normalized().to_string();
        let qtype = ctx
            .first_qtype()
            .map(|t| t.to_string())
            .unwrap_or_else(|| "UNKNOWN".into());
        let (rcode, answers, ede_codes) = if ctx.drop_response {
            ("DROPPED".into(), Vec::new(), Vec::new())
        } else if let Some(resp) = ctx.response.as_ref() {
            (
                rigel_proto::response_code_mnemonic(resp.response_code()),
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
            (rigel_proto::response_code_mnemonic(rc), ans, Vec::new())
        } else {
            ("NO_RESP".into(), Vec::new(), Vec::new())
        };

        let rec = Arc::new(QueryRecord {
            id: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            client_ip: ctx.ingress.client_ip().to_string(),
            device_name: ctx.device_name.as_ref().map(|s| s.to_string()),
            protocol: ctx.ingress.protocol.as_str().to_string(),
            listener_id: ctx.ingress.listener_id.to_string(),
            domain,
            qtype,
            rcode,
            answers,
            upstream: ctx.upstream_id.as_ref().map(|s| s.to_string()),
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

        if let Ok(g) = self.export_txs.lock() {
            for tx in g.iter() {
                if tx.try_send(rec.clone()).is_err() {
                    self.dropped_total.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<QueryRecord>> {
        self.sse_tx.subscribe()
    }

    /// Query daily aggregated time-series buckets from `state.db` `stats_hourly` (<1ms even on
    /// multi-million-row log stores), falling back to legacy single-file SQLite when empty.
    pub async fn query_daily_timeseries(&self, days: u32) -> Vec<TimeSeriesPoint> {
        let count = days.clamp(1, 90) as usize;
        let mut base = build_empty_daily_series(count);
        if let Some(ref st) = self.state_store {
            let now_ms = Utc::now().timestamp_millis();
            let since_ms = (Utc::now() - chrono::Duration::days(count as i64)).timestamp_millis();
            if let Ok(rows) = st.query_hourly_series(since_ms, now_ms).await
                && !rows.is_empty()
            {
                let mut by_day: HashMap<u64, (u64, u64, u64, u64, f64)> = HashMap::new();
                for r in rows {
                    let day_secs = ((r.bucket_hour_ms / 1000).max(0) as u64 / 86400) * 86400;
                    let ent = by_day.entry(day_secs).or_insert((0, 0, 0, 0, 0.0));
                    ent.0 += r.total;
                    ent.1 += r.cache_hits;
                    ent.2 += r.blocked;
                    ent.3 += r.errors;
                    ent.4 += r.latency_sum_ms;
                }
                for pt in &mut base {
                    if let Some(&(tot, hits, blk, errs, lat_sum)) = by_day.get(&pt.bucket_unix) {
                        pt.total = tot;
                        pt.cache_hits = hits;
                        pt.blocked = blk;
                        pt.errors = errs;
                        pt.avg_latency_ms = if tot > 0 {
                            ((lat_sum / tot as f64) * 100.0).round() / 100.0
                        } else {
                            0.0
                        };
                    }
                }
                return base;
            }
        }
        let Some(path) = self.sqlite_path.clone().filter(|s| !s.trim().is_empty()) else {
            return base;
        };
        tokio::task::spawn_blocking(move || query_sqlite_daily_timeseries(&path, count))
            .await
            .unwrap_or(base)
    }

    pub async fn query_records(&self, filter: RecordQueryFilter) -> RecordQueryPage {
        if (filter.source.eq_ignore_ascii_case("remote")
            || filter.source.eq_ignore_ascii_case("victorialogs"))
            && let Some(ref reader) = self.remote_reader
        {
            let qf = LogQueryFilter {
                limit: filter.limit,
                cursor_ts_ms: None,
                cursor_id: filter.cursor_id,
                since: filter.since.clone(),
                until: filter.until.clone(),
                domain: filter.domain.clone(),
                client: filter.client.clone(),
                qtype: filter.qtype.clone(),
                rcode: filter.rcode.clone(),
                only_blocked: filter.only_blocked,
            };
            if let Ok(page) = reader.query_page(&qf).await {
                return RecordQueryPage {
                    source: page.source,
                    items: page.items,
                    next_cursor_id: page.next_cursor_id,
                    total_hint: page.total_hint,
                };
            }
        }

        if filter.source.eq_ignore_ascii_case("sqlite") {
            if let Some(ref monthly) = self.monthly_logs {
                let qf = LogQueryFilter {
                    limit: filter.limit,
                    cursor_ts_ms: None,
                    cursor_id: filter.cursor_id,
                    since: filter.since.clone(),
                    until: filter.until.clone(),
                    domain: filter.domain.clone(),
                    client: filter.client.clone(),
                    qtype: filter.qtype.clone(),
                    rcode: filter.rcode.clone(),
                    only_blocked: filter.only_blocked,
                };
                if let Ok(page) = monthly.query_page(&qf).await {
                    return RecordQueryPage {
                        source: page.source,
                        items: page.items,
                        next_cursor_id: page.next_cursor_id,
                        total_hint: page.total_hint,
                    };
                }
            } else if let Some(path) = self.sqlite_path.clone().filter(|s| !s.trim().is_empty()) {
                return tokio::task::spawn_blocking(move || query_sqlite_page(&path, &filter))
                    .await
                    .unwrap_or_else(|_| RecordQueryPage {
                        source: "sqlite".into(),
                        items: Vec::new(),
                        next_cursor_id: None,
                        total_hint: None,
                    });
            }
        }

        let dom = filter.domain.as_deref().map(|s| s.trim().to_ascii_lowercase());
        let qtype_f = filter.qtype.as_deref().map(|s| s.trim().to_ascii_uppercase());
        let rcode_f = filter.rcode.as_deref().map(|s| s.trim().to_ascii_uppercase());
        let client_matcher = ClientMatcher::from_filter(filter.client.as_deref());
        let limit = filter.limit.clamp(1, self.ring_size.min(500));

        let guard = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let items: Vec<QueryRecord> = guard
            .iter()
            .rev()
            .filter(|r| filter.cursor_id.is_none_or(|cid| r.id < cid))
            .filter(|r| !filter.only_blocked || r.blocked)
            .filter(|r| {
                dom.as_deref()
                    .filter(|s| !s.is_empty())
                    .is_none_or(|d| r.domain.contains(d))
            })
            .filter(|r| {
                qtype_f
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .is_none_or(|q| r.qtype.eq_ignore_ascii_case(q))
            })
            .filter(|r| {
                rcode_f
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .is_none_or(|c| r.rcode.eq_ignore_ascii_case(c))
            })
            .filter(|r| client_matcher.matches(&r.client_ip, r.device_name.as_deref()))
            .take(limit)
            .map(|r| (**r).clone())
            .collect();
        let next_cursor_id = if items.len() == limit {
            items.last().map(|r| r.id)
        } else {
            None
        };
        RecordQueryPage {
            source: "memory".into(),
            items,
            next_cursor_id,
            total_hint: Some(guard.len() as u64),
        }
    }

    pub async fn start(&self, stats: Arc<ServerStats>) {
        self.running.store(true, Ordering::Release);
        let mut txs = Vec::new();
        let mut handles = Vec::new();

        // 1. Start local SQLite state.db rollup + monthly log shard writer.
        if self.state_store.is_some() || self.monthly_logs.is_some() {
            if self.restore_stats_on_start {
                let mut restored = false;
                if let Some(ref st) = self.state_store {
                    let now_ms = Utc::now().timestamp_millis();
                    let since_ms = (Utc::now() - chrono::Duration::hours(24)).timestamp_millis();
                    if let Ok(rows) = st.query_hourly_series(since_ms, now_ms).await
                        && !rows.is_empty()
                    {
                        let mut tot = 0u64;
                        let mut hits = 0u64;
                        let mut blk = 0u64;
                        let mut errs = 0u64;
                        let mut lat_sum = 0.0f64;
                        for r in &rows {
                            tot += r.total;
                            hits += r.cache_hits;
                            blk += r.blocked;
                            errs += r.errors;
                            lat_sum += r.latency_sum_ms;
                        }
                        if tot > 0 {
                            stats.restore_summary(
                                tot,
                                hits,
                                blk,
                                errs,
                                lat_sum / tot as f64,
                                HashMap::new(),
                                HashMap::new(),
                                HashMap::new(),
                                Vec::new(),
                                Vec::new(),
                            );
                            let pts: Vec<TimeSeriesPoint> = rows
                                .iter()
                                .map(|r| TimeSeriesPoint {
                                    bucket_unix: (r.bucket_hour_ms / 1000).max(0) as u64,
                                    total: r.total,
                                    cache_hits: r.cache_hits,
                                    blocked: r.blocked,
                                    errors: r.errors,
                                    avg_latency_ms: if r.total > 0 {
                                        ((r.latency_sum_ms / r.total as f64) * 100.0).round()
                                            / 100.0
                                    } else {
                                        0.0
                                    },
                                })
                                .collect();
                            stats.restore_timeseries_hourly(pts);
                            restored = true;
                        }
                    }
                }
                if !restored
                    && let Some(path) = self.sqlite_path.clone().filter(|s| !s.trim().is_empty())
                {
                    let st = stats.clone();
                    let _ =
                        tokio::task::spawn_blocking(move || restore_sqlite_stats(&path, &st)).await;
                }
            }
            let (tx, rx) = mpsc::channel(4096);
            txs.push(tx);
            handles.push(self.spawn_storage_worker(rx));
        } else if let Some(path) = self.sqlite_path.clone().filter(|s| !s.trim().is_empty()) {
            if self.restore_stats_on_start {
                let p = path.clone();
                let st = stats.clone();
                let _ = tokio::task::spawn_blocking(move || restore_sqlite_stats(&p, &st)).await;
            }
            let (tx, rx) = mpsc::channel(4096);
            txs.push(tx);
            handles.push(self.spawn_sqlite_worker(rx, path));
        }

        // 2. Start all enabled multi-protocol remote targets in parallel (Syslog UDP/TCP/TLS, HTTP JSON, JSONL).
        for target in &self.remote_targets {
            if !target.enabled || target.endpoint.trim().is_empty() {
                continue;
            }
            let (tx, rx) = mpsc::channel(4096);
            txs.push(tx);
            handles.push(self.spawn_target_worker(rx, target.clone()));
        }

        // 3. Legacy single `remote_url` support.
        if self.remote_targets.is_empty()
            && let Some(url) = self.remote_url.clone().filter(|s| !s.trim().is_empty())
        {
            let (tx, rx) = mpsc::channel(4096);
            txs.push(tx);
            handles.push(self.spawn_remote_worker(rx, url));
        }

        if let Ok(mut g) = self.export_txs.lock() {
            *g = txs;
        }
        if let Ok(mut g) = self.worker_handles.lock() {
            *g = handles;
        }
    }

    pub async fn stop(&self) {
        self.running.store(false, Ordering::Release);
        if let Ok(mut g) = self.export_txs.lock() {
            g.clear();
        }
        let handles: Vec<JoinHandle<()>> = self
            .worker_handles
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
        }
        if let Some(ref st) = self.state_store {
            st.checkpoint().await;
        }
        if let Some(ref ml) = self.monthly_logs {
            ml.shutdown().await;
        }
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

    pub fn status_json(&self) -> serde_json::Value {
        let ring_len = self.ring.lock().map(|g| g.len()).unwrap_or(0);
        serde_json::json!({
            "id": self.id,
            "storage": self.storage,
            "local_mode": self.local_mode,
            "trace_persist_mode": self.trace_persist_mode,
            "sqlite_path": self.sqlite_path,
            "state_db_path": self.state_store.as_ref().map(|s| s.db_path().display().to_string()),
            "ring_len": ring_len,
            "ring_size": self.ring_size,
            "sqlite_enabled": self.sqlite_path.as_deref().is_some_and(|s| !s.is_empty()),
            "remote_reader_enabled": self.remote_reader.is_some(),
            "remote_targets_active": self.remote_targets.iter().filter(|t| t.enabled).count(),
            "exported_total": self.exported_total.load(Ordering::Relaxed),
            "dropped_total": self.dropped_total.load(Ordering::Relaxed),
            "export_errors": self.export_errors.load(Ordering::Relaxed),
        })
    }

    fn spawn_storage_worker(&self, mut rx: mpsc::Receiver<Arc<QueryRecord>>) -> JoinHandle<()> {
        let state_store = self.state_store.clone();
        let monthly_logs = self.monthly_logs.clone();
        let exported = self.exported_total.clone();
        let errors = self.export_errors.clone();
        let retention_days = self.retention_days;
        let trace_mode = self.trace_persist_mode.clone();
        let slow_ms = self.slow_query_ms;

        tokio::spawn(async move {
            let mut since_retention = 0u64;
            while let Some(first) = rx.recv().await {
                let mut batch = vec![first];
                while batch.len() < 200 {
                    match rx.try_recv() {
                        Ok(item) => batch.push(item),
                        Err(_) => break,
                    }
                }

                let mut compact_rows = Vec::with_capacity(batch.len());
                let mut hourly: HashMap<i64, HourlyStatDelta> = HashMap::new();
                for rec in &batch {
                    let persist_trace = match trace_mode.as_str() {
                        "all" => true,
                        "none" => false,
                        _ => {
                            rec.blocked
                                || rec.rcode == "SERVFAIL"
                                || rec.rcode == "REFUSED"
                                || rec.latency_ms >= slow_ms
                        }
                    };
                    let row = CompactLogRow::from_query_record(rec, persist_trace);
                    let hour_ms = (row.ts_ms / 3_600_000) * 3_600_000;
                    let ent = hourly.entry(hour_ms).or_insert(HourlyStatDelta {
                        bucket_hour_ms: hour_ms,
                        total: 0,
                        cache_hits: 0,
                        blocked: 0,
                        errors: 0,
                        latency_sum_ms: 0.0,
                    });
                    ent.total += 1;
                    if rec.cache_hit {
                        ent.cache_hits += 1;
                    }
                    if rec.blocked {
                        ent.blocked += 1;
                    }
                    if rec.rcode == "SERVFAIL" {
                        ent.errors += 1;
                    }
                    ent.latency_sum_ms += rec.latency_ms;
                    compact_rows.push(row);
                }

                if let Some(ref ml) = monthly_logs {
                    match ml.append_batch(&compact_rows).await {
                        Ok(n) => {
                            exported.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        Err(_) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }

                if let Some(ref st) = state_store {
                    let deltas: Vec<HourlyStatDelta> = hourly.into_values().collect();
                    if st.upsert_hourly_stats(&deltas).await.is_err() {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }

                since_retention += batch.len() as u64;
                if since_retention >= 5000 {
                    since_retention = 0;
                    if let Some(ref ml) = monthly_logs {
                        let _ = ml.enforce_retention(retention_days).await;
                    }
                    if let Some(ref st) = state_store {
                        let cutoff_ms = (Utc::now()
                            - chrono::Duration::days(retention_days as i64))
                        .timestamp_millis();
                        let _ = st.prune_closed_routes(cutoff_ms).await;
                    }
                }
            }
        })
    }

    fn spawn_target_worker(
        &self,
        mut rx: mpsc::Receiver<Arc<QueryRecord>>,
        target: RemoteLogTargetConfig,
    ) -> JoinHandle<()> {
        let exported = self.exported_total.clone();
        let dropped = self.dropped_total.clone();
        let errors = self.export_errors.clone();
        let running = self.running.clone();
        let id = self.id.clone();

        tokio::spawn(async move {
            let kind = target.kind.trim().to_ascii_lowercase();
            match kind.as_str() {
                "syslog_udp" => {
                    let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
                        errors.fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    while let Some(rec) = rx.recv().await {
                        let line = format_syslog_line(&rec, &target);
                        if sock.send_to(line.as_bytes(), target.endpoint.trim()).await.is_ok() {
                            exported.fetch_add(1, Ordering::Relaxed);
                        } else {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                "syslog_tcp" => {
                    use tokio::io::AsyncWriteExt;
                    let mut stream: Option<tokio::net::TcpStream> = None;
                    while let Some(rec) = rx.recv().await {
                        if stream.is_none() {
                            stream = tokio::time::timeout(
                                Duration::from_secs(3),
                                tokio::net::TcpStream::connect(target.endpoint.trim()),
                            )
                            .await
                            .ok()
                            .and_then(|r| r.ok());
                        }
                        let Some(s) = stream.as_mut() else {
                            errors.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let payload = frame_syslog_stream(&format_syslog_line(&rec, &target), target.octet_counting);
                        if s.write_all(payload.as_bytes()).await.is_ok() {
                            exported.fetch_add(1, Ordering::Relaxed);
                        } else {
                            errors.fetch_add(1, Ordering::Relaxed);
                            stream = None;
                        }
                    }
                }
                "syslog_tls" => {
                    use tokio::io::AsyncWriteExt;
                    let mut root_store = rustls::RootCertStore::empty();
                    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                    let tls_cfg = Arc::new(
                        rustls::ClientConfig::builder()
                            .with_root_certificates(root_store)
                            .with_no_client_auth(),
                    );
                    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                    let endpoint = target.endpoint.trim().to_string();
                    let host = endpoint
                        .rsplit_once(':')
                        .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
                        .unwrap_or(&endpoint)
                        .to_string();
                    let mut stream: Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> = None;
                    while let Some(rec) = rx.recv().await {
                        if stream.is_none()
                            && let Ok(Ok(tcp)) = tokio::time::timeout(
                                Duration::from_secs(3),
                                tokio::net::TcpStream::connect(&endpoint),
                            )
                            .await
                            && let Ok(server_name) =
                                rustls::pki_types::ServerName::try_from(host.clone())
                            && let Ok(Ok(tls)) = tokio::time::timeout(
                                Duration::from_secs(3),
                                connector.connect(server_name, tcp),
                            )
                            .await
                        {
                            stream = Some(tls);
                        }
                        let Some(s) = stream.as_mut() else {
                            errors.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let payload = frame_syslog_stream(&format_syslog_line(&rec, &target), target.octet_counting);
                        if s.write_all(payload.as_bytes()).await.is_ok() {
                            exported.fetch_add(1, Ordering::Relaxed);
                        } else {
                            errors.fetch_add(1, Ordering::Relaxed);
                            stream = None;
                        }
                    }
                }
                "victorialogs" => {
                    let vl = VictoriaLogsClient::new(
                        RemoteLogReaderSpec {
                            kind: "victorialogs".into(),
                            endpoint: target.endpoint.clone(),
                            token: target.token.clone(),
                            headers: target.headers.clone(),
                            site: target.site.clone(),
                            node_id: target.node_id.clone(),
                        },
                        target.spool_path.as_deref().map(std::path::PathBuf::from),
                        16 * 1024 * 1024,
                    );
                    let batch_size = target.batch_size.clamp(1, 2000);
                    let flush_dur = Duration::from_millis(target.flush_ms.clamp(200, 30_000));
                    let mut batch: Vec<QueryRecord> = Vec::with_capacity(batch_size);
                    let mut ticker = tokio::time::interval(flush_dur);
                    loop {
                        tokio::select! {
                            maybe = rx.recv() => {
                                match maybe {
                                    Some(rec) => {
                                        batch.push((*rec).clone());
                                        if batch.len() >= batch_size {
                                            match vl.push_batch(&batch).await {
                                                Ok(()) => { exported.fetch_add(batch.len() as u64, Ordering::Relaxed); }
                                                Err(_) => { errors.fetch_add(1, Ordering::Relaxed); }
                                            }
                                            batch.clear();
                                        }
                                    }
                                    None => {
                                        if !batch.is_empty() {
                                            let _ = vl.push_batch(&batch).await;
                                        }
                                        break;
                                    }
                                }
                            }
                            _ = ticker.tick() => {
                                if !batch.is_empty() {
                                    match vl.push_batch(&batch).await {
                                        Ok(()) => { exported.fetch_add(batch.len() as u64, Ordering::Relaxed); }
                                        Err(_) => { errors.fetch_add(1, Ordering::Relaxed); }
                                    }
                                    batch.clear();
                                }
                                if !running.load(Ordering::Acquire) {
                                    break;
                                }
                            }
                        }
                    }
                }
                "jsonl_file" => {
                    use tokio::io::AsyncWriteExt;
                    let path = target.endpoint.trim().to_string();
                    if let Some(parent) = Path::new(&path).parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let _ = tokio::fs::create_dir_all(parent).await;
                    }
                    let Ok(mut file) = tokio::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                        .await
                    else {
                        errors.fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    while let Some(rec) = rx.recv().await {
                        if let Ok(mut line) = serde_json::to_string(&*rec) {
                            line.push('\n');
                            if file.write_all(line.as_bytes()).await.is_ok() {
                                exported.fetch_add(1, Ordering::Relaxed);
                            } else {
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                _ => {
                    // http_json batched POST with optional Bearer token + custom headers
                    let Ok(client) = reqwest::Client::builder()
                        .connect_timeout(Duration::from_secs(3))
                        .timeout(Duration::from_secs(5))
                        .use_rustls_tls()
                        .build()
                    else {
                        return;
                    };
                    let batch_size = target.batch_size.clamp(1, 2000);
                    let flush_interval = Duration::from_millis(target.flush_ms.clamp(200, 60_000));
                    let mut batch: Vec<Arc<QueryRecord>> = Vec::with_capacity(batch_size);
                    let mut ticker = tokio::time::interval(flush_interval);
                    loop {
                        tokio::select! {
                            maybe = rx.recv() => {
                                match maybe {
                                    Some(rec) => {
                                        batch.push(rec);
                                        if batch.len() >= batch_size {
                                            flush_remote_with_headers(&client, &target.endpoint, target.token.as_deref(), &target.headers, &mut batch, 3, &exported, &dropped, &errors, &id).await;
                                        }
                                    }
                                    None => {
                                        if !batch.is_empty() {
                                            flush_remote_with_headers(&client, &target.endpoint, target.token.as_deref(), &target.headers, &mut batch, 3, &exported, &dropped, &errors, &id).await;
                                        }
                                        break;
                                    }
                                }
                            }
                            _ = ticker.tick() => {
                                if !batch.is_empty() {
                                    flush_remote_with_headers(&client, &target.endpoint, target.token.as_deref(), &target.headers, &mut batch, 3, &exported, &dropped, &errors, &id).await;
                                }
                                if !running.load(Ordering::Acquire) && rx.is_closed() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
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
        let id = self.id.clone();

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
                                    flush_remote(&client, &url, token.as_deref(), &mut batch, max_retries, &exported, &dropped, &errors, &id).await;
                                }
                            }
                            None => {
                                if !batch.is_empty() {
                                    flush_remote(&client, &url, token.as_deref(), &mut batch, max_retries, &exported, &dropped, &errors, &id).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !batch.is_empty() {
                            flush_remote(&client, &url, token.as_deref(), &mut batch, max_retries, &exported, &dropped, &errors, &id).await;
                        }
                        if !running.load(Ordering::Acquire) && rx.is_closed() {
                            break;
                        }
                    }
                }
            }
        })
    }

    fn spawn_sqlite_worker(&self, mut rx: mpsc::Receiver<Arc<QueryRecord>>, path: String) -> JoinHandle<()> {
        let exported = self.exported_total.clone();
        let errors = self.export_errors.clone();
        let retention_days = self.retention_days;
        let id = self.id.clone();

        tokio::task::spawn_blocking(move || {
            if let Some(parent) = Path::new(&path).parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            let Ok(mut conn) = rusqlite::Connection::open(&path) else {
                warn!(log_store = %id, path, "failed to open sqlite query log db");
                return;
            };
            init_sqlite_schema(&conn);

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
                        let trace_json = serde_json::to_string(&item.trace).unwrap_or_default();
                        if tx
                            .execute(
                                "INSERT INTO query_logs (ts, client_ip, device_name, protocol, listener_id, domain, qtype, rcode, answers, upstream, route, cache_hit, blocked, latency_ms, trace_json)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                                rusqlite::params![
                                    item.timestamp,
                                    item.client_ip,
                                    item.device_name,
                                    item.protocol,
                                    item.listener_id,
                                    item.domain,
                                    item.qtype,
                                    item.rcode,
                                    ans,
                                    item.upstream,
                                    item.route,
                                    i32::from(item.cache_hit),
                                    i32::from(item.blocked),
                                    item.latency_ms,
                                    trace_json,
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
                    let cutoff = (Utc::now() - chrono::Duration::days(retention_days as i64))
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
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

fn init_sqlite_schema(conn: &rusqlite::Connection) {
    let _ = conn.execute_batch(
        "PRAGMA busy_timeout=5000;
         PRAGMA auto_vacuum=INCREMENTAL;
         PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS query_logs (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           ts TEXT NOT NULL,
           client_ip TEXT NOT NULL,
           device_name TEXT,
           protocol TEXT NOT NULL,
           listener_id TEXT NOT NULL DEFAULT '',
           domain TEXT NOT NULL,
           qtype TEXT NOT NULL,
           rcode TEXT NOT NULL,
           answers TEXT NOT NULL,
           upstream TEXT,
           route TEXT,
           cache_hit INTEGER NOT NULL,
           blocked INTEGER NOT NULL,
           latency_ms REAL NOT NULL,
           trace_json TEXT NOT NULL DEFAULT '[]'
         );
         CREATE INDEX IF NOT EXISTS idx_query_logs_ts ON query_logs(ts DESC);
         CREATE INDEX IF NOT EXISTS idx_query_logs_domain_ts ON query_logs(domain, ts DESC);
         CREATE INDEX IF NOT EXISTS idx_query_logs_client_ts ON query_logs(client_ip, ts DESC);",
    );
}

fn query_sqlite_page(path: &str, filter: &RecordQueryFilter) -> RecordQueryPage {
    let Ok(conn) = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return RecordQueryPage {
            source: "sqlite".into(),
            items: Vec::new(),
            next_cursor_id: None,
            total_hint: None,
        };
    };
    let _ = conn.busy_timeout(Duration::from_secs(3));

    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(cid) = filter.cursor_id {
        clauses.push("id < ?".into());
        params.push(rusqlite::types::Value::Integer(cid as i64));
    }
    if let Some(since) = filter.since.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("ts >= ?".into());
        params.push(rusqlite::types::Value::Text(since.trim().to_string()));
    }
    if let Some(until) = filter.until.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("ts <= ?".into());
        params.push(rusqlite::types::Value::Text(until.trim().to_string()));
    }
    if let Some(dom) = filter.domain.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("domain LIKE ?".into());
        params.push(rusqlite::types::Value::Text(format!(
            "%{}%",
            dom.trim().to_ascii_lowercase()
        )));
    }
    if let Some(cli) = filter.client.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("(client_ip LIKE ? OR IFNULL(device_name, '') LIKE ?)".into());
        let pat = format!("%{}%", cli.trim());
        params.push(rusqlite::types::Value::Text(pat.clone()));
        params.push(rusqlite::types::Value::Text(pat));
    }
    if let Some(qt) = filter.qtype.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("UPPER(qtype) = ?".into());
        params.push(rusqlite::types::Value::Text(qt.trim().to_ascii_uppercase()));
    }
    if let Some(rc) = filter.rcode.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("UPPER(rcode) = ?".into());
        params.push(rusqlite::types::Value::Text(rc.trim().to_ascii_uppercase()));
    }
    if filter.only_blocked {
        clauses.push("blocked = 1".into());
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let limit = filter.limit.clamp(1, 500);
    let sql = format!(
        "SELECT id, ts, client_ip, device_name, protocol, listener_id, domain, qtype, rcode, answers, upstream, route, cache_hit, blocked, latency_ms, trace_json
         FROM query_logs {where_sql} ORDER BY id DESC LIMIT {}",
        limit + 1
    );

    let mut items = Vec::new();
    if let Ok(mut stmt) = conn.prepare(&sql) {
        let param_refs: Vec<&dyn rusqlite::ToSql> =
            params.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        if let Ok(rows) = stmt.query_map(param_refs.as_slice(), |row| {
            let ans_str: String = row.get(9)?;
            let answers = ans_str
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            let trace_str: String = row.get::<_, String>(15).unwrap_or_default();
            let trace: Vec<TraceHop> = serde_json::from_str(&trace_str).unwrap_or_default();
            Ok(QueryRecord {
                id: row.get::<_, i64>(0)? as u64,
                timestamp: row.get(1)?,
                client_ip: row.get(2)?,
                device_name: row.get(3)?,
                protocol: row.get(4)?,
                listener_id: row.get(5)?,
                domain: row.get(6)?,
                qtype: row.get(7)?,
                rcode: row.get(8)?,
                answers,
                upstream: row.get(10)?,
                route: row.get(11)?,
                cache_hit: row.get::<_, i32>(12)? != 0,
                blocked: row.get::<_, i32>(13)? != 0,
                latency_ms: row.get(14)?,
                ede_codes: Vec::new(),
                trace,
            })
        }) {
            for r in rows.flatten() {
                items.push(r);
            }
        }
    }

    let has_more = items.len() > limit;
    if has_more {
        items.truncate(limit);
    }
    let next_cursor_id = if has_more {
        items.last().map(|r| r.id)
    } else {
        None
    };

    RecordQueryPage {
        source: "sqlite".into(),
        items,
        next_cursor_id,
        total_hint: None,
    }
}

fn restore_sqlite_stats(path: &str, stats: &ServerStats) {
    if !Path::new(path).is_file() {
        return;
    }
    let Ok(conn) = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return;
    };
    let since = (Utc::now() - chrono::Duration::hours(24))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let summary = conn.query_row(
        "SELECT COUNT(*), IFNULL(SUM(cache_hit),0), IFNULL(SUM(blocked),0),
                IFNULL(SUM(CASE WHEN rcode='SERVFAIL' THEN 1 ELSE 0 END),0),
                IFNULL(AVG(latency_ms),0.0)
         FROM query_logs WHERE ts >= ?1",
        [&since],
        |row| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, i64>(1)? as u64,
                row.get::<_, i64>(2)? as u64,
                row.get::<_, i64>(3)? as u64,
                row.get::<_, f64>(4)?,
            ))
        },
    );
    let Ok((total, hits, blocked, errors, avg_ms)) = summary else {
        return;
    };
    if total == 0 {
        return;
    }

    let read_group = |sql: &str| -> HashMap<String, u64> {
        let mut map = HashMap::new();
        if let Ok(mut stmt) = conn.prepare(sql)
            && let Ok(rows) = stmt.query_map([&since], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
            })
        {
            for (k, v) in rows.flatten() {
                map.insert(k, v);
            }
        }
        map
    };

    let read_top = |sql: &str| -> Vec<(String, u64)> {
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(sql)
            && let Ok(rows) = stmt.query_map([&since], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
            })
        {
            for pair in rows.flatten() {
                out.push(pair);
            }
        }
        out
    };

    let rcodes = read_group("SELECT rcode, COUNT(*) FROM query_logs WHERE ts >= ?1 GROUP BY rcode");
    let qtypes = read_group("SELECT qtype, COUNT(*) FROM query_logs WHERE ts >= ?1 GROUP BY qtype");
    let protos =
        read_group("SELECT protocol, COUNT(*) FROM query_logs WHERE ts >= ?1 GROUP BY protocol");
    let top_domains = read_top(
        "SELECT domain, COUNT(*) AS c FROM query_logs WHERE ts >= ?1 GROUP BY domain ORDER BY c DESC LIMIT 15",
    );
    let top_clients = read_top(
        "SELECT client_ip, COUNT(*) AS c FROM query_logs WHERE ts >= ?1 GROUP BY client_ip ORDER BY c DESC LIMIT 15",
    );

    stats.restore_summary(
        total,
        hits,
        blocked,
        errors,
        avg_ms,
        rcodes,
        qtypes,
        protos,
        top_domains,
        top_clients,
    );

    // Restore 24h hourly time-series buckets for AdGuard-style overview trend charts.
    let mut hourly = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT substr(ts, 1, 13) AS hr,
                COUNT(*),
                IFNULL(SUM(cache_hit), 0),
                IFNULL(SUM(blocked), 0),
                IFNULL(SUM(CASE WHEN rcode='SERVFAIL' THEN 1 ELSE 0 END), 0),
                IFNULL(AVG(latency_ms), 0.0)
         FROM query_logs
         WHERE ts >= ?1
         GROUP BY hr
         ORDER BY hr ASC",
    ) && let Ok(rows) = stmt.query_map([&since], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
            r.get::<_, i64>(3)? as u64,
            r.get::<_, i64>(4)? as u64,
            r.get::<_, f64>(5)?,
        ))
    }) {
        for (hr, t, h, b, e, lat) in rows.flatten() {
            let iso = format!("{hr}:00:00Z");
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&iso) {
                hourly.push(TimeSeriesPoint {
                    bucket_unix: dt.timestamp().max(0) as u64,
                    total: t,
                    cache_hits: h,
                    blocked: b,
                    errors: e,
                    avg_latency_ms: (lat * 100.0).round() / 100.0,
                });
            }
        }
    }
    stats.restore_timeseries_hourly(hourly);
}

fn format_syslog_line(rec: &QueryRecord, target: &RemoteLogTargetConfig) -> String {
    let pri = (target.facility.min(23) as u16) * 8 + if rec.blocked { 5 } else { 6 };
    let app = if target.app_name.trim().is_empty() {
        "rigel"
    } else {
        target.app_name.trim()
    };
    let fmt = target.format.trim().to_ascii_lowercase();
    let body = if fmt == "json" {
        serde_json::to_string(rec).unwrap_or_default()
    } else {
        format!(
            "client={} proto={} qname={} qtype={} rcode={} cache={} blocked={} latency_ms={:.2} upstream={}",
            rec.client_ip,
            rec.protocol,
            rec.domain,
            rec.qtype,
            rec.rcode,
            rec.cache_hit,
            rec.blocked,
            rec.latency_ms,
            rec.upstream.as_deref().unwrap_or("-")
        )
    };
    if fmt == "rfc3164" {
        let ts = Utc::now().format("%b %e %H:%M:%S");
        format!("<{pri}>{ts} rigel {app}: {body}")
    } else {
        format!("<{pri}>1 {} rigel {app} - dns - {body}", rec.timestamp)
    }
}

fn frame_syslog_stream(line: &str, octet_counting: bool) -> String {
    if octet_counting {
        format!("{} {line}", line.len())
    } else {
        format!("{line}\n")
    }
}

#[allow(clippy::too_many_arguments)]
async fn flush_remote_with_headers(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    headers: &HashMap<String, String>,
    batch: &mut Vec<Arc<QueryRecord>>,
    max_retries: u32,
    exported: &AtomicU64,
    dropped: &AtomicU64,
    errors: &AtomicU64,
    id: &str,
) {
    let payload: Vec<&QueryRecord> = batch.iter().map(|r| r.as_ref()).collect();
    let mut backoff_ms = 300u64;
    for attempt in 0..max_retries {
        let mut req = client.post(url).json(&payload);
        if let Some(tok) = token.filter(|s| !s.trim().is_empty()) {
            req = req.bearer_auth(tok);
        }
        for (k, v) in headers {
            if !k.trim().is_empty() {
                req = req.header(k.trim(), v.trim());
            }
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
                if status.is_client_error() && status.as_u16() != 429 {
                    break;
                }
            }
            Err(e) => {
                errors.fetch_add(1, Ordering::Relaxed);
                debug!(log_store = %id, attempt, error = %e, "remote log send failed");
            }
        }
        if attempt + 1 < max_retries {
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(5000);
        }
    }
    dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
    batch.clear();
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
    id: &str,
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
                if status.is_client_error() && status.as_u16() != 429 {
                    break;
                }
            }
            Err(e) => {
                errors.fetch_add(1, Ordering::Relaxed);
                debug!(log_store = %id, attempt, error = %e, "remote log send failed");
            }
        }
        if attempt + 1 < max_retries {
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(5000);
        }
    }
    dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
    batch.clear();
}

fn build_empty_daily_series(days: usize) -> Vec<TimeSeriesPoint> {
    let today_secs = (Utc::now().timestamp().max(0) as u64 / 86400) * 86400;
    let start = today_secs.saturating_sub(86400 * (days.saturating_sub(1) as u64));
    (0..days)
        .map(|i| TimeSeriesPoint {
            bucket_unix: start + 86400 * (i as u64),
            total: 0,
            cache_hits: 0,
            blocked: 0,
            errors: 0,
            avg_latency_ms: 0.0,
        })
        .collect()
}

fn query_sqlite_daily_timeseries(path: &str, days: usize) -> Vec<TimeSeriesPoint> {
    let mut base = build_empty_daily_series(days);
    let Ok(conn) = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    ) else {
        return base;
    };
    let since = (Utc::now() - chrono::Duration::days(days as i64))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut by_day: HashMap<u64, TimeSeriesPoint> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT substr(ts, 1, 10) AS dy,
                COUNT(*),
                IFNULL(SUM(cache_hit), 0),
                IFNULL(SUM(blocked), 0),
                IFNULL(SUM(CASE WHEN rcode='SERVFAIL' THEN 1 ELSE 0 END), 0),
                IFNULL(AVG(latency_ms), 0.0)
         FROM query_logs
         WHERE ts >= ?1
         GROUP BY dy
         ORDER BY dy ASC",
    ) && let Ok(rows) = stmt.query_map([&since], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
            r.get::<_, i64>(3)? as u64,
            r.get::<_, i64>(4)? as u64,
            r.get::<_, f64>(5)?,
        ))
    }) {
        for (dy, total, cache_hits, blocked, errors, avg_ms) in rows.flatten() {
            let iso = format!("{dy}T00:00:00Z");
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&iso) {
                let bucket_unix = dt.timestamp().max(0) as u64;
                by_day.insert(
                    bucket_unix,
                    TimeSeriesPoint {
                        bucket_unix,
                        total,
                        cache_hits,
                        blocked,
                        errors,
                        avg_latency_ms: (avg_ms * 100.0).round() / 100.0,
                    },
                );
            }
        }
    }
    for pt in &mut base {
        if let Some(found) = by_day.get(&pt.bucket_unix) {
            *pt = found.clone();
        }
    }
    base
}
