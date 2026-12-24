use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use chrono::Utc;
use dashmap::DashMap;
use rigel_proto::{Message, ResponseCode};
use serde::Serialize;
use tokio::sync::broadcast;
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::context::{IngressMeta, QueryContext};

/// Escape Prometheus label values per OpenMetrics / Prometheus text format spec.
pub fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

pub type DeviceNameResolver = Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>;

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug)]
pub struct LogBuffer {
    cap: usize,
    seq: AtomicU64,
    ring: Mutex<VecDeque<Arc<LogEntry>>>,
    tx: broadcast::Sender<Arc<LogEntry>>,
}

static GLOBAL_LOG_BUFFER: OnceLock<Arc<LogBuffer>> = OnceLock::new();

pub fn global_log_buffer() -> Arc<LogBuffer> {
    GLOBAL_LOG_BUFFER
        .get_or_init(|| Arc::new(LogBuffer::new(1000)))
        .clone()
}

impl LogBuffer {
    pub fn new(cap: usize) -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            cap: cap.max(64),
            seq: AtomicU64::new(0),
            ring: Mutex::new(VecDeque::with_capacity(cap.min(1024))),
            tx,
        }
    }

    pub fn push(&self, level: String, target: String, message: String) {
        let entry = Arc::new(LogEntry {
            id: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            level,
            target,
            message,
        });
        if let Ok(mut guard) = self.ring.lock() {
            while guard.len() >= self.cap {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let Ok(guard) = self.ring.lock() else {
            return Vec::new();
        };
        let take = limit.clamp(1, self.cap);
        let skip = guard.len().saturating_sub(take);
        guard.iter().skip(skip).map(|e| (**e).clone()).collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<LogEntry>> {
        self.tx.subscribe()
    }
}

pub struct RingLogLayer {
    buffer: Arc<LogBuffer>,
}

impl RingLogLayer {
    pub fn new(buffer: Arc<LogBuffer>) -> Self {
        Self { buffer }
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: String,
    fields: Vec<String>,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push(format!("{}={:?}", field.name(), value));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}={}", field.name(), value));
        }
    }
}

impl<S: Subscriber> Layer<S> for RingLogLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        let msg = if visitor.fields.is_empty() {
            visitor.message
        } else if visitor.message.is_empty() {
            visitor.fields.join(" ")
        } else {
            format!("{} ({})", visitor.message, visitor.fields.join(", "))
        };
        let meta = event.metadata();
        self.buffer
            .push(meta.level().as_str().to_string(), meta.target().to_string(), msg);
    }
}

#[derive(Debug, Serialize)]
pub struct TopItem {
    pub key: String,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeSeriesPoint {
    pub bucket_unix: u64,
    pub total: u64,
    pub cache_hits: u64,
    pub blocked: u64,
    pub errors: u64,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct TimeSeriesSnapshot {
    pub minutely_60m: Vec<TimeSeriesPoint>,
    pub hourly_24h: Vec<TimeSeriesPoint>,
}

#[derive(Debug, Default, Clone)]
struct BucketAccum {
    bucket_unix: u64,
    total: u64,
    cache_hits: u64,
    blocked: u64,
    errors: u64,
    latency_us_sum: u64,
}

#[derive(Debug, Serialize)]
pub struct OverviewStatsSnapshot {
    pub total_queries: u64,
    pub inflight: u64,
    pub cache_hits: u64,
    pub blocked_total: u64,
    pub error_total: u64,
    pub avg_latency_ms: f64,
    pub rcode_counts: HashMap<String, u64>,
    pub qtype_counts: HashMap<String, u64>,
    pub protocol_counts: HashMap<String, u64>,
    pub top_domains: Vec<TopItem>,
    pub top_clients: Vec<TopItem>,
    pub timeseries: TimeSeriesSnapshot,
}

pub struct InflightGuard<'a> {
    stats: &'a ServerStats,
    finished: bool,
}

impl<'a> InflightGuard<'a> {
    pub fn new(stats: &'a ServerStats) -> Self {
        stats.on_start();
        Self {
            stats,
            finished: false,
        }
    }

    pub fn finish_early(
        &mut self,
        elapsed: Duration,
        ingress: &IngressMeta,
        request: &Message,
        rcode: ResponseCode,
    ) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.stats.on_finish_early(elapsed, ingress, request, rcode);
    }

    pub fn finish_with_rcode(
        &mut self,
        elapsed: Duration,
        ctx: &QueryContext,
        rcode: ResponseCode,
        failed: bool,
    ) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.stats.on_finish_rcode(elapsed, ctx, rcode, failed);
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.stats.inflight.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[derive(Default)]
pub struct ServerStats {
    pub total_queries: AtomicU64,
    pub inflight: AtomicU64,
    pub cache_hits: AtomicU64,
    pub blocked_total: AtomicU64,
    pub error_total: AtomicU64,
    pub latency_us_sum: AtomicU64,
    rcode_counts: DashMap<String, AtomicU64>,
    qtype_counts: DashMap<String, AtomicU64>,
    protocol_counts: DashMap<String, AtomicU64>,
    domain_counts: DashMap<String, AtomicU64>,
    client_counts: DashMap<String, AtomicU64>,
    domain_pruning: AtomicBool,
    client_pruning: AtomicBool,
    device_resolver: ArcSwapOption<DeviceNameResolver>,
    minutely_buckets: Mutex<VecDeque<BucketAccum>>,
    hourly_buckets: Mutex<VecDeque<BucketAccum>>,
}

impl std::fmt::Debug for ServerStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerStats")
            .field("total_queries", &self.total_queries.load(Ordering::Relaxed))
            .field("inflight", &self.inflight.load(Ordering::Relaxed))
            .finish()
    }
}

impl ServerStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_device_resolver(&self, resolver: Option<DeviceNameResolver>) {
        self.device_resolver.store(resolver.map(Arc::new));
    }

    pub fn resolve_device_name(&self, ip: IpAddr) -> Option<String> {
        let guard = self.device_resolver.load();
        guard.as_ref().and_then(|f| f(ip))
    }

    /// Restore summary counters on startup from SQLite history when enabled.
    pub fn restore_summary(
        &self,
        total: u64,
        cache_hits: u64,
        blocked: u64,
        errors: u64,
        avg_latency_ms: f64,
        rcodes: HashMap<String, u64>,
        qtypes: HashMap<String, u64>,
        protocols: HashMap<String, u64>,
        top_domains: Vec<(String, u64)>,
        top_clients: Vec<(String, u64)>,
    ) {
        if self.total_queries.load(Ordering::Relaxed) > 0 || total == 0 {
            return;
        }
        self.total_queries.fetch_add(total, Ordering::Relaxed);
        self.cache_hits.fetch_add(cache_hits, Ordering::Relaxed);
        self.blocked_total.fetch_add(blocked, Ordering::Relaxed);
        self.error_total.fetch_add(errors, Ordering::Relaxed);
        self.latency_us_sum.fetch_add(
            ((avg_latency_ms * 1000.0) * total as f64) as u64,
            Ordering::Relaxed,
        );
        for (k, v) in rcodes {
            self.rcode_counts.insert(k, AtomicU64::new(v));
        }
        for (k, v) in qtypes {
            self.qtype_counts.insert(k, AtomicU64::new(v));
        }
        for (k, v) in protocols {
            self.protocol_counts.insert(k, AtomicU64::new(v));
        }
        for (k, v) in top_domains {
            self.domain_counts.insert(k, AtomicU64::new(v));
        }
        for (k, v) in top_clients {
            self.client_counts.insert(k, AtomicU64::new(v));
        }
    }

    /// Restore 24h hourly time-series buckets from SQLite on startup.
    pub fn restore_timeseries_hourly(&self, points: Vec<TimeSeriesPoint>) {
        if points.is_empty() {
            return;
        }
        let Ok(mut guard) = self.hourly_buckets.lock() else {
            return;
        };
        if !guard.is_empty() {
            return;
        }
        for p in points {
            guard.push_back(BucketAccum {
                bucket_unix: p.bucket_unix,
                total: p.total,
                cache_hits: p.cache_hits,
                blocked: p.blocked,
                errors: p.errors,
                latency_us_sum: ((p.avg_latency_ms * 1000.0) * p.total as f64) as u64,
            });
        }
        while guard.len() > 24 {
            guard.pop_front();
        }
    }

    fn record_time_buckets(&self, latency_us: u64, cache_hit: bool, blocked: bool, error: bool) {
        let now_secs = Utc::now().timestamp().max(0) as u64;
        let min_bucket = (now_secs / 60) * 60;
        let hour_bucket = (now_secs / 3600) * 3600;
        push_bucket(&self.minutely_buckets, min_bucket, 60, latency_us, cache_hit, blocked, error);
        push_bucket(&self.hourly_buckets, hour_bucket, 24, latency_us, cache_hit, blocked, error);
    }

    pub fn on_start(&self) {
        self.inflight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_finish_early(
        &self,
        elapsed: Duration,
        ingress: &IngressMeta,
        request: &Message,
        rcode: ResponseCode,
    ) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        let lat_us = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.latency_us_sum.fetch_add(lat_us, Ordering::Relaxed);
        let is_err = rcode == ResponseCode::ServFail;
        if is_err {
            self.error_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_time_buckets(lat_us, false, false, is_err);
        inc_bounded(&self.rcode_counts, rigel_proto::response_code_mnemonic(rcode), 64, None);
        inc_bounded(
            &self.protocol_counts,
            ingress.protocol.as_str().to_string(),
            16,
            None,
        );
        if let Some(q) = request.queries().first() {
            inc_bounded(&self.qtype_counts, q.query_type().to_string(), 64, None);
        }
        inc_bounded(
            &self.client_counts,
            ingress.client_ip().to_string(),
            2048,
            Some(&self.client_pruning),
        );
    }

    pub fn on_finish_rcode(
        &self,
        elapsed: Duration,
        ctx: &QueryContext,
        rcode: ResponseCode,
        failed: bool,
    ) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        let lat_us = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.latency_us_sum.fetch_add(lat_us, Ordering::Relaxed);
        if ctx.cache_hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        if ctx.blocked {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
        }
        let is_err = failed || rcode == ResponseCode::ServFail;
        if is_err {
            self.error_total.fetch_add(1, Ordering::Relaxed);
        }
        self.record_time_buckets(lat_us, ctx.cache_hit, ctx.blocked, is_err);

        inc_bounded(&self.rcode_counts, rigel_proto::response_code_mnemonic(rcode), 64, None);
        inc_bounded(
            &self.protocol_counts,
            ctx.ingress.protocol.as_str().to_string(),
            16,
            None,
        );
        if let Some(qtype) = ctx.first_qtype() {
            inc_bounded(&self.qtype_counts, qtype.to_string(), 64, None);
        }
        let domain = ctx.qname_normalized();
        if !domain.is_empty() {
            inc_bounded(
                &self.domain_counts,
                domain.to_string(),
                8192,
                Some(&self.domain_pruning),
            );
        }
        inc_bounded(
            &self.client_counts,
            ctx.ingress.client_ip().to_string(),
            2048,
            Some(&self.client_pruning),
        );
    }

    pub fn snapshot(&self) -> OverviewStatsSnapshot {
        let total = self.total_queries.load(Ordering::Relaxed);
        let avg_latency_ms = if total > 0 {
            (self.latency_us_sum.load(Ordering::Relaxed) as f64 / total as f64) / 1000.0
        } else {
            0.0
        };
        let top_clients = top_n(&self.client_counts, 15)
            .into_iter()
            .map(|mut item| {
                if let Ok(ip) = item.key.parse::<IpAddr>() {
                    item.label = self.resolve_device_name(ip);
                }
                item
            })
            .collect();
        OverviewStatsSnapshot {
            total_queries: total,
            inflight: self.inflight.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            blocked_total: self.blocked_total.load(Ordering::Relaxed),
            error_total: self.error_total.load(Ordering::Relaxed),
            avg_latency_ms,
            rcode_counts: map_to_hash(&self.rcode_counts),
            qtype_counts: map_to_hash(&self.qtype_counts),
            protocol_counts: map_to_hash(&self.protocol_counts),
            top_domains: top_n(&self.domain_counts, 15),
            top_clients,
            timeseries: self.snapshot_timeseries(),
        }
    }

    fn snapshot_timeseries(&self) -> TimeSeriesSnapshot {
        let now_secs = Utc::now().timestamp().max(0) as u64;
        let cur_min = (now_secs / 60) * 60;
        let cur_hour = (now_secs / 3600) * 3600;
        TimeSeriesSnapshot {
            minutely_60m: fill_series(&self.minutely_buckets, cur_min, 60, 60),
            hourly_24h: fill_series(&self.hourly_buckets, cur_hour, 3600, 24),
        }
    }

    pub fn render_prometheus(&self, out: &mut String) {
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "# HELP rigel_queries_total Total DNS queries handled.\n# TYPE rigel_queries_total counter\nrigel_queries_total {}",
            self.total_queries.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rigel_queries_inflight Currently active DNS queries.\n# TYPE rigel_queries_inflight gauge\nrigel_queries_inflight {}",
            self.inflight.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rigel_cache_hits_total Total DNS queries served from cache.\n# TYPE rigel_cache_hits_total counter\nrigel_cache_hits_total {}",
            self.cache_hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rigel_blocked_total Total DNS queries blocked by policy.\n# TYPE rigel_blocked_total counter\nrigel_blocked_total {}",
            self.blocked_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rigel_errors_total Total DNS queries ending in error or SERVFAIL.\n# TYPE rigel_errors_total counter\nrigel_errors_total {}",
            self.error_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP rigel_query_latency_us_sum Cumulative DNS query latency in microseconds.\n# TYPE rigel_query_latency_us_sum counter\nrigel_query_latency_us_sum {}",
            self.latency_us_sum.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP rigel_queries_by_rcode_total DNS queries by response code.\n# TYPE rigel_queries_by_rcode_total counter"
        );
        for kv in self.rcode_counts.iter() {
            let _ = writeln!(
                out,
                "rigel_queries_by_rcode_total{{rcode=\"{}\"}} {}",
                escape_prom_label(kv.key()),
                kv.value().load(Ordering::Relaxed)
            );
        }

        let _ = writeln!(
            out,
            "# HELP rigel_queries_by_qtype_total DNS queries by question type.\n# TYPE rigel_queries_by_qtype_total counter"
        );
        for kv in self.qtype_counts.iter() {
            let _ = writeln!(
                out,
                "rigel_queries_by_qtype_total{{qtype=\"{}\"}} {}",
                escape_prom_label(kv.key()),
                kv.value().load(Ordering::Relaxed)
            );
        }

        let _ = writeln!(
            out,
            "# HELP rigel_queries_by_protocol_total DNS queries by ingress transport protocol.\n# TYPE rigel_queries_by_protocol_total counter"
        );
        for kv in self.protocol_counts.iter() {
            let _ = writeln!(
                out,
                "rigel_queries_by_protocol_total{{protocol=\"{}\"}} {}",
                escape_prom_label(kv.key()),
                kv.value().load(Ordering::Relaxed)
            );
        }
    }
}

fn inc_bounded(
    map: &DashMap<String, AtomicU64>,
    key: String,
    max_keys: usize,
    pruning_flag: Option<&AtomicBool>,
) {
    if let Some(entry) = map.get(&key) {
        entry.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if map.len() >= max_keys
        && let Some(flag) = pruning_flag
        && flag
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    {
        let mut to_remove = Vec::new();
        for kv in map.iter() {
            let v = kv.value().load(Ordering::Relaxed);
            if v <= 1 {
                to_remove.push(kv.key().clone());
            } else {
                kv.value().store(v / 2, Ordering::Relaxed);
            }
        }
        for k in to_remove {
            map.remove(&k);
        }
        if map.len() >= (max_keys * 3) / 4 {
            let mut items: Vec<(String, u64)> = map
                .iter()
                .map(|kv| (kv.key().clone(), kv.value().load(Ordering::Relaxed)))
                .collect();
            items.sort_by_key(|(_, c)| *c);
            let drop_n = map.len().saturating_sub(max_keys / 2);
            for (k, _) in items.into_iter().take(drop_n) {
                map.remove(&k);
            }
        }
        flag.store(false, Ordering::Release);
    }
    if map.len() < max_keys {
        map.entry(key)
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }
}

fn map_to_hash(map: &DashMap<String, AtomicU64>) -> HashMap<String, u64> {
    map.iter()
        .map(|kv| (kv.key().clone(), kv.value().load(Ordering::Relaxed)))
        .collect()
}

fn top_n(map: &DashMap<String, AtomicU64>, limit: usize) -> Vec<TopItem> {
    let mut items: Vec<TopItem> = map
        .iter()
        .map(|kv| TopItem {
            key: kv.key().clone(),
            count: kv.value().load(Ordering::Relaxed),
            label: None,
        })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    items.truncate(limit);
    items
}

fn push_bucket(
    lock: &Mutex<VecDeque<BucketAccum>>,
    bucket_unix: u64,
    max_len: usize,
    latency_us: u64,
    cache_hit: bool,
    blocked: bool,
    error: bool,
) {
    let Ok(mut guard) = lock.lock() else {
        return;
    };
    if let Some(last) = guard.back_mut()
        && last.bucket_unix == bucket_unix
    {
        last.total = last.total.saturating_add(1);
        if cache_hit {
            last.cache_hits = last.cache_hits.saturating_add(1);
        }
        if blocked {
            last.blocked = last.blocked.saturating_add(1);
        }
        if error {
            last.errors = last.errors.saturating_add(1);
        }
        last.latency_us_sum = last.latency_us_sum.saturating_add(latency_us);
        return;
    }
    guard.push_back(BucketAccum {
        bucket_unix,
        total: 1,
        cache_hits: u64::from(cache_hit),
        blocked: u64::from(blocked),
        errors: u64::from(error),
        latency_us_sum: latency_us,
    });
    while guard.len() > max_len {
        guard.pop_front();
    }
}

fn fill_series(
    lock: &Mutex<VecDeque<BucketAccum>>,
    cur_bucket: u64,
    step_secs: u64,
    count: usize,
) -> Vec<TimeSeriesPoint> {
    let mut map: HashMap<u64, BucketAccum> = HashMap::new();
    if let Ok(guard) = lock.lock() {
        for b in guard.iter() {
            map.insert(b.bucket_unix, b.clone());
        }
    }
    let start = cur_bucket.saturating_sub(step_secs.saturating_mul((count - 1) as u64));
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let ts = start + step_secs * (i as u64);
        if let Some(b) = map.get(&ts) {
            let avg_ms = if b.total > 0 {
                (b.latency_us_sum as f64 / b.total as f64) / 1000.0
            } else {
                0.0
            };
            out.push(TimeSeriesPoint {
                bucket_unix: ts,
                total: b.total,
                cache_hits: b.cache_hits,
                blocked: b.blocked,
                errors: b.errors,
                avg_latency_ms: (avg_ms * 100.0).round() / 100.0,
            });
        } else {
            out.push(TimeSeriesPoint {
                bucket_unix: ts,
                total: 0,
                cache_hits: 0,
                blocked: 0,
                errors: 0,
                avg_latency_ms: 0.0,
            });
        }
    }
    out
}
