use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ahash::AHashMap;
use async_trait::async_trait;
use dashmap::DashMap;
use futures::stream::{FuturesUnordered, StreamExt};
use rigel_core::{
    ActionPlugin, BuiltPlugin, CatalogField, ExecStep, NextStep, PluginCategory, PluginFactory,
    PluginInitCtx, PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result, RigelError,
};
use rigel_proto::{
    IpClass, Message, Record, RecordType, ResponseCode, SvcParamKey, attach_synthetic_soa,
    classify_ip, has_rrsig, make_response, record_ip, strip_svcb_params,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

// ============================================================================
// Shared Probe Engine: public-IP-only SSRF guard, concurrent multi-port probe,
// ENETUNREACH detection, and true LRU cache.
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum ProbeOutcome {
    Reachable(u32),
    NetUnreachable,
    Failed,
}

impl ProbeOutcome {
    fn rtt_ms(self) -> Option<u32> {
        match self {
            Self::Reachable(ms) => Some(ms),
            _ => None,
        }
    }
}

fn is_net_unreachable(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::ENETUNREACH | libc::EHOSTUNREACH))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Concurrent multi-port TCP probe. Refuses non-public IPs (SSRF protection).
async fn probe_ip_tcp_concurrent(ip: IpAddr, ports: &[u16], timeout: Duration) -> ProbeOutcome {
    if classify_ip(ip) != IpClass::Public {
        return ProbeOutcome::Failed;
    }
    if ports.is_empty() {
        return ProbeOutcome::Failed;
    }

    let mut futs = FuturesUnordered::new();
    for &port in ports {
        let addr = SocketAddr::new(ip, port);
        futs.push(async move {
            let start = Instant::now();
            match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_stream)) => {
                    let ms = start.elapsed().as_millis().max(1).min(u32::MAX as u128) as u32;
                    ProbeOutcome::Reachable(ms)
                }
                Ok(Err(e)) if is_net_unreachable(&e) => ProbeOutcome::NetUnreachable,
                _ => ProbeOutcome::Failed,
            }
        });
    }

    let mut saw_unreach = false;
    while let Some(res) = futs.next().await {
        match res {
            ProbeOutcome::Reachable(ms) => return ProbeOutcome::Reachable(ms),
            ProbeOutcome::NetUnreachable => saw_unreach = true,
            ProbeOutcome::Failed => {}
        }
    }
    if saw_unreach {
        ProbeOutcome::NetUnreachable
    } else {
        ProbeOutcome::Failed
    }
}

/// Bounded true-LRU map with O(1) amortized updates and expiry checks.
#[derive(Debug)]
struct BoundedLru<K, V>
where
    K: Eq + std::hash::Hash + Clone,
{
    max_size: usize,
    entries: AHashMap<K, (V, Instant, u64)>,
    order: VecDeque<(K, u64)>,
    seq: u64,
}

impl<K, V> BoundedLru<K, V>
where
    K: Eq + std::hash::Hash + Clone,
{
    fn new(max_size: usize) -> Self {
        Self {
            max_size: max_size.max(16),
            entries: AHashMap::new(),
            order: VecDeque::new(),
            seq: 0,
        }
    }

    fn get(&mut self, key: &K, now: Instant) -> Option<V>
    where
        V: Clone,
    {
        let expired = self.entries.get(key).is_some_and(|(_, exp, _)| now >= *exp);
        if expired {
            self.entries.remove(key);
            return None;
        }
        let val = {
            let entry = self.entries.get_mut(key)?;
            self.seq = self.seq.wrapping_add(1);
            entry.2 = self.seq;
            entry.0.clone()
        };
        self.order.push_back((key.clone(), self.seq));
        Some(val)
    }

    fn insert(&mut self, key: K, val: V, expires_at: Instant, now: Instant) {
        self.seq = self.seq.wrapping_add(1);
        let epoch = self.seq;
        self.entries.insert(key.clone(), (val, expires_at, epoch));
        self.order.push_back((key, epoch));

        while self.entries.len() > self.max_size {
            let Some((old_k, old_g)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&old_k).is_some_and(|(_, _, g)| *g == old_g) {
                self.entries.remove(&old_k);
            }
        }

        // Opportunistic expired head cleanup.
        for _ in 0..4 {
            let Some((front_k, front_g)) = self.order.front() else {
                break;
            };
            let drop_kind = match self.entries.get(front_k) {
                None => 1,
                Some((_, _, g)) if *g != *front_g => 1,
                Some((_, exp, _)) if now >= *exp => 2,
                _ => 0,
            };
            if drop_kind == 0 {
                break;
            }
            let (k, _) = self.order.pop_front().unwrap();
            if drop_kind == 2 {
                self.entries.remove(&k);
            }
        }

        if self.order.len() > self.entries.len().saturating_mul(2).saturating_add(512) {
            self.order
                .retain(|(k, g)| self.entries.get(k).is_some_and(|(_, _, eg)| *eg == *g));
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        self.order.clear();
        n
    }
}

// ============================================================================
// 1. ip_selector (active TCP IP speed testing & ranking)
// ============================================================================

#[derive(Debug, Deserialize)]
struct IpSelectorArgs {
    /// "background" | "first_success" | "best_within_budget"
    #[serde(default = "default_sel_mode")]
    mode: String,
    #[serde(default = "default_ports")]
    probe_ports: Vec<u16>,
    #[serde(default = "default_probe_timeout_ms")]
    probe_timeout_ms: u64,
    #[serde(default = "default_budget_ms")]
    budget_ms: u64,
    #[serde(default = "default_cache_ttl_secs")]
    cache_ttl_secs: u64,
    #[serde(default = "default_fail_ttl_secs")]
    fail_ttl_secs: u64,
    #[serde(default = "default_max_concurrent")]
    max_concurrent_probes: usize,
    #[serde(default = "default_max_results")]
    max_results: usize,
    /// "skip" (default) | "reorder_only"
    #[serde(default = "default_dnssec_policy")]
    dnssec_policy: String,
    #[serde(default = "default_cache_size")]
    cache_size: usize,
}

fn default_sel_mode() -> String {
    "best_within_budget".into()
}
fn default_ports() -> Vec<u16> {
    vec![443, 80]
}
fn default_probe_timeout_ms() -> u64 {
    1500
}
fn default_budget_ms() -> u64 {
    180
}
fn default_cache_ttl_secs() -> u64 {
    300
}
fn default_fail_ttl_secs() -> u64 {
    30
}
fn default_max_concurrent() -> usize {
    64
}
fn default_max_results() -> usize {
    4
}
fn default_dnssec_policy() -> String {
    "skip".into()
}
fn default_cache_size() -> usize {
    4096
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorMode {
    Background,
    FirstSuccess,
    BestWithinBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnssecPolicy {
    Skip,
    ReorderOnly,
}

#[derive(Debug, Serialize)]
pub struct IpProbeView {
    pub ip: String,
    pub latency_ms: Option<u32>,
    pub remaining_secs: u64,
}

#[derive(Debug)]
pub struct IpSelectorAction {
    tag: String,
    mode: SelectorMode,
    probe_ports: Arc<Vec<u16>>,
    probe_timeout: Duration,
    budget: Duration,
    cache_ttl: Duration,
    fail_ttl: Duration,
    max_results: usize,
    dnssec_policy: DnssecPolicy,
    cache_size: usize,
    semaphore: Arc<Semaphore>,
    cache: Arc<Mutex<BoundedLru<IpAddr, Option<u32>>>>,
    inflight: Arc<DashMap<IpAddr, ()>>,
    probes_total: Arc<AtomicU64>,
    probes_failed: Arc<AtomicU64>,
    semaphore_saturated: Arc<AtomicU64>,
    reordered_total: AtomicU64,
}

impl IpSelectorAction {
    pub fn stats(&self) -> serde_json::Value {
        let entries = self.cache.lock().map(|g| g.len()).unwrap_or(0);
        serde_json::json!({
            "tag": self.tag,
            "mode": match self.mode {
                SelectorMode::Background => "background",
                SelectorMode::FirstSuccess => "first_success",
                SelectorMode::BestWithinBudget => "best_within_budget",
            },
            "cache_entries": entries,
            "cache_size": self.cache_size,
            "probes_total": self.probes_total.load(Ordering::Relaxed),
            "probes_failed": self.probes_failed.load(Ordering::Relaxed),
            "semaphore_saturated": self.semaphore_saturated.load(Ordering::Relaxed),
            "reordered_total": self.reordered_total.load(Ordering::Relaxed),
        })
    }

    pub fn list_cache(&self, limit: usize) -> Vec<IpProbeView> {
        let now = Instant::now();
        let Ok(g) = self.cache.lock() else {
            return Vec::new();
        };
        let mut out: Vec<IpProbeView> = g
            .entries
            .iter()
            .filter(|(_, (_, exp, _))| now < *exp)
            .map(|(ip, (rtt, exp, _))| IpProbeView {
                ip: ip.to_string(),
                latency_ms: *rtt,
                remaining_secs: exp.saturating_duration_since(now).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| match (a.latency_ms, b.latency_ms) {
            (Some(la), Some(lb)) => la.cmp(&lb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.ip.cmp(&b.ip),
        });
        out.truncate(limit.clamp(1, 500));
        out
    }

    pub fn flush_cache(&self) -> usize {
        self.cache.lock().map(|mut g| g.clear()).unwrap_or(0)
    }

    fn lookup_cached(&self, ip: IpAddr, now: Instant) -> Option<Option<u32>> {
        self.cache.lock().ok()?.get(&ip, now)
    }

    fn spawn_background_probes(&self, ips: Vec<IpAddr>) {
        for ip in ips {
            if classify_ip(ip) != IpClass::Public {
                continue;
            }
            if self.inflight.insert(ip, ()).is_some() {
                continue;
            }
            let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
                // Semaphore saturation NEVER writes negative cache.
                self.inflight.remove(&ip);
                self.semaphore_saturated.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let ports = self.probe_ports.clone();
            let timeout = self.probe_timeout;
            let cache = self.cache.clone();
            let inflight = self.inflight.clone();
            let cache_ttl = self.cache_ttl;
            let fail_ttl = self.fail_ttl;
            let probes_total = self.probes_total.clone();
            let probes_failed = self.probes_failed.clone();

            tokio::spawn(async move {
                let _permit = permit;
                probes_total.fetch_add(1, Ordering::Relaxed);
                let outcome = probe_ip_tcp_concurrent(ip, &ports, timeout).await;
                let rtt = outcome.rtt_ms();
                if rtt.is_none() {
                    probes_failed.fetch_add(1, Ordering::Relaxed);
                }
                let ttl = if rtt.is_some() { cache_ttl } else { fail_ttl };
                let now = Instant::now();
                if let Ok(mut g) = cache.lock() {
                    g.insert(ip, rtt, now + ttl, now);
                }
                inflight.remove(&ip);
            });
        }
    }

    async fn probe_within_budget(&self, ips: &[IpAddr]) -> HashMap<IpAddr, u32> {
        let mut results = HashMap::new();
        let mut futs = FuturesUnordered::new();

        for &ip in ips {
            if classify_ip(ip) != IpClass::Public {
                continue;
            }
            if self.inflight.insert(ip, ()).is_some() {
                continue;
            }
            let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
                self.inflight.remove(&ip);
                self.semaphore_saturated.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let ports = self.probe_ports.clone();
            let timeout = self.probe_timeout;
            let cache = self.cache.clone();
            let inflight = self.inflight.clone();
            let cache_ttl = self.cache_ttl;
            let fail_ttl = self.fail_ttl;
            let probes_total = self.probes_total.clone();
            let probes_failed = self.probes_failed.clone();

            // Spawn each probe onto tokio so probes still finish & populate cache even after budget expires.
            let handle = tokio::spawn(async move {
                let _permit = permit;
                probes_total.fetch_add(1, Ordering::Relaxed);
                let outcome = probe_ip_tcp_concurrent(ip, &ports, timeout).await;
                let rtt = outcome.rtt_ms();
                if rtt.is_none() {
                    probes_failed.fetch_add(1, Ordering::Relaxed);
                }
                let ttl = if rtt.is_some() { cache_ttl } else { fail_ttl };
                let now = Instant::now();
                if let Ok(mut g) = cache.lock() {
                    g.insert(ip, rtt, now + ttl, now);
                }
                inflight.remove(&ip);
                (ip, rtt)
            });
            futs.push(handle);
        }

        let deadline = tokio::time::Instant::now() + self.budget;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, futs.next()).await {
                Ok(Some(Ok((ip, Some(rtt))))) => {
                    results.insert(ip, rtt);
                    if self.mode == SelectorMode::FirstSuccess {
                        break;
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        // Remaining JoinHandles are detached on drop so in-flight probes finish in background!
        results
    }

    fn apply_ranking(&self, msg: &mut Message, qtype: RecordType, scores: &HashMap<IpAddr, u32>) {
        if scores.is_empty() {
            return;
        }
        let signed = has_rrsig(msg);
        if signed && self.dnssec_policy == DnssecPolicy::Skip {
            return;
        }

        let mut other_records: Vec<Record> = Vec::new();
        let mut ip_records: Vec<(Record, Option<u32>, usize)> = Vec::new();

        for (idx, rec) in msg.answers().iter().enumerate() {
            if rec.record_type() == qtype
                && let Some(ip) = record_ip(rec)
            {
                ip_records.push((rec.clone(), scores.get(&ip).copied(), idx));
            } else {
                other_records.push(rec.clone());
            }
        }

        if ip_records.len() <= 1 {
            return;
        }

        ip_records.sort_by(|a, b| match (a.1, b.1) {
            (Some(la), Some(lb)) => la.cmp(&lb).then_with(|| a.2.cmp(&b.2)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.2.cmp(&b.2),
        });

        if !signed && ip_records.len() > self.max_results {
            ip_records.truncate(self.max_results);
        }

        msg.take_answers();
        for r in other_records {
            msg.add_answer(r);
        }
        for (r, _, _) in ip_records {
            msg.add_answer(r);
        }
        self.reordered_total.fetch_add(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl ActionPlugin for IpSelectorAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "ip_selector"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn wraps_next(&self) -> bool {
        true
    }

    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep> {
        let step = if let Some(n) = next {
            n.run(ctx).await?
        } else {
            ExecStep::Next
        };

        let Some(qtype) = ctx.first_qtype() else {
            return Ok(step);
        };
        if !matches!(qtype, RecordType::A | RecordType::AAAA) {
            return Ok(step);
        }

        let ips: Vec<IpAddr> = match ctx.ensure_decoded_response() {
            Some(resp) => {
                if has_rrsig(resp) && self.dnssec_policy == DnssecPolicy::Skip {
                    return Ok(step);
                }
                resp.answers()
                    .iter()
                    .filter(|r| r.record_type() == qtype)
                    .filter_map(record_ip)
                    .filter(|ip| classify_ip(*ip) == IpClass::Public)
                    .collect()
            }
            None => return Ok(step),
        };

        if ips.len() <= 1 {
            return Ok(step);
        }

        let now = Instant::now();
        let mut scores = HashMap::new();
        let mut uncached = Vec::new();
        for &ip in &ips {
            match self.lookup_cached(ip, now) {
                Some(Some(rtt)) => {
                    scores.insert(ip, rtt);
                }
                Some(None) => {}
                None => uncached.push(ip),
            }
        }

        if !scores.is_empty() {
            if !uncached.is_empty() {
                self.spawn_background_probes(uncached);
            }
        } else if !uncached.is_empty() {
            match self.mode {
                SelectorMode::Background => {
                    self.spawn_background_probes(uncached);
                }
                SelectorMode::FirstSuccess | SelectorMode::BestWithinBudget => {
                    let measured = self.probe_within_budget(&uncached).await;
                    scores.extend(measured);
                }
            }
        }

        if !scores.is_empty()
            && let Some(resp) = ctx.ensure_decoded_response()
        {
            self.apply_ranking(resp, qtype, &scores);
            ctx.wire_response = None;
        }

        Ok(step)
    }

    fn status_json(&self) -> Option<serde_json::Value> {
        Some(self.stats())
    }
}

struct IpSelectorFactory;
impl PluginFactory for IpSelectorFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "ip_selector".into(),
            name_zh: "IP 主动测速优选 (ip_selector)".into(),
            category: PluginCategory::Action,
            group_zh: "缓存与性能优选".into(),
            description_zh: "仅对公网 A/AAAA 候选 IP 发起并发多端口 TCP 测速排序；超时预算后后台完成测速回填真 LRU 缓存，并发满载不写负缓存。".into(),
            default_args: serde_json::json!({
                "mode": "best_within_budget",
                "probe_ports": [443, 80],
                "probe_timeout_ms": 1500,
                "budget_ms": 180,
                "cache_ttl_secs": 300,
                "fail_ttl_secs": 30,
                "max_concurrent_probes": 64,
                "max_results": 4,
                "dnssec_policy": "skip"
            }),
            fields: vec![
                CatalogField {
                    key: "mode".into(),
                    label: "测速模式".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("best_within_budget".into(), "预算内择优 (best_within_budget)".into()),
                        ("first_success".into(), "首个连通即返回 (first_success)".into()),
                        ("background".into(), "后台异步测速 (background)".into()),
                    ],
                    placeholder: None,
                },
                CatalogField {
                    key: "budget_ms".into(),
                    label: "同步等待预算 (ms)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("180".into()),
                },
                CatalogField {
                    key: "dnssec_policy".into(),
                    label: "DNSSEC 保护策略".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("skip".into(), "跳过签名应答 (skip)".into()),
                        ("reorder_only".into(), "仅重排不截断 (reorder_only)".into()),
                    ],
                    placeholder: None,
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: IpSelectorArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("ip_selector '{}': {e}", spec.tag)))?;
        let mode = match args.mode.trim().to_ascii_lowercase().as_str() {
            "background" => SelectorMode::Background,
            "first_success" => SelectorMode::FirstSuccess,
            "best_within_budget" | "" => SelectorMode::BestWithinBudget,
            other => {
                return Err(RigelError::Config(format!(
                    "ip_selector mode '{other}' invalid"
                )));
            }
        };
        let dnssec_policy = match args.dnssec_policy.trim().to_ascii_lowercase().as_str() {
            "reorder_only" => DnssecPolicy::ReorderOnly,
            _ => DnssecPolicy::Skip,
        };
        let ports = if args.probe_ports.is_empty() {
            default_ports()
        } else {
            args.probe_ports
        };
        let cache_size = args.cache_size.clamp(64, 100_000);
        Ok(BuiltPlugin::Action(Arc::new(IpSelectorAction {
            tag: spec.tag.clone(),
            mode,
            probe_ports: Arc::new(ports),
            probe_timeout: Duration::from_millis(args.probe_timeout_ms.clamp(100, 10_000)),
            budget: Duration::from_millis(args.budget_ms.clamp(20, 3000)),
            cache_ttl: Duration::from_secs(args.cache_ttl_secs.clamp(10, 86400)),
            fail_ttl: Duration::from_secs(args.fail_ttl_secs.clamp(5, 600)),
            max_results: args.max_results.clamp(1, 32),
            dnssec_policy,
            cache_size,
            semaphore: Arc::new(Semaphore::new(args.max_concurrent_probes.clamp(4, 1024))),
            cache: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            inflight: Arc::new(DashMap::new()),
            probes_total: Arc::new(AtomicU64::new(0)),
            probes_failed: Arc::new(AtomicU64::new(0)),
            semaphore_saturated: Arc::new(AtomicU64::new(0)),
            reordered_total: AtomicU64::new(0),
        })))
    }
}

// ============================================================================
// 2. smart_dualstack (IPv4 / IPv6 dual-stack preference, HTTPS/SVCB hint scrub,
//    synthetic SOA, DNSSEC protection, and bounded latency probe)
// ============================================================================

#[derive(Debug, Deserialize)]
struct SmartDualstackArgs {
    /// "dual" | "prefer_ipv4" | "prefer_ipv6" | "block_aaaa" | "latency_select"
    #[serde(default = "default_ds_mode")]
    mode: String,
    #[serde(default = "default_latency_threshold_ms")]
    latency_threshold_ms: u64,
    #[serde(default = "default_ports")]
    probe_ports: Vec<u16>,
    #[serde(default = "default_probe_timeout_ms")]
    probe_timeout_ms: u64,
    #[serde(default = "default_cache_size")]
    cache_size: usize,
    #[serde(default = "default_cache_ttl_secs")]
    cache_ttl_secs: u64,
    #[serde(default = "default_neg_ttl")]
    negative_cache_ttl_secs: u64,
    #[serde(default = "default_max_concurrent")]
    max_concurrent_probes: usize,
}

fn default_ds_mode() -> String {
    "dual".into()
}
fn default_latency_threshold_ms() -> u64 {
    30
}
fn default_neg_ttl() -> u64 {
    60
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DualstackMode {
    Dual,
    PreferIpv4,
    PreferIpv6,
    BlockAaaa,
    LatencySelect,
}

#[derive(Debug, Clone, Copy)]
struct DualstackDecision {
    suppress_aaaa: bool,
    suppress_a: bool,
}

#[derive(Debug)]
pub struct SmartDualstackAction {
    tag: String,
    mode: DualstackMode,
    latency_threshold_ms: u32,
    probe_ports: Arc<Vec<u16>>,
    probe_timeout: Duration,
    cache_size: usize,
    cache_ttl: Duration,
    negative_cache_ttl: Duration,
    semaphore: Arc<Semaphore>,
    inflight: Arc<DashMap<String, ()>>,
    seen_v4: Arc<Mutex<BoundedLru<String, IpAddr>>>,
    seen_v6: Arc<Mutex<BoundedLru<String, IpAddr>>>,
    decisions: Arc<Mutex<BoundedLru<String, DualstackDecision>>>,
    suppressed_aaaa: AtomicU64,
    suppressed_a: AtomicU64,
    scrubbed_svcb_hints: AtomicU64,
}

impl SmartDualstackAction {
    pub fn stats(&self) -> serde_json::Value {
        let cached_decisions = self.decisions.lock().map(|g| g.len()).unwrap_or(0);
        serde_json::json!({
            "tag": self.tag,
            "mode": match self.mode {
                DualstackMode::Dual => "dual",
                DualstackMode::PreferIpv4 => "prefer_ipv4",
                DualstackMode::PreferIpv6 => "prefer_ipv6",
                DualstackMode::BlockAaaa => "block_aaaa",
                DualstackMode::LatencySelect => "latency_select",
            },
            "latency_threshold_ms": self.latency_threshold_ms,
            "cached_decisions": cached_decisions,
            "cache_size": self.cache_size,
            "suppressed_aaaa": self.suppressed_aaaa.load(Ordering::Relaxed),
            "suppressed_a": self.suppressed_a.load(Ordering::Relaxed),
            "scrubbed_svcb_hints": self.scrubbed_svcb_hints.load(Ordering::Relaxed),
        })
    }

    fn make_nodata(&self, req: &Message) -> Message {
        let mut resp = make_response(req, ResponseCode::NoError);
        resp.set_recursion_available(true);
        attach_synthetic_soa(&mut resp, self.negative_cache_ttl.as_secs() as u32);
        resp
    }

    fn spawn_latency_compare(&self, domain: String, v4: IpAddr, v6: IpAddr) {
        if self.inflight.insert(domain.clone(), ()).is_some() {
            return;
        }
        let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
            self.inflight.remove(&domain);
            return;
        };
        let ports = self.probe_ports.clone();
        let timeout = self.probe_timeout;
        let threshold = self.latency_threshold_ms;
        let decisions = self.decisions.clone();
        let neg_ttl = self.negative_cache_ttl;
        let inflight = self.inflight.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let (r4, r6) = tokio::join!(
                probe_ip_tcp_concurrent(v4, &ports, timeout),
                probe_ip_tcp_concurrent(v6, &ports, timeout),
            );
            let decision = match (r4, r6) {
                (ProbeOutcome::Reachable(_), ProbeOutcome::NetUnreachable) => Some(DualstackDecision {
                    suppress_aaaa: true,
                    suppress_a: false,
                }),
                (ProbeOutcome::Reachable(ms4), ProbeOutcome::Reachable(ms6)) => {
                    if ms6 > ms4.saturating_add(threshold) {
                        Some(DualstackDecision {
                            suppress_aaaa: true,
                            suppress_a: false,
                        })
                    } else if ms4 > ms6.saturating_add(threshold) {
                        Some(DualstackDecision {
                            suppress_aaaa: false,
                            suppress_a: true,
                        })
                    } else {
                        Some(DualstackDecision {
                            suppress_aaaa: false,
                            suppress_a: false,
                        })
                    }
                }
                (ProbeOutcome::Reachable(_), ProbeOutcome::Failed) => Some(DualstackDecision {
                    suppress_aaaa: true,
                    suppress_a: false,
                }),
                (ProbeOutcome::Failed | ProbeOutcome::NetUnreachable, ProbeOutcome::Reachable(_)) => {
                    Some(DualstackDecision {
                        suppress_aaaa: false,
                        suppress_a: true,
                    })
                }
                _ => None,
            };
            if let Some(dec) = decision {
                let now = Instant::now();
                if let Ok(mut g) = decisions.lock() {
                    g.insert(domain.clone(), dec, now + neg_ttl, now);
                }
            }
            inflight.remove(&domain);
        });
    }
}

#[async_trait]
impl ActionPlugin for SmartDualstackAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "smart_dualstack"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn wraps_next(&self) -> bool {
        true
    }

    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep> {
        let Some(q) = ctx.first_query().cloned() else {
            return match next {
                Some(n) => n.run(ctx).await,
                None => Ok(ExecStep::Next),
            };
        };
        let qtype = q.query_type();
        let domain = ctx.qname_normalized().to_string();
        let now = Instant::now();

        // Handle HTTPS / SVCB hint scrubbing when AAAA or A is suppressed (RFC 9460).
        if matches!(qtype, RecordType::HTTPS | RecordType::SVCB) {
            let step = if let Some(n) = next {
                n.run(ctx).await?
            } else {
                ExecStep::Next
            };
            if self.mode == DualstackMode::Dual {
                return Ok(step);
            }
            let cached_dec = self.decisions.lock().ok().and_then(|mut g| g.get(&domain, now));
            let strip_v6 = self.mode == DualstackMode::BlockAaaa
                || cached_dec.is_some_and(|d| d.suppress_aaaa);
            let strip_v4 = cached_dec.is_some_and(|d| d.suppress_a);
            if (strip_v6 || strip_v4)
                && let Some(resp) = ctx.ensure_decoded_response()
                && !has_rrsig(resp)
            {
                let mut params = Vec::new();
                if strip_v4 {
                    params.push(SvcParamKey::Ipv4Hint);
                }
                if strip_v6 {
                    params.push(SvcParamKey::Ipv6Hint);
                }
                if strip_svcb_params(resp, &params) > 0 {
                    ctx.wire_response = None;
                    self.scrubbed_svcb_hints.fetch_add(1, Ordering::Relaxed);
                }
            }
            return Ok(step);
        }

        if !matches!(qtype, RecordType::A | RecordType::AAAA) {
            return match next {
                Some(n) => n.run(ctx).await,
                None => Ok(ExecStep::Next),
            };
        }

        if self.mode == DualstackMode::BlockAaaa && qtype == RecordType::AAAA {
            ctx.set_response(self.make_nodata(&ctx.request));
            self.suppressed_aaaa.fetch_add(1, Ordering::Relaxed);
            return Ok(ExecStep::Stop);
        }

        // Check cached decision before running downstream.
        if let Some(dec) = self.decisions.lock().ok().and_then(|mut g| g.get(&domain, now)) {
            if qtype == RecordType::AAAA && dec.suppress_aaaa {
                ctx.set_response(self.make_nodata(&ctx.request));
                self.suppressed_aaaa.fetch_add(1, Ordering::Relaxed);
                return Ok(ExecStep::Stop);
            }
            if qtype == RecordType::A && dec.suppress_a {
                ctx.set_response(self.make_nodata(&ctx.request));
                self.suppressed_a.fetch_add(1, Ordering::Relaxed);
                return Ok(ExecStep::Stop);
            }
        }

        let step = if let Some(n) = next {
            n.run(ctx).await?
        } else {
            ExecStep::Next
        };

        if self.mode == DualstackMode::Dual {
            return Ok(step);
        }

        // Protect DNSSEC-signed responses from destructive A/AAAA suppression.
        let (signed, answer_ip) = match ctx.ensure_decoded_response() {
            Some(resp) => {
                let s = has_rrsig(resp);
                let ip = resp
                    .answers()
                    .iter()
                    .find(|rec| rec.record_type() == qtype)
                    .and_then(record_ip);
                (s, ip)
            }
            None => return Ok(step),
        };
        if signed {
            return Ok(step);
        }

        if let Some(ip) = answer_ip {
            match qtype {
                RecordType::A => {
                    if let Ok(mut g) = self.seen_v4.lock() {
                        g.insert(domain.clone(), ip, now + self.cache_ttl, now);
                    }
                }
                RecordType::AAAA => {
                    if let Ok(mut g) = self.seen_v6.lock() {
                        g.insert(domain.clone(), ip, now + self.cache_ttl, now);
                    }
                }
                _ => {}
            }
        }

        match self.mode {
            DualstackMode::PreferIpv4 => {
                let has_v4 = self
                    .seen_v4
                    .lock()
                    .ok()
                    .and_then(|mut g| g.get(&domain, now))
                    .is_some();
                if qtype == RecordType::AAAA && has_v4 {
                    ctx.set_response(self.make_nodata(&ctx.request));
                    self.suppressed_aaaa.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut g) = self.decisions.lock() {
                        g.insert(
                            domain,
                            DualstackDecision {
                                suppress_aaaa: true,
                                suppress_a: false,
                            },
                            now + self.negative_cache_ttl,
                            now,
                        );
                    }
                }
            }
            DualstackMode::PreferIpv6 => {
                let has_v6 = self
                    .seen_v6
                    .lock()
                    .ok()
                    .and_then(|mut g| g.get(&domain, now))
                    .is_some();
                if qtype == RecordType::A && has_v6 {
                    ctx.set_response(self.make_nodata(&ctx.request));
                    self.suppressed_a.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut g) = self.decisions.lock() {
                        g.insert(
                            domain,
                            DualstackDecision {
                                suppress_aaaa: false,
                                suppress_a: true,
                            },
                            now + self.negative_cache_ttl,
                            now,
                        );
                    }
                }
            }
            DualstackMode::LatencySelect => {
                let v4 = self.seen_v4.lock().ok().and_then(|mut g| g.get(&domain, now));
                let v6 = self.seen_v6.lock().ok().and_then(|mut g| g.get(&domain, now));
                if let (Some(ip4), Some(ip6)) = (v4, v6) {
                    self.spawn_latency_compare(domain, ip4, ip6);
                }
            }
            DualstackMode::Dual | DualstackMode::BlockAaaa => {}
        }

        Ok(step)
    }

    fn status_json(&self) -> Option<serde_json::Value> {
        Some(self.stats())
    }
}

struct SmartDualstackFactory;
impl PluginFactory for SmartDualstackFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "smart_dualstack".into(),
            name_zh: "智能双栈优选 (smart_dualstack)".into(),
            category: PluginCategory::Action,
            group_zh: "缓存与性能优选".into(),
            description_zh: "IPv4/IPv6 双栈策略（双栈放行、优先 IPv4/IPv6、屏蔽 AAAA 或实测延迟优选），同步联动剥离 HTTPS/SVCB ipv6hint 并附带合成 SOA。".into(),
            default_args: serde_json::json!({
                "mode": "dual",
                "latency_threshold_ms": 30,
                "probe_ports": [443, 80],
                "probe_timeout_ms": 1500,
                "cache_size": 4096,
                "cache_ttl_secs": 300,
                "negative_cache_ttl_secs": 60
            }),
            fields: vec![
                CatalogField {
                    key: "mode".into(),
                    label: "双栈模式".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("dual".into(), "双栈并行 (dual)".into()),
                        ("prefer_ipv4".into(), "优先 IPv4 (prefer_ipv4)".into()),
                        ("prefer_ipv6".into(), "优先 IPv6 (prefer_ipv6)".into()),
                        ("block_aaaa".into(), "屏蔽 IPv6 (block_aaaa)".into()),
                        ("latency_select".into(), "延迟实测优选 (latency_select)".into()),
                    ],
                    placeholder: None,
                },
                CatalogField {
                    key: "latency_threshold_ms".into(),
                    label: "切换延迟差阈值 (ms)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("30".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: SmartDualstackArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("smart_dualstack '{}': {e}", spec.tag)))?;
        let mode = match args.mode.trim().to_ascii_lowercase().as_str() {
            "dual" | "" => DualstackMode::Dual,
            "prefer_ipv4" => DualstackMode::PreferIpv4,
            "prefer_ipv6" => DualstackMode::PreferIpv6,
            "block_aaaa" => DualstackMode::BlockAaaa,
            "latency_select" => DualstackMode::LatencySelect,
            other => {
                return Err(RigelError::Config(format!(
                    "smart_dualstack mode '{other}' invalid"
                )));
            }
        };
        let ports = if args.probe_ports.is_empty() {
            default_ports()
        } else {
            args.probe_ports
        };
        let cache_size = args.cache_size.clamp(64, 100_000);
        Ok(BuiltPlugin::Action(Arc::new(SmartDualstackAction {
            tag: spec.tag.clone(),
            mode,
            latency_threshold_ms: args.latency_threshold_ms.clamp(5, 5000) as u32,
            probe_ports: Arc::new(ports),
            probe_timeout: Duration::from_millis(args.probe_timeout_ms.clamp(100, 10_000)),
            cache_size,
            cache_ttl: Duration::from_secs(args.cache_ttl_secs.clamp(10, 86400)),
            negative_cache_ttl: Duration::from_secs(args.negative_cache_ttl_secs.clamp(5, 3600)),
            semaphore: Arc::new(Semaphore::new(args.max_concurrent_probes.clamp(4, 1024))),
            inflight: Arc::new(DashMap::new()),
            seen_v4: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            seen_v6: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            decisions: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            suppressed_aaaa: AtomicU64::new(0),
            suppressed_a: AtomicU64::new(0),
            scrubbed_svcb_hints: AtomicU64::new(0),
        })))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(IpSelectorFactory));
    registry.register(Arc::new(SmartDualstackFactory));
}
