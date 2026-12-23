use std::any::Any;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use rigel_core::{
    ActionPlugin, BuiltPlugin, CatalogField, DependencyEdge, ExecStep, NextStep, PluginCategory,
    PluginFactory, PluginInitCtx, PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result,
    RigelError, escape_prom_label,
};
use rigel_net::{UpstreamConfig, UpstreamMetricsSnapshot, UpstreamTransport};
use rigel_proto::{
    ClientSubnet, Message, RecordType, ResponseDisposition, classify_response, ecs_privacy_zero,
    extract_answer_ips, mask_ip, merge_positive_addresses, set_ecs,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore};
use tracing::{debug, info, warn};

const MAX_ECS_PROBE_BODY_BYTES: usize = 4096;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardUpstreamSpec {
    pub tag: String,
    pub addr: String,
    #[serde(default)]
    pub dial_addr: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub so_mark: Option<u32>,
    #[serde(default)]
    pub ecs: Option<String>,
    #[serde(default)]
    pub ecs_probe_url: Option<String>,
    #[serde(default = "default_v4_prefix")]
    pub ecs_v4_prefix: u8,
    #[serde(default = "default_v6_prefix")]
    pub ecs_v6_prefix: u8,
}

fn default_timeout_secs() -> u64 {
    4
}
fn default_v4_prefix() -> u8 {
    24
}
fn default_v6_prefix() -> u8 {
    56
}

#[derive(Debug, Clone, Deserialize)]
struct ForwardArgs {
    upstreams: Vec<ForwardUpstreamSpec>,
    #[serde(default = "default_concurrent")]
    concurrent: usize,
    /// "balanced" | "fastest" | "prefer_positive" | "consensus"
    #[serde(default = "default_selection")]
    response_selection: String,
    #[serde(default = "default_ecs_refresh")]
    ecs_refresh_secs: u64,
    #[serde(default = "default_true")]
    respect_client_ecs_privacy: bool,
}

fn default_concurrent() -> usize {
    2
}
fn default_selection() -> String {
    "prefer_positive".into()
}
fn default_ecs_refresh() -> u64 {
    300
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectionPolicy {
    Fastest,
    PreferPositive,
    Balanced,
    Consensus,
}

impl SelectionPolicy {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fastest" => Ok(Self::Fastest),
            "prefer_positive" | "" => Ok(Self::PreferPositive),
            "balanced" => Ok(Self::Balanced),
            "consensus" => Ok(Self::Consensus),
            other => Err(RigelError::Config(format!(
                "forward response_selection '{other}' unsupported (use fastest/prefer_positive/balanced/consensus)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicEcsState {
    pub upstream_tag: String,
    pub static_ecs: Option<String>,
    pub probe_url: Option<String>,
    pub active_ip: Option<String>,
    pub active_prefix: Option<u8>,
    pub source: String,
    pub updated_at_unix: u64,
    pub revision: u64,
    pub last_error: Option<String>,
}

#[derive(Debug)]
struct UpstreamSlot {
    spec: ForwardUpstreamSpec,
    transport: Arc<UpstreamTransport>,
    static_ecs: Option<ClientSubnet>,
    dynamic_ecs: RwLock<Option<(ClientSubnet, DynamicEcsState)>>,
    /// Smoothed EWMA RTT in microseconds (initial 50ms).
    ewma_us: AtomicU64,
    /// Consecutive transport failures for dead-server exponential backoff.
    consecutive_errs: AtomicU32,
    /// Backoff deadline (Unix ms) during which healthier peers are preferred.
    backoff_until_ms: AtomicU64,
}

impl UpstreamSlot {
    fn record_success(&self, rtt_us: u64) {
        self.consecutive_errs.store(0, Ordering::Relaxed);
        self.backoff_until_ms.store(0, Ordering::Relaxed);
        let prev = self.ewma_us.load(Ordering::Relaxed);
        // EWMA alpha = 0.25
        let next = (prev * 3 + rtt_us.max(500)) / 4;
        self.ewma_us.store(next, Ordering::Relaxed);
    }

    fn record_slow_cancelled(&self, elapsed_us: u64) {
        // Penalize slow branches cancelled when a faster sibling wins (Unbound / PowerDNS RTT tracking).
        let prev = self.ewma_us.load(Ordering::Relaxed);
        if elapsed_us > prev {
            let next = (prev * 3 + elapsed_us.saturating_mul(2)) / 4;
            self.ewma_us.store(next.min(10_000_000), Ordering::Relaxed);
        }
    }

    fn record_failure(&self, is_spoof: bool) {
        if is_spoof {
            return;
        }
        let errs = self.consecutive_errs.fetch_add(1, Ordering::AcqRel) + 1;
        let prev = self.ewma_us.load(Ordering::Relaxed);
        self.ewma_us
            .store(prev.saturating_mul(2).min(10_000_000), Ordering::Relaxed);
        if errs >= 3 {
            let backoff_ms = (1_000u64 << (errs - 3).min(5)).min(30_000);
            self.backoff_until_ms
                .store(unix_now_ms().saturating_add(backoff_ms), Ordering::Release);
        }
    }

    fn current_ecs(&self) -> Option<ClientSubnet> {
        if let Ok(guard) = self.dynamic_ecs.read()
            && let Some((cs, _)) = *guard
        {
            return Some(cs);
        }
        self.static_ecs
    }

    fn ecs_status(&self) -> DynamicEcsState {
        if let Ok(guard) = self.dynamic_ecs.read()
            && let Some((_, ref state)) = *guard
        {
            return state.clone();
        }
        DynamicEcsState {
            upstream_tag: self.spec.tag.clone(),
            static_ecs: self.spec.ecs.clone(),
            probe_url: self.spec.ecs_probe_url.clone(),
            active_ip: self.static_ecs.map(|c| c.addr().to_string()),
            active_prefix: self.static_ecs.map(|c| c.source_prefix()),
            source: if self.static_ecs.is_some() {
                "static".into()
            } else {
                "none".into()
            },
            updated_at_unix: 0,
            revision: 0,
            last_error: None,
        }
    }
}

fn parse_ecs_cidr(raw: &str, v4_default: u8, v6_default: u8) -> Result<ClientSubnet> {
    let s = raw.trim();
    if let Some((ip_s, p_s)) = s.split_once('/') {
        let ip: IpAddr = ip_s
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid ECS IP '{ip_s}'")))?;
        let prefix: u8 = p_s
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid ECS prefix '{p_s}'")))?;
        let clamped = match ip {
            IpAddr::V4(_) => prefix.min(32),
            IpAddr::V6(_) => prefix.min(128),
        };
        Ok(ClientSubnet::new(mask_ip(ip, clamped), clamped, 0))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid ECS IP '{s}'")))?;
        let prefix = match ip {
            IpAddr::V4(_) => v4_default.min(32),
            IpAddr::V6(_) => v6_default.min(128),
        };
        Ok(ClientSubnet::new(mask_ip(ip, prefix), prefix, 0))
    }
}

/// Detect unspecified sinkhole answers (`0.0.0.0` / `::` only) so healthy siblings win races.
fn is_unspecified_only_answer(msg: &Message) -> bool {
    let ips = extract_answer_ips(msg);
    !ips.is_empty() && ips.iter().all(IpAddr::is_unspecified)
}

/// Canonical answer signature for real `consensus` majority comparison.
fn consensus_signature(msg: &Message) -> String {
    let mut ips: Vec<String> = extract_answer_ips(msg)
        .into_iter()
        .map(|ip| ip.to_string())
        .collect();
    ips.sort();
    ips.dedup();
    format!("{}:{}", msg.response_code(), ips.join(","))
}

#[derive(Debug)]
pub struct ForwardAction {
    tag: String,
    slots: Arc<Vec<Arc<UpstreamSlot>>>,
    concurrent: usize,
    policy: SelectionPolicy,
    ecs_refresh_secs: u64,
    respect_client_ecs_privacy: bool,
    rr_cursor: AtomicU64,
    egress_epoch: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl ForwardAction {
    pub fn metrics_snapshot(&self) -> Vec<UpstreamMetricsSnapshot> {
        self.slots
            .iter()
            .map(|s| s.transport.metrics_snapshot())
            .collect()
    }

    pub fn egress_status(&self) -> serde_json::Value {
        let items: Vec<DynamicEcsState> = self.slots.iter().map(|s| s.ecs_status()).collect();
        serde_json::json!({
            "tag": self.tag,
            "egress_epoch": self.egress_epoch.load(Ordering::Relaxed),
            "items": items,
        })
    }

    pub fn export_dynamic_ecs(&self) -> serde_json::Value {
        let items: Vec<DynamicEcsState> = self
            .slots
            .iter()
            .filter_map(|s| {
                s.dynamic_ecs
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().map(|x| x.1.clone()))
            })
            .collect();
        serde_json::to_value(items).unwrap_or(serde_json::Value::Null)
    }

    pub fn set_egress_override(
        &self,
        upstream_tag: &str,
        cidr_or_ip: &str,
    ) -> Result<DynamicEcsState> {
        let slot = self
            .slots
            .iter()
            .find(|s| s.spec.tag == upstream_tag)
            .ok_or_else(|| RigelError::Config(format!("upstream '{upstream_tag}' not found")))?;
        let cs = parse_ecs_cidr(cidr_or_ip, slot.spec.ecs_v4_prefix, slot.spec.ecs_v6_prefix)?;
        let rev = self.egress_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let state = DynamicEcsState {
            upstream_tag: slot.spec.tag.clone(),
            static_ecs: slot.spec.ecs.clone(),
            probe_url: slot.spec.ecs_probe_url.clone(),
            active_ip: Some(cs.addr().to_string()),
            active_prefix: Some(cs.source_prefix()),
            source: "manual".into(),
            updated_at_unix: unix_now(),
            revision: rev,
            last_error: None,
        };
        if let Ok(mut guard) = slot.dynamic_ecs.write() {
            *guard = Some((cs, state.clone()));
        }
        Ok(state)
    }

    pub async fn trigger_egress_refresh(&self) -> serde_json::Value {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .use_rustls_tls()
            .build()
            .ok();
        if let Some(client) = client {
            for slot in self.slots.iter() {
                if let Some(url) = slot
                    .spec
                    .ecs_probe_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    Self::probe_single_egress(&client, slot, &self.egress_epoch, url, true).await;
                }
            }
        }
        self.egress_status()
    }

    async fn probe_single_egress(
        client: &reqwest::Client,
        slot: &UpstreamSlot,
        epoch: &AtomicU64,
        url: &str,
        allow_overwrite_manual: bool,
    ) {
        if !allow_overwrite_manual
            && let Ok(guard) = slot.dynamic_ecs.read()
            && guard.as_ref().is_some_and(|(_, st)| st.source == "manual")
        {
            // Protect operator's manual ECS override from periodic background probes.
            return;
        }
        let start_rev = epoch.load(Ordering::Acquire);
        let mut resp = match client.get(url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                debug!(upstream = %slot.spec.tag, status = %r.status(), "egress probe HTTP error");
                return;
            }
            Err(e) => {
                debug!(upstream = %slot.spec.tag, error = %e, "egress probe failed");
                return;
            }
        };

        // Stream bounded response body capped at 4 KiB.
        let mut body = Vec::with_capacity(64);
        while let Ok(Some(chunk)) = resp.chunk().await {
            if body.len() + chunk.len() > MAX_ECS_PROBE_BODY_BYTES {
                warn!(upstream = %slot.spec.tag, "egress probe response exceeded 4 KiB limit");
                return;
            }
            body.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&body);
        let ip_str = text.trim();
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            warn!(upstream = %slot.spec.tag, body = %ip_str, "egress probe returned non-IP payload");
            return;
        };
        let prefix = match ip {
            IpAddr::V4(_) => slot.spec.ecs_v4_prefix.min(32),
            IpAddr::V6(_) => slot.spec.ecs_v6_prefix.min(128),
        };
        let cs = ClientSubnet::new(mask_ip(ip, prefix), prefix, 0);
        if let Ok(mut guard) = slot.dynamic_ecs.write() {
            if !allow_overwrite_manual
                && guard.as_ref().is_some_and(|(_, st)| st.source == "manual")
            {
                return;
            }
            let existing_rev = guard.as_ref().map(|(_, s)| s.revision).unwrap_or(0);
            if existing_rev <= start_rev {
                let new_rev = epoch.fetch_add(1, Ordering::AcqRel) + 1;
                *guard = Some((
                    cs,
                    DynamicEcsState {
                        upstream_tag: slot.spec.tag.clone(),
                        static_ecs: slot.spec.ecs.clone(),
                        probe_url: slot.spec.ecs_probe_url.clone(),
                        active_ip: Some(ip.to_string()),
                        active_prefix: Some(prefix),
                        source: "probe".into(),
                        updated_at_unix: unix_now(),
                        revision: new_rev,
                        last_error: None,
                    },
                ));
                info!(upstream = %slot.spec.tag, ip = %ip, prefix, "updated dynamic ECS");
            }
        }
    }

    /// EWMA RTT-aware selection with dead-server exponential backoff & 5% exploration.
    fn select_slots(&self, count: usize) -> Vec<Arc<UpstreamSlot>> {
        let total = self.slots.len();
        if total == 0 {
            return Vec::new();
        }
        let take = count.clamp(1, total);
        let now_ms = unix_now_ms();
        let tick = self.rr_cursor.fetch_add(1, Ordering::Relaxed);

        let mut ranked: Vec<(bool, u64, usize)> = self
            .slots
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let backed_off = s.backoff_until_ms.load(Ordering::Acquire) > now_ms;
                let ewma = s.ewma_us.load(Ordering::Relaxed);
                (backed_off, ewma, i)
            })
            .collect();

        // Sort healthy first, then lowest EWMA RTT.
        ranked.sort_by_key(|&(backed_off, ewma, _)| (backed_off, ewma));

        // 5% exploration: rotate the first slot periodically so slower/recovered peers get probed.
        if total > 1 && tick % 20 == 0 {
            let explore_idx = ((tick / 20) as usize) % total;
            if let Some(pos) = ranked.iter().position(|x| x.2 == explore_idx) {
                let item = ranked.remove(pos);
                ranked.insert(0, item);
            }
        }

        ranked
            .into_iter()
            .take(take)
            .map(|(_, _, idx)| self.slots[idx].clone())
            .collect()
    }
}

#[async_trait]
impl ActionPlugin for ForwardAction {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn plugin_type(&self) -> &str {
        "forward"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn start(&self) -> Result<()> {
        let has_probes = self.slots.iter().any(|s| {
            s.spec
                .ecs_probe_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
        });
        if !has_probes || self.ecs_refresh_secs == 0 {
            return Ok(());
        }
        self.running.store(true, Ordering::Release);
        let slots = self.slots.clone();
        let epoch = self.egress_epoch.clone();
        let running = self.running.clone();
        let stop = self.stop_notify.clone();
        let interval = Duration::from_secs(self.ecs_refresh_secs.clamp(30, 86400));
        tokio::spawn(async move {
            let Ok(client) = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .use_rustls_tls()
                .build()
            else {
                return;
            };
            while running.load(Ordering::Acquire) {
                for slot in slots.iter() {
                    if let Some(url) = slot
                        .spec
                        .ecs_probe_url
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        Self::probe_single_egress(&client, slot, &epoch, url, false).await;
                    }
                }
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        });
        Ok(())
    }

    async fn stop(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let fanout = if ctx.single_upstream_probe {
            1
        } else {
            self.concurrent
        };
        let chosen = self.select_slots(fanout);
        if chosen.is_empty() {
            return Err(RigelError::Runtime(format!(
                "forward '{}' has no configured upstreams",
                self.tag
            )));
        }

        let privacy_zero = self.respect_client_ecs_privacy && ecs_privacy_zero(&ctx.request);
        let question = ctx.first_query().cloned();
        let race_start = Instant::now();

        let mut pending_slots: Vec<Arc<UpstreamSlot>> = chosen.clone();
        let mut futs = FuturesUnordered::new();
        for (idx, slot) in chosen.into_iter().enumerate() {
            let mut req = ctx.request.clone();
            if !privacy_zero
                && let Some(cs) = slot.current_ecs()
            {
                set_ecs(&mut req, Some(cs));
            }
            futs.push(async move {
                let start = Instant::now();
                let res = slot.transport.query(&req).await;
                let elapsed_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                (idx, slot, elapsed_us, res)
            });
        }

        let mut completed = vec![false; pending_slots.len()];
        let mut best: Option<(String, u32, Message, ResponseDisposition, bool)> = None;
        let mut consensus_votes: HashMap<String, (usize, String, u32, Message)> = HashMap::new();
        let mut last_err: Option<RigelError> = None;
        let total_launched = pending_slots.len();

        while let Some((idx, slot, elapsed_us, res)) = futs.next().await {
            completed[idx] = true;
            let rtt_ms = (elapsed_us / 1000).min(u32::MAX as u64) as u32;
            match res {
                Ok(msg) => {
                    slot.record_success(elapsed_us);
                    let disp = classify_response(&msg, question.as_ref());
                    let is_sinkhole = is_unspecified_only_answer(&msg);

                    match self.policy {
                        SelectionPolicy::Fastest => {
                            best = Some((slot.spec.tag.clone(), rtt_ms, msg, disp, is_sinkhole));
                            break;
                        }
                        SelectionPolicy::PreferPositive | SelectionPolicy::Balanced => {
                            if disp.is_complete_positive() && !is_sinkhole {
                                best = Some((slot.spec.tag.clone(), rtt_ms, msg, disp, false));
                                break;
                            }
                            let should_replace = match &best {
                                None => true,
                                Some((_, _, _, prev_disp, prev_sink)) => {
                                    // Prefer real positive over sinkhole positive, and definitive negative over errors.
                                    (disp.is_complete_positive() && *prev_sink && !is_sinkhole)
                                        || (disp.is_complete_positive()
                                            && !prev_disp.is_complete_positive())
                                        || (disp.negative_kind().is_some()
                                            && !prev_disp.is_complete_positive()
                                            && prev_disp.negative_kind().is_none())
                                }
                            };
                            if should_replace {
                                best = Some((slot.spec.tag.clone(), rtt_ms, msg, disp, is_sinkhole));
                            }
                        }
                        SelectionPolicy::Consensus => {
                            let sig = consensus_signature(&msg);
                            let entry = consensus_votes.entry(sig).or_insert_with(|| {
                                (0, slot.spec.tag.clone(), rtt_ms, msg.clone())
                            });
                            entry.0 += 1;
                            if rtt_ms < entry.2 {
                                entry.1 = slot.spec.tag.clone();
                                entry.2 = rtt_ms;
                                entry.3 = msg.clone();
                            }
                            // Stop early once strict majority is reached.
                            if entry.0 * 2 > total_launched && !is_sinkhole {
                                best = Some((
                                    entry.1.clone(),
                                    entry.2,
                                    entry.3.clone(),
                                    disp,
                                    is_sinkhole,
                                ));
                                break;
                            }
                            if best.is_none() || (disp.is_complete_positive() && !is_sinkhole) {
                                best = Some((slot.spec.tag.clone(), rtt_ms, msg, disp, is_sinkhole));
                            }
                        }
                    }
                }
                Err(e) => {
                    slot.record_failure(e.is_spoof_mismatch());
                    last_err = Some(e);
                }
            }
        }

        // Record EWMA penalty for unfinished slow sibling branches that were cancelled.
        let elapsed_us = race_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        for (idx, done) in completed.into_iter().enumerate() {
            if !done {
                pending_slots[idx].record_slow_cancelled(elapsed_us);
            }
        }
        pending_slots.clear();

        // For Consensus policy without early majority, choose highest-vote signature.
        if self.policy == SelectionPolicy::Consensus && !consensus_votes.is_empty() {
            if let Some((_, (_, tag, rtt_ms, msg))) = consensus_votes
                .into_iter()
                .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.2.cmp(&a.1.2)))
            {
                ctx.set_response(msg);
                ctx.upstream_tag = Some(Arc::from(tag.as_str()));
                ctx.upstream_rtt_ms = Some(rtt_ms);
                return Ok(ExecStep::Next);
            }
        }

        if let Some((up_tag, rtt_ms, msg, _, _)) = best {
            ctx.set_response(msg);
            ctx.upstream_tag = Some(Arc::from(up_tag.as_str()));
            ctx.upstream_rtt_ms = Some(rtt_ms);
            return Ok(ExecStep::Next);
        }

        Err(last_err.unwrap_or_else(|| {
            RigelError::Network(format!("all upstreams in forward '{}' failed", self.tag))
        }))
    }

    fn collect_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let fwd_esc = escape_prom_label(&self.tag);
        for snap in self.metrics_snapshot() {
            let up_esc = escape_prom_label(&snap.tag);
            let _ = writeln!(
                out,
                "rigel_upstream_queries_total{{forward=\"{fwd_esc}\",upstream=\"{up_esc}\"}} {}",
                snap.queries
            );
            let _ = writeln!(
                out,
                "rigel_upstream_errors_total{{forward=\"{fwd_esc}\",upstream=\"{up_esc}\"}} {}",
                snap.errors
            );
            let _ = writeln!(
                out,
                "rigel_upstream_avg_latency_ms{{forward=\"{fwd_esc}\",upstream=\"{up_esc}\"}} {:.2}",
                snap.avg_latency_ms
            );
        }
    }

    fn status_json(&self) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "tag": self.tag,
            "concurrent": self.concurrent,
            "upstreams": self.metrics_snapshot(),
            "egress": self.egress_status(),
        }))
    }
}

struct ForwardFactory;
impl PluginFactory for ForwardFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "forward".into(),
            name_zh: "上游转发器 (forward)".into(),
            category: PluginCategory::Action,
            group_zh: "上游与高可用".into(),
            description_zh: "向多协议上游（UDP/TCP/DoT/DoH/DoQ）发起 EWMA RTT 智能优选并发转发，支持死节点退避、SO_MARK、动态出口 ECS 与防污染择优。".into(),
            default_args: serde_json::json!({
                "concurrent": 2,
                "response_selection": "prefer_positive",
                "ecs_refresh_secs": 300,
                "upstreams": [
                    { "tag": "alidns", "addr": "223.5.5.5:53", "timeout_secs": 4 },
                    { "tag": "dnspod", "addr": "119.29.29.29:53", "timeout_secs": 4 }
                ]
            }),
            fields: vec![
                CatalogField {
                    key: "concurrent".into(),
                    label: "并发数 (1..=N)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("2".into()),
                },
                CatalogField {
                    key: "response_selection".into(),
                    label: "应答择优策略".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("prefer_positive".into(), "优先有效应答".into()),
                        ("fastest".into(), "最快响应".into()),
                        ("balanced".into(), "均衡模式".into()),
                        ("consensus".into(), "多数共识".into()),
                    ],
                    placeholder: None,
                },
                CatalogField {
                    key: "upstreams".into(),
                    label: "上游服务器列表".into(),
                    kind: "json".into(),
                    required: true,
                    options: vec![],
                    placeholder: None,
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: ForwardArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("forward '{}': {e}", spec.tag)))?;
        if args.upstreams.is_empty() {
            return Err(RigelError::Config(format!(
                "forward '{}' requires at least one upstream",
                spec.tag
            )));
        }
        let policy = SelectionPolicy::parse(&args.response_selection)?;
        let stashed: HashMap<String, DynamicEcsState> = ctx
            .reload_stash
            .dynamic_ecs
            .get(&spec.tag)
            .and_then(|v| serde_json::from_value::<Vec<DynamicEcsState>>(v.clone()).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.upstream_tag.clone(), s))
            .collect();

        let global_sem = Arc::new(Semaphore::new(ctx.server.max_outbound_inflight.max(64)));
        let mut slots = Vec::with_capacity(args.upstreams.len());
        let mut max_rev = 0u64;
        for u in args.upstreams {
            let transport = Arc::new(UpstreamTransport::build_with_limits(
                &UpstreamConfig {
                    tag: u.tag.clone(),
                    addr: u.addr.clone(),
                    dial_addr: u.dial_addr.clone(),
                    timeout_secs: u.timeout_secs,
                    so_mark: u.so_mark,
                },
                Some(global_sem.clone()),
                &ctx.server.bootstrap_dns,
            )?);
            let static_ecs = match u.ecs.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(parse_ecs_cidr(raw, u.ecs_v4_prefix, u.ecs_v6_prefix)?),
                None => None,
            };
            let initial_dyn = stashed.get(&u.tag).and_then(|st| {
                let ip: IpAddr = st.active_ip.as_deref()?.parse().ok()?;
                let prefix = st.active_prefix?;
                max_rev = max_rev.max(st.revision);
                Some((ClientSubnet::new(mask_ip(ip, prefix), prefix, 0), st.clone()))
            });
            slots.push(Arc::new(UpstreamSlot {
                spec: u,
                transport,
                static_ecs,
                dynamic_ecs: RwLock::new(initial_dyn),
                ewma_us: AtomicU64::new(50_000),
                consecutive_errs: AtomicU32::new(0),
                backoff_until_ms: AtomicU64::new(0),
            }));
        }

        Ok(BuiltPlugin::Action(Arc::new(ForwardAction {
            tag: spec.tag.clone(),
            slots: Arc::new(slots),
            concurrent: args.concurrent.max(1),
            policy,
            ecs_refresh_secs: args.ecs_refresh_secs,
            respect_client_ecs_privacy: args.respect_client_ecs_privacy,
            rr_cursor: AtomicU64::new(0),
            egress_epoch: Arc::new(AtomicU64::new(max_rev)),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })))
    }
}

// ============================================================================
// race_merge: concurrent multi-executor race + IP aggregation (RFC 2181 §5.2)
// ============================================================================

#[derive(Debug, Deserialize)]
struct RaceMergeArgs {
    targets: Vec<String>,
    #[serde(default = "default_agg_window_ms")]
    aggregate_window_ms: u64,
    #[serde(default = "default_max_ips")]
    max_ips: usize,
    #[serde(default = "default_true")]
    prefer_positive: bool,
}

fn default_agg_window_ms() -> u64 {
    60
}
fn default_max_ips() -> usize {
    16
}

#[derive(Debug)]
struct RaceMergeAction {
    tag: String,
    targets: Vec<Arc<dyn ActionPlugin>>,
    aggregate_window: Duration,
    max_ips: usize,
    prefer_positive: bool,
}

#[async_trait]
impl ActionPlugin for RaceMergeAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "race_merge"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let question = ctx.first_query().cloned();
        let qtype = ctx.first_qtype().unwrap_or(RecordType::A);
        let mut futs = FuturesUnordered::new();

        for target in &self.targets {
            let mut sub = ctx.fork_for_subquery(ctx.request.clone());
            let act = target.clone();
            futs.push(async move {
                let res = act.execute(&mut sub, None).await;
                (res, sub)
            });
        }

        let mut primary: Option<(Message, QueryContext, ResponseDisposition)> = None;
        let mut extras: Vec<Message> = Vec::new();
        let mut last_err: Option<RigelError> = None;

        while let Some((res, sub)) = futs.next().await {
            match res {
                Ok(_) => {
                    if let Some(msg) = sub.response.clone() {
                        let disp = classify_response(&msg, question.as_ref());
                        let is_sink = is_unspecified_only_answer(&msg);
                        if disp.is_complete_positive() && !is_sink {
                            primary = Some((msg, sub, disp));
                            break;
                        }
                        if primary.is_none() || (!self.prefer_positive && primary.is_none()) {
                            primary = Some((msg, sub, disp));
                            if !self.prefer_positive {
                                break;
                            }
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }

        // Collect sibling answers within aggregate_window_ms for IP pool enrichment.
        if let Some((mut base_msg, mut base_sub, disp)) = primary {
            if disp.is_complete_positive()
                && !self.aggregate_window.is_zero()
                && matches!(qtype, RecordType::A | RecordType::AAAA)
            {
                let deadline = tokio::time::Instant::now() + self.aggregate_window;
                loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, futs.next()).await {
                        Ok(Some((Ok(_), sub))) => {
                            if let Some(m) = sub.response
                                && classify_response(&m, question.as_ref()).is_complete_positive()
                                && !is_unspecified_only_answer(&m)
                            {
                                extras.push(m);
                            }
                        }
                        Ok(Some(_)) => {}
                        _ => break,
                    }
                }
                if !extras.is_empty() {
                    merge_positive_addresses(&mut base_msg, &extras, qtype, self.max_ips);
                }
            }
            base_sub.set_response(base_msg);
            ctx.merge_from_branch(base_sub);
            return Ok(ExecStep::Next);
        }

        Err(last_err.unwrap_or_else(|| {
            RigelError::Network(format!("race_merge '{}' had no valid response", self.tag))
        }))
    }
}

struct RaceMergeFactory;
impl PluginFactory for RaceMergeFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "race_merge".into(),
            name_zh: "多线并发合并 (race_merge)".into(),
            category: PluginCategory::Action,
            group_zh: "上游与高可用".into(),
            description_zh: "对多个上游动作（如三网电信/联通/移动转发器）并发竞速并在窗口内合并同属主候选 IP 池（跳过 DNSSEC 签名、对齐 TTL）。".into(),
            default_args: serde_json::json!({
                "targets": ["forward_cmcc", "forward_cucc", "forward_ctcc"],
                "aggregate_window_ms": 60,
                "max_ips": 16,
                "prefer_positive": true
            }),
            fields: vec![
                CatalogField {
                    key: "targets".into(),
                    label: "并发目标动作列表".into(),
                    kind: "string_list".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("forward_cmcc, forward_cucc".into()),
                },
                CatalogField {
                    key: "aggregate_window_ms".into(),
                    label: "合并窗口 (ms)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("60".into()),
                },
                CatalogField {
                    key: "max_ips".into(),
                    label: "最大合并 IP 数".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("16".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: RaceMergeArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("race_merge '{}': {e}", spec.tag)))?;
        Ok(args
            .targets
            .into_iter()
            .map(|t| DependencyEdge {
                source: spec.tag.clone(),
                field: "targets".into(),
                target: t.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Action,
            })
            .collect())
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RaceMergeArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("race_merge '{}': {e}", spec.tag)))?;
        let mut targets = Vec::new();
        for t in args.targets {
            targets.push(ctx.action(t.trim_start_matches('$'))?);
        }
        if targets.is_empty() {
            return Err(RigelError::Config(format!(
                "race_merge '{}' requires at least one target",
                spec.tag
            )));
        }
        Ok(BuiltPlugin::Action(Arc::new(RaceMergeAction {
            tag: spec.tag.clone(),
            targets,
            aggregate_window: Duration::from_millis(args.aggregate_window_ms.min(2000)),
            max_ips: args.max_ips.clamp(1, 64),
            prefer_positive: args.prefer_positive,
        })))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(ForwardFactory));
    registry.register(Arc::new(RaceMergeFactory));
}
