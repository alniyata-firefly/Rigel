//! Unified IP speed-testing & smart dual-stack optimizer supporting:
//! - Concurrent multi-port TCP connect probing
//! - Non-privileged Linux SOCK_DGRAM ICMPv4 / ICMPv6 Echo probing (automatic fallback to TCP)
//! - Smart dual-stack latency comparison + HTTPS/SVCB ipv4hint/ipv6hint scrubbing + synthetic SOA

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ahash::AHashMap;
use dashmap::DashMap;
use futures::stream::{FuturesUnordered, StreamExt};
use rigel_core::{OptimizerConfig, QueryContext, Result, RigelError};
use rigel_proto::{
    IpClass, Message, Record, RecordType, ResponseCode, SvcParamKey, attach_synthetic_soa,
    classify_ip, has_rrsig, make_response, record_ip, strip_svcb_params,
};
use serde::Serialize;
use socket2::{Domain, Protocol as SockProto, Socket, Type};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tracing::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeMode {
    Tcp,
    Icmp,
    TcpThenIcmp,
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectionMode {
    Background,
    FirstSuccess,
    BestWithinBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DualstackMode {
    Dual,
    PreferIpv4,
    PreferIpv6,
    BlockAaaa,
    LatencySelect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnssecPolicy {
    Skip,
    ReorderOnly,
}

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

static ICMP_WARNED: AtomicBool = AtomicBool::new(false);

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

async fn probe_ip_tcp(ip: IpAddr, ports: &[u16], timeout: Duration) -> ProbeOutcome {
    if ports.is_empty() {
        return ProbeOutcome::Failed;
    }
    let mut futs = FuturesUnordered::new();
    for &port in ports {
        let addr = SocketAddr::new(ip, port);
        futs.push(async move {
            let start = Instant::now();
            match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_)) => {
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

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Non-privileged Linux SOCK_DGRAM ICMPv4 / ICMPv6 Echo probe.
async fn probe_ip_icmp(ip: IpAddr, timeout: Duration) -> ProbeOutcome {
    let outcome = tokio::task::spawn_blocking(move || probe_ip_icmp_blocking(ip, timeout)).await;
    outcome.unwrap_or(ProbeOutcome::Failed)
}

fn probe_ip_icmp_blocking(ip: IpAddr, timeout: Duration) -> ProbeOutcome {
    let (domain, proto, echo_type) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, SockProto::ICMPV4, 8u8),
        IpAddr::V6(_) => (Domain::IPV6, SockProto::ICMPV6, 128u8),
    };
    let sock = match Socket::new(domain, Type::DGRAM, Some(proto)) {
        Ok(s) => s,
        Err(e) => {
            if !ICMP_WARNED.swap(true, Ordering::Relaxed) {
                warn!(
                    error = %e,
                    "SOCK_DGRAM ICMP unavailable (grant ping_group_range or CAP_NET_RAW); falling back to TCP"
                );
            }
            return ProbeOutcome::Failed;
        }
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let target = SocketAddr::new(ip, 0);
    if let Err(e) = sock.connect(&target.into()) {
        return if is_net_unreachable(&e) {
            ProbeOutcome::NetUnreachable
        } else {
            ProbeOutcome::Failed
        };
    }

    let seq = (std::process::id() as u16) ^ 0x5A3C;
    let mut pkt = [0u8; 16];
    pkt[0] = echo_type;
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&seq.to_be_bytes());
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
    pkt[8..16].copy_from_slice(b"RIGELPNG");
    if ip.is_ipv4() {
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    }

    let start = Instant::now();
    if let Err(e) = sock.send(&pkt) {
        return if is_net_unreachable(&e) {
            ProbeOutcome::NetUnreachable
        } else {
            ProbeOutcome::Failed
        };
    }

    let mut recv_buf = [std::mem::MaybeUninit::<u8>::uninit(); 128];
    match sock.recv(&mut recv_buf) {
        Ok(n) if n >= 8 => {
            let reply_type = unsafe { recv_buf[0].assume_init() };
            let want_reply = if ip.is_ipv4() { 0u8 } else { 129u8 };
            if reply_type == want_reply {
                let ms = start.elapsed().as_millis().max(1).min(u32::MAX as u128) as u32;
                ProbeOutcome::Reachable(ms)
            } else {
                ProbeOutcome::Failed
            }
        }
        Err(e) if is_net_unreachable(&e) => ProbeOutcome::NetUnreachable,
        _ => ProbeOutcome::Failed,
    }
}

async fn probe_ip(
    ip: IpAddr,
    mode: ProbeMode,
    ports: &[u16],
    timeout: Duration,
    allow_private: bool,
) -> ProbeOutcome {
    if !allow_private && classify_ip(ip) != IpClass::Public {
        return ProbeOutcome::Failed;
    }
    match mode {
        ProbeMode::Tcp => probe_ip_tcp(ip, ports, timeout).await,
        ProbeMode::Icmp => {
            let r = probe_ip_icmp(ip, timeout).await;
            if matches!(r, ProbeOutcome::Failed) && ICMP_WARNED.load(Ordering::Relaxed) {
                probe_ip_tcp(ip, ports, timeout).await
            } else {
                r
            }
        }
        ProbeMode::TcpThenIcmp => {
            let r = probe_ip_tcp(ip, ports, timeout).await;
            if matches!(r, ProbeOutcome::Reachable(_) | ProbeOutcome::NetUnreachable) {
                r
            } else {
                probe_ip_icmp(ip, timeout).await
            }
        }
        ProbeMode::Hybrid => {
            let (r_tcp, r_icmp) = tokio::join!(
                probe_ip_tcp(ip, ports, timeout),
                probe_ip_icmp(ip, timeout),
            );
            match (r_tcp, r_icmp) {
                (ProbeOutcome::Reachable(a), ProbeOutcome::Reachable(b)) => {
                    ProbeOutcome::Reachable(a.min(b))
                }
                (ProbeOutcome::Reachable(a), _) => ProbeOutcome::Reachable(a),
                (_, ProbeOutcome::Reachable(b)) => ProbeOutcome::Reachable(b),
                (ProbeOutcome::NetUnreachable, _) | (_, ProbeOutcome::NetUnreachable) => {
                    ProbeOutcome::NetUnreachable
                }
                _ => ProbeOutcome::Failed,
            }
        }
    }
}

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

#[derive(Debug, Clone, Copy)]
struct DualstackDecision {
    suppress_aaaa: bool,
    suppress_a: bool,
}

#[derive(Debug, Serialize)]
pub struct IpProbeView {
    pub ip: String,
    pub latency_ms: Option<u32>,
    pub remaining_secs: u64,
}

#[derive(Debug)]
pub struct OptimizerResource {
    pub id: String,
    enable_ip_selection: bool,
    selection_mode: SelectionMode,
    probe_mode: ProbeMode,
    probe_ports: Arc<Vec<u16>>,
    probe_timeout: Duration,
    budget: Duration,
    max_results: usize,
    dualstack_mode: DualstackMode,
    latency_threshold_ms: u32,
    dnssec_policy: DnssecPolicy,
    allow_private_targets: bool,
    cache_size: usize,
    cache_ttl: Duration,
    fail_ttl: Duration,
    negative_cache_ttl: Duration,
    semaphore: Arc<Semaphore>,
    ip_cache: Arc<Mutex<BoundedLru<IpAddr, Option<u32>>>>,
    ip_inflight: Arc<DashMap<IpAddr, ()>>,
    ds_inflight: Arc<DashMap<String, ()>>,
    seen_v4: Arc<Mutex<BoundedLru<String, IpAddr>>>,
    seen_v6: Arc<Mutex<BoundedLru<String, IpAddr>>>,
    decisions: Arc<Mutex<BoundedLru<String, DualstackDecision>>>,
    probes_total: Arc<AtomicU64>,
    probes_failed: Arc<AtomicU64>,
    reordered_total: AtomicU64,
    suppressed_aaaa: AtomicU64,
    suppressed_a: AtomicU64,
    scrubbed_svcb_hints: AtomicU64,
}

impl OptimizerResource {
    pub fn build(cfg: &OptimizerConfig) -> Result<Self> {
        let selection_mode = match cfg.selection_mode.trim().to_ascii_lowercase().as_str() {
            "background" => SelectionMode::Background,
            "first_success" => SelectionMode::FirstSuccess,
            "best_within_budget" | "" => SelectionMode::BestWithinBudget,
            other => {
                return Err(RigelError::Config(format!(
                    "optimizer '{}': invalid selection_mode '{other}'",
                    cfg.id
                )));
            }
        };
        let probe_mode = match cfg.probe_mode.trim().to_ascii_lowercase().as_str() {
            "tcp" | "" => ProbeMode::Tcp,
            "icmp" => ProbeMode::Icmp,
            "tcp_then_icmp" => ProbeMode::TcpThenIcmp,
            "hybrid" => ProbeMode::Hybrid,
            other => {
                return Err(RigelError::Config(format!(
                    "optimizer '{}': invalid probe_mode '{other}'",
                    cfg.id
                )));
            }
        };
        let dualstack_mode = match cfg.dualstack_mode.trim().to_ascii_lowercase().as_str() {
            "dual" | "" => DualstackMode::Dual,
            "prefer_ipv4" => DualstackMode::PreferIpv4,
            "prefer_ipv6" => DualstackMode::PreferIpv6,
            "block_aaaa" => DualstackMode::BlockAaaa,
            "latency_select" => DualstackMode::LatencySelect,
            other => {
                return Err(RigelError::Config(format!(
                    "optimizer '{}': invalid dualstack_mode '{other}'",
                    cfg.id
                )));
            }
        };
        let dnssec_policy = match cfg.dnssec_policy.trim().to_ascii_lowercase().as_str() {
            "reorder_only" => DnssecPolicy::ReorderOnly,
            _ => DnssecPolicy::Skip,
        };
        let ports = if cfg.probe_ports.is_empty() {
            vec![443, 80]
        } else {
            cfg.probe_ports.clone()
        };
        let cache_size = cfg.cache_size.clamp(64, 100_000);
        Ok(Self {
            id: cfg.id.clone(),
            enable_ip_selection: cfg.enable_ip_selection,
            selection_mode,
            probe_mode,
            probe_ports: Arc::new(ports),
            probe_timeout: Duration::from_millis(cfg.probe_timeout_ms.clamp(100, 10_000)),
            budget: Duration::from_millis(cfg.budget_ms.clamp(20, 3000)),
            max_results: cfg.max_results.clamp(1, 32),
            dualstack_mode,
            latency_threshold_ms: cfg.latency_threshold_ms.clamp(5, 5000) as u32,
            dnssec_policy,
            allow_private_targets: cfg.allow_private_targets,
            cache_size,
            cache_ttl: Duration::from_secs(cfg.cache_ttl_secs.clamp(10, 86400)),
            fail_ttl: Duration::from_secs(cfg.fail_ttl_secs.clamp(5, 600)),
            negative_cache_ttl: Duration::from_secs(cfg.negative_cache_ttl_secs.clamp(5, 3600)),
            semaphore: Arc::new(Semaphore::new(cfg.max_concurrent_probes.clamp(4, 1024))),
            ip_cache: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            ip_inflight: Arc::new(DashMap::new()),
            ds_inflight: Arc::new(DashMap::new()),
            seen_v4: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            seen_v6: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            decisions: Arc::new(Mutex::new(BoundedLru::new(cache_size))),
            probes_total: Arc::new(AtomicU64::new(0)),
            probes_failed: Arc::new(AtomicU64::new(0)),
            reordered_total: AtomicU64::new(0),
            suppressed_aaaa: AtomicU64::new(0),
            suppressed_a: AtomicU64::new(0),
            scrubbed_svcb_hints: AtomicU64::new(0),
        })
    }

    pub async fn optimize(&self, ctx: &mut QueryContext) {
        let Some(qtype) = ctx.first_qtype() else {
            return;
        };
        let domain = ctx.qname_normalized().to_string();
        let now = Instant::now();

        // 1. HTTPS / SVCB hint scrubbing when dual-stack suppresses A or AAAA.
        if matches!(qtype, RecordType::HTTPS | RecordType::SVCB) {
            if self.dualstack_mode == DualstackMode::Dual {
                return;
            }
            let cached_dec = self.decisions.lock().ok().and_then(|mut g| g.get(&domain, now));
            let strip_v6 = self.dualstack_mode == DualstackMode::BlockAaaa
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
            return;
        }

        if !matches!(qtype, RecordType::A | RecordType::AAAA) {
            return;
        }

        // 2. Dual-stack suppression check.
        if self.dualstack_mode == DualstackMode::BlockAaaa && qtype == RecordType::AAAA {
            ctx.set_response(self.make_nodata(&ctx.request));
            self.suppressed_aaaa.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Some(dec) = self.decisions.lock().ok().and_then(|mut g| g.get(&domain, now)) {
            if qtype == RecordType::AAAA && dec.suppress_aaaa {
                ctx.set_response(self.make_nodata(&ctx.request));
                self.suppressed_aaaa.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if qtype == RecordType::A && dec.suppress_a {
                ctx.set_response(self.make_nodata(&ctx.request));
                self.suppressed_a.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }

        // 3. Candidate IP speed testing & ranking.
        if self.enable_ip_selection {
            self.rank_candidates(ctx, qtype, now).await;
        }

        // 4. Dual-stack post-response observation & background latency comparison.
        if self.dualstack_mode == DualstackMode::Dual {
            return;
        }
        let (signed, answer_ip) = match ctx.ensure_decoded_response() {
            Some(resp) => {
                let s = has_rrsig(resp);
                let ip = resp
                    .answers()
                    .iter()
                    .find(|r| r.record_type() == qtype)
                    .and_then(record_ip);
                (s, ip)
            }
            None => return,
        };
        if signed {
            return;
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
        match self.dualstack_mode {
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
    }

    async fn rank_candidates(&self, ctx: &mut QueryContext, qtype: RecordType, now: Instant) {
        let ips: Vec<IpAddr> = match ctx.ensure_decoded_response() {
            Some(resp) => {
                if has_rrsig(resp) && self.dnssec_policy == DnssecPolicy::Skip {
                    return;
                }
                resp.answers()
                    .iter()
                    .filter(|r| r.record_type() == qtype)
                    .filter_map(record_ip)
                    .filter(|ip| self.allow_private_targets || classify_ip(*ip) == IpClass::Public)
                    .collect()
            }
            None => return,
        };
        if ips.len() <= 1 {
            return;
        }

        let mut scores = HashMap::new();
        let mut uncached = Vec::new();
        for &ip in &ips {
            let cached = self.ip_cache.lock().ok().and_then(|mut g| g.get(&ip, now));
            match cached {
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
            match self.selection_mode {
                SelectionMode::Background => self.spawn_background_probes(uncached),
                SelectionMode::FirstSuccess | SelectionMode::BestWithinBudget => {
                    scores.extend(self.probe_within_budget(&uncached).await);
                }
            }
        }

        if !scores.is_empty()
            && let Some(resp) = ctx.ensure_decoded_response()
        {
            self.apply_ranking(resp, qtype, &scores);
            ctx.wire_response = None;
        }
    }

    fn spawn_background_probes(&self, ips: Vec<IpAddr>) {
        for ip in ips {
            if self.ip_inflight.insert(ip, ()).is_some() {
                continue;
            }
            let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
                self.ip_inflight.remove(&ip);
                continue;
            };
            let mode = self.probe_mode;
            let ports = self.probe_ports.clone();
            let timeout = self.probe_timeout;
            let allow_priv = self.allow_private_targets;
            let cache = self.ip_cache.clone();
            let inflight = self.ip_inflight.clone();
            let cache_ttl = self.cache_ttl;
            let fail_ttl = self.fail_ttl;
            let probes_total = self.probes_total.clone();
            let probes_failed = self.probes_failed.clone();

            tokio::spawn(async move {
                let _permit = permit;
                probes_total.fetch_add(1, Ordering::Relaxed);
                let outcome = probe_ip(ip, mode, &ports, timeout, allow_priv).await;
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
            if self.ip_inflight.insert(ip, ()).is_some() {
                continue;
            }
            let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
                self.ip_inflight.remove(&ip);
                continue;
            };
            let mode = self.probe_mode;
            let ports = self.probe_ports.clone();
            let timeout = self.probe_timeout;
            let allow_priv = self.allow_private_targets;
            let cache = self.ip_cache.clone();
            let inflight = self.ip_inflight.clone();
            let cache_ttl = self.cache_ttl;
            let fail_ttl = self.fail_ttl;
            let probes_total = self.probes_total.clone();
            let probes_failed = self.probes_failed.clone();

            futs.push(tokio::spawn(async move {
                let _permit = permit;
                probes_total.fetch_add(1, Ordering::Relaxed);
                let outcome = probe_ip(ip, mode, &ports, timeout, allow_priv).await;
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
            }));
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
                    if self.selection_mode == SelectionMode::FirstSuccess {
                        break;
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        results
    }

    fn apply_ranking(&self, msg: &mut Message, qtype: RecordType, scores: &HashMap<IpAddr, u32>) {
        let signed = has_rrsig(msg);
        if signed && self.dnssec_policy == DnssecPolicy::Skip {
            return;
        }
        let mut others = Vec::new();
        let mut ip_recs: Vec<(Record, Option<u32>, usize)> = Vec::new();
        for (idx, rec) in msg.answers().iter().enumerate() {
            if rec.record_type() == qtype
                && let Some(ip) = record_ip(rec)
            {
                ip_recs.push((rec.clone(), scores.get(&ip).copied(), idx));
            } else {
                others.push(rec.clone());
            }
        }
        if ip_recs.len() <= 1 {
            return;
        }
        ip_recs.sort_by(|a, b| match (a.1, b.1) {
            (Some(la), Some(lb)) => la.cmp(&lb).then_with(|| a.2.cmp(&b.2)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.2.cmp(&b.2),
        });
        if !signed && ip_recs.len() > self.max_results {
            ip_recs.truncate(self.max_results);
        }
        msg.take_answers();
        for r in others {
            msg.add_answer(r);
        }
        for (r, _, _) in ip_recs {
            msg.add_answer(r);
        }
        self.reordered_total.fetch_add(1, Ordering::Relaxed);
    }

    fn make_nodata(&self, req: &Message) -> Message {
        let mut resp = make_response(req, ResponseCode::NoError);
        resp.set_recursion_available(true);
        attach_synthetic_soa(&mut resp, self.negative_cache_ttl.as_secs() as u32);
        resp
    }

    fn spawn_latency_compare(&self, domain: String, v4: IpAddr, v6: IpAddr) {
        if self.ds_inflight.insert(domain.clone(), ()).is_some() {
            return;
        }
        let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
            self.ds_inflight.remove(&domain);
            return;
        };
        let mode = self.probe_mode;
        let ports = self.probe_ports.clone();
        let timeout = self.probe_timeout;
        let allow_priv = self.allow_private_targets;
        let threshold = self.latency_threshold_ms;
        let decisions = self.decisions.clone();
        let neg_ttl = self.negative_cache_ttl;
        let inflight = self.ds_inflight.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let (r4, r6) = tokio::join!(
                probe_ip(v4, mode, &ports, timeout, allow_priv),
                probe_ip(v6, mode, &ports, timeout, allow_priv),
            );
            let decision = match (r4, r6) {
                (ProbeOutcome::Reachable(_), ProbeOutcome::NetUnreachable | ProbeOutcome::Failed) => {
                    Some(DualstackDecision {
                        suppress_aaaa: true,
                        suppress_a: false,
                    })
                }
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

    pub fn stats_json(&self) -> serde_json::Value {
        let ip_entries = self.ip_cache.lock().map(|g| g.len()).unwrap_or(0);
        let ds_entries = self.decisions.lock().map(|g| g.len()).unwrap_or(0);
        serde_json::json!({
            "id": self.id,
            "enable_ip_selection": self.enable_ip_selection,
            "probe_mode": match self.probe_mode {
                ProbeMode::Tcp => "tcp",
                ProbeMode::Icmp => "icmp",
                ProbeMode::TcpThenIcmp => "tcp_then_icmp",
                ProbeMode::Hybrid => "hybrid",
            },
            "selection_mode": match self.selection_mode {
                SelectionMode::Background => "background",
                SelectionMode::FirstSuccess => "first_success",
                SelectionMode::BestWithinBudget => "best_within_budget",
            },
            "dualstack_mode": match self.dualstack_mode {
                DualstackMode::Dual => "dual",
                DualstackMode::PreferIpv4 => "prefer_ipv4",
                DualstackMode::PreferIpv6 => "prefer_ipv6",
                DualstackMode::BlockAaaa => "block_aaaa",
                DualstackMode::LatencySelect => "latency_select",
            },
            "latency_threshold_ms": self.latency_threshold_ms,
            "cache_entries": ip_entries,
            "cached_decisions": ds_entries,
            "cache_size": self.cache_size,
            "probes_total": self.probes_total.load(Ordering::Relaxed),
            "probes_failed": self.probes_failed.load(Ordering::Relaxed),
            "reordered_total": self.reordered_total.load(Ordering::Relaxed),
            "suppressed_aaaa": self.suppressed_aaaa.load(Ordering::Relaxed),
            "suppressed_a": self.suppressed_a.load(Ordering::Relaxed),
            "scrubbed_svcb_hints": self.scrubbed_svcb_hints.load(Ordering::Relaxed),
        })
    }

    pub fn list_probes(&self, limit: usize) -> Vec<IpProbeView> {
        let now = Instant::now();
        let Ok(g) = self.ip_cache.lock() else {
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

    pub fn flush(&self) -> usize {
        let a = self.ip_cache.lock().map(|mut g| g.clear()).unwrap_or(0);
        let b = self.decisions.lock().map(|mut g| g.clear()).unwrap_or(0);
        a + b
    }
}
