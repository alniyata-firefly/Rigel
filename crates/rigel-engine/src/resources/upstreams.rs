//! Upstream groups with EWMA RTT selection, dead-server backoff, dynamic ECS probing,
//! multi-group `race_merge` IP pool aggregation, weighted load balancing, and
//! per-Query-node stateful health failover.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::stream::{FuturesUnordered, StreamExt};
use rigel_core::{
    IngressMeta, Protocol, QueryContext, QueryHealthConfig, ReloadStash, Result, RigelError,
    ServerConfig, UpstreamGroupConfig, UpstreamServerConfig, escape_prom_label,
};
use rigel_net::{UpstreamConfig, UpstreamMetricsSnapshot, UpstreamTransport};
use rigel_proto::{
    ClientSubnet, IpClass, Message, NegativeKind, Query, RecordType, ResponseCode,
    ResponseDisposition, classify_ip, classify_response, decode_message, ecs_privacy_zero,
    encode_message, extract_answer_ips, mask_ip, merge_positive_addresses, parse_fqdn, set_ecs,
};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol as SockProto, Socket, Type};
use tokio::sync::{Notify, Semaphore};
use tracing::{info, warn};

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
                "upstream selection '{other}' unsupported (use fastest/prefer_positive/balanced/consensus)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicEcsState {
    pub server_id: String,
    pub static_ecs: Option<String>,
    pub probe_url: Option<String>,
    pub active_ip: Option<String>,
    pub active_prefix: Option<u8>,
    #[serde(default)]
    pub active_v4: Option<String>,
    #[serde(default)]
    pub active_v4_prefix: Option<u8>,
    #[serde(default)]
    pub active_v6: Option<String>,
    #[serde(default)]
    pub active_v6_prefix: Option<u8>,
    pub source: String,
    pub updated_at_unix: u64,
    pub revision: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
struct DualDynamicEcs {
    v4: Option<ClientSubnet>,
    v6: Option<ClientSubnet>,
    state: DynamicEcsState,
}

#[derive(Debug)]
struct UpstreamSlot {
    spec: UpstreamServerConfig,
    transport: Arc<UpstreamTransport>,
    static_ecs_v4: Option<ClientSubnet>,
    static_ecs_v6: Option<ClientSubnet>,
    dynamic_ecs: RwLock<Option<DualDynamicEcs>>,
    ewma_us: AtomicU64,
    consecutive_errs: AtomicU32,
    backoff_until_ms: AtomicU64,
}

impl UpstreamSlot {
    fn record_success(&self, rtt_us: u64) {
        self.consecutive_errs.store(0, Ordering::Relaxed);
        self.backoff_until_ms.store(0, Ordering::Relaxed);
        let prev = self.ewma_us.load(Ordering::Relaxed);
        let next = (prev * 3 + rtt_us.max(500)) / 4;
        self.ewma_us.store(next, Ordering::Relaxed);
    }

    fn record_slow_cancelled(&self, elapsed_us: u64) {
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

    fn current_ecs_for(&self, qtype: Option<RecordType>) -> Option<ClientSubnet> {
        let (dyn_v4, dyn_v6) = self
            .dynamic_ecs
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|d| (d.v4, d.v6)))
            .unwrap_or((None, None));
        let eff_v4 = dyn_v4.or(self.static_ecs_v4);
        let eff_v6 = dyn_v6.or(self.static_ecs_v6);
        match qtype {
            Some(RecordType::AAAA) => eff_v6.or(eff_v4),
            Some(RecordType::A) => eff_v4.or(eff_v6),
            _ => eff_v4.or(eff_v6),
        }
    }

    fn ecs_status(&self) -> DynamicEcsState {
        if let Ok(guard) = self.dynamic_ecs.read()
            && let Some(ref d) = *guard
        {
            return d.state.clone();
        }
        let primary = self.static_ecs_v4.or(self.static_ecs_v6);
        DynamicEcsState {
            server_id: self.spec.id.clone(),
            static_ecs: self
                .spec
                .ecs_v4
                .clone()
                .or_else(|| self.spec.ecs.clone())
                .or_else(|| self.spec.ecs_v6.clone()),
            probe_url: self
                .spec
                .ecs_probe_urls_v4
                .first()
                .cloned()
                .or_else(|| self.spec.ecs_probe_url.clone())
                .or_else(|| self.spec.ecs_probe_urls_v6.first().cloned()),
            active_ip: primary.map(|c| c.addr().to_string()),
            active_prefix: primary.map(|c| c.source_prefix()),
            active_v4: self.static_ecs_v4.map(|c| c.addr().to_string()),
            active_v4_prefix: self.static_ecs_v4.map(|c| c.source_prefix()),
            active_v6: self.static_ecs_v6.map(|c| c.addr().to_string()),
            active_v6_prefix: self.static_ecs_v6.map(|c| c.source_prefix()),
            source: if primary.is_some() {
                "static".into()
            } else {
                "none".into()
            },
            updated_at_unix: 0,
            revision: 0,
            last_error: None,
        }
    }

    fn probe_urls_v4(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .spec
            .ecs_probe_urls_v4
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if out.is_empty()
            && let Some(u) = self.spec.ecs_probe_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            out.push(u.to_string());
        }
        out
    }

    fn probe_urls_v6(&self) -> Vec<String> {
        self.spec
            .ecs_probe_urls_v6
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn has_any_probes(&self) -> bool {
        !self.probe_urls_v4().is_empty() || !self.probe_urls_v6().is_empty()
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

pub fn is_unspecified_only_answer(msg: &Message) -> bool {
    let ips = extract_answer_ips(msg);
    !ips.is_empty() && ips.iter().all(IpAddr::is_unspecified)
}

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
pub struct UpstreamGroupResource {
    pub id: String,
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

impl UpstreamGroupResource {
    pub fn build(
        cfg: &UpstreamGroupConfig,
        server_cfg: &ServerConfig,
        global_sem: Arc<Semaphore>,
        stash: &ReloadStash,
    ) -> Result<Self> {
        if cfg.servers.is_empty() {
            return Err(RigelError::Config(format!(
                "upstream group '{}' requires at least one server",
                cfg.id
            )));
        }
        let policy = SelectionPolicy::parse(&cfg.selection)?;
        let stashed: HashMap<String, DynamicEcsState> = stash
            .dynamic_ecs
            .get(&cfg.id)
            .and_then(|v| serde_json::from_value::<Vec<DynamicEcsState>>(v.clone()).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.server_id.clone(), s))
            .collect();

        let mut slots = Vec::with_capacity(cfg.servers.len());
        let mut max_rev = 0u64;
        for u in &cfg.servers {
            let transport = Arc::new(UpstreamTransport::build_with_limits(
                &UpstreamConfig {
                    id: u.id.clone(),
                    addr: u.addr.clone(),
                    dial_addr: u.dial_addr.clone(),
                    timeout_secs: u.timeout_secs,
                    so_mark: u.so_mark,
                    dscp: u.dscp,
                    proxy: u.proxy.clone(),
                    bind_interface: u.bind_interface.clone(),
                    bind_ip: u.bind_ip.clone(),
                    bind_ip_v6: u.bind_ip_v6.clone(),
                    max_inflight: u.max_inflight,
                    idle_timeout_secs: u.idle_timeout_secs,
                },
                Some(global_sem.clone()),
                &server_cfg.bootstrap_dns,
            )?);
            let mut static_ecs_v4 = None;
            let mut static_ecs_v6 = None;
            if let Some(raw) = u.ecs.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let cs = parse_ecs_cidr(raw, u.ecs_v4_prefix, u.ecs_v6_prefix)?;
                match cs.addr() {
                    IpAddr::V4(_) => static_ecs_v4 = Some(cs),
                    IpAddr::V6(_) => static_ecs_v6 = Some(cs),
                }
            }
            if let Some(raw) = u.ecs_v4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let cs = parse_ecs_cidr(raw, u.ecs_v4_prefix, u.ecs_v6_prefix)?;
                if !cs.addr().is_ipv4() {
                    return Err(RigelError::Config(format!(
                        "upstream server '{}': ecs_v4 must be an IPv4 address/CIDR",
                        u.id
                    )));
                }
                static_ecs_v4 = Some(cs);
            }
            if let Some(raw) = u.ecs_v6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let cs = parse_ecs_cidr(raw, u.ecs_v4_prefix, u.ecs_v6_prefix)?;
                if !cs.addr().is_ipv6() {
                    return Err(RigelError::Config(format!(
                        "upstream server '{}': ecs_v6 must be an IPv6 address/CIDR",
                        u.id
                    )));
                }
                static_ecs_v6 = Some(cs);
            }
            let initial_dyn = stashed.get(&u.id).and_then(|st| {
                let mut v4 = st
                    .active_v4
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .filter(IpAddr::is_ipv4)
                    .map(|ip| {
                        let p = st.active_v4_prefix.unwrap_or(u.ecs_v4_prefix).min(32);
                        ClientSubnet::new(mask_ip(ip, p), p, 0)
                    });
                let mut v6 = st
                    .active_v6
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .filter(IpAddr::is_ipv6)
                    .map(|ip| {
                        let p = st.active_v6_prefix.unwrap_or(u.ecs_v6_prefix).min(128);
                        ClientSubnet::new(mask_ip(ip, p), p, 0)
                    });
                if v4.is_none()
                    && v6.is_none()
                    && let (Some(ip_s), Some(p)) = (st.active_ip.as_deref(), st.active_prefix)
                    && let Ok(ip) = ip_s.parse::<IpAddr>()
                {
                    match ip {
                        IpAddr::V4(_) => v4 = Some(ClientSubnet::new(mask_ip(ip, p.min(32)), p.min(32), 0)),
                        IpAddr::V6(_) => v6 = Some(ClientSubnet::new(mask_ip(ip, p.min(128)), p.min(128), 0)),
                    }
                }
                if v4.is_none() && v6.is_none() {
                    return None;
                }
                max_rev = max_rev.max(st.revision);
                Some(DualDynamicEcs {
                    v4,
                    v6,
                    state: st.clone(),
                })
            });
            slots.push(Arc::new(UpstreamSlot {
                spec: u.clone(),
                transport,
                static_ecs_v4,
                static_ecs_v6,
                dynamic_ecs: RwLock::new(initial_dyn),
                ewma_us: AtomicU64::new(50_000),
                consecutive_errs: AtomicU32::new(0),
                backoff_until_ms: AtomicU64::new(0),
            }));
        }

        Ok(Self {
            id: cfg.id.clone(),
            slots: Arc::new(slots),
            concurrent: cfg.concurrent.max(1),
            policy,
            ecs_refresh_secs: cfg.ecs_refresh_secs,
            respect_client_ecs_privacy: cfg.respect_client_ecs_privacy,
            rr_cursor: AtomicU64::new(0),
            egress_epoch: Arc::new(AtomicU64::new(max_rev)),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })
    }

    pub fn start_background(&self) {
        for slot in self.slots.iter() {
            slot.transport.start_background();
        }
        let has_probes = self.slots.iter().any(|s| s.has_any_probes());
        if !has_probes || self.ecs_refresh_secs == 0 {
            return;
        }
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let slots = self.slots.clone();
        let epoch = self.egress_epoch.clone();
        let running = self.running.clone();
        let stop = self.stop_notify.clone();
        let interval = Duration::from_secs(self.ecs_refresh_secs.clamp(30, 86400));
        tokio::spawn(async move {
            while running.load(Ordering::Acquire) {
                for slot in slots.iter() {
                    if slot.has_any_probes() {
                        Self::probe_slot_egress(slot, &epoch, false).await;
                    }
                }
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        });
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
        for slot in self.slots.iter() {
            slot.transport.stop_background();
        }
    }

    pub fn metrics_snapshot(&self) -> Vec<UpstreamMetricsSnapshot> {
        self.slots
            .iter()
            .map(|s| s.transport.metrics_snapshot())
            .collect()
    }

    pub fn egress_status(&self) -> serde_json::Value {
        let items: Vec<DynamicEcsState> = self.slots.iter().map(|s| s.ecs_status()).collect();
        serde_json::json!({
            "id": self.id,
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
                    .and_then(|g| g.as_ref().map(|x| x.state.clone()))
            })
            .collect();
        serde_json::to_value(items).unwrap_or(serde_json::Value::Null)
    }

    pub fn set_egress_override(
        &self,
        server_id: &str,
        cidr_or_ip: &str,
    ) -> Result<DynamicEcsState> {
        let cs = parse_ecs_cidr(cidr_or_ip, 24, 56)?;
        match cs.addr() {
            IpAddr::V4(_) => self.set_egress_override_dual(server_id, Some(cidr_or_ip), None),
            IpAddr::V6(_) => self.set_egress_override_dual(server_id, None, Some(cidr_or_ip)),
        }
    }

    pub fn set_egress_override_dual(
        &self,
        server_id: &str,
        ipv4: Option<&str>,
        ipv6: Option<&str>,
    ) -> Result<DynamicEcsState> {
        let slot = self
            .slots
            .iter()
            .find(|s| s.spec.id == server_id)
            .ok_or_else(|| RigelError::Config(format!("upstream server '{server_id}' not found")))?;

        let new_v4 = match ipv4.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let cs = parse_ecs_cidr(raw, slot.spec.ecs_v4_prefix, slot.spec.ecs_v6_prefix)?;
                if !cs.addr().is_ipv4() {
                    return Err(RigelError::Config("ipv4 override must be an IPv4 address/CIDR".into()));
                }
                Some(cs)
            }
            None => None,
        };
        let new_v6 = match ipv6.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let cs = parse_ecs_cidr(raw, slot.spec.ecs_v4_prefix, slot.spec.ecs_v6_prefix)?;
                if !cs.addr().is_ipv6() {
                    return Err(RigelError::Config("ipv6 override must be an IPv6 address/CIDR".into()));
                }
                Some(cs)
            }
            None => None,
        };
        if new_v4.is_none() && new_v6.is_none() {
            return Err(RigelError::Config("provide ipv4 and/or ipv6 address".into()));
        }

        let rev = self.egress_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let mut guard = slot
            .dynamic_ecs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let prev_v4 = guard.as_ref().and_then(|d| d.v4);
        let prev_v6 = guard.as_ref().and_then(|d| d.v6);
        let eff_v4 = new_v4.or(prev_v4);
        let eff_v6 = new_v6.or(prev_v6);
        let primary = eff_v4.or(eff_v6);
        let state = DynamicEcsState {
            server_id: slot.spec.id.clone(),
            static_ecs: slot.spec.ecs_v4.clone().or_else(|| slot.spec.ecs.clone()),
            probe_url: slot
                .probe_urls_v4()
                .first()
                .cloned()
                .or_else(|| slot.probe_urls_v6().first().cloned()),
            active_ip: primary.map(|c| c.addr().to_string()),
            active_prefix: primary.map(|c| c.source_prefix()),
            active_v4: eff_v4.map(|c| c.addr().to_string()),
            active_v4_prefix: eff_v4.map(|c| c.source_prefix()),
            active_v6: eff_v6.map(|c| c.addr().to_string()),
            active_v6_prefix: eff_v6.map(|c| c.source_prefix()),
            source: "manual".into(),
            updated_at_unix: unix_now(),
            revision: rev,
            last_error: None,
        };
        *guard = Some(DualDynamicEcs {
            v4: eff_v4,
            v6: eff_v6,
            state: state.clone(),
        });
        Ok(state)
    }

    pub async fn trigger_egress_refresh(&self) -> serde_json::Value {
        for slot in self.slots.iter() {
            if slot.has_any_probes() {
                Self::probe_slot_egress(slot, &self.egress_epoch, true).await;
            }
        }
        self.egress_status()
    }

    async fn probe_slot_egress(
        slot: &UpstreamSlot,
        epoch: &AtomicU64,
        allow_overwrite_manual: bool,
    ) {
        if !allow_overwrite_manual
            && let Ok(guard) = slot.dynamic_ecs.read()
            && guard.as_ref().is_some_and(|d| d.state.source == "manual")
        {
            return;
        }
        let start_rev = epoch.load(Ordering::Acquire);
        let mut found_v4: Option<ClientSubnet> = None;
        let mut found_v6: Option<ClientSubnet> = None;
        let mut last_err: Option<String> = None;

        // Probe IPv4 targets in order (with per-slot egress binding).
        for url in slot.probe_urls_v4() {
            match probe_egress_target(&url, slot, false).await {
                Ok(ip) if classify_ip(ip) == IpClass::Public => {
                    match ip {
                        IpAddr::V4(_) => {
                            let p = slot.spec.ecs_v4_prefix.min(32);
                            found_v4 = Some(ClientSubnet::new(mask_ip(ip, p), p, 0));
                            break;
                        }
                        IpAddr::V6(_) if slot.probe_urls_v6().is_empty() => {
                            // Legacy single `ecs_probe_url` returned IPv6 cleanly.
                            let p = slot.spec.ecs_v6_prefix.min(128);
                            found_v6 = Some(ClientSubnet::new(mask_ip(ip, p), p, 0));
                            break;
                        }
                        _ => {}
                    }
                }
                Ok(ip) => {
                    last_err = Some(format!("non-public probe IP '{ip}' ignored"));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        // Probe IPv6 targets in order (with per-slot IPv6 egress binding).
        for url in slot.probe_urls_v6() {
            match probe_egress_target(&url, slot, true).await {
                Ok(ip @ IpAddr::V6(_)) if classify_ip(ip) == IpClass::Public => {
                    let p = slot.spec.ecs_v6_prefix.min(128);
                    found_v6 = Some(ClientSubnet::new(mask_ip(ip, p), p, 0));
                    break;
                }
                Ok(ip) => {
                    last_err = Some(format!("non-public or non-IPv6 probe IP '{ip}' ignored"));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        if let Ok(mut guard) = slot.dynamic_ecs.write() {
            if !allow_overwrite_manual
                && guard.as_ref().is_some_and(|d| d.state.source == "manual")
            {
                return;
            }
            let existing_rev = guard.as_ref().map(|d| d.state.revision).unwrap_or(0);
            if existing_rev > start_rev {
                return;
            }
            let prev_v4 = guard.as_ref().and_then(|d| d.v4);
            let prev_v6 = guard.as_ref().and_then(|d| d.v6);
            // Retain previous valid subnet on transient probe failure.
            let eff_v4 = found_v4.or(prev_v4);
            let eff_v6 = found_v6.or(prev_v6);
            let primary = eff_v4.or(eff_v6);
            if found_v4.is_some() || found_v6.is_some() {
                let new_rev = epoch.fetch_add(1, Ordering::AcqRel) + 1;
                *guard = Some(DualDynamicEcs {
                    v4: eff_v4,
                    v6: eff_v6,
                    state: DynamicEcsState {
                        server_id: slot.spec.id.clone(),
                        static_ecs: slot.spec.ecs_v4.clone().or_else(|| slot.spec.ecs.clone()),
                        probe_url: slot
                            .probe_urls_v4()
                            .first()
                            .cloned()
                            .or_else(|| slot.probe_urls_v6().first().cloned()),
                        active_ip: primary.map(|c| c.addr().to_string()),
                        active_prefix: primary.map(|c| c.source_prefix()),
                        active_v4: eff_v4.map(|c| c.addr().to_string()),
                        active_v4_prefix: eff_v4.map(|c| c.source_prefix()),
                        active_v6: eff_v6.map(|c| c.addr().to_string()),
                        active_v6_prefix: eff_v6.map(|c| c.source_prefix()),
                        source: "probe".into(),
                        updated_at_unix: unix_now(),
                        revision: new_rev,
                        last_error: None,
                    },
                });
                info!(
                    server = %slot.spec.id,
                    v4 = ?eff_v4.map(|c| format!("{}/{}", c.addr(), c.source_prefix())),
                    v6 = ?eff_v6.map(|c| format!("{}/{}", c.addr(), c.source_prefix())),
                    "updated dual-stack dynamic ECS"
                );
            } else if let Some(d) = guard.as_mut() {
                d.state.last_error = last_err;
            }
        }
    }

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
        ranked.sort_by_key(|&(backed_off, ewma, _)| (backed_off, ewma));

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

    pub async fn query_ctx(&self, ctx: &mut QueryContext) -> Result<()> {
        let fanout = if ctx.single_upstream_probe {
            1
        } else {
            self.concurrent
        };
        let chosen = self.select_slots(fanout);
        if chosen.is_empty() {
            return Err(RigelError::Runtime(format!(
                "upstream group '{}' has no servers",
                self.id
            )));
        }

        let privacy_zero = self.respect_client_ecs_privacy && ecs_privacy_zero(&ctx.request);
        let question = ctx.first_query().cloned();
        let qtype = question.as_ref().map(Query::query_type);
        let race_start = Instant::now();

        let pending_slots = chosen.clone();
        let mut futs = FuturesUnordered::new();
        for (idx, slot) in chosen.into_iter().enumerate() {
            let mut req = ctx.request.clone();
            if !privacy_zero
                && let Some(cs) = slot.current_ecs_for(qtype)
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
        let mut negative_deadline: Option<tokio::time::Instant> = None;

        loop {
            let next_item = if let Some(deadline) = negative_deadline {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, futs.next()).await {
                    Ok(item) => item,
                    Err(_) => break,
                }
            } else {
                futs.next().await
            };
            let Some((idx, slot, elapsed_us, res)) = next_item else {
                break;
            };
            completed[idx] = true;
            let rtt_ms = (elapsed_us / 1000).min(u32::MAX as u64) as u32;
            match res {
                Ok(msg) => {
                    slot.record_success(elapsed_us);
                    let disp = classify_response(&msg, question.as_ref());
                    let is_sinkhole = is_unspecified_only_answer(&msg);

                    match self.policy {
                        SelectionPolicy::Fastest => {
                            best = Some((slot.spec.id.clone(), rtt_ms, msg, disp, is_sinkhole));
                            break;
                        }
                        SelectionPolicy::PreferPositive | SelectionPolicy::Balanced => {
                            if disp.is_complete_positive() && !is_sinkhole {
                                best = Some((slot.spec.id.clone(), rtt_ms, msg, disp, false));
                                break;
                            }
                            let should_replace = match &best {
                                None => true,
                                Some((_, _, _, prev_disp, prev_sink)) => {
                                    (disp.is_complete_positive() && *prev_sink && !is_sinkhole)
                                        || (disp.is_complete_positive()
                                            && !prev_disp.is_complete_positive())
                                        || (disp.negative_kind().is_some()
                                            && !prev_disp.is_complete_positive()
                                            && prev_disp.negative_kind().is_none())
                                }
                            };
                            if should_replace {
                                best = Some((slot.spec.id.clone(), rtt_ms, msg, disp, is_sinkhole));
                            }
                            if disp.negative_kind().is_some() && negative_deadline.is_none() {
                                let grace_ms = if self.policy == SelectionPolicy::Balanced {
                                    35
                                } else {
                                    75
                                };
                                negative_deadline = Some(
                                    tokio::time::Instant::now() + Duration::from_millis(grace_ms),
                                );
                            }
                        }
                        SelectionPolicy::Consensus => {
                            let sig = consensus_signature(&msg);
                            let entry = consensus_votes.entry(sig).or_insert_with(|| {
                                (0, slot.spec.id.clone(), rtt_ms, msg.clone())
                            });
                            entry.0 += 1;
                            if rtt_ms < entry.2 {
                                entry.1 = slot.spec.id.clone();
                                entry.2 = rtt_ms;
                                entry.3 = msg.clone();
                            }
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
                                best = Some((slot.spec.id.clone(), rtt_ms, msg, disp, is_sinkhole));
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

        let elapsed_us = race_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        for (idx, done) in completed.into_iter().enumerate() {
            if !done {
                pending_slots[idx].record_slow_cancelled(elapsed_us);
            }
        }

        if self.policy == SelectionPolicy::Consensus
            && !consensus_votes.is_empty()
            && let Some((_, (_, id, rtt_ms, msg))) = consensus_votes
                .into_iter()
                .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.2.cmp(&a.1.2)))
        {
            ctx.set_response(msg);
            ctx.upstream_id = Some(Arc::from(id.as_str()));
            ctx.upstream_rtt_ms = Some(rtt_ms);
            return Ok(());
        }

        if let Some((up_id, rtt_ms, msg, _, _)) = best {
            ctx.set_response(msg);
            ctx.upstream_id = Some(Arc::from(up_id.as_str()));
            ctx.upstream_rtt_ms = Some(rtt_ms);
            return Ok(());
        }

        Err(last_err.unwrap_or_else(|| {
            RigelError::Network(format!("all upstreams in group '{}' failed", self.id))
        }))
    }

    pub fn collect_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let grp = escape_prom_label(&self.id);
        for snap in self.metrics_snapshot() {
            let up = escape_prom_label(&snap.id);
            let _ = writeln!(
                out,
                "rigel_upstream_queries_total{{group=\"{grp}\",upstream=\"{up}\"}} {}",
                snap.queries
            );
            let _ = writeln!(
                out,
                "rigel_upstream_errors_total{{group=\"{grp}\",upstream=\"{up}\"}} {}",
                snap.errors
            );
            let _ = writeln!(
                out,
                "rigel_upstream_avg_latency_ms{{group=\"{grp}\",upstream=\"{up}\"}} {:.2}",
                snap.avg_latency_ms
            );
        }
    }

    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "concurrent": self.concurrent,
            "upstreams": self.metrics_snapshot(),
            "egress": self.egress_status(),
        })
    }
}

/// Race multiple upstream groups and merge positive A/AAAA IP pools within `aggregate_window`.
pub async fn race_merge_groups(
    groups: &[Arc<UpstreamGroupResource>],
    ctx: &mut QueryContext,
    aggregate_window: Duration,
    max_ips: usize,
) -> Result<()> {
    let question = ctx.first_query().cloned();
    let qtype = ctx.first_qtype().unwrap_or(RecordType::A);
    let mut futs = FuturesUnordered::new();

    for grp in groups {
        let mut sub = ctx.fork_for_subquery(ctx.request.clone());
        let g = grp.clone();
        futs.push(async move {
            let res = g.query_ctx(&mut sub).await;
            (res, sub)
        });
    }

    let mut primary: Option<(Message, QueryContext, ResponseDisposition)> = None;
    let mut extras: Vec<Message> = Vec::new();
    let mut last_err: Option<RigelError> = None;
    let mut negative_deadline: Option<tokio::time::Instant> = None;

    loop {
        let next_item = if let Some(deadline) = negative_deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, futs.next()).await {
                Ok(item) => item,
                Err(_) => break,
            }
        } else {
            futs.next().await
        };
        let Some((res, sub)) = next_item else {
            break;
        };
        match res {
            Ok(()) => {
                if let Some(msg) = sub.response.clone() {
                    let disp = classify_response(&msg, question.as_ref());
                    let is_sink = is_unspecified_only_answer(&msg);
                    if disp.is_complete_positive() && !is_sink {
                        primary = Some((msg, sub, disp));
                        break;
                    }
                    if primary.is_none() {
                        primary = Some((msg, sub, disp));
                    }
                    if disp.negative_kind().is_some() && negative_deadline.is_none() {
                        negative_deadline = Some(
                            tokio::time::Instant::now()
                                + aggregate_window.max(Duration::from_millis(60)),
                        );
                    }
                }
            }
            Err(e) => last_err = Some(e),
        }
    }

    if let Some((mut base_msg, mut base_sub, disp)) = primary {
        if disp.is_complete_positive()
            && !aggregate_window.is_zero()
            && matches!(qtype, RecordType::A | RecordType::AAAA)
        {
            let deadline = tokio::time::Instant::now() + aggregate_window;
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, futs.next()).await {
                    Ok(Some((Ok(()), sub))) => {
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
                merge_positive_addresses(&mut base_msg, &extras, qtype, max_ips);
            }
        }
        base_sub.set_response(base_msg);
        ctx.merge_from_branch(base_sub);
        return Ok(());
    }

    Err(last_err.unwrap_or_else(|| RigelError::Network("all race_merge groups failed".into())))
}

/// Remaining in-flight probe branches handed off to a bounded background task when
/// `aggregate_mode == "background"`, allowing the client to receive the fastest ISP reply
/// immediately (0ms wait) while the full multi-ISP merged IP pool enriches the cache.
pub struct BgProbeMerge {
    base_msg: Message,
    question: Option<Query>,
    qtype: RecordType,
    max_ips: usize,
    window: Duration,
    futs: FuturesUnordered<Pin<Box<dyn Future<Output = (Result<()>, QueryContext)> + Send>>>,
}

impl BgProbeMerge {
    /// Collect remaining in-flight probe responses up to `window` and merge positive A/AAAA pools.
    /// Returns `Some(merged_msg)` only when at least one additional positive response arrived.
    pub async fn collect(mut self) -> Option<Message> {
        let mut extras = Vec::new();
        let deadline = tokio::time::Instant::now() + self.window;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, self.futs.next()).await {
                Ok(Some((Ok(()), sub))) => {
                    if let Some(m) = sub.response
                        && classify_response(&m, self.question.as_ref()).is_complete_positive()
                        && !is_unspecified_only_answer(&m)
                    {
                        extras.push(m);
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        if extras.is_empty() {
            return None;
        }
        merge_positive_addresses(&mut self.base_msg, &extras, self.qtype, self.max_ips);
        Some(self.base_msg)
    }
}

/// Fan out a single query across multiple `(UpstreamGroupResource, Option<ClientSubnet>)` branches
/// (e.g. multi-ISP egress probes on a single public DoH upstream) and merge positive A/AAAA pools.
pub async fn race_merge_probe_branches(
    branches: Vec<(Arc<UpstreamGroupResource>, Option<ClientSubnet>)>,
    ctx: &mut QueryContext,
    aggregate_window: Duration,
    max_ips: usize,
) -> Result<()> {
    let _ = race_merge_probe_branches_with_mode(branches, ctx, aggregate_window, max_ips, false)
        .await?;
    Ok(())
}

/// Like [`race_merge_probe_branches`], with optional zero-wait background aggregation:
/// when `background_merge` is `true`, returns immediately on the first positive A/AAAA reply and
/// returns `Some(BgProbeMerge)` holding the remaining in-flight branches for background cache merge.
pub async fn race_merge_probe_branches_with_mode(
    branches: Vec<(Arc<UpstreamGroupResource>, Option<ClientSubnet>)>,
    ctx: &mut QueryContext,
    aggregate_window: Duration,
    max_ips: usize,
    background_merge: bool,
) -> Result<Option<BgProbeMerge>> {
    let question = ctx.first_query().cloned();
    let qtype = ctx.first_qtype().unwrap_or(RecordType::A);
    let mut futs: FuturesUnordered<
        Pin<Box<dyn Future<Output = (Result<()>, QueryContext)> + Send>>,
    > = FuturesUnordered::new();

    for (grp, ecs_opt) in branches {
        let mut req = ctx.request.clone();
        if let Some(cs) = ecs_opt {
            set_ecs(&mut req, Some(cs));
        }
        let mut sub = ctx.fork_for_subquery(req);
        futs.push(Box::pin(async move {
            let res = grp.query_ctx(&mut sub).await;
            (res, sub)
        }));
    }

    let mut primary: Option<(Message, QueryContext, ResponseDisposition)> = None;
    let mut extras: Vec<Message> = Vec::new();
    let mut last_err: Option<RigelError> = None;
    let mut negative_deadline: Option<tokio::time::Instant> = None;

    loop {
        let next_item = if let Some(deadline) = negative_deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, futs.next()).await {
                Ok(item) => item,
                Err(_) => break,
            }
        } else {
            futs.next().await
        };
        let Some((res, sub)) = next_item else {
            break;
        };
        match res {
            Ok(()) => {
                if let Some(msg) = sub.response.clone() {
                    let disp = classify_response(&msg, question.as_ref());
                    let is_sink = is_unspecified_only_answer(&msg);
                    if disp.is_complete_positive() && !is_sink {
                        primary = Some((msg, sub, disp));
                        break;
                    }
                    if primary.is_none() {
                        primary = Some((msg, sub, disp));
                    }
                    if let Some(neg) = disp.negative_kind() {
                        // NXDOMAIN has no per-ISP CDN answers to aggregate; return immediately.
                        if neg == NegativeKind::NxDomain {
                            break;
                        }
                        // For NODATA (e.g. IPv4-only domain AAAA), bound wait strictly to aggregate_window
                        // instead of stacking another 120ms floor on top of the inner upstream race.
                        if negative_deadline.is_none() {
                            if aggregate_window.is_zero() {
                                break;
                            }
                            negative_deadline =
                                Some(tokio::time::Instant::now() + aggregate_window);
                        }
                    }
                }
            }
            Err(e) => last_err = Some(e),
        }
    }

    if let Some((mut base_msg, mut base_sub, disp)) = primary {
        if disp.is_complete_positive() && matches!(qtype, RecordType::A | RecordType::AAAA) {
            if background_merge && !futs.is_empty() {
                let bg = BgProbeMerge {
                    base_msg: base_msg.clone(),
                    question,
                    qtype,
                    max_ips,
                    window: aggregate_window.max(Duration::from_millis(300)),
                    futs,
                };
                base_sub.set_response(base_msg);
                ctx.merge_from_branch(base_sub);
                return Ok(Some(bg));
            }
            if !aggregate_window.is_zero() {
                let deadline = tokio::time::Instant::now() + aggregate_window;
                loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, futs.next()).await {
                        Ok(Some((Ok(()), sub))) => {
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
                    merge_positive_addresses(&mut base_msg, &extras, qtype, max_ips);
                }
            }
        }
        base_sub.set_response(base_msg);
        ctx.merge_from_branch(base_sub);
        return Ok(None);
    }

    Err(last_err.unwrap_or_else(|| RigelError::Network("all egress-probe branches failed".into())))
}

// ============================================================================
// Per-Query-Node Stateful Health Failover (`ok` / `error` / `degraded`)
// ============================================================================

const MODE_AUTO: u8 = 0;
const MODE_FORCE_PRIMARY: u8 = 1;
const MODE_FORCE_SECONDARY: u8 = 2;

#[derive(Debug)]
pub struct QueryNodeHealth {
    pub key: String, // "workflow_id:node_id"
    pub workflow_id: String,
    pub node_id: String,
    pub label: String,
    groups: Vec<Arc<UpstreamGroupResource>>,
    failure_threshold: u32,
    recovery_successes: u32,
    probe_interval_secs: u64,
    max_backoff_secs: u64,
    probe_domain: String,
    probe_qtype: RecordType,
    pub timeout: Duration,
    mode: Arc<AtomicU8>,
    degraded: Arc<AtomicBool>,
    consecutive_failures: Arc<AtomicU32>,
    consecutive_probe_ok: Arc<AtomicU32>,
    last_transition_unix: Arc<AtomicU64>,
    last_probe_unix: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl QueryNodeHealth {
    pub fn build(
        workflow_id: String,
        node_id: String,
        label: String,
        groups: Vec<Arc<UpstreamGroupResource>>,
        cfg: &QueryHealthConfig,
        stash: &ReloadStash,
    ) -> Self {
        let key = format!("{workflow_id}:{node_id}");
        let initial_mode = match stash.failover_modes.get(&key).map(String::as_str) {
            Some("force_primary") => MODE_FORCE_PRIMARY,
            Some("force_secondary") => MODE_FORCE_SECONDARY,
            _ => MODE_AUTO,
        };
        let initial_degraded = stash.failover_degraded.get(&key).copied().unwrap_or(false);
        let probe_qtype = cfg
            .probe_qtype
            .to_ascii_uppercase()
            .parse::<RecordType>()
            .unwrap_or(RecordType::A);

        Self {
            key,
            workflow_id,
            node_id,
            label,
            groups,
            failure_threshold: cfg.failure_threshold.clamp(1, 50),
            recovery_successes: cfg.recovery_successes.clamp(1, 20),
            probe_interval_secs: cfg.probe_interval_secs.clamp(5, 600),
            max_backoff_secs: cfg.max_backoff_secs.clamp(10, 3600),
            probe_domain: cfg.probe_domain.clone(),
            probe_qtype,
            timeout: Duration::from_millis(cfg.timeout_ms.clamp(200, 30_000)),
            mode: Arc::new(AtomicU8::new(initial_mode)),
            degraded: Arc::new(AtomicBool::new(initial_degraded)),
            consecutive_failures: Arc::new(AtomicU32::new(0)),
            consecutive_probe_ok: Arc::new(AtomicU32::new(0)),
            last_transition_unix: Arc::new(AtomicU64::new(0)),
            last_probe_unix: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        }
    }

    pub fn is_degraded(&self) -> bool {
        match self.mode.load(Ordering::Acquire) {
            MODE_FORCE_PRIMARY => false,
            MODE_FORCE_SECONDARY => true,
            _ => self.degraded.load(Ordering::Acquire),
        }
    }

    pub fn raw_degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    pub fn mode_string(&self) -> String {
        match self.mode.load(Ordering::Acquire) {
            MODE_FORCE_PRIMARY => "force_primary".into(),
            MODE_FORCE_SECONDARY => "force_secondary".into(),
            _ => "auto".into(),
        }
    }

    pub fn set_mode(&self, mode: &str) -> Result<serde_json::Value> {
        let code = match mode.trim().to_ascii_lowercase().as_str() {
            "auto" => MODE_AUTO,
            "force_primary" => MODE_FORCE_PRIMARY,
            "force_secondary" => MODE_FORCE_SECONDARY,
            other => {
                return Err(RigelError::Config(format!(
                    "failover mode must be auto/force_primary/force_secondary, got '{other}'"
                )));
            }
        };
        self.mode.store(code, Ordering::Release);
        self.last_transition_unix.store(unix_now(), Ordering::Relaxed);
        Ok(self.status_json())
    }

    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    pub fn record_failure(&self, reason: String) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(reason);
        }
        let fails = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        self.consecutive_probe_ok.store(0, Ordering::Relaxed);
        if fails >= self.failure_threshold && !self.degraded.swap(true, Ordering::AcqRel) {
            self.last_transition_unix.store(unix_now(), Ordering::Relaxed);
            warn!(node = %self.key, fails, "query node entered degraded failover state");
        }
    }

    pub fn start_background(&self) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let key = self.key.clone();
        let groups = self.groups.clone();
        let domain = self.probe_domain.clone();
        let qtype = self.probe_qtype;
        let timeout = self.timeout;
        let base_secs = self.probe_interval_secs;
        let max_secs = self.max_backoff_secs.max(base_secs);
        let recovery_needed = self.recovery_successes;
        let degraded = self.degraded.clone();
        let fails = self.consecutive_failures.clone();
        let probe_ok = self.consecutive_probe_ok.clone();
        let last_trans = self.last_transition_unix.clone();
        let last_probe = self.last_probe_unix.clone();
        let last_err = self.last_error.clone();
        let running = self.running.clone();
        let stop = self.stop_notify.clone();

        tokio::spawn(async move {
            let mut backoff_secs = base_secs;
            while running.load(Ordering::Acquire) {
                let wait = if degraded.load(Ordering::Acquire) {
                    Duration::from_secs(backoff_secs)
                } else {
                    Duration::from_secs(base_secs)
                };
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(wait) => {}
                }
                if !running.load(Ordering::Acquire) {
                    break;
                }
                if !degraded.load(Ordering::Acquire) {
                    backoff_secs = base_secs;
                    continue;
                }
                last_probe.store(unix_now(), Ordering::Relaxed);
                let mut req = Message::new();
                req.set_id(0xBEEF);
                req.set_recursion_desired(true);
                if let Ok(fqdn) = parse_fqdn(&domain) {
                    req.add_query(Query::query(fqdn, qtype));
                } else {
                    continue;
                }
                let mut ctx = QueryContext::new(
                    IngressMeta::simple(
                        "health_probe",
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        Protocol::Udp,
                    ),
                    req,
                );
                ctx.bypass_cache = true;
                ctx.single_upstream_probe = true;

                let probe_res = if let Some(first) = groups.first() {
                    match tokio::time::timeout(timeout, first.query_ctx(&mut ctx)).await {
                        Ok(Ok(())) => match ctx.response.as_ref() {
                            Some(r)
                                if !matches!(
                                    r.response_code(),
                                    ResponseCode::ServFail | ResponseCode::Refused
                                ) =>
                            {
                                Ok(())
                            }
                            Some(r) => Err(format!("probe returned {}", r.response_code())),
                            None => Err("probe returned empty response".into()),
                        },
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("probe timed out".into()),
                    }
                } else {
                    Err("no upstream group".into())
                };

                match probe_res {
                    Ok(()) => {
                        backoff_secs = base_secs;
                        let ok_n = probe_ok.fetch_add(1, Ordering::AcqRel) + 1;
                        if ok_n >= recovery_needed {
                            degraded.store(false, Ordering::Release);
                            fails.store(0, Ordering::Relaxed);
                            probe_ok.store(0, Ordering::Relaxed);
                            last_trans.store(unix_now(), Ordering::Relaxed);
                            if let Ok(mut g) = last_err.lock() {
                                *g = None;
                            }
                            info!(node = %key, "query node primary health recovered");
                        }
                    }
                    Err(e) => {
                        probe_ok.store(0, Ordering::Relaxed);
                        if let Ok(mut g) = last_err.lock() {
                            *g = Some(e);
                        }
                        backoff_secs = (backoff_secs.saturating_mul(2)).min(max_secs);
                    }
                }
            }
        });
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "key": self.key,
            "workflow_id": self.workflow_id,
            "node_id": self.node_id,
            "label": self.label,
            "mode": self.mode_string(),
            "degraded": self.is_degraded(),
            "auto_degraded": self.degraded.load(Ordering::Acquire),
            "consecutive_failures": self.consecutive_failures.load(Ordering::Relaxed),
            "failure_threshold": self.failure_threshold,
            "consecutive_probe_ok": self.consecutive_probe_ok.load(Ordering::Relaxed),
            "recovery_successes": self.recovery_successes,
            "last_transition_unix": self.last_transition_unix.load(Ordering::Relaxed),
            "last_probe_unix": self.last_probe_unix.load(Ordering::Relaxed),
            "last_error": self.last_error.lock().ok().and_then(|g| g.clone()),
        })
    }

    pub fn collect_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "rigel_failover_degraded{{node=\"{}\"}} {}",
            escape_prom_label(&self.key),
            if self.is_degraded() { 1 } else { 0 }
        );
    }
}

/// Probe a single public egress target (`http://`, `https://`, or `dns://host:port/qname`)
/// bound strictly to the upstream slot's configured `dscp` (`IP_TOS`/`IPV6_TCLASS`),
/// `so_mark`, `bind_interface`, `bind_ip`, and `bind_ip_v6`.
async fn probe_egress_target(
    target: &str,
    slot: &UpstreamSlot,
    want_v6: bool,
) -> std::result::Result<IpAddr, String> {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix("dns://") {
        return probe_egress_via_dns(rest, slot, want_v6).await;
    }
    rigel_net::probe_http_egress_ip(
        trimmed,
        want_v6,
        slot.spec.so_mark,
        slot.spec.dscp,
        slot.spec.bind_interface.as_deref(),
        slot.spec.bind_ip.as_deref(),
        slot.spec.bind_ip_v6.as_deref(),
        &[],
    )
    .await
}

/// Lightweight UDP DNS echo probe (`dns://208.67.222.222:53/myip.opendns.com` or
/// `dns://[2620:119:35::35]:53/myip.opendns.com`) with full `SO_BINDTODEVICE`, `SO_MARK`,
/// and source IP bind support.
async fn probe_egress_via_dns(
    rest: &str,
    slot: &UpstreamSlot,
    want_v6: bool,
) -> std::result::Result<IpAddr, String> {
    let (host_port, qname_raw) = rest
        .split_once('/')
        .ok_or_else(|| "dns:// probe requires host:port/qname".to_string())?;
    let remote: SocketAddr = host_port
        .trim()
        .parse()
        .map_err(|_| format!("invalid dns:// probe server '{host_port}'"))?;
    let qname = parse_fqdn(qname_raw.trim()).map_err(|e| e.to_string())?;
    let qtype = if want_v6 {
        RecordType::AAAA
    } else {
        RecordType::A
    };

    let mut req = Message::new();
    req.set_id((unix_now_ms() & 0xFFFF) as u16);
    req.set_recursion_desired(true);
    req.add_query(Query::query(qname, qtype));
    let wire = encode_message(&req).map_err(|e| e.to_string())?;

    let domain = if remote.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(SockProto::UDP))
        .map_err(|e| format!("udp probe socket failed: {e}"))?;
    #[cfg(target_os = "linux")]
    {
        if let Some(iface) = slot
            .spec
            .bind_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sock.bind_device(Some(iface.as_bytes()))
                .map_err(|e| format!("SO_BINDTODEVICE '{iface}' failed: {e}"))?;
        }
        if let Some(mark) = slot.spec.so_mark {
            sock.set_mark(mark)
                .map_err(|e| format!("SO_MARK {mark} failed: {e}"))?;
        }
        if let Some(dscp) = slot.spec.dscp {
            use std::os::fd::AsRawFd;
            let fd = sock.as_raw_fd();
            let tos: libc::c_int = ((dscp & 0x3F) as libc::c_int) << 2;
            unsafe {
                if remote.is_ipv6() {
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_TCLASS,
                        (&tos as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                } else {
                    let _ = libc::setsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        libc::IP_TOS,
                        (&tos as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
        }
    }
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        let ip = slot
            .spec
            .bind_ip_v6
            .as_deref()
            .and_then(|s| s.trim().parse::<std::net::Ipv6Addr>().ok())
            .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
        SocketAddr::from((ip, 0))
    } else {
        let ip = slot
            .spec
            .bind_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
            .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
        SocketAddr::from((ip, 0))
    };
    sock.bind(&bind_addr.into())
        .map_err(|e| format!("udp probe bind failed: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("udp probe nonblocking failed: {e}"))?;
    let std_sock: std::net::UdpSocket = sock.into();
    let udp = tokio::net::UdpSocket::from_std(std_sock)
        .map_err(|e| format!("tokio udp probe failed: {e}"))?;

    udp.send_to(&wire, remote)
        .await
        .map_err(|e| format!("dns probe send failed: {e}"))?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), udp.recv_from(&mut buf))
        .await
        .map_err(|_| "dns probe timeout".to_string())?
        .map_err(|e| format!("dns probe recv failed: {e}"))?;
    let msg = decode_message(&buf[..n]).map_err(|e| e.to_string())?;
    if let Some(ip) = extract_answer_ips(&msg).into_iter().next() {
        return Ok(ip);
    }
    // Also support TXT echo responses (e.g. `o-o.myaddr.l.google.com` or `whoami.ds.akahelp.net`).
    for rec in msg.answers() {
        if let rigel_proto::RData::TXT(txt) = rec.data() {
            let s = txt.to_string();
            for token in s.split(|c: char| c.is_whitespace() || c == '"') {
                if let Ok(ip) = token.trim().parse::<IpAddr>() {
                    return Ok(ip);
                }
            }
        }
    }
    Err("dns probe response contained no IP address".into())
}
