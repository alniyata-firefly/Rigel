//! Unified local DNS + LAN device auto-discovery resource:
//! - Exact & wildcard (`*.lan`) static records covering A/AAAA/CNAME/TXT/PTR/MX/SRV/CAA/HTTPS
//! - Hosts files with mtime hot-reload
//! - dnsmasq / OpenWrt DHCP leases parser
//! - Linux ARP (`/proc/net/arp`) & IPv6 neighbor discovery
//! - Optional passive mDNS (RFC 6762) / LLMNR (RFC 4795) LAN name listener
//! - RFC 6303 private PTR & unqualified hostname leak shield

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rigel_core::{LocalDnsConfig, QueryContext, Result, RigelError, parse_ptr_ip};
use rigel_proto::{
    A, AAAA, IpClass, Message, PTR, Query, RData, Record, RecordType, ResponseCode,
    attach_synthetic_soa, build_static_rdata, canonicalize_ip, classify_ip, decode_message,
    encode_message, make_response, normalize_domain, parse_fqdn, parse_record_type,
};
use rigel_storage::{LanClientRow, StateStore};
use serde::Serialize;
use socket2::{Domain, Protocol as SockProto, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tracing::{debug, warn};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceProfile {
    pub ip: String,
    pub hostname: String,
    pub mac: Option<String>,
    pub source: String,
    pub last_seen_unix: u64,
}

#[derive(Debug, Default)]
struct LocalTable {
    exact_rrs: HashMap<(String, RecordType), Vec<(RData, u32)>>,
    /// Suffix wildcard records sorted by descending suffix length (`*.lan` -> `"lan"`).
    wildcard_rrs: Vec<(String, RecordType, RData, u32)>,
    known_hosts: HashSet<String>,
    reverse: HashMap<IpAddr, String>,
    devices: HashMap<IpAddr, DeviceProfile>,
}

impl LocalTable {
    fn insert_ip_host(&mut self, domain: &str, ip: IpAddr, ttl: u32, mac: Option<String>, source: &str) {
        let ip = canonicalize_ip(ip);
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return;
        }
        self.known_hosts.insert(norm.clone());
        match ip {
            IpAddr::V4(v4) => {
                let entry = self.exact_rrs.entry((norm.clone(), RecordType::A)).or_default();
                let rd = RData::A(A(v4));
                if !entry.iter().any(|(r, _)| r == &rd) {
                    entry.push((rd, ttl));
                }
            }
            IpAddr::V6(v6) => {
                let entry = self
                    .exact_rrs
                    .entry((norm.clone(), RecordType::AAAA))
                    .or_default();
                let rd = RData::AAAA(AAAA(v6));
                if !entry.iter().any(|(r, _)| r == &rd) {
                    entry.push((rd, ttl));
                }
            }
        }
        match self.reverse.get(&ip) {
            None => {
                self.reverse.insert(ip, norm.clone());
            }
            Some(existing) if !existing.contains('.') && norm.contains('.') => {
                self.reverse.insert(ip, norm.clone());
            }
            _ => {}
        }
        let now = unix_now();
        self.devices
            .entry(ip)
            .and_modify(|d| {
                if (!d.hostname.contains('.') && norm.contains('.')) || d.source == "arp" {
                    d.hostname = norm.clone();
                }
                if d.mac.is_none() && mac.is_some() {
                    d.mac = mac.clone();
                }
                d.last_seen_unix = now;
            })
            .or_insert_with(|| DeviceProfile {
                ip: ip.to_string(),
                hostname: norm,
                mac,
                source: source.to_string(),
                last_seen_unix: now,
            });
    }

    fn insert_custom_rr(&mut self, domain: &str, rtype: RecordType, rdata: RData, ttl: u32) {
        let trimmed = domain.trim();
        if let Some(sfx) = trimmed.strip_prefix("*.") {
            let norm_sfx = normalize_domain(sfx);
            if !norm_sfx.is_empty() {
                self.wildcard_rrs.push((norm_sfx, rtype, rdata, ttl));
            }
            return;
        }
        let norm = normalize_domain(trimmed);
        if norm.is_empty() {
            return;
        }
        self.known_hosts.insert(norm.clone());
        match &rdata {
            RData::A(a) => {
                self.reverse.entry(IpAddr::V4(a.0)).or_insert_with(|| norm.clone());
            }
            RData::AAAA(aaaa) => {
                self.reverse.entry(IpAddr::V6(aaaa.0)).or_insert_with(|| norm.clone());
            }
            _ => {}
        }
        self.exact_rrs
            .entry((norm, rtype))
            .or_default()
            .push((rdata, ttl));
    }

    fn finalize_wildcards(&mut self) {
        self.wildcard_rrs
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    }

    fn load_hosts_text(&mut self, text: &str, suffix: Option<&str>, ttl: u32) {
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else { continue };
            if let Ok(ip) = first.parse::<IpAddr>() {
                for name in parts {
                    self.insert_ip_host(name, ip, ttl, None, "hosts");
                    if let Some(sfx) = suffix
                        && !name.contains('.')
                    {
                        self.insert_ip_host(&format!("{name}.{sfx}"), ip, ttl, None, "hosts");
                    }
                }
            }
        }
    }

    /// Parse dnsmasq / OpenWrt `dhcp.leases` lines: `<expiry> <mac> <ip> <hostname> [client_id]`.
    fn load_dhcp_leases_text(&mut self, text: &str, suffix: Option<&str>, ttl: u32) {
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let mac = parts[1].to_ascii_lowercase();
            let Ok(ip) = parts[2].parse::<IpAddr>() else {
                continue;
            };
            let host = parts[3].trim();
            if host.is_empty() || host == "*" {
                continue;
            }
            self.insert_ip_host(host, ip, ttl, Some(mac.clone()), "dhcp");
            if let Some(sfx) = suffix
                && !host.contains('.')
            {
                self.insert_ip_host(&format!("{host}.{sfx}"), ip, ttl, Some(mac), "dhcp");
            }
        }
    }

    /// Read Linux `/proc/net/arp` for IPv4 neighbor MAC mapping (associating MACs with known DHCP names).
    fn load_linux_arp(&mut self) {
        let Ok(text) = std::fs::read_to_string("/proc/net/arp") else {
            return;
        };
        let mut mac_to_name: HashMap<String, String> = HashMap::new();
        for dev in self.devices.values() {
            if let Some(mac) = &dev.mac {
                mac_to_name.insert(mac.clone(), dev.hostname.clone());
            }
        }
        let now = unix_now();
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let Ok(ip) = parts[0].parse::<IpAddr>() else {
                continue;
            };
            let flags = parts[2];
            let mac = parts[3].to_ascii_lowercase();
            if flags == "0x0" || mac == "00:00:00:00:00:00" {
                continue;
            }
            let ip = canonicalize_ip(ip);
            self.devices
                .entry(ip)
                .and_modify(|d| {
                    if d.mac.is_none() {
                        d.mac = Some(mac.clone());
                    }
                    d.last_seen_unix = now;
                })
                .or_insert_with(|| {
                    let hostname = mac_to_name
                        .get(&mac)
                        .cloned()
                        .unwrap_or_else(|| ip.to_string());
                    DeviceProfile {
                        ip: ip.to_string(),
                        hostname,
                        mac: Some(mac),
                        source: "arp".into(),
                        last_seen_unix: now,
                    }
                });
        }
        // Also ingest Linux IPv6 NDP neighbors (`ip -6 neigh show`) and link via MAC address.
        if let Ok(out) = std::process::Command::new("ip")
            .args(["-6", "neigh", "show"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 5 {
                    continue;
                }
                let Ok(ip @ IpAddr::V6(_)) = parts[0].parse::<IpAddr>() else {
                    continue;
                };
                if ip.is_multicast() || ip.is_loopback() {
                    continue;
                }
                let Some(ll_idx) = parts.iter().position(|&p| p == "lladdr") else {
                    continue;
                };
                let Some(mac_raw) = parts.get(ll_idx + 1) else {
                    continue;
                };
                let state = parts.last().copied().unwrap_or("");
                if matches!(state, "FAILED" | "INCOMPLETE") {
                    continue;
                }
                let mac = mac_raw.to_ascii_lowercase();
                let ip = canonicalize_ip(ip);
                self.devices
                    .entry(ip)
                    .and_modify(|d| {
                        if d.mac.is_none() {
                            d.mac = Some(mac.clone());
                        }
                        d.last_seen_unix = now;
                    })
                    .or_insert_with(|| {
                        let hostname = mac_to_name
                            .get(&mac)
                            .cloned()
                            .unwrap_or_else(|| ip.to_string());
                        DeviceProfile {
                            ip: ip.to_string(),
                            hostname,
                            mac: Some(mac),
                            source: "ndp".into(),
                            last_seen_unix: now,
                        }
                    });
            }
        }
    }

    fn answer_query(&self, ctx: &mut QueryContext, default_ttl: u32) -> bool {
        let Some(q) = ctx.first_query() else {
            return false;
        };
        let owner = q.name().clone();
        let qname = ctx.qname_normalized().to_string();
        let qtype = q.query_type();

        if qtype == RecordType::PTR {
            if let Some(ip) = parse_ptr_ip(&qname)
                && let Some(host) = self.reverse.get(&canonicalize_ip(ip))
                && let Ok(fqdn) = parse_fqdn(host)
            {
                let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                resp.add_answer(Record::from_rdata(owner, default_ttl, RData::PTR(PTR(fqdn))));
                ctx.set_response(resp);
                return true;
            }
        }

        // 1. Exact domain + exact QTYPE
        if let Some(rrs) = self.exact_rrs.get(&(qname.clone(), qtype)) {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            for (rd, ttl) in rrs {
                resp.add_answer(Record::from_rdata(owner.clone(), *ttl, rd.clone()));
            }
            ctx.set_response(resp);
            return true;
        }

        // 2. Exact domain has CNAME (RFC 1034)
        if qtype != RecordType::CNAME
            && let Some(cnames) = self.exact_rrs.get(&(qname.clone(), RecordType::CNAME))
        {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            for (rd, ttl) in cnames {
                resp.add_answer(Record::from_rdata(owner.clone(), *ttl, rd.clone()));
            }
            ctx.set_response(resp);
            return true;
        }

        // 3. Longest-suffix wildcard match (`*.lan`)
        let mut matched_wild: Option<&str> = None;
        let mut wild_recs = Vec::new();
        for (sfx, rt, rd, ttl) in &self.wildcard_rrs {
            if let Some(existing) = matched_wild
                && sfx.len() < existing.len()
            {
                break;
            }
            let is_sub = qname.len() > sfx.len()
                && qname.ends_with(sfx.as_str())
                && qname.as_bytes()[qname.len() - sfx.len() - 1] == b'.';
            if is_sub && (*rt == qtype || *rt == RecordType::CNAME) {
                matched_wild = Some(sfx.as_str());
                wild_recs.push((rd.clone(), *ttl));
            }
        }
        if !wild_recs.is_empty() {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            for (rd, ttl) in wild_recs {
                resp.add_answer(Record::from_rdata(owner.clone(), ttl, rd));
            }
            ctx.set_response(resp);
            return true;
        }

        // 4. Known local host with different record type -> local NODATA + SOA (don't leak upstream).
        if self.known_hosts.contains(&qname) {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            attach_synthetic_soa(&mut resp, default_ttl);
            ctx.set_response(resp);
            return true;
        }

        false
    }
}

pub struct LocalDnsResource {
    pub id: String,
    cfg: LocalDnsConfig,
    suffix: String,
    default_ttl: u32,
    table: Arc<RwLock<LocalTable>>,
    discovered: Arc<RwLock<HashMap<IpAddr, DeviceProfile>>>,
    state_store: Arc<RwLock<Option<Arc<dyn StateStore>>>>,
    ptr_tx: RwLock<Option<mpsc::Sender<IpAddr>>>,
    ptr_cooldown: RwLock<HashMap<IpAddr, u64>>,
    dirty: Arc<AtomicBool>,
    last_check_unix: AtomicU64,
    last_mtime_hash: AtomicU64,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl std::fmt::Debug for LocalDnsResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDnsResource")
            .field("id", &self.id)
            .field("suffix", &self.suffix)
            .finish()
    }
}

impl LocalDnsResource {
    pub fn build(cfg: &LocalDnsConfig) -> Result<Self> {
        let suffix = normalize_domain(&cfg.domain_suffix);
        let default_ttl = cfg.ttl.max(1);
        let table = Self::build_table(cfg, &suffix, default_ttl)?;
        let sig = Self::compute_mtime_sig(cfg);
        Ok(Self {
            id: cfg.id.clone(),
            cfg: cfg.clone(),
            suffix,
            default_ttl,
            table: Arc::new(RwLock::new(table)),
            discovered: Arc::new(RwLock::new(HashMap::new())),
            state_store: Arc::new(RwLock::new(None)),
            ptr_tx: RwLock::new(None),
            ptr_cooldown: RwLock::new(HashMap::new()),
            dirty: Arc::new(AtomicBool::new(false)),
            last_check_unix: AtomicU64::new(unix_now()),
            last_mtime_hash: AtomicU64::new(sig),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })
    }

    pub fn attach_state_store(&self, store: Arc<dyn StateStore>) {
        if let Ok(mut g) = self.state_store.write() {
            *g = Some(store);
        }
    }

    pub async fn restore_from_state_store(&self) {
        let store = self
            .state_store
            .read()
            .ok()
            .and_then(|g| g.clone());
        let Some(store) = store else {
            return;
        };
        let Ok(rows) = store.load_lan_clients().await else {
            return;
        };
        if let Ok(mut g) = self.discovered.write() {
            for r in rows {
                if let Ok(ip) = r.ip.parse::<IpAddr>() {
                    let ip = canonicalize_ip(ip);
                    g.entry(ip).or_insert(DeviceProfile {
                        ip: ip.to_string(),
                        hostname: r.hostname,
                        mac: r.mac,
                        source: r.source,
                        last_seen_unix: r.last_seen_unix,
                    });
                }
            }
        }
    }

    pub async fn flush_to_state_store(&self) {
        let store = self
            .state_store
            .read()
            .ok()
            .and_then(|g| g.clone());
        let Some(store) = store else {
            return;
        };
        let rows: Vec<LanClientRow> = self
            .discovered
            .read()
            .ok()
            .map(|g| {
                g.values()
                    .map(|d| LanClientRow {
                        ip: d.ip.clone(),
                        hostname: d.hostname.clone(),
                        mac: d.mac.clone(),
                        source: d.source.clone(),
                        last_seen_unix: d.last_seen_unix,
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !rows.is_empty() {
            let _ = store.upsert_lan_clients(&rows).await;
            self.dirty.store(false, Ordering::Release);
        }
    }

    fn compute_mtime_sig(cfg: &LocalDnsConfig) -> u64 {
        let mut sig = 0u64;
        for p in cfg.hosts_files.iter().chain(cfg.dhcp_leases_files.iter()) {
            if let Ok(meta) = std::fs::metadata(p)
                && let Ok(m) = meta.modified()
                && let Ok(d) = m.duration_since(UNIX_EPOCH)
            {
                sig = sig.wrapping_mul(31).wrapping_add(d.as_nanos() as u64 ^ meta.len());
            }
        }
        sig
    }

    fn build_table(cfg: &LocalDnsConfig, suffix: &str, default_ttl: u32) -> Result<LocalTable> {
        let sfx = (!suffix.is_empty()).then_some(suffix);
        let mut table = LocalTable::default();

        for rec in &cfg.records {
            let rtype = parse_record_type(&rec.rtype).map_err(|e| {
                RigelError::Config(format!("local_dns '{}': {e}", cfg.id))
            })?;
            let rdata = build_static_rdata(rtype, &rec.value).map_err(|e| {
                RigelError::Config(format!("local_dns '{}' record '{}': {e}", cfg.id, rec.domain))
            })?;
            table.insert_custom_rr(&rec.domain, rtype, rdata, rec.ttl.unwrap_or(default_ttl).max(1));
        }

        for path in &cfg.hosts_files {
            match std::fs::read_to_string(path) {
                Ok(text) => table.load_hosts_text(&text, sfx, default_ttl),
                Err(e) => debug!(local_dns = %cfg.id, path = %path, error = %e, "hosts file unreadable"),
            }
        }

        for path in &cfg.dhcp_leases_files {
            match std::fs::read_to_string(path) {
                Ok(text) => table.load_dhcp_leases_text(&text, sfx, default_ttl),
                Err(e) => debug!(local_dns = %cfg.id, path = %path, error = %e, "dhcp leases unreadable"),
            }
        }

        for (ip_s, name) in &cfg.static_devices {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                table.insert_ip_host(name, ip, default_ttl, None, "static");
                if let Some(s) = sfx
                    && !name.contains('.')
                {
                    table.insert_ip_host(&format!("{name}.{s}"), ip, default_ttl, None, "static");
                }
            }
        }

        if cfg.enable_arp_ndp {
            table.load_linux_arp();
        }
        table.finalize_wildcards();
        Ok(table)
    }

    fn maybe_reload_files(&self) {
        let now = unix_now();
        let prev = self.last_check_unix.load(Ordering::Relaxed);
        if now.saturating_sub(prev) < 10 {
            return;
        }
        if self
            .last_check_unix
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let sig = Self::compute_mtime_sig(&self.cfg);
        if sig != self.last_mtime_hash.load(Ordering::Acquire) || self.cfg.enable_arp_ndp {
            if let Ok(next) = Self::build_table(&self.cfg, &self.suffix, self.default_ttl)
                && let Ok(mut g) = self.table.write()
            {
                *g = next;
            }
            self.last_mtime_hash.store(sig, Ordering::Release);
        }
    }

    pub fn resolve_device_name(&self, ip: IpAddr) -> Option<String> {
        let ip = canonicalize_ip(ip);
        let mut found: Option<String> = None;
        let mut needs_observe = false;
        let now = unix_now();

        if let Ok(g) = self.table.read()
            && let Some(dev) = g.devices.get(&ip)
            && dev.hostname != dev.ip
        {
            found = Some(dev.hostname.clone());
        }

        if let Ok(g) = self.discovered.read() {
            if let Some(dev) = g.get(&ip) {
                if found.is_none() && dev.hostname != dev.ip {
                    found = Some(dev.hostname.clone());
                }
                if now.saturating_sub(dev.last_seen_unix) >= 60 {
                    needs_observe = true;
                }
            } else {
                needs_observe = true;
            }
        }

        if self.cfg.auto_track_clients && is_trackable_lan_ip(ip) {
            if needs_observe
                && let Ok(mut g) = self.discovered.write()
                && (g.len() < 4096 || g.contains_key(&ip))
            {
                g.entry(ip)
                    .and_modify(|d| {
                        d.last_seen_unix = now;
                    })
                    .or_insert_with(|| DeviceProfile {
                        ip: ip.to_string(),
                        hostname: found.clone().unwrap_or_else(|| ip.to_string()),
                        mac: None,
                        source: "query".into(),
                        last_seen_unix: now,
                    });
                self.dirty.store(true, Ordering::Release);
            }

            // Trigger rate-limited async PTR lookup if we still lack a friendly hostname.
            if found.is_none() && !self.cfg.ptr_resolvers.is_empty() {
                let due = self
                    .ptr_cooldown
                    .read()
                    .ok()
                    .is_none_or(|m| m.get(&ip).is_none_or(|t| now.saturating_sub(*t) >= 600));
                if due {
                    if let Ok(mut m) = self.ptr_cooldown.write() {
                        if m.len() > 8192 {
                            m.retain(|_, ts| now.saturating_sub(*ts) < 600);
                        }
                        m.insert(ip, now);
                    }
                    if let Ok(tx_g) = self.ptr_tx.read()
                        && let Some(ref tx) = *tx_g
                    {
                        let _ = tx.try_send(ip);
                    }
                }
            }
        }

        found
    }

    pub fn list_devices(&self) -> Vec<DeviceProfile> {
        self.maybe_reload_files();
        let mut merged: HashMap<String, DeviceProfile> = HashMap::new();
        if let Ok(g) = self.discovered.read() {
            for dev in g.values() {
                merged.insert(dev.ip.clone(), dev.clone());
            }
        }
        if let Ok(g) = self.table.read() {
            for dev in g.devices.values() {
                merged
                    .entry(dev.ip.clone())
                    .and_modify(|cur| {
                        if dev.source == "static" || dev.source == "hosts" || dev.source == "dhcp" {
                            cur.hostname = dev.hostname.clone();
                            cur.source = dev.source.clone();
                        } else if cur.hostname == cur.ip && dev.hostname != dev.ip {
                            cur.hostname = dev.hostname.clone();
                            cur.source = dev.source.clone();
                        }
                        if cur.mac.is_none() && dev.mac.is_some() {
                            cur.mac = dev.mac.clone();
                        }
                        cur.last_seen_unix = cur.last_seen_unix.max(dev.last_seen_unix);
                    })
                    .or_insert_with(|| dev.clone());
            }
        }
        let mut items: Vec<DeviceProfile> = merged.into_values().collect();
        items.sort_by(|a, b| b.last_seen_unix.cmp(&a.last_seen_unix).then_with(|| a.ip.cmp(&b.ip)));
        items
    }

    pub fn answer(&self, ctx: &mut QueryContext) -> bool {
        self.maybe_reload_files();
        if let Ok(g) = self.table.read()
            && g.answer_query(ctx, self.default_ttl)
        {
            return true;
        }

        // Check passively discovered mDNS / LLMNR devices.
        let qname = ctx.qname_normalized().to_string();
        let qtype = ctx.first_qtype();
        if let Ok(g) = self.discovered.read() {
            if qtype == Some(RecordType::PTR)
                && let Some(ip) = parse_ptr_ip(&qname)
                && let Some(dev) = g.get(&canonicalize_ip(ip))
                && let Ok(fqdn) = parse_fqdn(&dev.hostname)
                && let Some(q) = ctx.first_query()
            {
                let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    self.default_ttl,
                    RData::PTR(PTR(fqdn)),
                ));
                ctx.set_response(resp);
                return true;
            }
            if matches!(qtype, Some(RecordType::A | RecordType::AAAA))
                && let Some(q) = ctx.first_query()
            {
                let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                for (ip, dev) in g.iter() {
                    if dev.hostname == qname {
                        match (qtype, ip) {
                            (Some(RecordType::A), IpAddr::V4(v4)) => {
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    self.default_ttl,
                                    RData::A(A(*v4)),
                                ));
                            }
                            (Some(RecordType::AAAA), IpAddr::V6(v6)) => {
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    self.default_ttl,
                                    RData::AAAA(AAAA(*v6)),
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                if !resp.answers().is_empty() {
                    ctx.set_response(resp);
                    return true;
                }
            }
        }

        // RFC 6303 / RFC 6761 privacy shield.
        if self.cfg.block_private_ptr
            && qtype == Some(RecordType::PTR)
            && let Some(ip) = parse_ptr_ip(&qname)
            && matches!(
                classify_ip(ip),
                IpClass::Private | IpClass::Loopback | IpClass::LinkLocal | IpClass::Cgnat
            )
        {
            let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
            attach_synthetic_soa(&mut resp, self.default_ttl);
            ctx.set_response(resp);
            return true;
        }

        if !self.suffix.is_empty()
            && (qname == self.suffix || rigel_proto::domain_matches_suffix(&qname, &self.suffix))
        {
            let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
            attach_synthetic_soa(&mut resp, self.default_ttl);
            ctx.set_response(resp);
            return true;
        }

        if self.cfg.block_unqualified && !qname.is_empty() && !qname.contains('.') {
            let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
            attach_synthetic_soa(&mut resp, self.default_ttl);
            ctx.set_response(resp);
            return true;
        }

        false
    }

    pub fn start_background(&self) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        // Async PTR reverse lookup worker for observed LAN clients
        let resolvers: Vec<SocketAddr> = self
            .cfg
            .ptr_resolvers
            .iter()
            .filter_map(|raw| parse_resolver_addr(raw))
            .collect();
        if !resolvers.is_empty() {
            let (tx, mut rx) = mpsc::channel::<IpAddr>(256);
            if let Ok(mut g) = self.ptr_tx.write() {
                *g = Some(tx);
            }
            let discovered = self.discovered.clone();
            let dirty = self.dirty.clone();
            let running = self.running.clone();
            let stop = self.stop_notify.clone();
            tokio::spawn(async move {
                while running.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = stop.notified() => break,
                        maybe_ip = rx.recv() => {
                            let Some(ip) = maybe_ip else { break };
                            if let Some(host) = query_ptr_hostname(ip, &resolvers).await {
                                let now = unix_now();
                                if let Ok(mut g) = discovered.write() {
                                    g.entry(ip)
                                        .and_modify(|d| {
                                            d.hostname = host.clone();
                                            d.source = "ptr".into();
                                            d.last_seen_unix = now;
                                        })
                                        .or_insert(DeviceProfile {
                                            ip: ip.to_string(),
                                            hostname: host,
                                            mac: None,
                                            source: "ptr".into(),
                                            last_seen_unix: now,
                                        });
                                    dirty.store(true, Ordering::Release);
                                }
                            }
                        }
                    }
                }
            });
        }

        // Periodic state.db persistence flusher for discovered/tracked LAN clients
        {
            let discovered = self.discovered.clone();
            let state_store = self.state_store.clone();
            let dirty = self.dirty.clone();
            let running = self.running.clone();
            let stop = self.stop_notify.clone();
            tokio::spawn(async move {
                while running.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = stop.notified() => break,
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    if !dirty.swap(false, Ordering::AcqRel) {
                        continue;
                    }
                    let store = state_store.read().ok().and_then(|g| g.clone());
                    let Some(store) = store else { continue };
                    let rows: Vec<LanClientRow> = discovered
                        .read()
                        .ok()
                        .map(|g| {
                            g.values()
                                .map(|d| LanClientRow {
                                    ip: d.ip.clone(),
                                    hostname: d.hostname.clone(),
                                    mac: d.mac.clone(),
                                    source: d.source.clone(),
                                    last_seen_unix: d.last_seen_unix,
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if !rows.is_empty() {
                        let _ = store.upsert_lan_clients(&rows).await;
                    }
                }
            });
        }

        if self.cfg.enable_mdns {
            spawn_multicast_sniffer(
                "mdns",
                Ipv4Addr::new(224, 0, 0, 251),
                5353,
                self.discovered.clone(),
                self.running.clone(),
                self.stop_notify.clone(),
            );
            spawn_multicast_sniffer_v6(
                "mdns",
                Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb),
                5353,
                self.discovered.clone(),
                self.running.clone(),
                self.stop_notify.clone(),
            );
        }
        if self.cfg.enable_llmnr {
            spawn_multicast_sniffer(
                "llmnr",
                Ipv4Addr::new(224, 0, 0, 252),
                5355,
                self.discovered.clone(),
                self.running.clone(),
                self.stop_notify.clone(),
            );
            spawn_multicast_sniffer_v6(
                "llmnr",
                Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3),
                5355,
                self.discovered.clone(),
                self.running.clone(),
                self.stop_notify.clone(),
            );
        }
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    pub fn stats_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "domain_suffix": self.suffix,
            "devices": self.list_devices().len(),
            "enable_arp_ndp": self.cfg.enable_arp_ndp,
            "enable_mdns": self.cfg.enable_mdns,
            "enable_llmnr": self.cfg.enable_llmnr,
        })
    }
}

fn spawn_multicast_sniffer(
    source_name: &'static str,
    mcast_ip: Ipv4Addr,
    port: u16,
    discovered: Arc<RwLock<HashMap<IpAddr, DeviceProfile>>>,
    running: Arc<AtomicBool>,
    stop: Arc<Notify>,
) {
    let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProto::UDP)) else {
        return;
    };
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
    if sock.bind(&bind_addr.into()).is_err() {
        debug!(source = source_name, port, "passive multicast discovery socket bind skipped");
        return;
    }
    if let Err(e) = sock.join_multicast_v4(&mcast_ip, &Ipv4Addr::UNSPECIFIED) {
        warn!(source = source_name, error = %e, "failed to join discovery multicast group");
        return;
    }
    if sock.set_nonblocking(true).is_err() {
        return;
    }
    let std_sock: std::net::UdpSocket = sock.into();
    let Ok(udp) = UdpSocket::from_std(std_sock) else {
        return;
    };

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while running.load(Ordering::Acquire) {
            tokio::select! {
                _ = stop.notified() => break,
                res = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf)) => {
                    let Ok(Ok((n, _peer))) = res else { continue };
                    let Ok(msg) = decode_message(&buf[..n]) else { continue };
                    let now = unix_now();
                    for rec in msg.answers().iter().chain(msg.additionals().iter()) {
                        let name = normalize_domain(&rec.name().to_ascii());
                        if name.is_empty() || name.starts_with('_') {
                            continue;
                        }
                        let ip = match rec.data() {
                            RData::A(a) => IpAddr::V4(a.0),
                            RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                            _ => continue,
                        };
                        let ip = canonicalize_ip(ip);
                        if let Ok(mut g) = discovered.write()
                            && (g.len() < 4096 || g.contains_key(&ip))
                        {
                            g.insert(
                                ip,
                                DeviceProfile {
                                    ip: ip.to_string(),
                                    hostname: name,
                                    mac: None,
                                    source: source_name.into(),
                                    last_seen_unix: now,
                                },
                            );
                        }
                    }
                }
            }
        }
    });
}

fn spawn_multicast_sniffer_v6(
    source_name: &'static str,
    mcast_ip: Ipv6Addr,
    port: u16,
    discovered: Arc<RwLock<HashMap<IpAddr, DeviceProfile>>>,
    running: Arc<AtomicBool>,
    stop: Arc<Notify>,
) {
    let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(SockProto::UDP)) else {
        return;
    };
    let _ = sock.set_only_v6(true);
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    let bind_addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
    if sock.bind(&bind_addr.into()).is_err() {
        debug!(source = source_name, port, "passive IPv6 multicast discovery socket bind skipped");
        return;
    }
    if let Err(e) = sock.join_multicast_v6(&mcast_ip, 0) {
        debug!(source = source_name, error = %e, "IPv6 multicast join skipped (no IPv6 LAN iface)");
        return;
    }
    if sock.set_nonblocking(true).is_err() {
        return;
    }
    let std_sock: std::net::UdpSocket = sock.into();
    let Ok(udp) = UdpSocket::from_std(std_sock) else {
        return;
    };

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while running.load(Ordering::Acquire) {
            tokio::select! {
                _ = stop.notified() => break,
                res = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf)) => {
                    let Ok(Ok((n, _peer))) = res else { continue };
                    let Ok(msg) = decode_message(&buf[..n]) else { continue };
                    let now = unix_now();
                    for rec in msg.answers().iter().chain(msg.additionals().iter()) {
                        let name = normalize_domain(&rec.name().to_ascii());
                        if name.is_empty() || name.starts_with('_') {
                            continue;
                        }
                        let ip = match rec.data() {
                            RData::A(a) => IpAddr::V4(a.0),
                            RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                            _ => continue,
                        };
                        let ip = canonicalize_ip(ip);
                        if let Ok(mut g) = discovered.write()
                            && (g.len() < 4096 || g.contains_key(&ip))
                        {
                            g.insert(
                                ip,
                                DeviceProfile {
                                    ip: ip.to_string(),
                                    hostname: name,
                                    mac: None,
                                    source: source_name.into(),
                                    last_seen_unix: now,
                                },
                            );
                        }
                    }
                }
            }
        }
    });
}

fn is_trackable_lan_ip(ip: IpAddr) -> bool {
    matches!(
        classify_ip(ip),
        IpClass::Private | IpClass::Loopback | IpClass::LinkLocal | IpClass::Cgnat
    )
}

fn parse_resolver_addr(raw: &str) -> Option<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53))
}

fn build_ptr_qname(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut out = String::with_capacity(73);
            for &byte in v6.octets().iter().rev() {
                let lo = byte & 0x0F;
                let hi = (byte >> 4) & 0x0F;
                out.push(char::from_digit(lo as u32, 16).unwrap_or('0'));
                out.push('.');
                out.push(char::from_digit(hi as u32, 16).unwrap_or('0'));
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}

async fn query_ptr_hostname(ip: IpAddr, resolvers: &[SocketAddr]) -> Option<String> {
    let ptr_name = build_ptr_qname(ip);
    let fqdn = parse_fqdn(&ptr_name).ok()?;
    let mut msg = Message::new();
    msg.set_id((unix_now() & 0xFFFF) as u16 ^ 0x5A3C);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(fqdn, RecordType::PTR));
    let wire = encode_message(&msg).ok()?;

    for &srv in resolvers {
        let bind = if srv.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let Ok(udp) = UdpSocket::bind(bind).await else {
            continue;
        };
        if udp.send_to(&wire, srv).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 1500];
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf)).await
        else {
            continue;
        };
        let Ok(resp) = decode_message(&buf[..n]) else {
            continue;
        };
        if resp.response_code() != ResponseCode::NoError {
            continue;
        }
        for ans in resp.answers() {
            if let RData::PTR(ptr) = ans.data() {
                let host = normalize_domain(&ptr.0.to_ascii());
                if !host.is_empty() {
                    return Some(host);
                }
            }
        }
    }
    None
}
