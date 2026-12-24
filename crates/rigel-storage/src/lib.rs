//! Unified storage abstraction for Rigel (`v0.2.0`+):
//! - `StateStore` trait: hourly rollup stats (`stats_hourly`) and SCD Type 2 domain route learning
//!   chain (`domain_route_chain`) — backed by memory-adaptive SQLite `state.db` in standalone mode
//!   (and PostgreSQL in cluster mode).
//! - `QueryLogBackend` trait: monthly-sharded SQLite query logs (`logs-YYYY-MM.db`) with compact
//!   binary IP, integer timestamps, reverse-domain B-Tree index, and zero-write-amplification
//!   file-unlink retention.
//! - `VictoriaLogsClient`: gzip-compressed batched HTTP ingest with low-cardinality stream fields,
//!   bounded local disk spool on outage, and read-only LogsQL query support.

pub mod auth_store;
pub mod remote_logs;
pub mod sqlite_logs;
pub mod sqlite_state;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use rigel_core::{QueryRecord, Result, TraceHop};
use serde::{Deserialize, Serialize};
use sysinfo::{MemoryRefreshKind, RefreshKind, System};

pub use auth_store::{
    AuthRrRow, AuthTsigKeyRow, AuthZoneBundle, AuthZoneRevisionRow, AuthZoneRow, next_soa_serial,
};
pub use remote_logs::{RemoteLogReaderSpec, VictoriaLogsClient};
pub use sqlite_logs::SqliteMonthlyLogStore;
pub use sqlite_state::SqliteStateStore;

/// Reverse domain labels so suffix queries (`*.bilibili.com`) become B-Tree prefix range scans
/// (`com.bilibili.` .. `com.bilibili/`).
pub fn reverse_domain(domain: &str) -> String {
    let trimmed = domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed.split('.').rev().collect::<Vec<_>>().join(".")
}

/// Given a suffix query like `"bilibili.com"` or `"*.bilibili.com"`, return an inclusive/exclusive
/// `(start, end)` range on `rev_domain` that matches both `bilibili.com` and `*.bilibili.com`.
pub fn reverse_domain_suffix_range(suffix: &str) -> Option<(String, String)> {
    let cleaned = suffix
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return None;
    }
    let rev = reverse_domain(&cleaned);
    // Exact match is `rev`, subdomains start with `rev + "."`.
    // ASCII '.' is 46, '/' is 47. We query `(rev_domain = ?1 OR (rev_domain >= ?2 AND rev_domain < ?3))`.
    let sub_start = format!("{rev}.");
    let sub_end = format!("{rev}/");
    Some((sub_start, sub_end))
}

/// Resolve the base directory for `state.db` and `logs-YYYY-MM.db` from a configured `sqlite_path`.
/// Keeps 100% backward compatibility with legacy single-file paths ending in `.db` / `.sqlite`.
pub fn resolve_storage_dir(configured: &str) -> (PathBuf, Option<PathBuf>) {
    let trimmed = configured.trim();
    let path = PathBuf::from(trimmed);
    let is_file_like = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "db" | "sqlite" | "sqlite3"));
    if is_file_like {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        (dir, Some(path))
    } else {
        (path, None)
    }
}

/// Adaptive SQLite memory PRAGMA budget derived from host RAM via `sysinfo`.
#[derive(Debug, Clone, Copy)]
pub struct SqliteMemoryProfile {
    /// Negative KiB value for `PRAGMA cache_size`.
    pub cache_size_kib: i64,
    /// Bytes value for `PRAGMA mmap_size`.
    pub mmap_size_bytes: u64,
}

pub fn detect_sqlite_memory_profile() -> SqliteMemoryProfile {
    let mut sys = System::new_with_specifics(
        RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()),
    );
    sys.refresh_memory();
    let total_mb = sys.total_memory() / (1024 * 1024);
    if total_mb <= 3072 {
        // Constrained edge nodes (e.g. 2 GiB RAM): 8 MiB cache, 64 MiB mmap
        SqliteMemoryProfile {
            cache_size_kib: -8_000,
            mmap_size_bytes: 64 * 1024 * 1024,
        }
    } else if total_mb <= 8192 {
        // Medium nodes (4-8 GiB RAM): 24 MiB cache, 128 MiB mmap
        SqliteMemoryProfile {
            cache_size_kib: -24_000,
            mmap_size_bytes: 128 * 1024 * 1024,
        }
    } else {
        // Large primary nodes (>8 GiB RAM): 64 MiB cache, 256 MiB mmap
        SqliteMemoryProfile {
            cache_size_kib: -65_536,
            mmap_size_bytes: 256 * 1024 * 1024,
        }
    }
}

pub fn encode_ip_blob(ip_str: &str) -> Vec<u8> {
    match ip_str.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.octets().to_vec(),
        Ok(IpAddr::V6(v6)) => v6.octets().to_vec(),
        Err(_) => ip_str.as_bytes().to_vec(),
    }
}

pub fn decode_ip_blob(blob: &[u8]) -> String {
    match blob.len() {
        4 => {
            let arr: [u8; 4] = blob.try_into().unwrap_or([0; 4]);
            Ipv4Addr::from(arr).to_string()
        }
        16 => {
            let arr: [u8; 16] = blob.try_into().unwrap_or([0; 16]);
            Ipv6Addr::from(arr).to_string()
        }
        _ => String::from_utf8_lossy(blob).into_owned(),
    }
}

pub fn proto_to_code(proto: &str) -> u8 {
    match proto.trim().to_ascii_lowercase().as_str() {
        "udp" => 1,
        "tcp" => 2,
        "dot" | "tls" => 3,
        "doh" | "https" => 4,
        "doq" | "quic" => 5,
        "doh3" | "h3" => 6,
        _ => 0,
    }
}

pub fn code_to_proto(code: u8) -> &'static str {
    match code {
        1 => "udp",
        2 => "tcp",
        3 => "dot",
        4 => "doh",
        5 => "doq",
        6 => "doh3",
        _ => "unknown",
    }
}

pub fn qtype_to_u16(qtype: &str) -> u16 {
    match qtype.trim().to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "NAPTR" => 35,
        "DS" => 43,
        "SSHFP" => 44,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
        "NSEC3" => 50,
        "TLSA" => 52,
        "SVCB" => 64,
        "HTTPS" => 65,
        "ANY" => 255,
        "CAA" => 257,
        other => other
            .strip_prefix("TYPE")
            .and_then(|n| n.parse::<u16>().ok())
            .unwrap_or(0),
    }
}

pub fn u16_to_qtype(code: u16) -> String {
    match code {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        35 => "NAPTR".into(),
        43 => "DS".into(),
        44 => "SSHFP".into(),
        46 => "RRSIG".into(),
        47 => "NSEC".into(),
        48 => "DNSKEY".into(),
        50 => "NSEC3".into(),
        52 => "TLSA".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        257 => "CAA".into(),
        other => format!("TYPE{other}"),
    }
}

pub fn rcode_to_u8(rcode: &str) -> u8 {
    match rcode.trim().to_ascii_uppercase().as_str() {
        "NOERROR" => 0,
        "FORMERR" => 1,
        "SERVFAIL" => 2,
        "NXDOMAIN" => 3,
        "NOTIMP" => 4,
        "REFUSED" => 5,
        "YXDOMAIN" => 6,
        "YXRRSET" => 7,
        "NXRRSET" => 8,
        "NOTAUTH" => 9,
        "NOTZONE" => 10,
        _ => 255,
    }
}

pub fn u8_to_rcode(code: u8) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "UNKNOWN",
    }
}

// ============================================================================
// Shared DTOs
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyStatDelta {
    /// Start of the UTC hour in Unix milliseconds.
    pub bucket_hour_ms: i64,
    pub total: u64,
    pub cache_hits: u64,
    pub blocked: u64,
    pub errors: u64,
    pub latency_sum_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyStatRow {
    pub bucket_hour_ms: i64,
    pub total: u64,
    pub cache_hits: u64,
    pub blocked: u64,
    pub errors: u64,
    pub latency_sum_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteChainRow {
    pub id: i64,
    pub set_id: String,
    pub domain: String,
    pub route_state: String,
    pub reason: String,
    pub valid_from_ms: i64,
    pub valid_to_ms: Option<i64>,
    pub expire_at_ms: i64,
    pub last_seen_ms: i64,
    pub hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RouteMutation {
    /// Learn or renew a domain inside `set_id`. If the active row has a different `route_state`
    /// or `reason`, closes the old version (`valid_to = now_ms`) and opens a new version.
    Upsert {
        set_id: String,
        domain: String,
        route_state: String,
        reason: String,
        now_ms: i64,
        expire_at_ms: i64,
        hits_delta: u64,
    },
    /// Close active row(s) for a specific domain or entire `set_id`.
    Close {
        set_id: String,
        domain: Option<String>,
        close_state: String,
        now_ms: i64,
    },
}

#[derive(Debug, Clone)]
pub struct CompactLogRow {
    pub ts_ms: i64,
    pub timestamp: String,
    pub client_ip: String,
    pub device_name: Option<String>,
    pub protocol: String,
    pub listener_id: String,
    pub domain: String,
    pub qtype: String,
    pub rcode: String,
    pub answers: Vec<String>,
    pub upstream: Option<String>,
    pub route: Option<String>,
    pub cache_hit: bool,
    pub blocked: bool,
    pub latency_ms: f64,
    pub trace: Vec<TraceHop>,
}

impl CompactLogRow {
    pub fn from_query_record(rec: &QueryRecord, persist_trace: bool) -> Self {
        let ts_ms = chrono::DateTime::parse_from_rfc3339(&rec.timestamp)
            .map(|dt| dt.timestamp_millis())
            .unwrap_or_else(|_| chrono::Utc::now().timestamp_millis());
        Self {
            ts_ms,
            timestamp: rec.timestamp.clone(),
            client_ip: rec.client_ip.clone(),
            device_name: rec.device_name.clone(),
            protocol: rec.protocol.clone(),
            listener_id: rec.listener_id.clone(),
            domain: rec.domain.clone(),
            qtype: rec.qtype.clone(),
            rcode: rec.rcode.clone(),
            answers: rec.answers.clone(),
            upstream: rec.upstream.clone(),
            route: rec.route.clone(),
            cache_hit: rec.cache_hit,
            blocked: rec.blocked,
            latency_ms: rec.latency_ms,
            trace: if persist_trace {
                rec.trace.clone()
            } else {
                Vec::new()
            },
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogQueryFilter {
    pub limit: usize,
    pub cursor_ts_ms: Option<i64>,
    pub cursor_id: Option<u64>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub domain: Option<String>,
    pub client: Option<String>,
    pub qtype: Option<String>,
    pub rcode: Option<String>,
    pub only_blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanClientRow {
    pub ip: String,
    pub hostname: String,
    pub mac: Option<String>,
    pub source: String,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogQueryPage {
    pub source: String,
    pub items: Vec<QueryRecord>,
    pub next_cursor_id: Option<u64>,
    pub total_hint: Option<u64>,
}

#[async_trait]
pub trait StateStore: Send + Sync {
    async fn upsert_hourly_stats(&self, buckets: &[HourlyStatDelta]) -> Result<()>;
    async fn query_hourly_series(&self, since_ms: i64, until_ms: i64) -> Result<Vec<HourlyStatRow>>;

    async fn load_active_routes(&self, set_id: &str, now_ms: i64) -> Result<Vec<RouteChainRow>>;
    async fn apply_route_mutations(&self, ops: &[RouteMutation]) -> Result<()>;
    async fn query_route_history(
        &self,
        set_id: Option<&str>,
        domain: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RouteChainRow>>;
    async fn list_expiring_routes(
        &self,
        set_id: &str,
        before_ms: i64,
        limit: usize,
    ) -> Result<Vec<RouteChainRow>>;
    async fn prune_closed_routes(&self, older_than_ms: i64) -> Result<u64>;

    // Authoritative DNS zones, RRsets, revisions & TSIG keys (v0.3.0)
    async fn list_auth_bundles(&self) -> Result<Vec<AuthZoneBundle>>;
    async fn upsert_auth_zone(&self, zone: &AuthZoneRow) -> Result<AuthZoneRow>;
    async fn delete_auth_zone(&self, zone_id: &str) -> Result<bool>;
    async fn replace_auth_rrsets(
        &self,
        zone_id: &str,
        records: &[AuthRrRow],
        explicit_serial: Option<u32>,
        source: &str,
        actor: &str,
    ) -> Result<u32>;
    async fn list_auth_revisions(
        &self,
        zone_id: &str,
        limit: usize,
    ) -> Result<Vec<AuthZoneRevisionRow>>;
    async fn rollback_auth_zone(
        &self,
        zone_id: &str,
        target_serial: u32,
        actor: &str,
    ) -> Result<u32>;
    async fn list_tsig_keys(&self) -> Result<Vec<AuthTsigKeyRow>>;
    async fn upsert_tsig_key(&self, key: &AuthTsigKeyRow) -> Result<AuthTsigKeyRow>;
    async fn delete_tsig_key(&self, name: &str) -> Result<bool>;

    // Persistent LAN client directory (auto-tracked, mDNS, LLMNR, PTR, ARP/NDP)
    async fn load_lan_clients(&self) -> Result<Vec<LanClientRow>>;
    async fn upsert_lan_clients(&self, clients: &[LanClientRow]) -> Result<()>;
}

#[async_trait]
pub trait QueryLogBackend: Send + Sync {
    async fn append_batch(&self, records: &[CompactLogRow]) -> Result<usize>;
    async fn query_page(&self, filter: &LogQueryFilter) -> Result<LogQueryPage>;
    async fn enforce_retention(&self, retention_days: u32) -> Result<u64>;
}
