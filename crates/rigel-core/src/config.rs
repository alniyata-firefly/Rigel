use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::context::Protocol;
use crate::error::{Result, RigelError};

pub const CONFIG_SCHEMA_VERSION: &str = "0.4.1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RigelConfig {
    #[serde(default = "default_schema_version")]
    pub version: String,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub api: Option<ApiConfig>,
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    #[serde(default)]
    pub resources: ResourcesConfig,
    #[serde(default)]
    pub workflows: Vec<WorkflowConfig>,
}

impl Default for RigelConfig {
    fn default() -> Self {
        Self {
            version: default_schema_version(),
            log: LogConfig::default(),
            server: ServerConfig::default(),
            api: None,
            listeners: Vec::new(),
            resources: ResourcesConfig::default(),
            workflows: Vec::new(),
        }
    }
}

fn default_schema_version() -> String {
    CONFIG_SCHEMA_VERSION.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnyPolicy {
    /// BIND 9 9.21.29 default: refuse ANY queries with EDE 21 (NotSupported).
    #[default]
    Refuse,
    /// RFC 8482 style: reply empty TC=1 on UDP to force TCP, and send outbound ANY over TCP.
    UdpTc,
    /// Allow ANY queries through the pipeline (outbound still forced over TCP).
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default)]
    pub any_policy: AnyPolicy,
    #[serde(default = "default_true")]
    pub block_non_in_recursion: bool,
    #[serde(default = "default_max_inflight_queries")]
    pub max_inflight_queries: usize,
    #[serde(default = "default_max_outbound_inflight")]
    pub max_outbound_inflight: usize,
    #[serde(default)]
    pub bootstrap_dns: Vec<String>,
    #[serde(default = "default_tcp_idle_timeout_secs")]
    pub tcp_idle_timeout_secs: u64,
    #[serde(default = "default_max_tcp_pipeline")]
    pub max_tcp_pipeline_inflight: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            any_policy: AnyPolicy::Refuse,
            block_non_in_recursion: true,
            max_inflight_queries: default_max_inflight_queries(),
            max_outbound_inflight: default_max_outbound_inflight(),
            bootstrap_dns: Vec::new(),
            tcp_idle_timeout_secs: default_tcp_idle_timeout_secs(),
            max_tcp_pipeline_inflight: default_max_tcp_pipeline(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// SHA-256 hex digest of the raw Bearer token (raw secret is never stored).
    pub token_hash: String,
    /// "metrics_readonly" (allows `/api/metrics` and `/api/summary`) | "admin"
    #[serde(default = "default_token_scope")]
    pub scope: String,
    #[serde(default)]
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    pub listen: String,
    #[serde(default)]
    pub auth: Option<ApiAuthConfig>,
    #[serde(default)]
    pub tokens: Vec<ApiTokenConfig>,
    #[serde(default)]
    pub webui_root: Option<String>,
    #[serde(default)]
    pub cors_origins: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApiAuthConfig {
    Password {
        username: String,
        /// Salted PBKDF2-HMAC-SHA256 hash (`pbkdf2_sha256$<iters>$<salt_b64>$<hash_b64>`).
        password_hash: String,
        #[serde(default = "default_session_ttl_secs")]
        session_ttl_secs: u64,
    },
    Basic {
        username: String,
        password: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListenerConfig {
    pub id: String,
    pub protocol: Protocol,
    pub listen: String,
    pub workflow: String,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default)]
    pub url_path: Option<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub udp_workers: Option<usize>,
    #[serde(default)]
    pub max_conns: Option<usize>,
    #[serde(default)]
    pub max_conns_per_ip: Option<usize>,
    #[serde(default)]
    pub pad_encrypted: Option<bool>,
    #[serde(default)]
    pub tcp_idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_tcp_pipeline_inflight: Option<usize>,
}

// ============================================================================
// Layer 1: Global Reusable Resources
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResourcesConfig {
    #[serde(default)]
    pub upstreams: Vec<UpstreamGroupConfig>,
    #[serde(default)]
    pub egress_probes: Vec<EgressProbeConfig>,
    #[serde(default)]
    pub domain_sets: Vec<DomainSetConfig>,
    #[serde(default)]
    pub ip_sets: Vec<IpSetConfig>,
    #[serde(default)]
    pub adblocks: Vec<AdBlockConfig>,
    #[serde(default)]
    pub local_dns: Vec<LocalDnsConfig>,
    #[serde(default)]
    pub caches: Vec<CacheConfig>,
    #[serde(default)]
    pub optimizers: Vec<OptimizerConfig>,
    #[serde(default)]
    pub rate_limits: Vec<RateLimitConfig>,
    #[serde(default)]
    pub log_stores: Vec<LogStoreConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressProbeConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional IP DSCP packet mark (`0..=63`, sets `IP_TOS` on IPv4 and `IPV6_TCLASS` on IPv6).
    #[serde(default)]
    pub dscp: Option<u8>,
    /// Optional Linux `SO_MARK` for local policy routing.
    #[serde(default)]
    pub so_mark: Option<u32>,
    /// Optional Linux egress network interface (`SO_BINDTODEVICE`).
    #[serde(default)]
    pub bind_interface: Option<String>,
    /// Optional source IPv4 bind address.
    #[serde(default)]
    pub bind_ip: Option<String>,
    /// Optional source IPv6 bind address.
    #[serde(default)]
    pub bind_ip_v6: Option<String>,
    /// Multi-fallback IPv4 probe URLs (`https://...`, `http://...`, `dns://host:port/qname`).
    #[serde(default)]
    pub probe_urls_v4: Vec<String>,
    /// Multi-fallback IPv6 probe URLs (`https://...`, `http://...`, `dns://[host]:port/qname`).
    #[serde(default)]
    pub probe_urls_v6: Vec<String>,
    /// Optional static fallback IPv4 ECS CIDR/IP when probes fail or are unset.
    #[serde(default)]
    pub fallback_v4: Option<String>,
    /// Optional static fallback IPv6 ECS CIDR/IP when probes fail or are unset.
    #[serde(default)]
    pub fallback_v6: Option<String>,
    #[serde(default = "default_v4_ecs_prefix")]
    pub v4_prefix: u8,
    #[serde(default = "default_v6_ecs_prefix")]
    pub v6_prefix: u8,
    #[serde(default = "default_ecs_refresh")]
    pub refresh_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionSource {
    #[serde(default)]
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional explicit format: "auto" | "text" | "json" | "geosite" | "geoip" | "mmdb" | "srs" | "china_operator_ip"
    #[serde(default = "default_auto")]
    pub format: String,
    /// Optional tag/selector inside `.dat` / `.mmdb` (e.g. `"cn"`, `"geolocation-!cn"`, `"CN"`).
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub update_interval_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamServerConfig {
    pub id: String,
    pub addr: String,
    #[serde(default)]
    pub dial_addr: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub so_mark: Option<u32>,
    /// Optional IP DSCP marking (`0..=63`, sets `IP_TOS` on IPv4 and `IPV6_TCLASS` on IPv6)
    /// for cross-device policy routing on gateways such as RouterOS.
    #[serde(default)]
    pub dscp: Option<u8>,
    /// Optional proxy URL: `socks5://[user:pass@]host:port` or `http://[user:pass@]host:port`.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Optional Linux egress network interface (`SO_BINDTODEVICE`).
    #[serde(default)]
    pub bind_interface: Option<String>,
    /// Optional explicit source IPv4/IPv6 bind address.
    #[serde(default)]
    pub bind_ip: Option<String>,
    /// Optional explicit source IPv6 bind address (used by IPv6 ECS probes when dual-stack).
    #[serde(default)]
    pub bind_ip_v6: Option<String>,
    /// Legacy single-stack static ECS (auto-classified into IPv4 or IPv6).
    #[serde(default)]
    pub ecs: Option<String>,
    /// Explicit static IPv4 ECS CIDR/IP (e.g. `113.108.81.0/24`).
    #[serde(default)]
    pub ecs_v4: Option<String>,
    /// Explicit static IPv6 ECS CIDR/IP (e.g. `240e:3b0::/56`).
    #[serde(default)]
    pub ecs_v6: Option<String>,
    /// Legacy single ECS probe URL.
    #[serde(default)]
    pub ecs_probe_url: Option<String>,
    /// Multi-fallback IPv4 ECS probe targets (`https://...`, `http://...`, or `dns://host:port/qname`).
    #[serde(default)]
    pub ecs_probe_urls_v4: Vec<String>,
    /// Multi-fallback IPv6 ECS probe targets (`https://...`, `http://...`, or `dns://[host]:port/qname`).
    #[serde(default)]
    pub ecs_probe_urls_v6: Vec<String>,
    #[serde(default = "default_v4_ecs_prefix")]
    pub ecs_v4_prefix: u8,
    #[serde(default = "default_v6_ecs_prefix")]
    pub ecs_v6_prefix: u8,
    #[serde(default = "default_per_upstream_inflight")]
    pub max_inflight: usize,
    #[serde(default = "default_tcp_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamGroupConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_concurrent")]
    pub concurrent: usize,
    /// "prefer_positive" | "fastest" | "balanced" | "consensus"
    #[serde(default = "default_selection")]
    pub selection: String,
    #[serde(default = "default_ecs_refresh")]
    pub ecs_refresh_secs: u64,
    #[serde(default = "default_true")]
    pub respect_client_ecs_privacy: bool,
    #[serde(default)]
    pub servers: Vec<UpstreamServerConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DomainSetKind {
    #[default]
    Static,
    Classifier,
    Dynamic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainSetConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: DomainSetKind,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionSource>,
    #[serde(default = "default_sub_interval")]
    pub update_interval_secs: u64,
    #[serde(default = "default_max_file_mb")]
    pub max_file_mb: usize,
    #[serde(default)]
    pub cache_dir: Option<String>,
    /// Classifier default group (`cn` or `foreign`).
    #[serde(default = "default_cn_group")]
    pub default_group: String,
    #[serde(default)]
    pub overrides_file: Option<String>,
    /// Dynamic learned domain TTL, max entry cap, and state-store persistence toggle.
    #[serde(default = "default_dyn_ttl")]
    pub ttl_secs: u64,
    #[serde(default = "default_dyn_max")]
    pub max_entries: usize,
    #[serde(default = "default_true")]
    pub persist_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpSetConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Target ASN numbers when matching against ASN mapping entries or `.mmdb`.
    #[serde(default)]
    pub asns: Vec<u32>,
    /// Inline `CIDR ASN` lines.
    #[serde(default)]
    pub asn_entries: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionSource>,
    #[serde(default = "default_sub_interval")]
    pub update_interval_secs: u64,
    #[serde(default = "default_max_file_mb")]
    pub max_file_mb: usize,
    #[serde(default)]
    pub cache_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdBlockConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionSource>,
    #[serde(default = "default_sub_interval")]
    pub update_interval_secs: u64,
    #[serde(default = "default_max_file_mb")]
    pub max_file_mb: usize,
    #[serde(default)]
    pub cache_dir: Option<String>,
    #[serde(default = "default_true")]
    pub enable_cname_cloaking: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalRrConfig {
    /// Exact domain or wildcard (`*.lan`).
    pub domain: String,
    /// Record type: `A`, `AAAA`, `CNAME`, `TXT`, `PTR`, `MX`, `SRV`, `CAA`, `HTTPS`, `SVCB`.
    #[serde(rename = "type")]
    pub rtype: String,
    pub value: String,
    #[serde(default)]
    pub ttl: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDnsConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_lan_suffix")]
    pub domain_suffix: String,
    #[serde(default)]
    pub records: Vec<LocalRrConfig>,
    #[serde(default)]
    pub hosts_files: Vec<String>,
    #[serde(default)]
    pub dhcp_leases_files: Vec<String>,
    #[serde(default)]
    pub static_devices: HashMap<String, String>,
    #[serde(default)]
    pub enable_arp_ndp: bool,
    #[serde(default)]
    pub enable_mdns: bool,
    #[serde(default)]
    pub enable_llmnr: bool,
    /// Automatically record private/LAN clients that query Rigel into the client directory.
    #[serde(default = "default_true")]
    pub auto_track_clients: bool,
    /// Optional upstream DNS servers (e.g. gateway `192.0.2.1:53`) used for async PTR hostname lookup.
    #[serde(default)]
    pub ptr_resolvers: Vec<String>,
    #[serde(default = "default_hosts_ttl")]
    pub ttl: u32,
    #[serde(default = "default_true")]
    pub block_private_ptr: bool,
    #[serde(default = "default_true")]
    pub block_unqualified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_max_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    #[serde(default = "default_min_ttl")]
    pub min_ttl_secs: u32,
    #[serde(default = "default_max_ttl")]
    pub max_ttl_secs: u32,
    #[serde(default = "default_nodata_ttl")]
    pub nodata_fallback_ttl_secs: u32,
    #[serde(default)]
    pub failure_ttl_secs: u32,
    /// Active hot-entry prefetch while still unexpired.
    #[serde(default)]
    pub prefetch_enabled: bool,
    #[serde(default = "default_prefetch_min_hits")]
    pub prefetch_min_hits: u64,
    /// Optional RFC 8767 Serve-Stale grace window in seconds after TTL expiry (0 = strict TTL).
    #[serde(default)]
    pub stale_ttl_secs: u32,
    /// Optional disk dump path (not exposed in WebUI per policy).
    #[serde(default)]
    pub dump_file: Option<String>,
    #[serde(default = "default_dump_interval")]
    pub dump_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizerConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enable_ip_selection: bool,
    /// "best_within_budget" | "first_success" | "background"
    #[serde(default = "default_sel_mode")]
    pub selection_mode: String,
    /// "tcp" | "icmp" | "tcp_then_icmp" | "hybrid"
    #[serde(default = "default_probe_mode")]
    pub probe_mode: String,
    #[serde(default = "default_ports")]
    pub probe_ports: Vec<u16>,
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u64,
    #[serde(default = "default_budget_ms")]
    pub budget_ms: u64,
    #[serde(default = "default_max_results")]
    pub max_results: usize,
    /// "dual" | "prefer_ipv4" | "prefer_ipv6" | "block_aaaa" | "latency_select"
    #[serde(default = "default_ds_mode")]
    pub dualstack_mode: String,
    #[serde(default = "default_latency_threshold_ms")]
    pub latency_threshold_ms: u64,
    /// "skip" | "reorder_only"
    #[serde(default = "default_dnssec_policy")]
    pub dnssec_policy: String,
    #[serde(default)]
    pub allow_private_targets: bool,
    #[serde(default = "default_opt_cache_size")]
    pub cache_size: usize,
    #[serde(default = "default_opt_cache_ttl")]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_opt_fail_ttl")]
    pub fail_ttl_secs: u64,
    #[serde(default = "default_neg_ttl")]
    pub negative_cache_ttl_secs: u64,
    #[serde(default = "default_max_concurrent_probes")]
    pub max_concurrent_probes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitMode {
    #[default]
    IngressQps,
    UdpRrl,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mode: RateLimitMode,
    /// Ingress QPS limit (when mode == ingress_qps).
    #[serde(default = "default_qps")]
    pub qps: u32,
    #[serde(default = "default_burst")]
    pub burst: u32,
    /// UDP RRL limits (when mode == udp_rrl).
    #[serde(default = "default_rrl_rps")]
    pub responses_per_second: u32,
    #[serde(default)]
    pub nxdomains_per_second: Option<u32>,
    #[serde(default)]
    pub errors_per_second: Option<u32>,
    #[serde(default)]
    pub nodata_per_second: Option<u32>,
    #[serde(default = "default_rrl_window")]
    pub window_secs: u32,
    /// Arbitrary IPv4 prefix length (0..=32).
    #[serde(default = "default_rl_v4_prefix")]
    pub v4_prefix: u8,
    /// Arbitrary IPv6 prefix length (0..=128).
    #[serde(default = "default_rl_v6_prefix")]
    pub v6_prefix: u8,
    /// RRL slip ratio: 0 = drop all exceeded, 1 = TC=1 all, N = TC=1 every Nth exceeded packet.
    #[serde(default = "default_rrl_slip")]
    pub slip: u32,
    #[serde(default = "default_max_buckets")]
    pub max_buckets: usize,
    #[serde(default)]
    pub allowlist: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteLogTargetConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "syslog_udp" | "syslog_tcp" | "syslog_tls" | "http_json" | "victorialogs" | "jsonl_file"
    pub kind: String,
    /// `host:port` for Syslog, HTTP URL for `http_json`/`victorialogs`, file path for `jsonl_file`.
    pub endpoint: String,
    /// "rfc5424" | "rfc3164" | "json"
    #[serde(default = "default_syslog_format")]
    pub format: String,
    #[serde(default = "default_syslog_facility")]
    pub facility: u8,
    #[serde(default = "default_syslog_app_name")]
    pub app_name: String,
    #[serde(default)]
    pub octet_counting: bool,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_flush_ms")]
    pub flush_ms: u64,
    /// Optional compression for HTTP targets ("none" | "gzip").
    #[serde(default)]
    pub compression: String,
    /// Low-cardinality site & node labels for centralized log targets.
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    /// Optional bounded local spool file path when remote target is unreachable.
    #[serde(default)]
    pub spool_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteLogReaderConfig {
    /// "victorialogs"
    pub kind: String,
    pub endpoint: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogStoreConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Local storage mode ("sqlite" always-on by default, "memory" legacy fallback).
    #[serde(default = "default_storage")]
    pub storage: String,
    /// Local SQLite layout: "monthly_sqlite" (default) | "single_sqlite" | "memory_only"
    #[serde(default = "default_local_log_mode")]
    pub local_mode: String,
    #[serde(default = "default_ring_size")]
    pub ring_size: usize,
    #[serde(default)]
    pub sqlite_path: Option<String>,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default = "default_true")]
    pub restore_stats_on_start: bool,
    /// Trace persistence policy: "errors_or_slow" (default) | "all" | "none"
    #[serde(default = "default_trace_persist_mode")]
    pub trace_persist_mode: String,
    #[serde(default = "default_slow_query_ms")]
    pub slow_query_ms: f64,
    #[serde(default)]
    pub remote_reader: Option<RemoteLogReaderConfig>,
    #[serde(default)]
    pub remote_targets: Vec<RemoteLogTargetConfig>,
    #[serde(default)]
    pub remote_url: Option<String>,
    #[serde(default)]
    pub remote_token: Option<String>,
    #[serde(default = "default_batch_size")]
    pub remote_batch_size: usize,
    #[serde(default = "default_flush_ms")]
    pub remote_flush_ms: u64,
    #[serde(default = "default_max_retries")]
    pub remote_max_retries: u32,
    #[serde(default = "default_true")]
    pub enable_trace: bool,
}

// ============================================================================
// Layer 2: Unified Condition Expressions (AND / OR / NOT + Regex)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "logic", rename_all = "snake_case")]
pub enum ConditionExpr {
    All { items: Vec<ConditionExpr> },
    Any { items: Vec<ConditionExpr> },
    Not { item: Box<ConditionExpr> },
    Rule(LeafCondition),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafCondition {
    pub field: String,
    pub op: String,
    #[serde(default)]
    pub value: serde_json::Value,
    /// Optional quantifier for multi-valued response fields (`any` | `all`), or extra key (e.g. header name / custom LAN suffix).
    #[serde(default)]
    pub extra: Option<String>,
}

// ============================================================================
// Layer 3: Visual 8-Node DAG Workflows
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub is_subflow: bool,
    #[serde(default)]
    pub nodes: Vec<WorkflowNode>,
    #[serde(default)]
    pub edges: Vec<WorkflowEdge>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
pub struct NodePosition {
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowNode {
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub position: NodePosition,
    pub config: NodeConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowEdge {
    pub id: String,
    pub from_node: String,
    pub from_port: String,
    pub to_node: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchCase {
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub condition: ConditionExpr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeightedUpstreamRef {
    pub upstream_id: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryHealthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_recovery_successes")]
    pub recovery_successes: u32,
    #[serde(default = "default_probe_interval")]
    pub probe_interval_secs: u64,
    #[serde(default = "default_max_backoff")]
    pub max_backoff_secs: u64,
    #[serde(default = "default_probe_domain")]
    pub probe_domain: String,
    #[serde(default = "default_probe_qtype")]
    pub probe_qtype: String,
    #[serde(default = "default_failover_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for QueryHealthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            failure_threshold: default_failure_threshold(),
            recovery_successes: default_recovery_successes(),
            probe_interval_secs: default_probe_interval(),
            max_backoff_secs: default_max_backoff(),
            probe_domain: default_probe_domain(),
            probe_qtype: default_probe_qtype(),
            timeout_ms: default_failover_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EcsTransformConfig {
    /// "preset" | "client" | "strip" | "strip_and_preset" | "probe"
    pub mode: String,
    #[serde(default)]
    pub preset: Option<String>,
    /// Egress probe ID when `mode == "probe"`.
    #[serde(default)]
    pub probe_id: Option<String>,
    #[serde(default = "default_v4_ecs_prefix")]
    pub v4_mask: u8,
    #[serde(default = "default_v6_ecs_prefix")]
    pub v6_mask: u8,
    #[serde(default = "default_true")]
    pub respect_privacy_zero: bool,
    #[serde(default)]
    pub allow_private_client: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FilterRdataTransformConfig {
    #[serde(default)]
    pub ip_set_ids: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub force_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeConfig {
    Entry {
        #[serde(default)]
        log_store_id: Option<String>,
    },
    RateLimit {
        rate_limit_id: String,
    },
    Switch {
        #[serde(default)]
        cases: Vec<SwitchCase>,
    },
    Cache {
        cache_id: String,
    },
    Query {
        /// Primary upstream groups to query.
        #[serde(default)]
        upstreams: Vec<WeightedUpstreamRef>,
        /// Optional backup upstream groups used automatically when failover is active.
        #[serde(default)]
        backup_upstreams: Vec<WeightedUpstreamRef>,
        /// Skip writing responses served by backup upstreams into parent cache nodes.
        #[serde(default = "default_true")]
        skip_cache_on_failover: bool,
        /// "single" | "race_merge" | "weighted" | "hedged"
        #[serde(default = "default_query_strategy")]
        strategy: String,
        /// Delay in milliseconds before launching `backup_upstreams` when `strategy == "hedged"`.
        #[serde(default = "default_hedge_delay_ms")]
        hedge_delay_ms: u64,
        /// Optional list of global `egress_probes` IDs to fan out concurrently (multi-ISP ECS + merge).
        #[serde(default)]
        egress_probe_ids: Vec<String>,
        /// When true, DNS queries sent for each probe also inherit that probe's DSCP/SO_MARK/bind settings.
        #[serde(default)]
        apply_probe_egress_binding: bool,
        /// Multi-probe aggregation mode: "sync" (default, wait up to aggregate_window_ms) |
        /// "background" (return fastest ISP immediately with 0ms wait, merge remaining ISPs in background into cache).
        #[serde(default)]
        aggregate_mode: String,
        #[serde(default = "default_agg_window_ms")]
        aggregate_window_ms: u64,
        #[serde(default = "default_max_merge_ips")]
        max_merge_ips: usize,
        #[serde(default)]
        health: QueryHealthConfig,
        #[serde(default)]
        route_label: Option<String>,
    },
    Optimize {
        optimizer_id: String,
    },
    Transform {
        #[serde(default)]
        redirect: HashMap<String, String>,
        #[serde(default)]
        redirect_files: Vec<String>,
        #[serde(default)]
        ecs: Option<EcsTransformConfig>,
        #[serde(default)]
        strip_edns_codes: Vec<u16>,
        #[serde(default)]
        max_udp_payload: Option<u16>,
        #[serde(default)]
        drop_resp: bool,
        #[serde(default)]
        flatten_cname: bool,
        #[serde(default)]
        filter_rdata: Option<FilterRdataTransformConfig>,
        #[serde(default)]
        strip_svcb_params: Vec<String>,
        #[serde(default)]
        ttl_min: Option<u32>,
        #[serde(default)]
        ttl_max: Option<u32>,
        #[serde(default)]
        ede_code: Option<String>,
        #[serde(default)]
        ede_text: Option<String>,
        #[serde(default)]
        skip_parent_cache: bool,
        #[serde(default)]
        bypass_cache: bool,
        #[serde(default)]
        learn_domain_set_id: Option<String>,
        #[serde(default)]
        learn_domain_set_ids: Vec<String>,
        #[serde(default)]
        learn_reason: Option<String>,
        #[serde(default)]
        add_marks: Vec<u32>,
        #[serde(default)]
        route_label: Option<String>,
        #[serde(default)]
        call_subflow_id: Option<String>,
    },
    Respond {
        /// "passthrough" | "local_dns" | "auth_zone" | "reject" | "black_hole" | "static_rr" | "adblock_rewrite" | "drop"
        #[serde(default = "default_respond_mode")]
        mode: String,
        #[serde(default)]
        local_dns_id: Option<String>,
        /// Optional list of authoritative zone IDs to serve (empty = match all enabled zones by longest suffix).
        #[serde(default)]
        auth_zone_ids: Vec<String>,
        /// When true, sets `RA=0` and returns REFUSED for queries outside authoritative zones (pure authoritative mode).
        #[serde(default)]
        authoritative_only: bool,
        /// Optional GeoDNS view mapping (`view_name` -> `ip_set_id`, e.g. `"ct" -> "ip_ct"`).
        #[serde(default)]
        view_ip_sets: HashMap<String, String>,
        #[serde(default)]
        adblock_id: Option<String>,
        #[serde(default)]
        rcode: Option<String>,
        #[serde(default)]
        ede_code: Option<String>,
        #[serde(default)]
        ede_text: Option<String>,
        #[serde(default)]
        soa_ttl: Option<u32>,
        #[serde(default)]
        mark_blocked: Option<bool>,
        #[serde(default)]
        black_hole_ips: Vec<String>,
        #[serde(default)]
        static_records: Vec<LocalRrConfig>,
        #[serde(default = "default_hosts_ttl")]
        ttl: u32,
    },
}

impl NodeConfig {
    pub fn type_str(&self) -> &'static str {
        match self {
            Self::Entry { .. } => "entry",
            Self::RateLimit { .. } => "rate_limit",
            Self::Switch { .. } => "switch",
            Self::Cache { .. } => "cache",
            Self::Query { .. } => "query",
            Self::Optimize { .. } => "optimize",
            Self::Transform { .. } => "transform",
            Self::Respond { .. } => "respond",
        }
    }

    pub fn valid_out_ports(&self) -> Vec<String> {
        match self {
            Self::Entry { .. } | Self::Optimize { .. } | Self::Transform { .. } => {
                vec!["out".into()]
            }
            Self::RateLimit { .. } => vec!["pass".into(), "exceeded".into()],
            Self::Cache { .. } => vec!["hit".into(), "miss".into()],
            Self::Query { health, .. } => {
                let mut ports = vec!["ok".into(), "error".into()];
                if health.enabled {
                    ports.push("degraded".into());
                }
                ports
            }
            Self::Switch { cases } => {
                let mut ports: Vec<String> = cases.iter().map(|c| c.id.clone()).collect();
                ports.push("default".into());
                ports
            }
            Self::Respond { .. } => Vec::new(),
        }
    }
}

pub fn config_version(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn parse_config_str(content: &str) -> Result<RigelConfig> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(RigelError::Config("configuration is empty".into()));
    }
    let cfg: RigelConfig = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)
            .map_err(|e| RigelError::Config(format!("invalid JSON configuration: {e}")))?
    } else {
        serde_yaml_ng::from_str(trimmed)
            .map_err(|e| RigelError::Config(format!("invalid YAML configuration: {e}")))?
    };

    if let Some(api) = &cfg.api
        && let Some(ApiAuthConfig::Basic { username, password }) = &api.auth
        && (username.trim().is_empty() || password.is_empty())
    {
        return Err(RigelError::Config(
            "api.auth.basic requires non-empty username and password".into(),
        ));
    }

    Ok(cfg)
}

pub fn load_config_file(path: &Path) -> Result<(String, RigelConfig)> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        RigelError::Config(format!("failed to read config {}: {e}", path.display()))
    })?;
    let cfg = parse_config_str(&raw)?;
    Ok((raw, cfg))
}

fn default_true() -> bool {
    true
}
fn default_auto() -> String {
    "auto".into()
}
fn default_log_level() -> String {
    "info".into()
}
fn default_max_inflight_queries() -> usize {
    4096
}
fn default_max_outbound_inflight() -> usize {
    2048
}
fn default_tcp_idle_timeout_secs() -> u64 {
    30
}
fn default_max_tcp_pipeline() -> usize {
    32
}
fn default_timeout_secs() -> u64 {
    4
}
fn default_v4_ecs_prefix() -> u8 {
    24
}
fn default_v6_ecs_prefix() -> u8 {
    56
}
fn default_per_upstream_inflight() -> usize {
    512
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
fn default_sub_interval() -> u64 {
    86400
}
fn default_max_file_mb() -> usize {
    32
}
fn default_cn_group() -> String {
    "cn".into()
}
fn default_dyn_ttl() -> u64 {
    3600
}
fn default_dyn_max() -> usize {
    4096
}
fn default_lan_suffix() -> String {
    "lan".into()
}
fn default_hosts_ttl() -> u32 {
    60
}
fn default_max_memory_mb() -> u64 {
    64
}
fn default_max_entries() -> usize {
    100_000
}
fn default_min_ttl() -> u32 {
    1
}
fn default_max_ttl() -> u32 {
    86400
}
fn default_nodata_ttl() -> u32 {
    30
}
fn default_prefetch_min_hits() -> u64 {
    3
}
fn default_dump_interval() -> u64 {
    300
}
fn default_sel_mode() -> String {
    "best_within_budget".into()
}
fn default_probe_mode() -> String {
    "tcp".into()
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
fn default_max_results() -> usize {
    4
}
fn default_ds_mode() -> String {
    "dual".into()
}
fn default_latency_threshold_ms() -> u64 {
    30
}
fn default_dnssec_policy() -> String {
    "skip".into()
}
fn default_opt_cache_size() -> usize {
    4096
}
fn default_opt_cache_ttl() -> u64 {
    300
}
fn default_opt_fail_ttl() -> u64 {
    30
}
fn default_neg_ttl() -> u64 {
    60
}
fn default_max_concurrent_probes() -> usize {
    64
}
fn default_qps() -> u32 {
    100
}
fn default_burst() -> u32 {
    200
}
fn default_rrl_rps() -> u32 {
    15
}
fn default_rrl_window() -> u32 {
    5
}
fn default_rl_v4_prefix() -> u8 {
    32
}
fn default_rl_v6_prefix() -> u8 {
    56
}
fn default_rrl_slip() -> u32 {
    2
}
fn default_max_buckets() -> usize {
    16384
}
fn default_token_scope() -> String {
    "metrics_readonly".into()
}
fn default_session_ttl_secs() -> u64 {
    86400
}
fn default_syslog_format() -> String {
    "rfc5424".into()
}
fn default_syslog_facility() -> u8 {
    16
}
fn default_syslog_app_name() -> String {
    "rigel".into()
}
fn default_storage() -> String {
    "sqlite".into()
}
fn default_local_log_mode() -> String {
    "monthly_sqlite".into()
}
fn default_trace_persist_mode() -> String {
    "errors_or_slow".into()
}
fn default_slow_query_ms() -> f64 {
    200.0
}
fn default_hedge_delay_ms() -> u64 {
    500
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
fn default_weight() -> u32 {
    1
}
fn default_failure_threshold() -> u32 {
    3
}
fn default_recovery_successes() -> u32 {
    2
}
fn default_probe_interval() -> u64 {
    15
}
fn default_max_backoff() -> u64 {
    120
}
fn default_probe_domain() -> String {
    "www.gstatic.com".into()
}
fn default_probe_qtype() -> String {
    "A".into()
}
fn default_failover_timeout_ms() -> u64 {
    3000
}
fn default_query_strategy() -> String {
    "single".into()
}
fn default_agg_window_ms() -> u64 {
    60
}
fn default_max_merge_ips() -> usize {
    16
}
fn default_respond_mode() -> String {
    "passthrough".into()
}
