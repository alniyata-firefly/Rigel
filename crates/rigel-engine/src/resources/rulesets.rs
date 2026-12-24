//! Rule-set resources with unified ETag/304 streaming subscription sync:
//! - `DomainSetResource` (static / classifier / dynamic + geosite.dat / sing-box / overrides)
//! - `IpSetResource` (O(log N) CIDR + O(log N) ASN + MMDB + geoip.dat / china-operator-ip)
//! - `AdBlockResource` (AdGuard syntax + `$dnsrewrite=` + CNAME cloaking + temporary pause)

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use rigel_core::{
    AdBlockConfig, DomainSetConfig, DomainSetKind, IpSetConfig, ReloadStash, Result, RigelError,
};
use rigel_proto::{
    IpPrefixTable, IpPrefixValueTable, Message, Record, RecordType, ResponseCode,
    attach_synthetic_soa, build_static_rdata, domain_matches_suffix, make_response,
    normalize_domain, parse_record_type, parse_response_code,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tracing::debug;

use crate::resources::geo_formats::{
    MmdbLookup, is_mrs_bytes, parse_cidr_text, parse_clash_yaml, parse_mihomo_mrs,
    parse_singbox_ruleset_json, parse_v2ray_geoip, parse_v2ray_geosite,
};
use rigel_storage::{RouteChainRow, RouteMutation, StateStore};

pub type CacheInvalidator = Arc<dyn Fn(Option<&[String]>) + Send + Sync>;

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

#[derive(Debug, Default, Clone)]
pub struct SubRuntimeMeta {
    pub last_sync_unix: Option<u64>,
    pub rule_count: Option<usize>,
    pub last_error: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionStatus {
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub format: String,
    pub selector: Option<String>,
    pub update_interval_secs: u64,
    pub cached: bool,
    pub cached_bytes: u64,
    pub rule_count: Option<usize>,
    pub last_sync_unix: Option<u64>,
    pub last_error: Option<String>,
}

fn default_cache_dir(kind: &str, id: &str, custom: Option<&str>) -> PathBuf {
    if let Some(d) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    std::env::temp_dir().join(format!("rigel-{kind}-{id}"))
}

fn sub_cache_path(dir: &Path, url: &str, format: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    let hex = hex::encode(hasher.finalize());
    let ext = match format {
        "geosite" | "geoip" => "dat",
        "mmdb" => "mmdb",
        "mrs" => "mrs",
        "yaml" | "yml" | "clash" => "yaml",
        "srs" | "json" => "json",
        _ => "txt",
    };
    dir.join(format!("sub-{}.{ext}", &hex[..16]))
}

fn detect_format(url_or_path: &str, explicit: &str) -> String {
    let exp = explicit.trim().to_ascii_lowercase();
    if !exp.is_empty() && exp != "auto" {
        return exp;
    }
    let lower = url_or_path.to_ascii_lowercase();
    if lower.ends_with(".mmdb") {
        "mmdb".into()
    } else if lower.ends_with(".mrs") {
        "mrs".into()
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        "yaml".into()
    } else if lower.contains("geosite") && lower.ends_with(".dat") {
        "geosite".into()
    } else if lower.contains("geoip") && lower.ends_with(".dat") {
        "geoip".into()
    } else if lower.ends_with(".json") || lower.ends_with(".srs") {
        "json".into()
    } else {
        "text".into()
    }
}

enum DownloadResult {
    NotModified,
    Bytes {
        data: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
}

async fn download_subscription_raw(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
    prev_etag: Option<&str>,
    prev_lm: Option<&str>,
    allow_binary: bool,
) -> std::result::Result<DownloadResult, String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("invalid subscription URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("unsupported scheme '{}'", parsed.scheme()));
    }
    let mut req = client.get(url);
    if let Some(etag) = prev_etag {
        req = req.header(reqwest::header::IF_NONE_MATCH, etag);
    }
    if let Some(lm) = prev_lm {
        req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
    }
    let mut resp = req.send().await.map_err(|e| format!("download failed: {e}"))?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(DownloadResult::NotModified);
    }
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let etag = resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let last_modified = resp
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("read body failed: {e}"))?
    {
        if body.len() + chunk.len() > max_bytes {
            return Err(format!(
                "subscription exceeded {} MiB size limit",
                max_bytes / (1024 * 1024)
            ));
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err("empty subscription body".into());
    }
    if let Ok(head_str) = std::str::from_utf8(&body[..body.len().min(256)]) {
        let lower = head_str.trim_start().to_ascii_lowercase();
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
            return Err("downloaded HTML error page instead of rule data".into());
        }
    } else if !allow_binary {
        return Err("text rule list is not valid UTF-8".into());
    }
    Ok(DownloadResult::Bytes {
        data: body,
        etag,
        last_modified,
    })
}

fn atomic_write_cache(path: &Path, data: &[u8]) -> std::result::Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), nanos));
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

// ============================================================================
// 1. DomainSetResource (static / classifier / dynamic)
// ============================================================================

#[derive(Debug, Default, Clone)]
pub struct DomainMatcherSet {
    pub exact: HashSet<String>,
    pub suffixes: HashSet<String>,
    pub keywords: Vec<String>,
    regex_patterns: Vec<String>,
    regex_set: Option<RegexSet>,
}

impl DomainMatcherSet {
    pub fn add_rule_line(&mut self, raw: &str) -> Result<()> {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            return Ok(());
        }
        if let Some(v) = line
            .strip_prefix("full:")
            .or_else(|| line.strip_prefix("exact:"))
        {
            let n = normalize_domain(v);
            if !n.is_empty() {
                self.exact.insert(n);
            }
        } else if let Some(v) = line.strip_prefix("keyword:") {
            let n = v.trim().to_ascii_lowercase();
            if !n.is_empty() {
                self.keywords.push(n);
            }
        } else if let Some(v) = line
            .strip_prefix("regexp:")
            .or_else(|| line.strip_prefix("regex:"))
        {
            let pat = v.trim();
            RegexBuilder::new(pat)
                .size_limit(10 * 1024 * 1024)
                .build()
                .map_err(|e| RigelError::Config(format!("invalid domain regex '{v}': {e}")))?;
            self.regex_patterns.push(pat.to_string());
        } else if let Some(v) = line
            .strip_prefix("domain:")
            .or_else(|| line.strip_prefix("suffix:"))
        {
            let n = normalize_domain(v);
            if !n.is_empty() {
                self.suffixes.insert(n);
            }
        } else {
            let n = normalize_domain(line);
            if !n.is_empty() {
                self.suffixes.insert(n);
            }
        }
        Ok(())
    }

    pub fn compile(&mut self) -> Result<()> {
        if !self.regex_patterns.is_empty() {
            let set = RegexSetBuilder::new(&self.regex_patterns)
                .size_limit(10 * 1024 * 1024)
                .build()
                .map_err(|e| RigelError::Config(format!("failed to compile domain RegexSet: {e}")))?;
            self.regex_set = Some(set);
        }
        Ok(())
    }

    pub fn is_match(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }
        if self.exact.contains(&norm) || self.suffixes.contains(&norm) {
            return true;
        }
        let mut cursor = norm.as_str();
        while let Some((_, rest)) = cursor.split_once('.') {
            if self.suffixes.contains(rest) {
                return true;
            }
            cursor = rest;
        }
        if self.keywords.iter().any(|kw| norm.contains(kw.as_str())) {
            return true;
        }
        self.regex_set.as_ref().is_some_and(|s| s.is_match(&norm))
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffixes.len() + self.keywords.len() + self.regex_patterns.len()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ClassifierRow {
    kind: u8,
    value: String,
    group: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClassifierOverrides {
    #[serde(default)]
    pub exact: HashMap<String, String>,
    #[serde(default)]
    pub suffix: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedDomainEntry {
    pub domain: String,
    pub reason: String,
    pub learned_at_unix: u64,
    pub expire_at_unix: u64,
    pub hits: u64,
}

#[derive(Debug)]
struct DynamicEntry {
    reason: String,
    learned_at_unix: u64,
    expire_at_unix: u64,
    hits: AtomicU64,
}

#[derive(Debug, Default)]
struct DomainSetSnapshot {
    static_matcher: DomainMatcherSet,
    custom_exact: HashMap<String, u8>,
    custom_suffix: HashMap<String, u8>,
    exact_cn: HashSet<String>,
    exact_foreign: HashSet<String>,
    suffix_cn: HashSet<String>,
    suffix_foreign: HashSet<String>,
    keywords: Vec<(String, u8)>,
    regex_set: Option<RegexSet>,
    regex_meta: Vec<(String, u8)>,
    default_group: u8,
    total_rules: usize,
}

impl DomainSetSnapshot {
    fn load(cfg: &DomainSetConfig) -> Result<Self> {
        let mut snap = Self {
            default_group: if cfg.default_group.eq_ignore_ascii_case("foreign") {
                2
            } else {
                1
            },
            ..Default::default()
        };

        let mut raw_rules: Vec<String> = cfg.rules.clone();
        let mut cls_rows: Vec<ClassifierRow> = Vec::new();

        for path in &cfg.files {
            if !Path::new(path).is_file() {
                continue;
            }
            let fmt = detect_format(path, "auto");
            let bytes = std::fs::read(path)?;
            if cfg.kind == DomainSetKind::Classifier && fmt == "json" {
                if let Ok(rows) = serde_json::from_slice::<Vec<ClassifierRow>>(&bytes) {
                    cls_rows.extend(rows);
                    continue;
                }
            }
            extract_domain_bytes(&bytes, &fmt, None, &mut raw_rules)?;
        }

        let cache_dir = default_cache_dir("domain", &cfg.id, cfg.cache_dir.as_deref());
        for sub in &cfg.subscriptions {
            if !sub.enabled {
                continue;
            }
            let fmt = detect_format(&sub.url, &sub.format);
            let p = sub_cache_path(&cache_dir, &sub.url, &fmt);
            if let Ok(bytes) = std::fs::read(&p) {
                if cfg.kind == DomainSetKind::Classifier && fmt == "json" {
                    if let Ok(rows) = serde_json::from_slice::<Vec<ClassifierRow>>(&bytes) {
                        cls_rows.extend(rows);
                        continue;
                    }
                }
                let _ = extract_domain_bytes(&bytes, &fmt, sub.selector.as_deref(), &mut raw_rules);
            }
        }

        if cfg.kind == DomainSetKind::Classifier {
            let mut regex_pats = Vec::new();
            snap.total_rules = cls_rows.len() + raw_rules.len();
            for row in cls_rows {
                match row.kind {
                    3 => {
                        let d = normalize_domain(&row.value);
                        if row.group == 2 {
                            snap.exact_foreign.insert(d);
                        } else {
                            snap.exact_cn.insert(d);
                        }
                    }
                    2 => {
                        let d = normalize_domain(&row.value);
                        if row.group == 2 {
                            snap.suffix_foreign.insert(d);
                        } else {
                            snap.suffix_cn.insert(d);
                        }
                    }
                    0 => snap.keywords.push((row.value.to_ascii_lowercase(), row.group)),
                    1 => {
                        if RegexBuilder::new(&row.value).size_limit(10 * 1024 * 1024).build().is_ok() {
                            regex_pats.push(row.value.clone());
                            snap.regex_meta.push((row.value, row.group));
                        }
                    }
                    _ => {}
                }
            }
            for r in &raw_rules {
                snap.static_matcher.add_rule_line(r)?;
            }
            snap.static_matcher.compile()?;
            if !regex_pats.is_empty() {
                snap.regex_set = RegexSetBuilder::new(&regex_pats)
                    .size_limit(10 * 1024 * 1024)
                    .build()
                    .ok();
            }
            if let Some(path) = cfg.overrides_file.as_deref().filter(|s| !s.trim().is_empty())
                && Path::new(path).is_file()
                && let Ok(raw) = std::fs::read(path)
                && let Ok(ov) = serde_json::from_slice::<ClassifierOverrides>(&raw)
            {
                for (k, g) in ov.exact {
                    snap.custom_exact
                        .insert(normalize_domain(&k), if g == "foreign" { 2 } else { 1 });
                }
                for (k, g) in ov.suffix {
                    snap.custom_suffix
                        .insert(normalize_domain(&k), if g == "foreign" { 2 } else { 1 });
                }
            }
        } else {
            for r in &raw_rules {
                snap.static_matcher.add_rule_line(r)?;
            }
            snap.static_matcher.compile()?;
            snap.total_rules = snap.static_matcher.len();
        }
        Ok(snap)
    }

    fn classify(&self, domain: &str) -> (&'static str, &'static str, String) {
        let norm = normalize_domain(domain);
        if let Some(&g) = self.custom_exact.get(&norm) {
            return (if g == 2 { "foreign" } else { "cn" }, "custom", norm);
        }
        let mut cursor = norm.as_str();
        loop {
            if let Some(&g) = self.custom_suffix.get(cursor) {
                return (
                    if g == 2 { "foreign" } else { "cn" },
                    "custom",
                    cursor.to_string(),
                );
            }
            match cursor.split_once('.') {
                Some((_, rest)) => cursor = rest,
                None => break,
            }
        }
        if self.exact_cn.contains(&norm) {
            return ("cn", "exact", norm);
        }
        if self.exact_foreign.contains(&norm) {
            return ("foreign", "exact", norm);
        }
        let mut cursor = norm.as_str();
        loop {
            if self.suffix_cn.contains(cursor) {
                return ("cn", "suffix", cursor.to_string());
            }
            if self.suffix_foreign.contains(cursor) {
                return ("foreign", "suffix", cursor.to_string());
            }
            match cursor.split_once('.') {
                Some((_, rest)) => cursor = rest,
                None => break,
            }
        }
        for (kw, g) in &self.keywords {
            if norm.contains(kw.as_str()) {
                return (if *g == 2 { "foreign" } else { "cn" }, "keyword", kw.clone());
            }
        }
        if let Some(set) = &self.regex_set
            && let Some(idx) = set.matches(&norm).into_iter().next()
            && let Some((pat, g)) = self.regex_meta.get(idx)
        {
            return (if *g == 2 { "foreign" } else { "cn" }, "regex", pat.clone());
        }
        if self.default_group == 2 {
            ("foreign", "default", "default-foreign".into())
        } else {
            ("cn", "default", "default-cn".into())
        }
    }
}

fn extract_domain_bytes(
    bytes: &[u8],
    fmt: &str,
    selector: Option<&str>,
    out: &mut Vec<String>,
) -> Result<usize> {
    let before = out.len();
    match fmt {
        "geosite" => {
            out.extend(parse_v2ray_geosite(bytes, selector)?);
        }
        "mrs" => {
            let (doms, _) = parse_mihomo_mrs(bytes)?;
            out.extend(doms);
        }
        "yaml" | "yml" | "clash" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| RigelError::Config("Clash YAML rule-set is not valid UTF-8".into()))?;
            let (doms, _) = parse_clash_yaml(text)?;
            out.extend(doms);
        }
        "json" | "srs" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| RigelError::Config("rule-set JSON is not valid UTF-8".into()))?;
            let (doms, _) = parse_singbox_ruleset_json(text)?;
            out.extend(doms);
        }
        _ => {
            if is_mrs_bytes(bytes) {
                let (doms, _) = parse_mihomo_mrs(bytes)?;
                out.extend(doms);
                return Ok(out.len().saturating_sub(before));
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| RigelError::Config("domain list is not valid UTF-8".into()))?;
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    out.push(t.to_string());
                }
            }
        }
    }
    Ok(out.len().saturating_sub(before))
}

#[derive(Debug, Clone)]
struct PendingRouteMutation {
    reason: String,
    now_ms: i64,
    expire_at_ms: i64,
    hits_delta: u64,
}

pub struct DomainSetResource {
    pub id: String,
    pub kind: DomainSetKind,
    cfg: DomainSetConfig,
    snapshot: Arc<ArcSwap<DomainSetSnapshot>>,
    dynamic: Arc<DashMap<String, DynamicEntry>>,
    ttl_secs: u64,
    max_entries: usize,
    persist_enabled: bool,
    state_store: Arc<RwLock<Option<Arc<dyn StateStore>>>>,
    pending_routes: Arc<Mutex<HashMap<String, PendingRouteMutation>>>,
    sub_state: Arc<Mutex<HashMap<String, SubRuntimeMeta>>>,
    sync_lock: Arc<tokio::sync::Mutex<()>>,
    write_lock: Mutex<()>,
    cache_invalidator: Arc<RwLock<Option<CacheInvalidator>>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl std::fmt::Debug for DomainSetResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainSetResource")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish()
    }
}

impl DomainSetResource {
    pub fn build(cfg: &DomainSetConfig, stash: &ReloadStash) -> Result<Self> {
        let snap = DomainSetSnapshot::load(cfg)?;
        let dynamic = DashMap::new();
        if cfg.kind == DomainSetKind::Dynamic
            && let Some(stashed) = stash.learned_domains.get(&cfg.id)
            && let Ok(list) = serde_json::from_value::<Vec<LearnedDomainEntry>>(stashed.clone())
        {
            let now = unix_now();
            for item in list {
                if item.expire_at_unix > now {
                    dynamic.insert(
                        item.domain,
                        DynamicEntry {
                            reason: item.reason,
                            learned_at_unix: item.learned_at_unix,
                            expire_at_unix: item.expire_at_unix,
                            hits: AtomicU64::new(item.hits),
                        },
                    );
                }
            }
        }
        Ok(Self {
            id: cfg.id.clone(),
            kind: cfg.kind,
            cfg: cfg.clone(),
            snapshot: Arc::new(ArcSwap::from_pointee(snap)),
            dynamic: Arc::new(dynamic),
            ttl_secs: cfg.ttl_secs.clamp(60, 86400 * 7),
            max_entries: cfg.max_entries.clamp(64, 65536),
            persist_enabled: cfg.persist_enabled,
            state_store: Arc::new(RwLock::new(None)),
            pending_routes: Arc::new(Mutex::new(HashMap::new())),
            sub_state: Arc::new(Mutex::new(HashMap::new())),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            write_lock: Mutex::new(()),
            cache_invalidator: Arc::new(RwLock::new(None)),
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
        if self.kind != DomainSetKind::Dynamic || !self.persist_enabled {
            return;
        }
        let store = self
            .state_store
            .read()
            .ok()
            .and_then(|g| g.clone());
        let Some(store) = store else {
            return;
        };
        let now_ms = unix_now_ms() as i64;
        if let Ok(rows) = store.load_active_routes(&self.id, now_ms).await {
            for row in rows {
                if self.dynamic.len() >= self.max_entries {
                    break;
                }
                self.dynamic.entry(row.domain).or_insert_with(|| DynamicEntry {
                    reason: row.reason,
                    learned_at_unix: (row.valid_from_ms / 1000).max(0) as u64,
                    expire_at_unix: (row.expire_at_ms / 1000).max(0) as u64,
                    hits: AtomicU64::new(row.hits.max(1)),
                });
            }
        }
    }

    pub async fn flush_pending_routes(&self) {
        if self.kind != DomainSetKind::Dynamic || !self.persist_enabled {
            return;
        }
        let store = self
            .state_store
            .read()
            .ok()
            .and_then(|g| g.clone());
        let Some(store) = store else {
            return;
        };
        let drained: Vec<RouteMutation> = {
            let mut g = self.pending_routes.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_empty() {
                return;
            }
            g.drain()
                .map(|(domain, m)| RouteMutation::Upsert {
                    set_id: self.id.clone(),
                    domain,
                    route_state: "active".into(),
                    reason: m.reason,
                    now_ms: m.now_ms,
                    expire_at_ms: m.expire_at_ms,
                    hits_delta: m.hits_delta,
                })
                .collect()
        };
        if !drained.is_empty() {
            let _ = store.apply_route_mutations(&drained).await;
        }
    }

    pub async fn route_history(&self, domain: Option<&str>, limit: usize) -> Vec<RouteChainRow> {
        let store = self
            .state_store
            .read()
            .ok()
            .and_then(|g| g.clone());
        let Some(store) = store else {
            return Vec::new();
        };
        self.flush_pending_routes().await;
        store
            .query_route_history(Some(&self.id), domain, limit)
            .await
            .unwrap_or_default()
    }

    pub fn set_cache_invalidator(&self, cb: CacheInvalidator) {
        if let Ok(mut g) = self.cache_invalidator.write() {
            *g = Some(cb);
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }
        match self.kind {
            DomainSetKind::Dynamic => {
                let now = unix_now();
                if let Some(entry) = self.dynamic.get(&norm) {
                    if entry.expire_at_unix > now {
                        entry.hits.fetch_add(1, Ordering::Relaxed);
                        return true;
                    }
                    drop(entry);
                    self.dynamic.remove(&norm);
                }
                false
            }
            DomainSetKind::Classifier => self.snapshot.load().classify(&norm).0 == "foreign",
            DomainSetKind::Static => self.snapshot.load().static_matcher.is_match(&norm),
        }
    }

    pub fn classify(&self, domain: &str) -> Option<(&'static str, &'static str, String)> {
        if self.kind != DomainSetKind::Classifier {
            return None;
        }
        Some(self.snapshot.load().classify(domain))
    }

    pub fn learn(&self, domain: &str, reason: String) {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return;
        }
        let now = unix_now();
        if self.dynamic.len() >= self.max_entries {
            let mut expired = Vec::new();
            let mut oldest: Option<(String, u64)> = None;
            for kv in self.dynamic.iter() {
                let exp = kv.value().expire_at_unix;
                if exp <= now {
                    expired.push(kv.key().clone());
                } else if oldest.as_ref().is_none_or(|(_, oe)| exp < *oe) {
                    oldest = Some((kv.key().clone(), exp));
                }
            }
            for k in expired {
                self.dynamic.remove(&k);
            }
            if self.dynamic.len() >= self.max_entries
                && let Some((k, _)) = oldest
            {
                self.dynamic.remove(&k);
            }
        }
        let expire_at_unix = now.saturating_add(self.ttl_secs);
        self.dynamic.insert(
            norm.clone(),
            DynamicEntry {
                reason: reason.clone(),
                learned_at_unix: now,
                expire_at_unix,
                hits: AtomicU64::new(1),
            },
        );
        if self.kind == DomainSetKind::Dynamic && self.persist_enabled {
            let now_ms = unix_now_ms() as i64;
            let expire_at_ms = (expire_at_unix as i64).saturating_mul(1000);
            let mut g = self.pending_routes.lock().unwrap_or_else(|e| e.into_inner());
            g.entry(norm.clone())
                .and_modify(|p| {
                    p.reason = reason.clone();
                    p.now_ms = now_ms;
                    p.expire_at_ms = expire_at_ms;
                    p.hits_delta = p.hits_delta.saturating_add(1);
                })
                .or_insert(PendingRouteMutation {
                    reason,
                    now_ms,
                    expire_at_ms,
                    hits_delta: 1,
                });
        }
        if let Ok(g) = self.cache_invalidator.read()
            && let Some(cb) = g.as_ref()
        {
            cb(Some(&[norm]));
        }
    }

    pub fn list_learned(&self) -> Vec<LearnedDomainEntry> {
        let now = unix_now();
        let mut expired = Vec::new();
        let mut out = Vec::new();
        for kv in self.dynamic.iter() {
            if kv.value().expire_at_unix <= now {
                expired.push(kv.key().clone());
            } else {
                out.push(LearnedDomainEntry {
                    domain: kv.key().clone(),
                    reason: kv.value().reason.clone(),
                    learned_at_unix: kv.value().learned_at_unix,
                    expire_at_unix: kv.value().expire_at_unix,
                    hits: kv.value().hits.load(Ordering::Relaxed),
                });
            }
        }
        for k in expired {
            self.dynamic.remove(&k);
        }
        out.sort_by(|a, b| b.learned_at_unix.cmp(&a.learned_at_unix));
        out
    }

    pub fn clear_learned(&self, domain: Option<&str>) -> usize {
        let norm_dom = domain.map(normalize_domain).filter(|d| !d.is_empty());
        let removed = match norm_dom.clone() {
            Some(d) => {
                if let Ok(mut pg) = self.pending_routes.lock() {
                    pg.remove(&d);
                }
                let n = usize::from(self.dynamic.remove(&d).is_some());
                if n > 0
                    && let Ok(g) = self.cache_invalidator.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb(Some(&[d]));
                }
                n
            }
            None => {
                if let Ok(mut pg) = self.pending_routes.lock() {
                    pg.clear();
                }
                let n = self.dynamic.len();
                self.dynamic.clear();
                if n > 0
                    && let Ok(g) = self.cache_invalidator.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb(None);
                }
                n
            }
        };
        if self.kind == DomainSetKind::Dynamic
            && self.persist_enabled
            && let Some(store) = self.state_store.read().ok().and_then(|g| g.clone())
        {
            let set_id = self.id.clone();
            let now_ms = unix_now_ms() as i64;
            tokio::spawn(async move {
                let _ = store
                    .apply_route_mutations(&[RouteMutation::Close {
                        set_id,
                        domain: norm_dom,
                        close_state: "cleared".into(),
                        now_ms,
                    }])
                    .await;
            });
        }
        removed
    }

    pub fn export_learned_stash(&self) -> serde_json::Value {
        serde_json::to_value(self.list_learned()).unwrap_or(serde_json::Value::Null)
    }

    pub fn read_overrides(&self) -> Result<ClassifierOverrides> {
        let Some(path) = self.cfg.overrides_file.as_deref() else {
            return Ok(ClassifierOverrides::default());
        };
        if !Path::new(path).is_file() {
            return Ok(ClassifierOverrides::default());
        }
        let raw = std::fs::read(path)?;
        serde_json::from_slice(&raw)
            .map_err(|e| RigelError::Config(format!("invalid overrides_file: {e}")))
    }

    pub fn save_overrides(&self, ov: ClassifierOverrides) -> Result<ClassifierOverrides> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(path) = self.cfg.overrides_file.as_deref() else {
            return Err(RigelError::Config("overrides_file is not configured".into()));
        };
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let content =
            serde_json::to_vec_pretty(&ov).map_err(|e| RigelError::Runtime(e.to_string()))?;
        let tmp = format!("{path}.tmp.{}", std::process::id());
        std::fs::write(&tmp, &content)?;
        std::fs::rename(&tmp, path)?;
        let reloaded = DomainSetSnapshot::load(&self.cfg)?;
        self.snapshot.store(Arc::new(reloaded));
        if let Ok(g) = self.cache_invalidator.read()
            && let Some(cb) = g.as_ref()
        {
            cb(None);
        }
        Ok(ov)
    }

    pub async fn sync_subscriptions(&self, filter_url: Option<&str>) -> serde_json::Value {
        let _guard = self.sync_lock.lock().await;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .use_rustls_tls()
            .build()
            .unwrap_or_default();
        let max_bytes = self.cfg.max_file_mb.clamp(1, 256) * 1024 * 1024;
        let dir = default_cache_dir("domain", &self.id, self.cfg.cache_dir.as_deref());
        let mut ok_n = 0usize;
        let mut fail_n = 0usize;
        let mut any_updated = false;
        let mut items = Vec::new();

        for sub in &self.cfg.subscriptions {
            if !sub.enabled || filter_url.is_some_and(|u| u != sub.url) {
                continue;
            }
            let fmt = detect_format(&sub.url, &sub.format);
            let allow_bin = matches!(fmt.as_str(), "geosite" | "mrs");
            let (prev_etag, prev_lm) = {
                let g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                g.get(&sub.url)
                    .map(|m| (m.etag.clone(), m.last_modified.clone()))
                    .unwrap_or((None, None))
            };
            let res = download_subscription_raw(
                &client,
                &sub.url,
                max_bytes,
                prev_etag.as_deref(),
                prev_lm.as_deref(),
                allow_bin,
            )
            .await;
            let now = unix_now();
            match res {
                Ok(DownloadResult::NotModified) => {
                    ok_n += 1;
                    let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = g.entry(sub.url.clone()).or_default();
                    entry.last_sync_unix = Some(now);
                    entry.last_error = None;
                    items.push(serde_json::json!({ "url": sub.url, "ok": true, "not_modified": true }));
                }
                Ok(DownloadResult::Bytes {
                    data,
                    etag,
                    last_modified,
                }) => {
                    let mut check_out = Vec::new();
                    let parsed_count = if self.kind == DomainSetKind::Classifier && fmt == "json" {
                        serde_json::from_slice::<Vec<ClassifierRow>>(&data)
                            .map(|v| v.len())
                            .map_err(|e| e.to_string())
                    } else {
                        extract_domain_bytes(&data, &fmt, sub.selector.as_deref(), &mut check_out)
                            .map_err(|e| e.to_string())
                    };
                    match parsed_count {
                        Ok(count) if count > 0 => {
                            let p = sub_cache_path(&dir, &sub.url, &fmt);
                            match atomic_write_cache(&p, &data) {
                                Ok(()) => {
                                    ok_n += 1;
                                    any_updated = true;
                                    let mut g =
                                        self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                                    g.insert(
                                        sub.url.clone(),
                                        SubRuntimeMeta {
                                            last_sync_unix: Some(now),
                                            rule_count: Some(count),
                                            last_error: None,
                                            etag,
                                            last_modified,
                                        },
                                    );
                                    items.push(serde_json::json!({ "url": sub.url, "ok": true, "rules": count }));
                                }
                                Err(err) => {
                                    fail_n += 1;
                                    items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                                }
                            }
                        }
                        Ok(_) => {
                            fail_n += 1;
                            items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": "0 rules extracted" }));
                        }
                        Err(err) => {
                            fail_n += 1;
                            let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                            g.entry(sub.url.clone()).or_default().last_error = Some(err.clone());
                            items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                        }
                    }
                }
                Err(err) => {
                    fail_n += 1;
                    let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    g.entry(sub.url.clone()).or_default().last_error = Some(err.clone());
                    items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                }
            }
        }
        if any_updated
            && let Ok(reloaded) = DomainSetSnapshot::load(&self.cfg)
        {
            self.snapshot.store(Arc::new(reloaded));
            if let Ok(g) = self.cache_invalidator.read()
                && let Some(cb) = g.as_ref()
            {
                cb(None);
            }
        }
        serde_json::json!({ "succeeded": ok_n, "failed": fail_n, "results": items })
    }

    pub fn subscriptions_view(&self) -> Vec<SubscriptionStatus> {
        let dir = default_cache_dir("domain", &self.id, self.cfg.cache_dir.as_deref());
        let st = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
        self.cfg
            .subscriptions
            .iter()
            .map(|sub| {
                let fmt = detect_format(&sub.url, &sub.format);
                let meta = std::fs::metadata(sub_cache_path(&dir, &sub.url, &fmt)).ok();
                let rt = st.get(&sub.url);
                SubscriptionStatus {
                    name: if sub.name.is_empty() { sub.url.clone() } else { sub.name.clone() },
                    url: sub.url.clone(),
                    enabled: sub.enabled,
                    format: fmt,
                    selector: sub.selector.clone(),
                    update_interval_secs: sub.update_interval_secs.unwrap_or(self.cfg.update_interval_secs),
                    cached: meta.is_some(),
                    cached_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    rule_count: rt.and_then(|x| x.rule_count),
                    last_sync_unix: rt.and_then(|x| x.last_sync_unix),
                    last_error: rt.and_then(|x| x.last_error.clone()),
                }
            })
            .collect()
    }

    pub fn start_background(self: &Arc<Self>) {
        let has_subs =
            self.cfg.subscriptions.iter().any(|s| s.enabled) && self.cfg.update_interval_secs > 0;
        let has_dyn_persist = self.kind == DomainSetKind::Dynamic && self.persist_enabled;
        if !has_subs && !has_dyn_persist {
            return;
        }
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        if has_dyn_persist {
            let me = self.clone();
            tokio::spawn(async move {
                let tick = Duration::from_secs(5);
                while me.running.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = tokio::time::sleep(tick) => {
                            me.flush_pending_routes().await;
                        }
                        _ = me.stop_notify.notified() => break,
                    }
                }
                me.flush_pending_routes().await;
            });
        }
        if !has_subs {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let tick = Duration::from_secs(60);
            while me.running.load(Ordering::Acquire) {
                let now = unix_now();
                let mut due = Vec::new();
                {
                    let g = me.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let dir = default_cache_dir("domain", &me.id, me.cfg.cache_dir.as_deref());
                    for sub in &me.cfg.subscriptions {
                        if !sub.enabled {
                            continue;
                        }
                        let interval = sub
                            .update_interval_secs
                            .unwrap_or(me.cfg.update_interval_secs)
                            .max(300);
                        let fmt = detect_format(&sub.url, &sub.format);
                        let last = g
                            .get(&sub.url)
                            .and_then(|m| m.last_sync_unix)
                            .or_else(|| {
                                std::fs::metadata(sub_cache_path(&dir, &sub.url, &fmt))
                                    .ok()
                                    .and_then(|m| m.modified().ok())
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                    .map(|d| d.as_secs())
                            })
                            .unwrap_or(0);
                        if now.saturating_sub(last) >= interval {
                            due.push(sub.url.clone());
                        }
                    }
                }
                for url in due {
                    if !me.running.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = me.sync_subscriptions(Some(&url)).await;
                }
                tokio::select! {
                    _ = me.stop_notify.notified() => break,
                    _ = tokio::time::sleep(tick) => {}
                }
            }
        });
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    pub fn summary_json(&self) -> serde_json::Value {
        let s = self.snapshot.load();
        serde_json::json!({
            "id": self.id,
            "kind": self.kind,
            "total_rules": if self.kind == DomainSetKind::Dynamic { self.dynamic.len() } else { s.total_rules },
            "default_group": if s.default_group == 2 { "foreign" } else { "cn" },
            "custom_exact_count": s.custom_exact.len(),
            "custom_suffix_count": s.custom_suffix.len(),
            "subscriptions": self.subscriptions_view(),
        })
    }
}

// ============================================================================
// 2. IpSetResource (O(log N) CIDR + O(log N) ASN + MMDB + Subscriptions)
// ============================================================================

#[derive(Debug, Default)]
struct IpSetSnapshot {
    cidr_table: IpPrefixTable,
    asn_table: IpPrefixValueTable<u32>,
    target_asns: HashSet<u32>,
    mmdbs: Vec<MmdbLookup>,
}

impl IpSetSnapshot {
    fn load(cfg: &IpSetConfig) -> Result<Self> {
        let mut nets: Vec<IpNet> = Vec::new();
        let mut asn_entries: Vec<(IpNet, u32)> = Vec::new();
        let mut mmdbs: Vec<MmdbLookup> = Vec::new();

        for raw in &cfg.cidrs {
            let s = raw.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            if let Ok(net) = s.parse::<IpNet>() {
                nets.push(net);
            } else if let Ok(ip) = s.parse::<IpAddr>() {
                nets.push(IpNet::from(ip));
            } else {
                return Err(RigelError::Config(format!(
                    "ip_set '{}': invalid CIDR '{s}'",
                    cfg.id
                )));
            }
        }
        parse_asn_lines(&cfg.asn_entries, &mut asn_entries)?;

        for path in &cfg.files {
            if !Path::new(path).is_file() {
                continue;
            }
            let fmt = detect_format(path, "auto");
            let bytes = std::fs::read(path)?;
            extract_ip_bytes(&bytes, &fmt, None, &mut nets, &mut asn_entries, &mut mmdbs)?;
        }

        let dir = default_cache_dir("ipset", &cfg.id, cfg.cache_dir.as_deref());
        for sub in &cfg.subscriptions {
            if !sub.enabled {
                continue;
            }
            let fmt = detect_format(&sub.url, &sub.format);
            let p = sub_cache_path(&dir, &sub.url, &fmt);
            if let Ok(bytes) = std::fs::read(&p) {
                let _ = extract_ip_bytes(
                    &bytes,
                    &fmt,
                    sub.selector.as_deref(),
                    &mut nets,
                    &mut asn_entries,
                    &mut mmdbs,
                );
            }
        }

        Ok(Self {
            cidr_table: IpPrefixTable::from_nets(nets),
            asn_table: IpPrefixValueTable::from_entries(asn_entries),
            target_asns: cfg.asns.iter().copied().collect(),
            mmdbs,
        })
    }
}

fn parse_asn_lines(lines: &[String], out: &mut Vec<(IpNet, u32)>) -> Result<()> {
    for raw in lines {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(cidr_s) = parts.next() else { continue };
        let Some(asn_s) = parts.next() else { continue };
        let net: IpNet = cidr_s
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid ASN CIDR '{cidr_s}'")))?;
        let asn: u32 = asn_s
            .trim_start_matches("AS")
            .trim_start_matches("as")
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid ASN '{asn_s}'")))?;
        out.push((net, asn));
    }
    Ok(())
}

fn extract_ip_bytes(
    bytes: &[u8],
    fmt: &str,
    selector: Option<&str>,
    nets: &mut Vec<IpNet>,
    asn_entries: &mut Vec<(IpNet, u32)>,
    mmdbs: &mut Vec<MmdbLookup>,
) -> Result<usize> {
    let before = nets.len() + asn_entries.len() + mmdbs.len();
    match fmt {
        "geoip" => nets.extend(parse_v2ray_geoip(bytes, selector)?),
        "mrs" => {
            let (_, ips) = parse_mihomo_mrs(bytes)?;
            nets.extend(ips);
        }
        "yaml" | "yml" | "clash" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| RigelError::Config("Clash YAML IP rule-set is not valid UTF-8".into()))?;
            let (_, ips) = parse_clash_yaml(text)?;
            nets.extend(ips);
        }
        "mmdb" => mmdbs.push(MmdbLookup::from_bytes(
            bytes.to_vec(),
            selector.map(ToOwned::to_owned),
        )?),
        "json" | "srs" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| RigelError::Config("IP rule-set JSON is not valid UTF-8".into()))?;
            let (_, ips) = parse_singbox_ruleset_json(text)?;
            nets.extend(ips);
        }
        _ => {
            if is_mrs_bytes(bytes) {
                let (_, ips) = parse_mihomo_mrs(bytes)?;
                nets.extend(ips);
                return Ok((nets.len() + asn_entries.len() + mmdbs.len()).saturating_sub(before));
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| RigelError::Config("IP text list is not valid UTF-8".into()))?;
            // Auto-detect `CIDR ASN` vs plain CIDR lines (`china-operator-ip`).
            let mut has_asn = false;
            for line in text.lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                if l.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = l.split_whitespace().collect();
                if parts.len() >= 2
                    && parts[1]
                        .trim_start_matches("AS")
                        .trim_start_matches("as")
                        .parse::<u32>()
                        .is_ok()
                {
                    has_asn = true;
                }
                break;
            }
            if has_asn {
                let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
                parse_asn_lines(&lines, asn_entries)?;
            } else {
                nets.extend(parse_cidr_text(text));
            }
        }
    }
    Ok((nets.len() + asn_entries.len() + mmdbs.len()).saturating_sub(before))
}

#[derive(Debug)]
pub struct IpSetResource {
    pub id: String,
    cfg: IpSetConfig,
    snapshot: Arc<ArcSwap<IpSetSnapshot>>,
    sub_state: Arc<Mutex<HashMap<String, SubRuntimeMeta>>>,
    sync_lock: Arc<tokio::sync::Mutex<()>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl IpSetResource {
    pub fn build(cfg: &IpSetConfig) -> Result<Self> {
        let snap = IpSetSnapshot::load(cfg)?;
        Ok(Self {
            id: cfg.id.clone(),
            cfg: cfg.clone(),
            snapshot: Arc::new(ArcSwap::from_pointee(snap)),
            sub_state: Arc::new(Mutex::new(HashMap::new())),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let s = self.snapshot.load();
        if s.cidr_table.contains(ip) {
            return true;
        }
        s.mmdbs.iter().any(|m| m.matches_country(ip))
    }

    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let s = self.snapshot.load();
        if let Some(&asn) = s.asn_table.lookup(ip) {
            return Some(asn);
        }
        for m in &s.mmdbs {
            if let Some(asn) = m.lookup_asn(ip) {
                return Some(asn);
            }
        }
        None
    }

    pub fn matches_target_asn(&self, ip: IpAddr) -> bool {
        let s = self.snapshot.load();
        if s.target_asns.is_empty() {
            return false;
        }
        self.lookup_asn(ip)
            .is_some_and(|asn| s.target_asns.contains(&asn))
    }

    pub async fn sync_subscriptions(&self, filter_url: Option<&str>) -> serde_json::Value {
        let _guard = self.sync_lock.lock().await;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .use_rustls_tls()
            .build()
            .unwrap_or_default();
        let max_bytes = self.cfg.max_file_mb.clamp(1, 256) * 1024 * 1024;
        let dir = default_cache_dir("ipset", &self.id, self.cfg.cache_dir.as_deref());
        let mut ok_n = 0usize;
        let mut fail_n = 0usize;
        let mut any_updated = false;
        let mut items = Vec::new();

        for sub in &self.cfg.subscriptions {
            if !sub.enabled || filter_url.is_some_and(|u| u != sub.url) {
                continue;
            }
            let fmt = detect_format(&sub.url, &sub.format);
            let allow_bin = matches!(fmt.as_str(), "geoip" | "mmdb" | "mrs");
            let (prev_etag, prev_lm) = {
                let g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                g.get(&sub.url)
                    .map(|m| (m.etag.clone(), m.last_modified.clone()))
                    .unwrap_or((None, None))
            };
            let res = download_subscription_raw(
                &client,
                &sub.url,
                max_bytes,
                prev_etag.as_deref(),
                prev_lm.as_deref(),
                allow_bin,
            )
            .await;
            let now = unix_now();
            match res {
                Ok(DownloadResult::NotModified) => {
                    ok_n += 1;
                    let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = g.entry(sub.url.clone()).or_default();
                    entry.last_sync_unix = Some(now);
                    entry.last_error = None;
                    items.push(serde_json::json!({ "url": sub.url, "ok": true, "not_modified": true }));
                }
                Ok(DownloadResult::Bytes {
                    data,
                    etag,
                    last_modified,
                }) => {
                    let mut n = Vec::new();
                    let mut a = Vec::new();
                    let mut m = Vec::new();
                    match extract_ip_bytes(&data, &fmt, sub.selector.as_deref(), &mut n, &mut a, &mut m) {
                        Ok(count) if count > 0 => {
                            let p = sub_cache_path(&dir, &sub.url, &fmt);
                            match atomic_write_cache(&p, &data) {
                                Ok(()) => {
                                    ok_n += 1;
                                    any_updated = true;
                                    let mut g =
                                        self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                                    g.insert(
                                        sub.url.clone(),
                                        SubRuntimeMeta {
                                            last_sync_unix: Some(now),
                                            rule_count: Some(count),
                                            last_error: None,
                                            etag,
                                            last_modified,
                                        },
                                    );
                                    items.push(serde_json::json!({ "url": sub.url, "ok": true, "entries": count }));
                                }
                                Err(err) => {
                                    fail_n += 1;
                                    items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                                }
                            }
                        }
                        Ok(_) => {
                            fail_n += 1;
                            items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": "0 IP entries extracted" }));
                        }
                        Err(e) => {
                            fail_n += 1;
                            let err = e.to_string();
                            let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                            g.entry(sub.url.clone()).or_default().last_error = Some(err.clone());
                            items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                        }
                    }
                }
                Err(err) => {
                    fail_n += 1;
                    let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    g.entry(sub.url.clone()).or_default().last_error = Some(err.clone());
                    items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                }
            }
        }
        if any_updated
            && let Ok(reloaded) = IpSetSnapshot::load(&self.cfg)
        {
            self.snapshot.store(Arc::new(reloaded));
        }
        serde_json::json!({ "succeeded": ok_n, "failed": fail_n, "results": items })
    }

    pub fn subscriptions_view(&self) -> Vec<SubscriptionStatus> {
        let dir = default_cache_dir("ipset", &self.id, self.cfg.cache_dir.as_deref());
        let st = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
        self.cfg
            .subscriptions
            .iter()
            .map(|sub| {
                let fmt = detect_format(&sub.url, &sub.format);
                let meta = std::fs::metadata(sub_cache_path(&dir, &sub.url, &fmt)).ok();
                let rt = st.get(&sub.url);
                SubscriptionStatus {
                    name: if sub.name.is_empty() { sub.url.clone() } else { sub.name.clone() },
                    url: sub.url.clone(),
                    enabled: sub.enabled,
                    format: fmt,
                    selector: sub.selector.clone(),
                    update_interval_secs: sub.update_interval_secs.unwrap_or(self.cfg.update_interval_secs),
                    cached: meta.is_some(),
                    cached_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    rule_count: rt.and_then(|x| x.rule_count),
                    last_sync_unix: rt.and_then(|x| x.last_sync_unix),
                    last_error: rt.and_then(|x| x.last_error.clone()),
                }
            })
            .collect()
    }

    pub fn start_background(self: &Arc<Self>) {
        if !self.cfg.subscriptions.iter().any(|s| s.enabled) || self.cfg.update_interval_secs == 0 {
            return;
        }
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let tick = Duration::from_secs(60);
            while me.running.load(Ordering::Acquire) {
                let now = unix_now();
                let mut due = Vec::new();
                {
                    let g = me.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let dir = default_cache_dir("ipset", &me.id, me.cfg.cache_dir.as_deref());
                    for sub in &me.cfg.subscriptions {
                        if !sub.enabled {
                            continue;
                        }
                        let interval = sub
                            .update_interval_secs
                            .unwrap_or(me.cfg.update_interval_secs)
                            .max(300);
                        let fmt = detect_format(&sub.url, &sub.format);
                        let last = g
                            .get(&sub.url)
                            .and_then(|m| m.last_sync_unix)
                            .or_else(|| {
                                std::fs::metadata(sub_cache_path(&dir, &sub.url, &fmt))
                                    .ok()
                                    .and_then(|m| m.modified().ok())
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                    .map(|d| d.as_secs())
                            })
                            .unwrap_or(0);
                        if now.saturating_sub(last) >= interval {
                            due.push(sub.url.clone());
                        }
                    }
                }
                for url in due {
                    if !me.running.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = me.sync_subscriptions(Some(&url)).await;
                }
                tokio::select! {
                    _ = me.stop_notify.notified() => break,
                    _ = tokio::time::sleep(tick) => {}
                }
            }
        });
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    pub fn summary_json(&self) -> serde_json::Value {
        let s = self.snapshot.load();
        serde_json::json!({
            "id": self.id,
            "cidr_count": s.cidr_table.len(),
            "asn_count": s.asn_table.len(),
            "mmdb_count": s.mmdbs.len(),
            "subscriptions": self.subscriptions_view(),
        })
    }
}

// ============================================================================
// 3. AdBlockResource (AdGuard syntax + `$dnsrewrite=` + CNAME cloaking + Pause)
// ============================================================================

#[derive(Debug, Clone)]
pub struct DnsRewriteSpec {
    pub rcode: ResponseCode,
    pub rtype: Option<RecordType>,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ModifierGuard {
    include_types: Vec<RecordType>,
    exclude_types: Vec<RecordType>,
    denyallow: Vec<String>,
}

impl ModifierGuard {
    fn is_unconstrained(&self) -> bool {
        self.include_types.is_empty() && self.exclude_types.is_empty() && self.denyallow.is_empty()
    }

    fn allows_match(&self, domain: &str, qtype: Option<RecordType>) -> bool {
        if !self.denyallow.is_empty()
            && self
                .denyallow
                .iter()
                .any(|d| domain_matches_suffix(domain, d))
        {
            return false;
        }
        if let Some(qt) = qtype {
            if !self.include_types.is_empty() && !self.include_types.contains(&qt) {
                return false;
            }
            if self.exclude_types.contains(&qt) {
                return false;
            }
        } else if !self.include_types.is_empty() {
            return false;
        }
        true
    }
}

#[derive(Debug, Default)]
struct AdRuleBucket {
    fast_suffixes: HashSet<String>,
    fast_exact: HashSet<String>,
    guarded_suffixes: HashMap<String, Vec<ModifierGuard>>,
    guarded_exact: HashMap<String, Vec<ModifierGuard>>,
    regex_patterns: Vec<String>,
    regex_guards: Vec<ModifierGuard>,
    regex_set: Option<RegexSet>,
    rewrites_suffix: HashMap<String, Vec<(ModifierGuard, DnsRewriteSpec)>>,
    rewrites_exact: HashMap<String, Vec<(ModifierGuard, DnsRewriteSpec)>>,
}

impl AdRuleBucket {
    fn insert_domain(&mut self, domain: String, exact: bool, guard: ModifierGuard) {
        if guard.is_unconstrained() {
            if exact {
                self.fast_exact.insert(domain);
            } else {
                self.fast_suffixes.insert(domain);
            }
        } else if exact {
            self.guarded_exact.entry(domain).or_default().push(guard);
        } else {
            self.guarded_suffixes.entry(domain).or_default().push(guard);
        }
    }

    fn insert_rewrite(
        &mut self,
        domain: String,
        exact: bool,
        guard: ModifierGuard,
        rw: DnsRewriteSpec,
    ) {
        if exact {
            self.rewrites_exact
                .entry(domain)
                .or_default()
                .push((guard, rw));
        } else {
            self.rewrites_suffix
                .entry(domain)
                .or_default()
                .push((guard, rw));
        }
    }

    fn compile(&mut self) {
        if !self.regex_patterns.is_empty() {
            self.regex_set = RegexSetBuilder::new(&self.regex_patterns)
                .size_limit(10 * 1024 * 1024)
                .build()
                .ok();
        }
    }

    fn matches(&self, norm: &str, qtype: Option<RecordType>) -> bool {
        if self.fast_exact.contains(norm) || self.fast_suffixes.contains(norm) {
            return true;
        }
        if let Some(gs) = self.guarded_exact.get(norm)
            && gs.iter().any(|g| g.allows_match(norm, qtype))
        {
            return true;
        }
        let mut cursor = norm;
        loop {
            if self.fast_suffixes.contains(cursor) {
                return true;
            }
            if let Some(gs) = self.guarded_suffixes.get(cursor)
                && gs.iter().any(|g| g.allows_match(norm, qtype))
            {
                return true;
            }
            match cursor.split_once('.') {
                Some((_, rest)) => cursor = rest,
                None => break,
            }
        }
        if let Some(set) = &self.regex_set {
            for idx in set.matches(norm).into_iter() {
                if let Some(g) = self.regex_guards.get(idx)
                    && g.allows_match(norm, qtype)
                {
                    return true;
                }
            }
        }
        false
    }

    fn find_rewrite(&self, norm: &str, qtype: Option<RecordType>) -> Option<&DnsRewriteSpec> {
        if let Some(items) = self.rewrites_exact.get(norm) {
            for (g, rw) in items {
                if g.allows_match(norm, qtype) {
                    return Some(rw);
                }
            }
        }
        let mut cursor = norm;
        loop {
            if let Some(items) = self.rewrites_suffix.get(cursor) {
                for (g, rw) in items {
                    if g.allows_match(norm, qtype) {
                        return Some(rw);
                    }
                }
            }
            match cursor.split_once('.') {
                Some((_, rest)) => cursor = rest,
                None => break,
            }
        }
        None
    }
}

#[derive(Debug, Default)]
struct AdBlockSnapshot {
    blocks: AdRuleBucket,
    exceptions: AdRuleBucket,
    important_blocks: AdRuleBucket,
    important_exceptions: AdRuleBucket,
    total_lines: usize,
    supported_rules: usize,
    loaded_at_unix: u64,
}

fn parse_dnsrewrite_value(raw: &str) -> Option<DnsRewriteSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(';').map(str::trim).collect();
    match parts.len() {
        1 => {
            if let Ok(rcode) = parse_response_code(parts[0]) {
                return Some(DnsRewriteSpec {
                    rcode,
                    rtype: None,
                    value: None,
                });
            }
            if let Ok(ip) = parts[0].parse::<IpAddr>() {
                let rt = if ip.is_ipv6() {
                    RecordType::AAAA
                } else {
                    RecordType::A
                };
                return Some(DnsRewriteSpec {
                    rcode: ResponseCode::NoError,
                    rtype: Some(rt),
                    value: Some(ip.to_string()),
                });
            }
            // Domain shorthand -> CNAME rewrite
            Some(DnsRewriteSpec {
                rcode: ResponseCode::NoError,
                rtype: Some(RecordType::CNAME),
                value: Some(parts[0].to_string()),
            })
        }
        3 => {
            let rcode = if parts[0].is_empty() {
                ResponseCode::NoError
            } else {
                parse_response_code(parts[0]).ok()?
            };
            let rtype = if parts[1].is_empty() {
                None
            } else {
                Some(parse_record_type(parts[1]).ok()?)
            };
            let value = (!parts[2].is_empty()).then(|| parts[2].to_string());
            Some(DnsRewriteSpec {
                rcode,
                rtype,
                value,
            })
        }
        _ => None,
    }
}

fn compile_adblock_lines<'a>(lines: impl Iterator<Item = &'a str>) -> AdBlockSnapshot {
    let mut snap = AdBlockSnapshot {
        loaded_at_unix: unix_now(),
        ..Default::default()
    };

    let raw_lines: Vec<&str> = lines.collect();
    snap.total_lines = raw_lines.len();

    let mut badfilters: HashSet<String> = HashSet::new();
    for raw in &raw_lines {
        let line = raw.trim();
        if line.contains("$badfilter") || line.contains(",badfilter") {
            let stripped = line
                .replace(",badfilter", "")
                .replace("$badfilter,", "$")
                .replace("$badfilter", "");
            badfilters.insert(stripped.trim().to_ascii_lowercase());
        }
    }

    for raw in raw_lines {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('!')
            || line.starts_with('#')
            || line.starts_with('[')
            || line.contains("##")
            || line.contains("#@#")
            || line.contains("$badfilter")
            || line.contains(",badfilter")
        {
            continue;
        }
        if badfilters.contains(&line.to_ascii_lowercase()) {
            continue;
        }

        // Hosts-style `0.0.0.0 ads.example.com`
        if let Some((first, rest)) = line.split_once(char::is_whitespace)
            && first.parse::<IpAddr>().is_ok()
        {
            for host in rest.split('#').next().unwrap_or("").split_whitespace() {
                let d = normalize_domain(host);
                if !d.is_empty() && d != "localhost" && !d.ends_with(".localdomain") {
                    snap.blocks
                        .insert_domain(d, true, ModifierGuard::default());
                    snap.supported_rules += 1;
                }
            }
            continue;
        }

        let (is_exception, body) = match line.strip_prefix("@@") {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        let (pattern, mods_raw) = match body.split_once('$') {
            Some((p, m)) => (p.trim(), Some(m.trim())),
            None => (body.trim(), None),
        };
        if pattern.is_empty() {
            continue;
        }

        let mut important = false;
        let mut guard = ModifierGuard::default();
        let mut dnsrewrite: Option<DnsRewriteSpec> = None;
        let mut unsupported_mod = false;

        if let Some(mods) = mods_raw {
            for m in mods.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if m.eq_ignore_ascii_case("important") {
                    important = true;
                } else if let Some(val) = m.strip_prefix("dnstype=") {
                    for tok in val.split('|').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Some(neg) = tok.strip_prefix('~') {
                            if let Ok(rt) = parse_record_type(neg) {
                                guard.exclude_types.push(rt);
                            }
                        } else if let Ok(rt) = parse_record_type(tok) {
                            guard.include_types.push(rt);
                        }
                    }
                } else if let Some(val) = m.strip_prefix("denyallow=") {
                    for tok in val.split('|').map(str::trim).filter(|s| !s.is_empty()) {
                        let d = normalize_domain(tok);
                        if !d.is_empty() {
                            guard.denyallow.push(d);
                        }
                    }
                } else if let Some(val) = m.strip_prefix("dnsrewrite=") {
                    match parse_dnsrewrite_value(val) {
                        Some(rw) => dnsrewrite = Some(rw),
                        None => {
                            unsupported_mod = true;
                            break;
                        }
                    }
                } else {
                    unsupported_mod = true;
                    break;
                }
            }
        }
        if unsupported_mod {
            continue;
        }

        let bucket = match (is_exception, important) {
            (false, false) => &mut snap.blocks,
            (true, false) => &mut snap.exceptions,
            (false, true) => &mut snap.important_blocks,
            (true, true) => &mut snap.important_exceptions,
        };

        // Regex rule: `/.../`
        if pattern.len() > 2 && pattern.starts_with('/') && pattern.ends_with('/') {
            let re = &pattern[1..pattern.len() - 1];
            if Regex::new(re).is_ok() {
                bucket.regex_patterns.push(re.to_string());
                bucket.regex_guards.push(guard);
                snap.supported_rules += 1;
            }
            continue;
        }

        // Domain suffix `||example.com^` or exact `|example.com^`
        let (exact, clean_pat) = if let Some(rest) = pattern.strip_prefix("||") {
            (false, rest.trim_end_matches('^').trim_end_matches('|'))
        } else if let Some(rest) = pattern.strip_prefix('|') {
            (true, rest.trim_end_matches('^').trim_end_matches('|'))
        } else {
            (false, pattern.trim_end_matches('^').trim_end_matches('|'))
        };

        if clean_pat.contains('/') || clean_pat.contains(':') {
            continue;
        }

        if clean_pat.contains('*') {
            let mut re = String::from("^");
            for ch in clean_pat.chars() {
                match ch {
                    '*' => re.push_str(".*"),
                    '.' => re.push_str("\\."),
                    c if c.is_ascii_alphanumeric() || c == '-' || c == '_' => re.push(c),
                    _ => {}
                }
            }
            re.push('$');
            if Regex::new(&re).is_ok() {
                bucket.regex_patterns.push(re);
                bucket.regex_guards.push(guard);
                snap.supported_rules += 1;
            }
            continue;
        }

        let norm = normalize_domain(clean_pat);
        if norm.is_empty() {
            continue;
        }
        if let Some(rw) = dnsrewrite {
            bucket.insert_rewrite(norm, exact, guard, rw);
        } else {
            bucket.insert_domain(norm, exact, guard);
        }
        snap.supported_rules += 1;
    }

    snap.blocks.compile();
    snap.exceptions.compile();
    snap.important_blocks.compile();
    snap.important_exceptions.compile();
    snap
}

pub struct AdBlockResource {
    pub id: String,
    pub enable_cname_cloaking: bool,
    cfg: AdBlockConfig,
    snapshot: Arc<ArcSwap<AdBlockSnapshot>>,
    paused_until_ms: AtomicU64,
    checked_total: AtomicU64,
    blocked_total: AtomicU64,
    sub_state: Arc<Mutex<HashMap<String, SubRuntimeMeta>>>,
    sync_lock: Arc<tokio::sync::Mutex<()>>,
    cache_invalidator: Arc<RwLock<Option<CacheInvalidator>>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl std::fmt::Debug for AdBlockResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdBlockResource")
            .field("id", &self.id)
            .finish()
    }
}

impl AdBlockResource {
    pub fn build(cfg: &AdBlockConfig, stash: &ReloadStash) -> Self {
        let initial = Self::rebuild_snapshot(cfg);
        let paused = stash
            .adblock_paused_until_ms
            .get(&cfg.id)
            .copied()
            .unwrap_or(0);
        Self {
            id: cfg.id.clone(),
            enable_cname_cloaking: cfg.enable_cname_cloaking,
            cfg: cfg.clone(),
            snapshot: Arc::new(ArcSwap::from_pointee(initial)),
            paused_until_ms: AtomicU64::new(paused),
            checked_total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            sub_state: Arc::new(Mutex::new(HashMap::new())),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            cache_invalidator: Arc::new(RwLock::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        }
    }

    pub fn set_cache_invalidator(&self, cb: CacheInvalidator) {
        if let Ok(mut g) = self.cache_invalidator.write() {
            *g = Some(cb);
        }
    }

    pub fn pause(&self, duration_secs: u64) -> u64 {
        let until = if duration_secs == 0 {
            0
        } else {
            unix_now_ms().saturating_add(duration_secs.saturating_mul(1000))
        };
        self.paused_until_ms.store(until, Ordering::Release);
        until
    }

    pub fn paused_remaining_secs(&self) -> u64 {
        let until = self.paused_until_ms.load(Ordering::Acquire);
        let now = unix_now_ms();
        if until > now {
            (until - now).div_ceil(1000)
        } else {
            0
        }
    }

    pub fn raw_paused_until_ms(&self) -> u64 {
        self.paused_until_ms.load(Ordering::Acquire)
    }

    fn is_paused(&self) -> bool {
        self.paused_until_ms.load(Ordering::Acquire) > unix_now_ms()
    }

    fn rebuild_snapshot(cfg: &AdBlockConfig) -> AdBlockSnapshot {
        let mut all_lines = Vec::new();
        all_lines.extend(cfg.rules.iter().cloned());
        for path in &cfg.files {
            if let Ok(text) = std::fs::read_to_string(path) {
                all_lines.extend(text.lines().map(ToOwned::to_owned));
            }
        }
        let dir = default_cache_dir("adblock", &cfg.id, cfg.cache_dir.as_deref());
        for sub in &cfg.subscriptions {
            if !sub.enabled {
                continue;
            }
            let p = sub_cache_path(&dir, &sub.url, "text");
            if let Ok(text) = std::fs::read_to_string(&p) {
                all_lines.extend(text.lines().map(ToOwned::to_owned));
            }
        }
        compile_adblock_lines(all_lines.iter().map(String::as_str))
    }

    pub fn evaluate(&self, domain: &str, qtype: Option<RecordType>) -> (bool, &'static str) {
        if self.is_paused() {
            return (false, "paused");
        }
        self.checked_total.fetch_add(1, Ordering::Relaxed);
        let norm = normalize_domain(domain);
        let s = self.snapshot.load();
        if s.important_exceptions.matches(&norm, qtype) {
            return (false, "important_exception");
        }
        if s.important_blocks.matches(&norm, qtype)
            || s.important_blocks.find_rewrite(&norm, qtype).is_some()
        {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
            return (true, "important_block");
        }
        if s.exceptions.matches(&norm, qtype) {
            return (false, "exception");
        }
        if s.blocks.matches(&norm, qtype) || s.blocks.find_rewrite(&norm, qtype).is_some() {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
            return (true, "block");
        }
        (false, "none")
    }

    pub fn evaluate_rewrite(
        &self,
        request: &Message,
        domain: &str,
        qtype: Option<RecordType>,
        ttl: u32,
    ) -> Option<Message> {
        if self.is_paused() {
            return None;
        }
        let norm = normalize_domain(domain);
        let s = self.snapshot.load();
        if s.important_exceptions.matches(&norm, qtype) {
            return None;
        }
        let rw = s
            .important_blocks
            .find_rewrite(&norm, qtype)
            .or_else(|| {
                if s.exceptions.matches(&norm, qtype) {
                    None
                } else {
                    s.blocks.find_rewrite(&norm, qtype)
                }
            })?;
        let mut resp = make_response(request, rw.rcode);
        if let (Some(rt), Some(val)) = (rw.rtype, rw.value.as_deref())
            && let Some(q) = request.queries().first()
            && (q.query_type() == rt || rt == RecordType::CNAME)
            && let Ok(rdata) = build_static_rdata(rt, val)
        {
            resp.add_answer(Record::from_rdata(q.name().clone(), ttl.max(1), rdata));
        } else if matches!(rw.rcode, ResponseCode::NXDomain | ResponseCode::NoError) {
            attach_synthetic_soa(&mut resp, ttl.max(1));
        }
        Some(resp)
    }

    pub fn check_cname_cloaking(
        &self,
        orig_domain: &str,
        targets: &[String],
        qtype: Option<RecordType>,
    ) -> bool {
        if !self.enable_cname_cloaking || self.is_paused() {
            return false;
        }
        let s = self.snapshot.load();
        let orig_norm = normalize_domain(orig_domain);
        let orig_allowed = s.important_exceptions.matches(&orig_norm, None)
            || s.exceptions.matches(&orig_norm, None);
        for target in targets {
            let tn = normalize_domain(target);
            if orig_allowed {
                if !s.important_exceptions.matches(&tn, qtype)
                    && s.important_blocks.matches(&tn, qtype)
                {
                    return true;
                }
                continue;
            }
            if self.evaluate(&tn, qtype).0 {
                return true;
            }
        }
        false
    }

    pub async fn sync_subscriptions(&self, filter_url: Option<&str>) -> serde_json::Value {
        let _guard = self.sync_lock.lock().await;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .use_rustls_tls()
            .build()
            .unwrap_or_default();
        let max_bytes = self.cfg.max_file_mb.clamp(1, 256) * 1024 * 1024;
        let dir = default_cache_dir("adblock", &self.id, self.cfg.cache_dir.as_deref());
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut any_updated = false;
        let mut items = Vec::new();

        for sub in &self.cfg.subscriptions {
            if !sub.enabled || filter_url.is_some_and(|u| u != sub.url) {
                continue;
            }
            let (prev_etag, prev_lm) = {
                let g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                g.get(&sub.url)
                    .map(|m| (m.etag.clone(), m.last_modified.clone()))
                    .unwrap_or((None, None))
            };
            let res = download_subscription_raw(
                &client,
                &sub.url,
                max_bytes,
                prev_etag.as_deref(),
                prev_lm.as_deref(),
                false,
            )
            .await;
            let now = unix_now();
            match res {
                Ok(DownloadResult::NotModified) => {
                    succeeded += 1;
                    let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = g.entry(sub.url.clone()).or_default();
                    entry.last_sync_unix = Some(now);
                    entry.last_error = None;
                    items.push(serde_json::json!({ "url": sub.url, "ok": true, "not_modified": true }));
                }
                Ok(DownloadResult::Bytes {
                    data,
                    etag,
                    last_modified,
                }) => {
                    let text = String::from_utf8_lossy(&data);
                    let check = compile_adblock_lines(text.lines());
                    if check.supported_rules == 0 {
                        failed += 1;
                        let err = "0 valid AdGuard rules compiled".to_string();
                        let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                        g.entry(sub.url.clone()).or_default().last_error = Some(err.clone());
                        items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                        continue;
                    }
                    let p = sub_cache_path(&dir, &sub.url, "text");
                    match atomic_write_cache(&p, &data) {
                        Ok(()) => {
                            succeeded += 1;
                            any_updated = true;
                            let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                            g.insert(
                                sub.url.clone(),
                                SubRuntimeMeta {
                                    last_sync_unix: Some(now),
                                    rule_count: Some(check.supported_rules),
                                    last_error: None,
                                    etag,
                                    last_modified,
                                },
                            );
                            items.push(serde_json::json!({
                                "url": sub.url, "ok": true, "bytes": data.len(), "supported_rules": check.supported_rules
                            }));
                        }
                        Err(err) => {
                            failed += 1;
                            items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                        }
                    }
                }
                Err(err) => {
                    failed += 1;
                    let mut g = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    g.entry(sub.url.clone()).or_default().last_error = Some(err.clone());
                    items.push(serde_json::json!({ "url": sub.url, "ok": false, "error": err }));
                }
            }
        }
        if any_updated {
            let next = Self::rebuild_snapshot(&self.cfg);
            self.snapshot.store(Arc::new(next));
            if let Ok(g) = self.cache_invalidator.read()
                && let Some(cb) = g.as_ref()
            {
                cb(None);
            }
        }
        serde_json::json!({
            "succeeded": succeeded,
            "failed": failed,
            "results": items,
            "summary": self.summary_json(),
        })
    }

    pub fn subscriptions_view(&self) -> Vec<SubscriptionStatus> {
        let dir = default_cache_dir("adblock", &self.id, self.cfg.cache_dir.as_deref());
        let st = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
        self.cfg
            .subscriptions
            .iter()
            .map(|sub| {
                let meta = std::fs::metadata(sub_cache_path(&dir, &sub.url, "text")).ok();
                let rt = st.get(&sub.url);
                SubscriptionStatus {
                    name: if sub.name.is_empty() { sub.url.clone() } else { sub.name.clone() },
                    url: sub.url.clone(),
                    enabled: sub.enabled,
                    format: "adguard".into(),
                    selector: None,
                    update_interval_secs: sub.update_interval_secs.unwrap_or(self.cfg.update_interval_secs),
                    cached: meta.is_some(),
                    cached_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    rule_count: rt.and_then(|x| x.rule_count),
                    last_sync_unix: rt.and_then(|x| x.last_sync_unix),
                    last_error: rt.and_then(|x| x.last_error.clone()),
                }
            })
            .collect()
    }

    pub fn start_background(self: &Arc<Self>) {
        if !self.cfg.subscriptions.iter().any(|s| s.enabled) || self.cfg.update_interval_secs == 0 {
            return;
        }
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let tick = Duration::from_secs(60);
            while me.running.load(Ordering::Acquire) {
                let now = unix_now();
                let mut due = Vec::new();
                {
                    let g = me.sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let dir = default_cache_dir("adblock", &me.id, me.cfg.cache_dir.as_deref());
                    for sub in &me.cfg.subscriptions {
                        if !sub.enabled {
                            continue;
                        }
                        let interval = sub
                            .update_interval_secs
                            .unwrap_or(me.cfg.update_interval_secs)
                            .max(300);
                        let last = g
                            .get(&sub.url)
                            .and_then(|m| m.last_sync_unix)
                            .or_else(|| {
                                std::fs::metadata(sub_cache_path(&dir, &sub.url, "text"))
                                    .ok()
                                    .and_then(|m| m.modified().ok())
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                    .map(|d| d.as_secs())
                            })
                            .unwrap_or(0);
                        if now.saturating_sub(last) >= interval {
                            due.push(sub.url.clone());
                        }
                    }
                }
                for url in due {
                    if !me.running.load(Ordering::Acquire) {
                        break;
                    }
                    debug!(adblock = %me.id, url = %url, "scheduled adblock sync");
                    let _ = me.sync_subscriptions(Some(&url)).await;
                }
                tokio::select! {
                    _ = me.stop_notify.notified() => break,
                    _ = tokio::time::sleep(tick) => {}
                }
            }
        });
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    pub fn summary_json(&self) -> serde_json::Value {
        let s = self.snapshot.load();
        let rem = self.paused_remaining_secs();
        serde_json::json!({
            "id": self.id,
            "total_lines": s.total_lines,
            "supported_rules": s.supported_rules,
            "loaded_at_unix": s.loaded_at_unix,
            "checked_total": self.checked_total.load(Ordering::Relaxed),
            "blocked_total": self.blocked_total.load(Ordering::Relaxed),
            "paused": rem > 0,
            "paused_remaining_secs": rem,
            "enable_cname_cloaking": self.enable_cname_cloaking,
            "inline_rules_count": self.cfg.rules.len(),
            "subscriptions": self.subscriptions_view(),
        })
    }
}

#[cfg(test)]
mod tests {
    use rigel_proto::{Query, parse_fqdn};

    use super::*;

    #[test]
    fn adblock_supports_dnsrewrite_and_temporary_pause() {
        let cfg = AdBlockConfig {
            id: "ad".into(),
            name: "Ad".into(),
            rules: vec![
                "||ads.example.com^".into(),
                "||rw.example.com^$dnsrewrite=NOERROR;A;192.0.2.55".into(),
            ],
            files: vec![],
            subscriptions: vec![],
            update_interval_secs: 0,
            max_file_mb: 16,
            cache_dir: None,
            enable_cname_cloaking: true,
        };
        let ab = AdBlockResource::build(&cfg, &ReloadStash::default());
        assert!(ab.evaluate("sub.ads.example.com", Some(RecordType::A)).0);

        let mut req = Message::new();
        req.add_query(Query::query(parse_fqdn("rw.example.com").unwrap(), RecordType::A));
        let rewritten = ab
            .evaluate_rewrite(&req, "rw.example.com", Some(RecordType::A), 60)
            .unwrap();
        assert_eq!(rewritten.answers().len(), 1);
        assert_eq!(rewritten.answers()[0].data().to_string(), "192.0.2.55");

        ab.pause(60);
        assert!(!ab.evaluate("sub.ads.example.com", Some(RecordType::A)).0);
        ab.pause(0);
        assert!(ab.evaluate("sub.ads.example.com", Some(RecordType::A)).0);
    }
}
