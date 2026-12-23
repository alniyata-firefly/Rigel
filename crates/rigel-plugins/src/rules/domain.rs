use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use regex::{Regex, RegexSet};
use rigel_core::{
    BuiltPlugin, CatalogField, DependencyEdge, PluginCategory, PluginFactory, PluginInitCtx,
    PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result, RigelError, RulePlugin,
};
use rigel_core::plugin::CacheInvalidator;
use rigel_proto::{Query, RecordType, domain_matches_suffix, normalize_domain};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

const MAX_ADGUARD_SUB_BYTES: usize = 32 * 1024 * 1024;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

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
            Regex::new(pat)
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
            let set = RegexSet::new(&self.regex_patterns)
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
        self.regex_set
            .as_ref()
            .is_some_and(|set| set.is_match(&norm))
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffixes.len() + self.keywords.len() + self.regex_patterns.len()
    }
}

// ============================================================================
// 1. domain_set
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct DomainSetArgs {
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    files: Vec<String>,
}

#[derive(Debug)]
pub struct DomainSetRule {
    tag: String,
    matcher: DomainMatcherSet,
}

impl RulePlugin for DomainSetRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "domain_set"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let d = ctx.qname_normalized();
        !d.is_empty() && self.matcher.is_match(d)
    }
    fn matches_domain(&self, domain: &str) -> bool {
        self.matcher.is_match(domain)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct DomainSetFactory;
impl PluginFactory for DomainSetFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "domain_set".into(),
            name_zh: "静态域名集合".into(),
            category: PluginCategory::Rule,
            group_zh: "域名与规则集".into(),
            description_zh: "按精确、后缀、关键词或正则集合（单次 RegexSet 扫描）匹配静态域名列表。".into(),
            default_args: serde_json::json!({ "rules": ["suffix:example.com"], "files": [] }),
            fields: vec![
                CatalogField {
                    key: "rules".into(),
                    label: "域名规则列表".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("suffix:example.com / full:a.example.com / keyword:cdn".into()),
                },
                CatalogField {
                    key: "files".into(),
                    label: "规则文件路径".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("/etc/rigel/domains.txt".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: DomainSetArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("domain_set '{}': {e}", spec.tag)))?;
        let mut matcher = DomainMatcherSet::default();
        for r in &args.rules {
            matcher.add_rule_line(r)?;
        }
        for f in &args.files {
            let text = std::fs::read_to_string(f).map_err(|e| {
                RigelError::Config(format!(
                    "domain_set '{}': failed to read file '{f}': {e}",
                    spec.tag
                ))
            })?;
            for line in text.lines() {
                matcher.add_rule_line(line)?;
            }
        }
        matcher.compile()?;
        Ok(BuiltPlugin::Rule(Arc::new(DomainSetRule {
            tag: spec.tag.clone(),
            matcher,
        })))
    }
}

// ============================================================================
// 2. dynamic_domain_set (lock-free DashMap + AtomicU64 + cache invalidation)
// ============================================================================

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

#[derive(Debug, Deserialize)]
struct DynamicDomainSetArgs {
    #[serde(default = "default_dyn_ttl")]
    ttl_secs: u64,
    #[serde(default = "default_dyn_max")]
    max_entries: usize,
}
fn default_dyn_ttl() -> u64 {
    3600
}
fn default_dyn_max() -> usize {
    4096
}

pub struct DynamicDomainSetRule {
    tag: String,
    ttl_secs: u64,
    max_entries: usize,
    entries: DashMap<String, DynamicEntry>,
    cache_invalidator: RwLock<Option<CacheInvalidator>>,
}

impl std::fmt::Debug for DynamicDomainSetRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicDomainSetRule")
            .field("tag", &self.tag)
            .field("len", &self.entries.len())
            .finish()
    }
}

impl DynamicDomainSetRule {
    pub fn list(&self) -> Vec<LearnedDomainEntry> {
        let now = unix_now();
        let mut expired = Vec::new();
        let mut out = Vec::new();
        for kv in self.entries.iter() {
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
            self.entries.remove(&k);
        }
        out.sort_by(|a, b| b.learned_at_unix.cmp(&a.learned_at_unix));
        out
    }

    pub fn clear(&self, domain: Option<&str>) -> usize {
        let removed = match domain.map(normalize_domain).filter(|d| !d.is_empty()) {
            Some(d) => {
                let n = usize::from(self.entries.remove(&d).is_some());
                if n > 0
                    && let Ok(g) = self.cache_invalidator.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb(Some(&[d]));
                }
                n
            }
            None => {
                let n = self.entries.len();
                self.entries.clear();
                if n > 0
                    && let Ok(g) = self.cache_invalidator.read()
                    && let Some(cb) = g.as_ref()
                {
                    cb(None);
                }
                n
            }
        };
        removed
    }

    pub fn export_stash(&self) -> serde_json::Value {
        serde_json::to_value(self.list()).unwrap_or(serde_json::Value::Null)
    }
}

impl RulePlugin for DynamicDomainSetRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "dynamic_domain_set"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let d = ctx.qname_normalized();
        !d.is_empty() && self.matches_domain(d)
    }
    fn matches_domain(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        let now = unix_now();
        if let Some(entry) = self.entries.get(&norm) {
            if entry.expire_at_unix > now {
                entry.hits.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            drop(entry);
            self.entries.remove(&norm);
        }
        false
    }
    fn learn_domain(&self, domain: String, reason: String) {
        let norm = normalize_domain(&domain);
        if norm.is_empty() {
            return;
        }
        let now = unix_now();
        if self.entries.len() >= self.max_entries {
            // Remove expired keys first, then oldest expiry if still full.
            let mut expired = Vec::new();
            let mut oldest: Option<(String, u64)> = None;
            for kv in self.entries.iter() {
                let exp = kv.value().expire_at_unix;
                if exp <= now {
                    expired.push(kv.key().clone());
                } else if oldest.as_ref().is_none_or(|(_, oe)| exp < *oe) {
                    oldest = Some((kv.key().clone(), exp));
                }
            }
            for k in expired {
                self.entries.remove(&k);
            }
            if self.entries.len() >= self.max_entries
                && let Some((k, _)) = oldest
            {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(
            norm.clone(),
            DynamicEntry {
                reason,
                learned_at_unix: now,
                expire_at_unix: now.saturating_add(self.ttl_secs),
                hits: AtomicU64::new(1),
            },
        );
        if let Ok(g) = self.cache_invalidator.read()
            && let Some(cb) = g.as_ref()
        {
            cb(Some(&[norm]));
        }
    }
    fn set_cache_invalidator(&self, cb: CacheInvalidator) {
        if let Ok(mut g) = self.cache_invalidator.write() {
            *g = Some(cb);
        }
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct DynamicDomainSetFactory;
impl PluginFactory for DynamicDomainSetFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "dynamic_domain_set".into(),
            name_zh: "动态学习域名集".into(),
            category: PluginCategory::Rule,
            group_zh: "域名与规则集".into(),
            description_zh: "无锁高并发运行时动态域名表，配合 learn_domain 自动记忆并联动失效旧缓存。".into(),
            default_args: serde_json::json!({ "ttl_secs": 3600, "max_entries": 4096 }),
            fields: vec![
                CatalogField {
                    key: "ttl_secs".into(),
                    label: "学习有效期 (秒)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("3600".into()),
                },
                CatalogField {
                    key: "max_entries".into(),
                    label: "最大条目数".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("4096".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: DynamicDomainSetArgs =
            serde_json::from_value(spec.args.clone()).unwrap_or(DynamicDomainSetArgs {
                ttl_secs: default_dyn_ttl(),
                max_entries: default_dyn_max(),
            });
        let entries = DashMap::new();
        if let Some(stashed) = ctx.reload_stash.learned_domains.get(&spec.tag)
            && let Ok(list) = serde_json::from_value::<Vec<LearnedDomainEntry>>(stashed.clone())
        {
            let now = unix_now();
            for item in list {
                if item.expire_at_unix > now {
                    entries.insert(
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
        Ok(BuiltPlugin::Rule(Arc::new(DynamicDomainSetRule {
            tag: spec.tag.clone(),
            ttl_secs: args.ttl_secs.clamp(60, 86400 * 7),
            max_entries: args.max_entries.clamp(64, 65536),
            entries,
            cache_invalidator: RwLock::new(None),
        })))
    }
}

// ============================================================================
// 3. domain_classifier + domain_group
// ============================================================================

#[derive(Debug, Clone, Deserialize, Serialize)]
struct ClassifierRow {
    kind: u8, // 0=keyword, 1=regex, 2=suffix, 3=exact
    value: String,
    group: u8, // 1=cn, 2=foreign
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClassifierOverrides {
    #[serde(default)]
    pub exact: HashMap<String, String>,
    #[serde(default)]
    pub suffix: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DomainClassifierArgs {
    #[serde(default)]
    rules_file: Option<String>,
    #[serde(default)]
    overrides_file: Option<String>,
    #[serde(default = "default_cn_group")]
    default_group: String,
}

fn default_cn_group() -> String {
    "cn".into()
}

#[derive(Debug, Default)]
struct ClassifierSnapshot {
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

impl ClassifierSnapshot {
    fn load(args: &DomainClassifierArgs) -> Result<Self> {
        let default_group = match args.default_group.trim().to_ascii_lowercase().as_str() {
            "cn" | "1" => 1,
            "foreign" | "2" => 2,
            other => {
                return Err(RigelError::Config(format!(
                    "domain_classifier default_group must be 'cn' or 'foreign', got '{other}'"
                )));
            }
        };
        let mut snap = Self {
            default_group,
            ..Default::default()
        };
        let mut regex_pats = Vec::new();

        if let Some(path) = args.rules_file.as_deref().filter(|s| !s.trim().is_empty())
            && Path::new(path).is_file()
        {
            let raw = std::fs::read(path)?;
            let rows: Vec<ClassifierRow> = serde_json::from_slice(&raw)
                .map_err(|e| RigelError::Config(format!("invalid rules_file '{path}': {e}")))?;
            snap.total_rules = rows.len();
            for row in rows {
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
                        Regex::new(&row.value)
                            .map_err(|e| RigelError::Config(format!("invalid regex in rules: {e}")))?;
                        regex_pats.push(row.value.clone());
                        snap.regex_meta.push((row.value, row.group));
                    }
                    _ => {}
                }
            }
        }
        if !regex_pats.is_empty() {
            snap.regex_set = Some(
                RegexSet::new(&regex_pats)
                    .map_err(|e| RigelError::Config(format!("classifier RegexSet failed: {e}")))?,
            );
        }

        if let Some(path) = args
            .overrides_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            && Path::new(path).is_file()
        {
            let raw = std::fs::read(path)?;
            let ov: ClassifierOverrides = serde_json::from_slice(&raw)
                .map_err(|e| RigelError::Config(format!("invalid overrides_file '{path}': {e}")))?;
            for (k, g) in ov.exact {
                snap.custom_exact
                    .insert(normalize_domain(&k), if g == "foreign" { 2 } else { 1 });
            }
            for (k, g) in ov.suffix {
                snap.custom_suffix
                    .insert(normalize_domain(&k), if g == "foreign" { 2 } else { 1 });
            }
        }

        Ok(snap)
    }

    fn classify(&self, domain: &str) -> (u8, &'static str, String) {
        let norm = normalize_domain(domain);
        if let Some(&g) = self.custom_exact.get(&norm) {
            return (g, "custom", norm);
        }
        let mut cursor = norm.as_str();
        loop {
            if let Some(&g) = self.custom_suffix.get(cursor) {
                return (g, "custom", cursor.to_string());
            }
            match cursor.split_once('.') {
                Some((_, rest)) => cursor = rest,
                None => break,
            }
        }
        if self.exact_cn.contains(&norm) {
            return (1, "exact", norm);
        }
        if self.exact_foreign.contains(&norm) {
            return (2, "exact", norm);
        }
        let mut cursor = norm.as_str();
        loop {
            if self.suffix_cn.contains(cursor) {
                return (1, "suffix", cursor.to_string());
            }
            if self.suffix_foreign.contains(cursor) {
                return (2, "suffix", cursor.to_string());
            }
            match cursor.split_once('.') {
                Some((_, rest)) => cursor = rest,
                None => break,
            }
        }
        for (kw, g) in &self.keywords {
            if norm.contains(kw.as_str()) {
                return (*g, "keyword", kw.clone());
            }
        }
        if let Some(set) = &self.regex_set
            && let Some(idx) = set.matches(&norm).into_iter().next()
            && let Some((pat, g)) = self.regex_meta.get(idx)
        {
            return (*g, "regex", pat.clone());
        }
        (
            self.default_group,
            "default",
            if self.default_group == 2 {
                "default-foreign".into()
            } else {
                "default-cn".into()
            },
        )
    }
}

pub struct DomainClassifierRule {
    tag: String,
    args: DomainClassifierArgs,
    snapshot: ArcSwap<ClassifierSnapshot>,
    write_lock: Mutex<()>,
    cache_invalidator: RwLock<Option<CacheInvalidator>>,
}

impl std::fmt::Debug for DomainClassifierRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainClassifierRule")
            .field("tag", &self.tag)
            .finish()
    }
}

impl DomainClassifierRule {
    pub fn summary(&self) -> serde_json::Value {
        let s = self.snapshot.load();
        serde_json::json!({
            "tag": self.tag,
            "default_group": if s.default_group == 2 { "foreign" } else { "cn" },
            "total_rules": s.total_rules,
            "custom_exact_count": s.custom_exact.len(),
            "custom_suffix_count": s.custom_suffix.len(),
        })
    }

    pub fn read_overrides(&self) -> Result<ClassifierOverrides> {
        let Some(path) = self.args.overrides_file.as_deref() else {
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
        let Some(path) = self.args.overrides_file.as_deref() else {
            return Err(RigelError::Config("overrides_file is not configured".into()));
        };
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_vec_pretty(&ov)
            .map_err(|e| RigelError::Runtime(e.to_string()))?;
        let tmp = format!("{path}.tmp.{}", std::process::id());
        std::fs::write(&tmp, &content)?;
        std::fs::rename(&tmp, path)?;
        let reloaded = ClassifierSnapshot::load(&self.args)?;
        self.snapshot.store(Arc::new(reloaded));
        if let Ok(g) = self.cache_invalidator.read()
            && let Some(cb) = g.as_ref()
        {
            cb(None);
        }
        Ok(ov)
    }
}

impl RulePlugin for DomainClassifierRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "domain_classifier"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let d = ctx.qname_normalized();
        !d.is_empty() && self.snapshot.load().classify(d).0 == 2
    }
    fn classify_group(&self, domain: &str) -> Option<(u8, &'static str, String)> {
        Some(self.snapshot.load().classify(domain))
    }
    fn set_cache_invalidator(&self, cb: CacheInvalidator) {
        if let Ok(mut g) = self.cache_invalidator.write() {
            *g = Some(cb);
        }
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct DomainClassifierFactory;
impl PluginFactory for DomainClassifierFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "domain_classifier".into(),
            name_zh: "国内外域名分类库".into(),
            category: PluginCategory::Rule,
            group_zh: "域名与规则集".into(),
            description_zh: "加载国内外规则库与自定义覆盖表，输出 cn / foreign 归属分组，配合 domain_group 编排分流。".into(),
            default_args: serde_json::json!({
                "rules_file": "",
                "overrides_file": "",
                "default_group": "cn"
            }),
            fields: vec![
                CatalogField {
                    key: "default_group".into(),
                    label: "未命中默认归属".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("cn".into(), "国内 (cn)".into()),
                        ("foreign".into(), "国外 (foreign)".into()),
                    ],
                    placeholder: None,
                },
                CatalogField {
                    key: "rules_file".into(),
                    label: "规则库 JSON 路径".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("/etc/rigel/rules.json".into()),
                },
                CatalogField {
                    key: "overrides_file".into(),
                    label: "自定义覆盖 JSON 路径".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("/etc/rigel/overrides.json".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: DomainClassifierArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("domain_classifier '{}': {e}", spec.tag)))?;
        let snap = ClassifierSnapshot::load(&args)?;
        Ok(BuiltPlugin::Rule(Arc::new(DomainClassifierRule {
            tag: spec.tag.clone(),
            args,
            snapshot: ArcSwap::from_pointee(snap),
            write_lock: Mutex::new(()),
            cache_invalidator: RwLock::new(None),
        })))
    }
}

// domain_group matcher
#[derive(Debug, Deserialize)]
struct DomainGroupArgs {
    classifier: String,
    group: String,
}

#[derive(Debug)]
struct DomainGroupRule {
    tag: String,
    classifier: Arc<dyn RulePlugin>,
    target_group: u8,
}

impl RulePlugin for DomainGroupRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "domain_group"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let domain = ctx.qname_normalized();
        if domain.is_empty() {
            return false;
        }
        if let Some((group, source, rule)) = self.classifier.classify_group(domain)
            && group == self.target_group
        {
            ctx.route_label = Some(format!(
                "{}:{source}:{rule}",
                if group == 2 { "foreign" } else { "cn" }
            ));
            return true;
        }
        false
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct DomainGroupFactory;
impl PluginFactory for DomainGroupFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "domain_group".into(),
            name_zh: "域名分组判定".into(),
            category: PluginCategory::Rule,
            group_zh: "域名与规则集".into(),
            description_zh: "查询指定 domain_classifier 实例，判断域名属于国内 (cn) 还是国外 (foreign)。".into(),
            default_args: serde_json::json!({ "classifier": "domain_rules", "group": "foreign" }),
            fields: vec![
                CatalogField {
                    key: "classifier".into(),
                    label: "分类库实例".into(),
                    kind: "plugin_ref".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("domain_rules".into()),
                },
                CatalogField {
                    key: "group".into(),
                    label: "目标分组".into(),
                    kind: "select".into(),
                    required: true,
                    options: vec![
                        ("cn".into(), "国内 (cn)".into()),
                        ("foreign".into(), "国外 (foreign)".into()),
                    ],
                    placeholder: None,
                },
            ],
            supports_inline_rule: true,
        }
    }

    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: DomainGroupArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("domain_group '{}': {e}", spec.tag)))?;
        Ok(vec![DependencyEdge {
            source: spec.tag.clone(),
            field: "classifier".into(),
            target: args.classifier.trim_start_matches('$').to_string(),
            expected_category: PluginCategory::Rule,
        }])
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: DomainGroupArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("domain_group '{}': {e}", spec.tag)))?;
        let target_group = parse_group_code(&args.group)?;
        let classifier = ctx.rule(args.classifier.trim_start_matches('$'))?;
        Ok(BuiltPlugin::Rule(Arc::new(DomainGroupRule {
            tag: spec.tag.clone(),
            classifier,
            target_group,
        })))
    }

    fn build_inline_rule(&self, expr: &str, ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut parts = expr.split_whitespace();
        let cls_tag = parts
            .next()
            .ok_or_else(|| RigelError::Config("domain_group expects '$classifier <cn|foreign>'".into()))?
            .trim_start_matches('$');
        let group_str = parts
            .next()
            .ok_or_else(|| RigelError::Config("domain_group expects group 'cn' or 'foreign'".into()))?;
        let target_group = parse_group_code(group_str)?;
        let classifier = ctx.rule(cls_tag)?;
        Ok(Arc::new(DomainGroupRule {
            tag: format!("inline:domain_group:{cls_tag}:{group_str}"),
            classifier,
            target_group,
        }))
    }
}

fn parse_group_code(raw: &str) -> Result<u8> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cn" | "1" => Ok(1),
        "foreign" | "2" => Ok(2),
        other => Err(RigelError::Config(format!(
            "domain_group group must be 'cn' or 'foreign', got '{other}'"
        ))),
    }
}

// ============================================================================
// 4. adguard_rule (strict DNS modifiers, $badfilter, $denyallow, hosts, wildcards,
//    ETag/304 streaming 32MiB cap, periodic auto-sync + cache invalidation)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdGuardSubscription {
    #[serde(default)]
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub update_interval_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}
fn default_sub_interval() -> u64 {
    86_400
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AdGuardArgs {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub subscriptions: Vec<AdGuardSubscription>,
    #[serde(default)]
    pub subscription_dir: Option<String>,
    #[serde(default = "default_sub_interval")]
    pub update_interval_secs: u64,
}

#[derive(Debug, Clone)]
struct ConditionalAdRule {
    domain: String,
    is_suffix: bool,
    include_types: Vec<RecordType>,
    exclude_types: Vec<RecordType>,
    denyallow: Vec<String>,
}

#[derive(Debug, Default)]
struct AdGuardBucket {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    regex_patterns: Vec<String>,
    regex_set: Option<RegexSet>,
    cond_rules: Vec<ConditionalAdRule>,
}

impl AdGuardBucket {
    fn add(
        &mut self,
        pattern: &str,
        include_types: Vec<RecordType>,
        exclude_types: Vec<RecordType>,
        denyallow: Vec<String>,
    ) -> bool {
        let has_cond = !include_types.is_empty() || !exclude_types.is_empty() || !denyallow.is_empty();

        if has_cond {
            if let Some(rest) = pattern.strip_prefix("||") {
                let d = normalize_domain(rest.trim_end_matches('^').trim_end_matches('/'));
                if !d.is_empty() && !d.contains('*') && !d.contains('/') {
                    self.cond_rules.push(ConditionalAdRule {
                        domain: d,
                        is_suffix: true,
                        include_types,
                        exclude_types,
                        denyallow,
                    });
                    return true;
                }
            } else if !pattern.contains('*') && !pattern.contains('/') {
                let d = normalize_domain(pattern.trim_matches('|').trim_matches('^'));
                if !d.is_empty() {
                    self.cond_rules.push(ConditionalAdRule {
                        domain: d,
                        is_suffix: false,
                        include_types,
                        exclude_types,
                        denyallow,
                    });
                    return true;
                }
            }
            return false;
        }

        // Pure `/regex/` rule
        if pattern.starts_with('/') && pattern.ends_with('/') && pattern.len() > 2 {
            let pat = format!("(?i){}", &pattern[1..pattern.len() - 1]);
            if Regex::new(&pat).is_ok() {
                self.regex_patterns.push(pat);
                return true;
            }
            return false;
        }

        // Domain suffix rule `||example.com^`
        if let Some(rest) = pattern.strip_prefix("||") {
            let domain = rest.trim_end_matches('^').trim_end_matches('/');
            if domain.is_empty() || domain.contains('/') {
                return false;
            }
            if domain.contains('*') {
                // Convert wildcard `||ads.*.example.com^` into anchored regex.
                let escaped = regex::escape(&normalize_domain(domain)).replace(r"\*", "[^.]+");
                let pat = format!(r"(?i)(^|\.){escaped}$");
                if Regex::new(&pat).is_ok() {
                    self.regex_patterns.push(pat);
                    return true;
                }
                return false;
            }
            let d = normalize_domain(domain);
            if !d.is_empty() {
                self.suffix.insert(d);
                return true;
            }
            return false;
        }

        // Wildcard exact/substring rule without path (`*.ads.com` or `ad*.example.com`)
        if pattern.contains('*') && !pattern.contains('/') {
            let clean = pattern.trim_matches('|').trim_matches('^');
            let escaped = regex::escape(&normalize_domain(clean)).replace(r"\*", ".*");
            let pat = format!(r"(?i)^{escaped}$");
            if Regex::new(&pat).is_ok() {
                self.regex_patterns.push(pat);
                return true;
            }
            return false;
        }

        if !pattern.contains('/') && !pattern.contains('$') {
            let d = normalize_domain(pattern.trim_matches('|').trim_matches('^'));
            if !d.is_empty() && d.contains('.') {
                self.exact.insert(d);
                return true;
            }
        }
        false
    }

    fn finalize(&mut self) {
        if !self.regex_patterns.is_empty() {
            self.regex_set = RegexSet::new(&self.regex_patterns).ok();
        }
    }

    fn matches(&self, domain: &str, qtype: Option<RecordType>) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }
        if self.exact.contains(&norm) || self.suffix.contains(&norm) {
            return true;
        }
        let mut cursor = norm.as_str();
        while let Some((_, rest)) = cursor.split_once('.') {
            if self.suffix.contains(rest) {
                return true;
            }
            cursor = rest;
        }
        for rule in &self.cond_rules {
            let dom_hit = if rule.is_suffix {
                domain_matches_suffix(&norm, &rule.domain)
            } else {
                norm == rule.domain
            };
            if !dom_hit {
                continue;
            }
            // `$denyallow`: exempt listed domains/subdomains from this block rule.
            if rule
                .denyallow
                .iter()
                .any(|ex| domain_matches_suffix(&norm, ex))
            {
                continue;
            }
            // `$dnstype`: handle positive and negated query types.
            if !rule.include_types.is_empty() {
                let Some(qt) = qtype else { continue };
                if !rule.include_types.contains(&qt) {
                    continue;
                }
            }
            if !rule.exclude_types.is_empty()
                && let Some(qt) = qtype
                && rule.exclude_types.contains(&qt)
            {
                continue;
            }
            return true;
        }
        self.regex_set
            .as_ref()
            .is_some_and(|set| set.is_match(&norm))
    }
}

#[derive(Debug, Default)]
struct AdGuardSnapshot {
    important_exceptions: AdGuardBucket,
    important_blocks: AdGuardBucket,
    exceptions: AdGuardBucket,
    blocks: AdGuardBucket,
    total_lines: usize,
    supported_rules: usize,
    loaded_at_unix: u64,
}

fn parse_hosts_block_line(line: &str) -> Option<Vec<String>> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let ip: IpAddr = first.parse().ok()?;
    // Standard adblock hosts entries use 0.0.0.0, 127.0.0.1, ::, or ::1.
    if !ip.is_unspecified() && !ip.is_loopback() {
        return None;
    }
    let mut domains = Vec::new();
    for tok in parts {
        if tok.starts_with('#') {
            break;
        }
        let d = normalize_domain(tok);
        if !d.is_empty()
            && d != "localhost"
            && d != "localhost.localdomain"
            && d != "broadcasthost"
            && d.contains('.')
        {
            domains.push(d);
        }
    }
    (!domains.is_empty()).then_some(domains)
}

fn canonical_badfilter_key(is_exception: bool, pattern: &str, kept_mods: &[String]) -> String {
    let mut mods = kept_mods.to_vec();
    mods.sort();
    format!(
        "{}|{}|{}",
        if is_exception { "@@" } else { "" },
        pattern.trim().to_ascii_lowercase(),
        mods.join(",")
    )
}

fn compile_adguard_lines<'a>(lines: impl Iterator<Item = &'a str>) -> AdGuardSnapshot {
    let mut snap = AdGuardSnapshot {
        loaded_at_unix: unix_now(),
        ..Default::default()
    };

    struct ParsedRule {
        is_exception: bool,
        important: bool,
        pattern: String,
        include_types: Vec<RecordType>,
        exclude_types: Vec<RecordType>,
        denyallow: Vec<String>,
        cancel_key: String,
    }

    let mut badfilters: HashSet<String> = HashSet::new();
    let mut parsed_rules: Vec<ParsedRule> = Vec::new();

    // Pass 1: parse lines, reject unknown/non-DNS modifiers, collect `$badfilter` cancellations.
    for raw in lines {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
            continue;
        }
        snap.total_lines += 1;

        // Hosts-file format (`0.0.0.0 ads.example.com`)
        if let Some(host_domains) = parse_hosts_block_line(line) {
            for d in host_domains {
                if snap.blocks.exact.insert(d) {
                    snap.supported_rules += 1;
                }
            }
            continue;
        }

        let (is_exception, body) = if let Some(rest) = line.strip_prefix("@@") {
            (true, rest)
        } else {
            (false, line)
        };
        let (pattern, modifiers) = match body.split_once('$') {
            Some((p, m)) => (p.trim(), Some(m.trim())),
            None => (body.trim(), None),
        };
        if pattern.is_empty() {
            continue;
        }

        let mut important = false;
        let mut is_badfilter = false;
        let mut include_types = Vec::new();
        let mut exclude_types = Vec::new();
        let mut denyallow = Vec::new();
        let mut kept_mods = Vec::new();
        let mut unsupported = false;

        if let Some(mods) = modifiers {
            for token in mods.split(',') {
                let t = token.trim();
                if t.is_empty() {
                    continue;
                }
                if t == "important" {
                    important = true;
                    kept_mods.push("important".to_string());
                } else if t == "badfilter" {
                    is_badfilter = true;
                } else if let Some(dt) = t.strip_prefix("dnstype=") {
                    kept_mods.push(t.to_ascii_lowercase());
                    for part in dt.split('|') {
                        let p = part.trim();
                        if let Some(neg) = p.strip_prefix('~') {
                            if let Ok(rt) = neg.to_ascii_uppercase().parse::<RecordType>() {
                                exclude_types.push(rt);
                            } else {
                                unsupported = true;
                            }
                        } else if let Ok(rt) = p.to_ascii_uppercase().parse::<RecordType>() {
                            include_types.push(rt);
                        } else {
                            unsupported = true;
                        }
                    }
                } else if let Some(da) = t.strip_prefix("denyallow=") {
                    kept_mods.push(t.to_ascii_lowercase());
                    for part in da.split('|') {
                        let d = normalize_domain(part);
                        if !d.is_empty() {
                            denyallow.push(d);
                        }
                    }
                } else {
                    // Strict unknown-modifier rejection (`B07`): never treat browser HTTP rules
                    // (`$third-party`, `$script`, `$domain=...`, `$dnsrewrite=...`) as whole-domain DNS blocks!
                    unsupported = true;
                    break;
                }
            }
        }
        if unsupported {
            continue;
        }

        let cancel_key = canonical_badfilter_key(is_exception, pattern, &kept_mods);
        if is_badfilter {
            badfilters.insert(cancel_key);
            continue;
        }

        parsed_rules.push(ParsedRule {
            is_exception,
            important,
            pattern: pattern.to_string(),
            include_types,
            exclude_types,
            denyallow,
            cancel_key,
        });
    }

    // Pass 2: insert non-cancelled rules into appropriate precedence buckets.
    for rule in parsed_rules {
        if badfilters.contains(&rule.cancel_key) {
            continue;
        }
        let bucket = match (rule.is_exception, rule.important) {
            (true, true) => &mut snap.important_exceptions,
            (false, true) => &mut snap.important_blocks,
            (true, false) => &mut snap.exceptions,
            (false, false) => &mut snap.blocks,
        };
        if bucket.add(
            &rule.pattern,
            rule.include_types,
            rule.exclude_types,
            rule.denyallow,
        ) {
            snap.supported_rules += 1;
        }
    }

    snap.important_exceptions.finalize();
    snap.important_blocks.finalize();
    snap.exceptions.finalize();
    snap.blocks.finalize();
    snap
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionStatus {
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub update_interval_secs: u64,
    pub cached: bool,
    pub cached_bytes: u64,
    pub rule_count: Option<usize>,
    pub last_sync_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct SubRuntimeMeta {
    last_sync_unix: Option<u64>,
    rule_count: Option<usize>,
    last_error: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
}

pub struct AdGuardRulePlugin {
    tag: String,
    args: AdGuardArgs,
    snapshot: Arc<ArcSwap<AdGuardSnapshot>>,
    checked_total: AtomicU64,
    blocked_total: AtomicU64,
    sub_state: Arc<Mutex<HashMap<String, SubRuntimeMeta>>>,
    sync_lock: Arc<tokio::sync::Mutex<()>>,
    cache_invalidator: Arc<RwLock<Option<CacheInvalidator>>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl std::fmt::Debug for AdGuardRulePlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdGuardRulePlugin")
            .field("tag", &self.tag)
            .finish()
    }
}

impl AdGuardRulePlugin {
    fn sub_dir_for(args: &AdGuardArgs) -> PathBuf {
        if let Some(dir) = args.subscription_dir.as_deref().filter(|s| !s.trim().is_empty()) {
            return PathBuf::from(dir.trim());
        }
        PathBuf::from("/var/tmp/rigel-adguard-subs")
    }

    fn sub_cache_path_for(args: &AdGuardArgs, url: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(url.as_bytes());
        let hex = hex::encode(hasher.finalize());
        Self::sub_dir_for(args).join(format!("sub-{}.txt", &hex[..16]))
    }

    fn rebuild_snapshot_for(args: &AdGuardArgs) -> AdGuardSnapshot {
        let mut all_lines = Vec::new();
        for r in &args.rules {
            all_lines.push(r.clone());
        }
        for path in &args.files {
            match std::fs::read_to_string(path) {
                Ok(text) => all_lines.extend(text.lines().map(ToOwned::to_owned)),
                Err(e) => warn!(path = %path, error = %e, "adguard_rule could not read local file"),
            }
        }
        for sub in &args.subscriptions {
            if !sub.enabled {
                continue;
            }
            let p = Self::sub_cache_path_for(args, &sub.url);
            if let Ok(text) = std::fs::read_to_string(&p) {
                all_lines.extend(text.lines().map(ToOwned::to_owned));
            }
        }
        compile_adguard_lines(all_lines.iter().map(String::as_str))
    }

    pub fn evaluate(&self, domain: &str, qtype: Option<RecordType>) -> (bool, &'static str) {
        self.checked_total.fetch_add(1, Ordering::Relaxed);
        let s = self.snapshot.load();
        if s.important_exceptions.matches(domain, qtype) {
            return (false, "important_exception");
        }
        if s.important_blocks.matches(domain, qtype) {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
            return (true, "important_block");
        }
        if s.exceptions.matches(domain, qtype) {
            return (false, "exception");
        }
        if s.blocks.matches(domain, qtype) {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
            return (true, "block");
        }
        (false, "none")
    }

    pub fn is_important_block(&self, domain: &str, qtype: Option<RecordType>) -> bool {
        let s = self.snapshot.load();
        !s.important_exceptions.matches(domain, qtype) && s.important_blocks.matches(domain, qtype)
    }

    pub fn summary(&self) -> serde_json::Value {
        let s = self.snapshot.load();
        serde_json::json!({
            "tag": self.tag,
            "total_lines": s.total_lines,
            "supported_rules": s.supported_rules,
            "loaded_at_unix": s.loaded_at_unix,
            "checked_total": self.checked_total.load(Ordering::Relaxed),
            "blocked_total": self.blocked_total.load(Ordering::Relaxed),
            "inline_rules_count": self.args.rules.len(),
            "local_files_count": self.args.files.len(),
            "subscriptions_count": self.args.subscriptions.len(),
        })
    }

    pub fn subscriptions_view(&self) -> Vec<SubscriptionStatus> {
        let st = self.sub_state.lock().unwrap_or_else(|e| e.into_inner());
        self.args
            .subscriptions
            .iter()
            .map(|sub| {
                let p = Self::sub_cache_path_for(&self.args, &sub.url);
                let meta = std::fs::metadata(&p).ok();
                let runtime_st = st.get(&sub.url);
                SubscriptionStatus {
                    name: if sub.name.is_empty() {
                        sub.url.clone()
                    } else {
                        sub.name.clone()
                    },
                    url: sub.url.clone(),
                    enabled: sub.enabled,
                    update_interval_secs: sub
                        .update_interval_secs
                        .unwrap_or(self.args.update_interval_secs),
                    cached: meta.is_some(),
                    cached_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    rule_count: runtime_st.and_then(|x| x.rule_count),
                    last_sync_unix: runtime_st.and_then(|x| x.last_sync_unix),
                    last_error: runtime_st.and_then(|x| x.last_error.clone()),
                }
            })
            .collect()
    }

    async fn sync_subscriptions_inner(
        args: &AdGuardArgs,
        snapshot: &ArcSwap<AdGuardSnapshot>,
        sub_state: &Mutex<HashMap<String, SubRuntimeMeta>>,
        sync_lock: &tokio::sync::Mutex<()>,
        cache_invalidator: &RwLock<Option<CacheInvalidator>>,
        filter_url: Option<&str>,
    ) -> (usize, usize, Vec<serde_json::Value>) {
        let _guard = sync_lock.lock().await;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .use_rustls_tls()
            .build()
            .unwrap_or_default();
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut items = Vec::new();
        let mut any_updated = false;

        for sub in &args.subscriptions {
            if !sub.enabled {
                continue;
            }
            if let Some(target) = filter_url
                && sub.url != target
            {
                continue;
            }
            let (prev_etag, prev_lm) = {
                let g = sub_state.lock().unwrap_or_else(|e| e.into_inner());
                g.get(&sub.url)
                    .map(|m| (m.etag.clone(), m.last_modified.clone()))
                    .unwrap_or((None, None))
            };

            enum DownloadOutcome {
                NotModified,
                Updated {
                    bytes: usize,
                    rules: usize,
                    etag: Option<String>,
                    last_modified: Option<String>,
                },
            }

            let res: std::result::Result<DownloadOutcome, String> = async {
                let parsed = url::Url::parse(&sub.url)
                    .map_err(|e| format!("invalid subscription URL: {e}"))?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(format!("unsupported scheme '{}'", parsed.scheme()));
                }
                let mut req = client.get(&sub.url);
                if let Some(etag) = prev_etag.as_deref() {
                    req = req.header(reqwest::header::IF_NONE_MATCH, etag);
                }
                if let Some(lm) = prev_lm.as_deref() {
                    req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
                }
                let mut resp = req
                    .send()
                    .await
                    .map_err(|e| format!("download failed: {e}"))?;
                if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
                    return Ok(DownloadOutcome::NotModified);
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

                // Stream body capped at 32 MiB (`G08`).
                let mut body = Vec::new();
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|e| format!("read body failed: {e}"))?
                {
                    if body.len() + chunk.len() > MAX_ADGUARD_SUB_BYTES {
                        return Err("subscription exceeded 32 MiB size limit".into());
                    }
                    body.extend_from_slice(&chunk);
                }
                if body.is_empty() {
                    return Err("empty rule list".into());
                }
                let text = std::str::from_utf8(&body)
                    .map_err(|_| "response is not valid UTF-8".to_string())?;
                let head = text
                    .trim_start()
                    .get(..256)
                    .unwrap_or(text.trim_start())
                    .to_ascii_lowercase();
                if head.starts_with("<!doctype html") || head.starts_with("<html") {
                    return Err("downloaded HTML error page instead of rules".into());
                }
                let check = compile_adguard_lines(text.lines());
                if check.supported_rules == 0 {
                    return Err("0 valid AdGuard rules compiled".into());
                }
                let path = Self::sub_cache_path_for(args, &sub.url);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            parent,
                            std::fs::Permissions::from_mode(0o700),
                        );
                    }
                }
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), nanos));
                std::fs::write(&tmp, &body).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
                }
                std::fs::rename(&tmp, &path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                })?;
                Ok(DownloadOutcome::Updated {
                    bytes: body.len(),
                    rules: check.supported_rules,
                    etag,
                    last_modified,
                })
            }
            .await;

            let now = unix_now();
            match res {
                Ok(DownloadOutcome::NotModified) => {
                    succeeded += 1;
                    let mut g = sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = g.entry(sub.url.clone()).or_default();
                    entry.last_sync_unix = Some(now);
                    entry.last_error = None;
                    items.push(serde_json::json!({
                        "url": sub.url, "ok": true, "not_modified": true
                    }));
                }
                Ok(DownloadOutcome::Updated {
                    bytes,
                    rules,
                    etag,
                    last_modified,
                }) => {
                    succeeded += 1;
                    any_updated = true;
                    let mut g = sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    g.insert(
                        sub.url.clone(),
                        SubRuntimeMeta {
                            last_sync_unix: Some(now),
                            rule_count: Some(rules),
                            last_error: None,
                            etag,
                            last_modified,
                        },
                    );
                    items.push(serde_json::json!({
                        "url": sub.url, "ok": true, "bytes": bytes, "supported_rules": rules
                    }));
                }
                Err(err) => {
                    failed += 1;
                    let mut g = sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = g.entry(sub.url.clone()).or_default();
                    entry.last_error = Some(err.clone());
                    items.push(serde_json::json!({
                        "url": sub.url, "ok": false, "error": err
                    }));
                }
            }
        }

        if any_updated {
            let next = Self::rebuild_snapshot_for(args);
            snapshot.store(Arc::new(next));
            if let Ok(g) = cache_invalidator.read()
                && let Some(cb) = g.as_ref()
            {
                cb(None);
            }
        }

        (succeeded, failed, items)
    }

    pub async fn sync_subscriptions(&self, filter_url: Option<&str>) -> serde_json::Value {
        let (succeeded, failed, items) = Self::sync_subscriptions_inner(
            &self.args,
            &self.snapshot,
            &self.sub_state,
            &self.sync_lock,
            &self.cache_invalidator,
            filter_url,
        )
        .await;
        serde_json::json!({
            "succeeded": succeeded,
            "failed": failed,
            "results": items,
            "summary": self.summary(),
        })
    }
}

impl RulePlugin for AdGuardRulePlugin {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "adguard_rule"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let d = ctx.qname_normalized();
        if d.is_empty() {
            return false;
        }
        let (blocked, _) = self.evaluate(d, ctx.first_qtype());
        blocked
    }
    fn matches_domain(&self, domain: &str) -> bool {
        self.evaluate(domain, None).0
    }
    fn matches_question(&self, query: &Query) -> bool {
        let d = normalize_domain(&query.name().to_ascii());
        self.evaluate(&d, Some(query.query_type())).0
    }
    fn is_explicitly_allowed(&self, domain: &str) -> bool {
        let s = self.snapshot.load();
        s.important_exceptions.matches(domain, None) || s.exceptions.matches(domain, None)
    }
    fn set_cache_invalidator(&self, cb: CacheInvalidator) {
        if let Ok(mut g) = self.cache_invalidator.write() {
            *g = Some(cb);
        }
    }
    fn start_background(&self) {
        let enabled_subs = self.args.subscriptions.iter().any(|s| s.enabled);
        if !enabled_subs || self.args.update_interval_secs == 0 {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let args = self.args.clone();
        let snapshot = self.snapshot.clone();
        let sub_state = self.sub_state.clone();
        let sync_lock = self.sync_lock.clone();
        let invalidator = self.cache_invalidator.clone();
        let running = self.running.clone();
        let stop = self.stop_notify.clone();
        let tag = self.tag.clone();

        // Check every 60s which subscriptions are due based on per-subscription intervals.
        handle.spawn(async move {
            let check_tick = Duration::from_secs(60);
            while running.load(Ordering::Acquire) {
                let now = unix_now();
                let mut due_urls = Vec::new();
                {
                    let g = sub_state.lock().unwrap_or_else(|e| e.into_inner());
                    for sub in &args.subscriptions {
                        if !sub.enabled {
                            continue;
                        }
                        let interval = sub
                            .update_interval_secs
                            .unwrap_or(args.update_interval_secs)
                            .max(300);
                        let last = g
                            .get(&sub.url)
                            .and_then(|m| m.last_sync_unix)
                            .or_else(|| {
                                std::fs::metadata(Self::sub_cache_path_for(&args, &sub.url))
                                    .ok()
                                    .and_then(|m| m.modified().ok())
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                    .map(|d| d.as_secs())
                            })
                            .unwrap_or(0);
                        if now.saturating_sub(last) >= interval {
                            due_urls.push(sub.url.clone());
                        }
                    }
                }
                for url in due_urls {
                    if !running.load(Ordering::Acquire) {
                        break;
                    }
                    debug!(rule = %tag, url = %url, "scheduled AdGuard subscription refresh");
                    let (ok, fail, _) = Self::sync_subscriptions_inner(
                        &args,
                        &snapshot,
                        &sub_state,
                        &sync_lock,
                        &invalidator,
                        Some(&url),
                    )
                    .await;
                    if ok > 0 || fail > 0 {
                        info!(rule = %tag, url = %url, ok, fail, "scheduled AdGuard sync finished");
                    }
                }
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(check_tick) => {}
                }
            }
        });
    }
    fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct AdGuardRuleFactory;
impl PluginFactory for AdGuardRuleFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "adguard_rule".into(),
            name_zh: "AdGuard 拦截规则".into(),
            category: PluginCategory::Rule,
            group_zh: "域名与规则集".into(),
            description_zh: "支持 AdGuard 语法（||domain^、@@例外、$important、正负 $dnstype、$denyallow、$badfilter、hosts 与通配符）及定时自动更新。".into(),
            default_args: serde_json::json!({
                "rules": [],
                "files": [],
                "subscriptions": [],
                "update_interval_secs": 86400
            }),
            fields: vec![
                CatalogField {
                    key: "rules".into(),
                    label: "内联规则".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("||ads.example.com^".into()),
                },
                CatalogField {
                    key: "files".into(),
                    label: "本地规则文件".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("/etc/rigel/adguard.txt".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: AdGuardArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("adguard_rule '{}': {e}", spec.tag)))?;
        let initial = AdGuardRulePlugin::rebuild_snapshot_for(&args);
        Ok(BuiltPlugin::Rule(Arc::new(AdGuardRulePlugin {
            tag: spec.tag.clone(),
            args,
            snapshot: Arc::new(ArcSwap::from_pointee(initial)),
            checked_total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            sub_state: Arc::new(Mutex::new(HashMap::new())),
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            cache_invalidator: Arc::new(RwLock::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })))
    }
}

// ============================================================================
// 5. qname & qname_feature
// ============================================================================

#[derive(Debug)]
struct QnameRule {
    tag: String,
    matcher: DomainMatcherSet,
}

impl RulePlugin for QnameRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "qname"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let d = ctx.qname_normalized();
        !d.is_empty() && self.matcher.is_match(d)
    }
    fn matches_domain(&self, domain: &str) -> bool {
        self.matcher.is_match(domain)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct QnameFactory;
impl PluginFactory for QnameFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "qname".into(),
            name_zh: "单条域名匹配".into(),
            category: PluginCategory::Rule,
            group_zh: "域名与规则集".into(),
            description_zh: "轻量匹配请求域名，支持内联表达式（如 qname suffix:lan full:router.local）。".into(),
            default_args: serde_json::json!({ "rules": ["suffix:local"] }),
            fields: vec![CatalogField {
                key: "rules".into(),
                label: "域名表达式".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("suffix:home.arpa".into()),
            }],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: DomainSetArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("qname '{}': {e}", spec.tag)))?;
        let mut matcher = DomainMatcherSet::default();
        for r in &args.rules {
            matcher.add_rule_line(r)?;
        }
        matcher.compile()?;
        Ok(BuiltPlugin::Rule(Arc::new(QnameRule {
            tag: spec.tag.clone(),
            matcher,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut matcher = DomainMatcherSet::default();
        for token in expr.split_whitespace() {
            matcher.add_rule_line(token)?;
        }
        matcher.compile()?;
        Ok(Arc::new(QnameRule {
            tag: format!("inline:qname:{expr}"),
            matcher,
        }))
    }
}

#[derive(Debug, Deserialize, Default)]
struct QnameFeatureArgs {
    #[serde(default)]
    single_label: Option<bool>,
    #[serde(default)]
    punycode: Option<bool>,
    #[serde(default)]
    special_lan_tld: Option<bool>,
    #[serde(default)]
    min_labels: Option<usize>,
    #[serde(default)]
    max_length: Option<usize>,
    #[serde(default)]
    min_length: Option<usize>,
}

#[derive(Debug)]
struct QnameFeatureRule {
    tag: String,
    args: QnameFeatureArgs,
}

impl RulePlugin for QnameFeatureRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "qname_feature"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let d = ctx.qname_normalized();
        if d.is_empty() {
            return false;
        }
        let labels: Vec<&str> = d.split('.').collect();
        if let Some(want) = self.args.single_label
            && (labels.len() == 1) != want
        {
            return false;
        }
        if let Some(want) = self.args.punycode
            && labels.iter().any(|l| l.starts_with("xn--")) != want
        {
            return false;
        }
        if let Some(want) = self.args.special_lan_tld {
            let is_lan = d == "local"
                || d.ends_with(".local")
                || d == "lan"
                || d.ends_with(".lan")
                || d == "home.arpa"
                || d.ends_with(".home.arpa");
            if is_lan != want {
                return false;
            }
        }
        if let Some(min_l) = self.args.min_labels
            && labels.len() < min_l
        {
            return false;
        }
        if let Some(min_len) = self.args.min_length
            && d.len() < min_len
        {
            return false;
        }
        if let Some(max_len) = self.args.max_length
            && d.len() > max_len
        {
            return false;
        }
        true
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct QnameFeatureFactory;
impl PluginFactory for QnameFeatureFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "qname_feature".into(),
            name_zh: "域名形态特征".into(),
            category: PluginCategory::Rule,
            group_zh: "域名与规则集".into(),
            description_zh: "按单标签短主机名（如 nas）、.home.arpa/.local、Punycode (xn--) 或长度/层数匹配。".into(),
            default_args: serde_json::json!({ "single_label": true }),
            fields: vec![
                CatalogField {
                    key: "single_label".into(),
                    label: "单标签短域名".into(),
                    kind: "boolean".into(),
                    required: false,
                    options: vec![],
                    placeholder: None,
                },
                CatalogField {
                    key: "special_lan_tld".into(),
                    label: "局域网专用后缀 (.local/.lan/.home.arpa)".into(),
                    kind: "boolean".into(),
                    required: false,
                    options: vec![],
                    placeholder: None,
                },
                CatalogField {
                    key: "punycode".into(),
                    label: "Punycode (xn--)".into(),
                    kind: "boolean".into(),
                    required: false,
                    options: vec![],
                    placeholder: None,
                },
            ],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: QnameFeatureArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("qname_feature '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(QnameFeatureRule {
            tag: spec.tag.clone(),
            args,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut args = QnameFeatureArgs::default();
        for token in expr.split_whitespace() {
            match token.to_ascii_lowercase().as_str() {
                "single_label" => args.single_label = Some(true),
                "punycode" => args.punycode = Some(true),
                "lan" | "special_lan_tld" => args.special_lan_tld = Some(true),
                other => {
                    return Err(RigelError::Config(format!(
                        "unknown qname_feature token '{other}'"
                    )));
                }
            }
        }
        Ok(Arc::new(QnameFeatureRule {
            tag: format!("inline:qname_feature:{expr}"),
            args,
        }))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(DomainSetFactory));
    registry.register(Arc::new(DynamicDomainSetFactory));
    registry.register(Arc::new(DomainClassifierFactory));
    registry.register(Arc::new(DomainGroupFactory));
    registry.register(Arc::new(AdGuardRuleFactory));
    registry.register(Arc::new(QnameFactory));
    registry.register(Arc::new(QnameFeatureFactory));
}
