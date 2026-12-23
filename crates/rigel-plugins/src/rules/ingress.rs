use std::any::Any;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ahash::{AHashMap, RandomState};
use rigel_core::{
    BuiltPlugin, CatalogField, PluginCategory, PluginFactory, PluginInitCtx, PluginMeta,
    PluginRegistry, PluginSpec, Protocol, QueryContext, Result, RigelError, RulePlugin,
};
use rigel_proto::{
    DNSClass, EdnsCode, IpPrefixTable, RecordType, ecs_privacy_zero, extract_ecs, mask_ip,
    request_do_bit,
};
use serde::Deserialize;

use crate::actions::rewrite::parse_ptr_ip_local;

fn build_ip_table(items: &[String]) -> Result<IpPrefixTable> {
    IpPrefixTable::parse_strs(items).map_err(RigelError::Config)
}

// ============================================================================
// 1. client_ip
// ============================================================================

#[derive(Debug, Deserialize)]
struct CidrsArgs {
    #[serde(default)]
    cidrs: Vec<String>,
}

#[derive(Debug)]
struct ClientIpRule {
    tag: String,
    table: IpPrefixTable,
}

impl RulePlugin for ClientIpRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "client_ip"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let hit = self.table.contains(ctx.ingress.client_ip());
        if hit {
            ctx.client_scoped = true;
        }
        hit
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ClientIpFactory;
impl PluginFactory for ClientIpFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "client_ip".into(),
            name_zh: "客户端网段".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "按客户端源 IP 或 IPv4/IPv6 CIDR 网段 O(log N) 匹配。".into(),
            default_args: serde_json::json!({ "cidrs": ["192.168.1.0/24"] }),
            fields: vec![CatalogField {
                key: "cidrs".into(),
                label: "客户端 IP / CIDR".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("192.168.1.0/24 / fd00::/64".into()),
            }],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: CidrsArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("client_ip '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(ClientIpRule {
            tag: spec.tag.clone(),
            table: build_ip_table(&args.cidrs)?,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let items: Vec<String> = expr.split_whitespace().map(ToOwned::to_owned).collect();
        Ok(Arc::new(ClientIpRule {
            tag: format!("inline:client_ip:{expr}"),
            table: build_ip_table(&items)?,
        }))
    }
}

// ============================================================================
// 2. listen_tag
// ============================================================================

#[derive(Debug, Deserialize)]
struct TagsArgs {
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug)]
struct ListenTagRule {
    tag: String,
    targets: Vec<String>,
}

impl RulePlugin for ListenTagRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "listen_tag"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let hit = self
            .targets
            .iter()
            .any(|t| t == ctx.ingress.listen_tag.as_ref());
        if hit {
            ctx.client_scoped = true;
        }
        hit
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ListenTagFactory;
impl PluginFactory for ListenTagFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "listen_tag".into(),
            name_zh: "监听入口标识".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "按流量进入的监听实例标识（如 udp0、doh_lan）分流。".into(),
            default_args: serde_json::json!({ "tags": ["udp0"] }),
            fields: vec![CatalogField {
                key: "tags".into(),
                label: "监听标识列表".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("udp0, tcp0".into()),
            }],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: TagsArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("listen_tag '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(ListenTagRule {
            tag: spec.tag.clone(),
            targets: args.tags,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        Ok(Arc::new(ListenTagRule {
            tag: format!("inline:listen_tag:{expr}"),
            targets: expr.split_whitespace().map(ToOwned::to_owned).collect(),
        }))
    }
}

// ============================================================================
// 3. protocol & conn_ip_family
// ============================================================================

#[derive(Debug, Deserialize)]
struct ProtocolsArgs {
    #[serde(default)]
    protocols: Vec<Protocol>,
}

#[derive(Debug)]
struct ProtocolRule {
    tag: String,
    protocols: Vec<Protocol>,
}

impl RulePlugin for ProtocolRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "protocol"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        self.protocols.contains(&ctx.ingress.protocol)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ProtocolFactory;
impl PluginFactory for ProtocolFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "protocol".into(),
            name_zh: "接入协议".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "按客户端接入传输协议（udp / tcp / dot / doh / doq）匹配。".into(),
            default_args: serde_json::json!({ "protocols": ["udp"] }),
            fields: vec![CatalogField {
                key: "protocols".into(),
                label: "协议列表".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("udp / tcp / dot / doh / doq".into()),
            }],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: ProtocolsArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("protocol '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(ProtocolRule {
            tag: spec.tag.clone(),
            protocols: args.protocols,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut protocols = Vec::new();
        for tok in expr.split_whitespace() {
            let p = Protocol::parse(tok)
                .ok_or_else(|| RigelError::Config(format!("unknown protocol '{tok}'")))?;
            protocols.push(p);
        }
        Ok(Arc::new(ProtocolRule {
            tag: format!("inline:protocol:{expr}"),
            protocols,
        }))
    }
}

#[derive(Debug, Deserialize)]
struct FamilyArgs {
    family: String, // "v4" | "v6"
}

#[derive(Debug)]
struct ConnIpFamilyRule {
    tag: String,
    want_v6: bool,
}

impl RulePlugin for ConnIpFamilyRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "conn_ip_family"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.ingress.is_ipv6() == self.want_v6
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ConnIpFamilyFactory;
impl PluginFactory for ConnIpFamilyFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "conn_ip_family".into(),
            name_zh: "接入地址族".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "判断客户端连接本身是 IPv4 还是 IPv6（区别于查询 A/AAAA）。".into(),
            default_args: serde_json::json!({ "family": "v6" }),
            fields: vec![CatalogField {
                key: "family".into(),
                label: "连接协议族".into(),
                kind: "select".into(),
                required: true,
                options: vec![("v4".into(), "IPv4".into()), ("v6".into(), "IPv6".into())],
                placeholder: None,
            }],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: FamilyArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("conn_ip_family '{}': {e}", spec.tag)))?;
        let want_v6 = parse_family(&args.family)?;
        Ok(BuiltPlugin::Rule(Arc::new(ConnIpFamilyRule {
            tag: spec.tag.clone(),
            want_v6,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let want_v6 = parse_family(expr)?;
        Ok(Arc::new(ConnIpFamilyRule {
            tag: format!("inline:conn_ip_family:{expr}"),
            want_v6,
        }))
    }
}

fn parse_family(raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "v4" | "ipv4" | "4" => Ok(false),
        "v6" | "ipv6" | "6" => Ok(true),
        other => Err(RigelError::Config(format!(
            "conn_ip_family expects 'v4' or 'v6', got '{other}'"
        ))),
    }
}

// ============================================================================
// 4. ingress (server_name / url_path / doh_header)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct IngressArgs {
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    url_path: Option<String>,
    #[serde(default)]
    header_name: Option<String>,
    #[serde(default)]
    header_value: Option<String>,
}

#[derive(Debug)]
struct IngressRule {
    tag: String,
    args: IngressArgs,
}

impl RulePlugin for IngressRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "ingress"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        if let Some(want) = &self.args.server_name
            && ctx.ingress.server_name.as_deref() != Some(want.as_str())
        {
            return false;
        }
        if let Some(want) = &self.args.url_path
            && ctx.ingress.url_path.as_deref() != Some(want.as_str())
        {
            return false;
        }
        if let Some(h) = &self.args.header_name {
            let key = h.to_ascii_lowercase();
            match (ctx.ingress.doh_headers.get(&key), &self.args.header_value) {
                (Some(actual), Some(want)) if actual == want => {}
                (Some(_), None) => {}
                _ => return false,
            }
        }
        ctx.client_scoped = true;
        true
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct IngressFactory;
impl PluginFactory for IngressFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "ingress".into(),
            name_zh: "加密入口特征".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "匹配 DoT/DoQ 的 SNI 域名、DoH 路径或 HTTP 请求头，适合多入口分流。".into(),
            default_args: serde_json::json!({ "url_path": "/dns-query" }),
            fields: vec![
                CatalogField {
                    key: "server_name".into(),
                    label: "SNI / Host".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("dns.example.com".into()),
                },
                CatalogField {
                    key: "url_path".into(),
                    label: "DoH 路径".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("/dns-query/lan".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: IngressArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("ingress '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(IngressRule {
            tag: spec.tag.clone(),
            args,
        })))
    }
}

// ============================================================================
// 5. rate_limiter (sharded O(1) bounded LRU + IPv6 /56 subnet bucket + allowlist)
// ============================================================================

const RL_SHARDS: usize = 16;
const RL_PER_SHARD_CAP: usize = 512;

#[derive(Debug, Deserialize)]
struct RateLimiterArgs {
    #[serde(default = "default_qps")]
    qps: u32,
    #[serde(default = "default_burst")]
    burst: u32,
    #[serde(default = "default_rl_v4_prefix")]
    v4_prefix: u8,
    #[serde(default = "default_rl_v6_prefix")]
    v6_prefix: u8,
    #[serde(default)]
    allowlist: Vec<String>,
}
fn default_qps() -> u32 {
    100
}
fn default_burst() -> u32 {
    200
}
fn default_rl_v4_prefix() -> u8 {
    32
}
fn default_rl_v6_prefix() -> u8 {
    56
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
    epoch: u64,
}

#[derive(Debug, Default)]
struct BucketShard {
    map: AHashMap<IpAddr, Bucket>,
    order: VecDeque<(IpAddr, u64)>,
    seq: u64,
}

impl BucketShard {
    fn check_exceeded(&mut self, key: IpAddr, qps: f64, burst: f64, now: Instant) -> bool {
        self.seq = self.seq.wrapping_add(1);
        let epoch = self.seq;
        let exceeded = if let Some(b) = self.map.get_mut(&key) {
            let elapsed = now.duration_since(b.last).as_secs_f64();
            b.tokens = (b.tokens + elapsed * qps).min(burst);
            b.last = now;
            b.epoch = epoch;
            if b.tokens >= 1.0 {
                b.tokens -= 1.0;
                false
            } else {
                true
            }
        } else {
            self.map.insert(
                key,
                Bucket {
                    tokens: (burst - 1.0).max(0.0),
                    last: now,
                    epoch,
                },
            );
            false
        };
        self.order.push_back((key, epoch));

        while self.map.len() > RL_PER_SHARD_CAP {
            let Some((old_k, old_g)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old_k).is_some_and(|b| b.epoch == old_g) {
                self.map.remove(&old_k);
            }
        }
        if self.order.len() > RL_PER_SHARD_CAP * 3 {
            self.order
                .retain(|(k, g)| self.map.get(k).is_some_and(|b| b.epoch == *g));
        }
        exceeded
    }
}

#[derive(Debug)]
struct RateLimiterRule {
    tag: String,
    qps: f64,
    burst: f64,
    v4_prefix: u8,
    v6_prefix: u8,
    allowlist: IpPrefixTable,
    shards: [Mutex<BucketShard>; RL_SHARDS],
    hasher: RandomState,
}

impl RulePlugin for RateLimiterRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "rate_limiter"
    }
    /// Returns true when the client subnet EXCEEDS the configured rate limit.
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let ip = ctx.ingress.client_ip();
        if self.allowlist.contains(ip) {
            return false;
        }
        let prefix = match ip {
            IpAddr::V4(_) => self.v4_prefix,
            IpAddr::V6(_) => self.v6_prefix,
        };
        let key = mask_ip(ip, prefix);
        let shard_idx = (self.hasher.hash_one(key) as usize) & (RL_SHARDS - 1);
        let exceeded = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_exceeded(key, self.qps, self.burst, Instant::now());
        if exceeded {
            ctx.client_scoped = true;
        }
        exceeded
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct RateLimiterFactory;
impl PluginFactory for RateLimiterFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "rate_limiter".into(),
            name_zh: "客户端限速判定".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "分片 O(1) 令牌桶限速（默认 IPv6 按 /56 聚合防隐私地址绕过，支持白名单网段豁免）。".into(),
            default_args: serde_json::json!({
                "qps": 100,
                "burst": 200,
                "v4_prefix": 32,
                "v6_prefix": 56,
                "allowlist": []
            }),
            fields: vec![
                CatalogField {
                    key: "qps".into(),
                    label: "每秒允许查询 (QPS)".into(),
                    kind: "number".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("100".into()),
                },
                CatalogField {
                    key: "burst".into(),
                    label: "突发容忍数".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("200".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RateLimiterArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("rate_limiter '{}': {e}", spec.tag)))?;
        let qps = args.qps.max(1) as f64;
        let burst = args.burst.max(args.qps).max(1) as f64;
        let allowlist = build_ip_table(&args.allowlist)?;
        Ok(BuiltPlugin::Rule(Arc::new(RateLimiterRule {
            tag: spec.tag.clone(),
            qps,
            burst,
            v4_prefix: args.v4_prefix.min(32),
            v6_prefix: args.v6_prefix.min(128),
            allowlist,
            shards: std::array::from_fn(|_| Mutex::new(BucketShard::default())),
            hasher: RandomState::new(),
        })))
    }
}

// ============================================================================
// 6. qtype, qclass, ptr_ip, edns
// ============================================================================

fn parse_qtype_token(tok: &str) -> Result<RecordType> {
    let t = tok.trim();
    if let Ok(code) = t.parse::<u16>() {
        return Ok(RecordType::from(code));
    }
    t.to_ascii_uppercase()
        .parse::<RecordType>()
        .map_err(|_| RigelError::Config(format!("unknown record type '{t}'")))
}

#[derive(Debug, Deserialize)]
struct QtypeArgs {
    #[serde(default)]
    types: Vec<serde_json::Value>,
}

#[derive(Debug)]
struct QtypeRule {
    tag: String,
    types: Vec<RecordType>,
}

impl RulePlugin for QtypeRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "qtype"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.first_qtype().is_some_and(|qt| self.types.contains(&qt))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct QtypeFactory;
impl PluginFactory for QtypeFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "qtype".into(),
            name_zh: "记录类型 (qtype)".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "按 DNS 查询类型匹配（如 A、AAAA、HTTPS/65、SVCB/64、PTR/12、ANY/255）。".into(),
            default_args: serde_json::json!({ "types": ["HTTPS", "SVCB"] }),
            fields: vec![CatalogField {
                key: "types".into(),
                label: "记录类型列表".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("AAAA, HTTPS, 65, 255".into()),
            }],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: QtypeArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("qtype '{}': {e}", spec.tag)))?;
        let mut types = Vec::new();
        for v in &args.types {
            if let Some(n) = v.as_u64() {
                types.push(RecordType::from(n as u16));
            } else if let Some(s) = v.as_str() {
                types.push(parse_qtype_token(s)?);
            }
        }
        Ok(BuiltPlugin::Rule(Arc::new(QtypeRule {
            tag: spec.tag.clone(),
            types,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut types = Vec::new();
        for tok in expr.split_whitespace() {
            types.push(parse_qtype_token(tok)?);
        }
        if types.is_empty() {
            return Err(RigelError::Config("qtype requires at least one type".into()));
        }
        Ok(Arc::new(QtypeRule {
            tag: format!("inline:qtype:{expr}"),
            types,
        }))
    }
}

#[derive(Debug)]
struct QclassRule {
    tag: String,
    classes: Vec<DNSClass>,
}

impl RulePlugin for QclassRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "qclass"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.first_qclass()
            .is_some_and(|c| self.classes.contains(&c))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct QclassFactory;
impl PluginFactory for QclassFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "qclass".into(),
            name_zh: "查询类 (qclass)".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "按 DNS 查询类（IN / CH / HS）匹配。".into(),
            default_args: serde_json::json!({ "classes": ["IN"] }),
            fields: vec![],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let list = spec
            .args
            .get("classes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut classes = Vec::new();
        for v in list {
            if let Some(s) = v.as_str() {
                classes.push(parse_dns_class(s)?);
            }
        }
        Ok(BuiltPlugin::Rule(Arc::new(QclassRule {
            tag: spec.tag.clone(),
            classes,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut classes = Vec::new();
        for tok in expr.split_whitespace() {
            classes.push(parse_dns_class(tok)?);
        }
        Ok(Arc::new(QclassRule {
            tag: format!("inline:qclass:{expr}"),
            classes,
        }))
    }
}

fn parse_dns_class(s: &str) -> Result<DNSClass> {
    match s.trim().to_ascii_uppercase().as_str() {
        "IN" | "1" => Ok(DNSClass::IN),
        "CH" | "3" => Ok(DNSClass::CH),
        "HS" | "4" => Ok(DNSClass::HS),
        other => Err(RigelError::Config(format!("unknown qclass '{other}'"))),
    }
}

#[derive(Debug)]
struct PtrIpRule {
    tag: String,
    table: IpPrefixTable,
}

impl RulePlugin for PtrIpRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "ptr_ip"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        if ctx.first_qtype() != Some(RecordType::PTR) {
            return false;
        }
        parse_ptr_ip_local(ctx.qname_normalized()).is_some_and(|ip| self.table.contains(ip))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct PtrIpFactory;
impl PluginFactory for PtrIpFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "ptr_ip".into(),
            name_zh: "反向解析目标网段".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "解析 PTR 反向查询中的目标 IPv4/IPv6 地址，按 O(log N) 网段匹配（如内网 PTR）。".into(),
            default_args: serde_json::json!({ "cidrs": ["10.0.0.0/8", "192.168.0.0/16", "fc00::/7"] }),
            fields: vec![CatalogField {
                key: "cidrs".into(),
                label: "目标网段".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("10.0.0.0/8".into()),
            }],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: CidrsArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("ptr_ip '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(PtrIpRule {
            tag: spec.tag.clone(),
            table: build_ip_table(&args.cidrs)?,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let items: Vec<String> = expr.split_whitespace().map(ToOwned::to_owned).collect();
        Ok(Arc::new(PtrIpRule {
            tag: format!("inline:ptr_ip:{expr}"),
            table: build_ip_table(&items)?,
        }))
    }
}

#[derive(Debug, Deserialize, Default)]
struct EdnsArgs {
    #[serde(default)]
    present: Option<bool>,
    #[serde(default)]
    do_bit: Option<bool>,
    #[serde(default)]
    cd_bit: Option<bool>,
    #[serde(default)]
    ecs_privacy_zero: Option<bool>,
    #[serde(default)]
    option_code: Option<u16>,
    #[serde(default)]
    ecs_cidrs: Vec<String>,
}

#[derive(Debug)]
struct EdnsRule {
    tag: String,
    args: EdnsArgs,
    ecs_table: IpPrefixTable,
}

impl RulePlugin for EdnsRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "edns"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let has_edns = ctx.request.extensions().is_some();
        if let Some(want) = self.args.present
            && has_edns != want
        {
            return false;
        }
        if let Some(want) = self.args.do_bit
            && request_do_bit(&ctx.request) != want
        {
            return false;
        }
        if let Some(want) = self.args.cd_bit
            && ctx.request.checking_disabled() != want
        {
            return false;
        }
        if let Some(want) = self.args.ecs_privacy_zero
            && ecs_privacy_zero(&ctx.request) != want
        {
            return false;
        }
        if let Some(code) = self.args.option_code {
            let found = ctx
                .request
                .extensions()
                .as_ref()
                .and_then(|e| e.option(EdnsCode::from(code)))
                .is_some();
            if !found {
                return false;
            }
        }
        if !self.ecs_table.is_empty() {
            let Some(cs) = extract_ecs(&ctx.request) else {
                return false;
            };
            if !self.ecs_table.contains(cs.addr()) {
                return false;
            }
        }
        true
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct EdnsFactory;
impl PluginFactory for EdnsFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "edns".into(),
            name_zh: "EDNS 与 DNSSEC 标志".into(),
            category: PluginCategory::Rule,
            group_zh: "接入与请求属性".into(),
            description_zh: "检查请求是否携带 EDNS0、DO=1、CD=1、ECS 网段或 RFC 7871 零前缀隐私标志。".into(),
            default_args: serde_json::json!({ "do_bit": true }),
            fields: vec![
                CatalogField {
                    key: "do_bit".into(),
                    label: "请求 DNSSEC (DO=1)".into(),
                    kind: "boolean".into(),
                    required: false,
                    options: vec![],
                    placeholder: None,
                },
                CatalogField {
                    key: "ecs_privacy_zero".into(),
                    label: "ECS 零前缀隐私请求".into(),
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
        let args: EdnsArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("edns '{}': {e}", spec.tag)))?;
        let ecs_table = build_ip_table(&args.ecs_cidrs)?;
        Ok(BuiltPlugin::Rule(Arc::new(EdnsRule {
            tag: spec.tag.clone(),
            args,
            ecs_table,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut args = EdnsArgs::default();
        for tok in expr.split_whitespace() {
            match tok.to_ascii_lowercase().as_str() {
                "present" => args.present = Some(true),
                "do" | "dnssec_ok" => args.do_bit = Some(true),
                "cd" => args.cd_bit = Some(true),
                "ecs_zero" => args.ecs_privacy_zero = Some(true),
                other => {
                    if let Ok(code) = other.parse::<u16>() {
                        args.option_code = Some(code);
                    } else {
                        return Err(RigelError::Config(format!("unknown edns token '{other}'")));
                    }
                }
            }
        }
        Ok(Arc::new(EdnsRule {
            tag: format!("inline:edns:{expr}"),
            args,
            ecs_table: IpPrefixTable::default(),
        }))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(ClientIpFactory));
    registry.register(Arc::new(ListenTagFactory));
    registry.register(Arc::new(ProtocolFactory));
    registry.register(Arc::new(ConnIpFamilyFactory));
    registry.register(Arc::new(IngressFactory));
    registry.register(Arc::new(RateLimiterFactory));
    registry.register(Arc::new(QtypeFactory));
    registry.register(Arc::new(QclassFactory));
    registry.register(Arc::new(PtrIpFactory));
    registry.register(Arc::new(EdnsFactory));
}
