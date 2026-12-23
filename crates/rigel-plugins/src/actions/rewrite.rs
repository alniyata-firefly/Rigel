use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use rigel_core::{
    ActionPlugin, BuiltPlugin, CatalogField, DependencyEdge, ExecStep, NextStep, PluginCategory,
    PluginFactory, PluginInitCtx, PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result,
    RigelError, RulePlugin,
};
use rigel_proto::{
    A, AAAA, CNAME, ClientSubnet, DNSClass, EdeCode, EdnsCode, IpClass, IpPrefixTable, PTR, RData,
    Record, RecordType, ResponseCode, SvcParamKey, TXT, attach_synthetic_soa, clamp_ttls,
    classify_ip, ecs_privacy_zero, has_rrsig, make_response, mask_ip, normalize_domain, parse_fqdn,
    parse_svc_param_key, record_ip, set_ecs, set_ede, strip_svcb_params,
};
use serde::Deserialize;
use tracing::warn;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// 1. ttl
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct TtlArgs {
    #[serde(default)]
    min: Option<u32>,
    #[serde(default)]
    max: Option<u32>,
    #[serde(default)]
    fix: Option<u32>,
}

#[derive(Debug)]
struct TtlAction {
    tag: String,
    min: Option<u32>,
    max: Option<u32>,
}

#[async_trait]
impl ActionPlugin for TtlAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "ttl"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        if let Some(resp) = ctx.ensure_decoded_response() {
            clamp_ttls(resp, self.min, self.max);
            ctx.wire_response = None;
        }
        Ok(ExecStep::Next)
    }
}

struct TtlFactory;
impl PluginFactory for TtlFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "ttl".into(),
            name_zh: "TTL 覆写 (ttl)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "限制或固定响应 TTL 区间（自动保护 DNSSEC 签名报文不被抬高 TTL）。".into(),
            default_args: serde_json::json!({ "min": 1, "max": 15 }),
            fields: vec![
                CatalogField {
                    key: "min".into(),
                    label: "最小 TTL (秒)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("1".into()),
                },
                CatalogField {
                    key: "max".into(),
                    label: "最大 TTL (秒)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("15".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: TtlArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("ttl '{}': {e}", spec.tag)))?;
        let (min, max) = if let Some(f) = args.fix {
            (Some(f), Some(f))
        } else {
            (args.min, args.max)
        };
        Ok(BuiltPlugin::Action(Arc::new(TtlAction {
            tag: spec.tag.clone(),
            min,
            max,
        })))
    }
}

// ============================================================================
// 2. reject (synthetic SOA + smart mark_blocked default)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct RejectArgs {
    #[serde(default = "default_reject_rcode")]
    rcode: String,
    #[serde(default)]
    ede_code: Option<String>,
    #[serde(default)]
    ede_text: Option<String>,
    #[serde(default)]
    soa_ttl: Option<u32>,
    #[serde(default)]
    mark_blocked: Option<bool>,
}
fn default_reject_rcode() -> String {
    "NXDOMAIN".into()
}

#[derive(Debug)]
struct RejectAction {
    tag: String,
    rcode: ResponseCode,
    ede_code: Option<u16>,
    ede_text: Option<String>,
    soa_ttl: Option<u32>,
    mark_blocked: bool,
}

#[async_trait]
impl ActionPlugin for RejectAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "reject"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let mut resp = make_response(&ctx.request, self.rcode);
        if let Some(ttl) = self.soa_ttl
            && matches!(self.rcode, ResponseCode::NXDomain | ResponseCode::NoError)
        {
            attach_synthetic_soa(&mut resp, ttl);
        }
        if let Some(code) = self.ede_code {
            set_ede(&mut resp, code, self.ede_text.as_deref());
        }
        ctx.set_response(resp);
        if self.mark_blocked {
            ctx.blocked = true;
        }
        Ok(ExecStep::Stop)
    }
}

struct RejectFactory;
impl PluginFactory for RejectFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "reject".into(),
            name_zh: "拦截拒答 (reject)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "返回 NXDOMAIN / REFUSED / NOERROR 终止查询，自动附带合成 SOA 与可选 RFC 8914 EDE 原因码。".into(),
            default_args: serde_json::json!({ "rcode": "NXDOMAIN", "ede_code": "blocked", "ede_text": "blocked by policy" }),
            fields: vec![
                CatalogField {
                    key: "rcode".into(),
                    label: "返回状态码".into(),
                    kind: "select".into(),
                    required: true,
                    options: vec![
                        ("NXDOMAIN".into(), "NXDOMAIN".into()),
                        ("REFUSED".into(), "REFUSED".into()),
                        ("NOERROR".into(), "NOERROR (空应答)".into()),
                        ("SERVFAIL".into(), "SERVFAIL".into()),
                    ],
                    placeholder: None,
                },
                CatalogField {
                    key: "ede_code".into(),
                    label: "RFC 8914 EDE 码".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("blocked / filtered / 15".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RejectArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("reject '{}': {e}", spec.tag)))?;
        let rcode = match args.rcode.trim().to_ascii_uppercase().as_str() {
            "NOERROR" => ResponseCode::NoError,
            "NXDOMAIN" => ResponseCode::NXDomain,
            "REFUSED" => ResponseCode::Refused,
            "SERVFAIL" => ResponseCode::ServFail,
            other => return Err(RigelError::Config(format!("invalid reject rcode '{other}'"))),
        };
        let ede_code = args
            .ede_code
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                EdeCode::parse_name(s)
                    .ok_or_else(|| RigelError::Config(format!("unknown ede_code '{s}'")))
            })
            .transpose()?;
        // Default mark_blocked: true for NXDOMAIN/REFUSED or EDE 15-18; false for plain NOERROR suppression.
        let default_blocked = matches!(rcode, ResponseCode::NXDomain | ResponseCode::Refused)
            || ede_code.is_some_and(|c| (15..=18).contains(&c));
        let mark_blocked = args.mark_blocked.unwrap_or(default_blocked);
        let soa_ttl = args.soa_ttl.or_else(|| {
            matches!(rcode, ResponseCode::NXDomain | ResponseCode::NoError).then_some(60)
        });
        Ok(BuiltPlugin::Action(Arc::new(RejectAction {
            tag: spec.tag.clone(),
            rcode,
            ede_code,
            ede_text: args.ede_text,
            soa_ttl,
            mark_blocked,
        })))
    }
}

// ============================================================================
// 3. black_hole
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct BlackHoleArgs {
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default = "default_bh_ttl")]
    ttl: u32,
    #[serde(default)]
    ede_code: Option<String>,
}
fn default_bh_ttl() -> u32 {
    60
}

#[derive(Debug)]
struct BlackHoleAction {
    tag: String,
    ips: Vec<IpAddr>,
    ttl: u32,
    ede_code: Option<u16>,
}

#[async_trait]
impl ActionPlugin for BlackHoleAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "black_hole"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let mut resp = make_response(&ctx.request, ResponseCode::NoError);
        if let Some(q) = ctx.first_query() {
            let owner = q.name().clone();
            let qtype = q.query_type();
            for ip in &self.ips {
                match (qtype, ip) {
                    (RecordType::A, IpAddr::V4(v4)) => {
                        resp.add_answer(Record::from_rdata(
                            owner.clone(),
                            self.ttl,
                            RData::A(A(*v4)),
                        ));
                    }
                    (RecordType::AAAA, IpAddr::V6(v6)) => {
                        resp.add_answer(Record::from_rdata(
                            owner.clone(),
                            self.ttl,
                            RData::AAAA(AAAA(*v6)),
                        ));
                    }
                    _ => {}
                }
            }
            if resp.answers().is_empty() {
                attach_synthetic_soa(&mut resp, self.ttl);
            }
        }
        if let Some(code) = self.ede_code {
            set_ede(&mut resp, code, Some("blackholed"));
        }
        ctx.set_response(resp);
        ctx.blocked = true;
        Ok(ExecStep::Stop)
    }
}

struct BlackHoleFactory;
impl PluginFactory for BlackHoleFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "black_hole".into(),
            name_zh: "黑洞地址应答 (black_hole)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "将匹配域名直接应答为 0.0.0.0 / :: 或指定黑洞 IP。".into(),
            default_args: serde_json::json!({ "ips": ["0.0.0.0", "::"], "ttl": 60, "ede_code": "blocked" }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: BlackHoleArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("black_hole '{}': {e}", spec.tag)))?;
        let mut ips = Vec::new();
        for s in &args.ips {
            ips.push(
                s.parse::<IpAddr>()
                    .map_err(|_| RigelError::Config(format!("invalid black_hole IP '{s}'")))?,
            );
        }
        if ips.is_empty() {
            ips.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            ips.push(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        }
        let ede_code = args
            .ede_code
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                EdeCode::parse_name(s)
                    .ok_or_else(|| RigelError::Config(format!("unknown ede_code '{s}'")))
            })
            .transpose()?;
        Ok(BuiltPlugin::Action(Arc::new(BlackHoleAction {
            tag: spec.tag.clone(),
            ips,
            ttl: args.ttl.max(1),
            ede_code,
        })))
    }
}

// ============================================================================
// 4. redirect (IN-only, error-safe restore, YXDOMAIN on >255B, DNSSEC strip)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct RedirectArgs {
    #[serde(default)]
    rules: HashMap<String, String>,
}

#[derive(Debug)]
struct RedirectAction {
    tag: String,
    rules: Vec<(String, String)>,
}

#[async_trait]
impl ActionPlugin for RedirectAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "redirect"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn wraps_next(&self) -> bool {
        true
    }
    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep> {
        let Some(orig_q) = ctx.first_query().cloned() else {
            return match next {
                Some(n) => n.run(ctx).await,
                None => Ok(ExecStep::Next),
            };
        };
        if orig_q.query_class() != DNSClass::IN {
            return match next {
                Some(n) => n.run(ctx).await,
                None => Ok(ExecStep::Next),
            };
        }
        let norm = ctx.qname_normalized().to_string();
        let rewritten = self.rules.iter().find_map(|(from, to)| {
            if norm == *from {
                Some(to.clone())
            } else {
                norm.strip_suffix(&format!(".{from}"))
                    .map(|prefix| format!("{prefix}.{to}"))
            }
        });

        let Some(target_domain) = rewritten else {
            return match next {
                Some(n) => n.run(ctx).await,
                None => Ok(ExecStep::Next),
            };
        };

        // RFC 6672: rewritten domain exceeding 253 ASCII chars / 255 wire octets -> YXDOMAIN.
        if target_domain.len() > 253 {
            ctx.set_response(make_response(&ctx.request, ResponseCode::YXDomain));
            return Ok(ExecStep::Stop);
        }
        let Ok(target_name) = parse_fqdn(&target_domain) else {
            ctx.set_response(make_response(&ctx.request, ResponseCode::YXDomain));
            return Ok(ExecStep::Stop);
        };

        let orig_name = orig_q.name().clone();
        if let Some(q) = ctx.request.queries_mut().first_mut() {
            q.set_name(target_name);
        }
        ctx.refresh_query_meta();

        let outcome = match next {
            Some(n) => n.run(ctx).await,
            None => Ok(ExecStep::Next),
        };

        // ALWAYS restore original request name even if downstream failed (`C03`).
        if let Some(q) = ctx.request.queries_mut().first_mut() {
            q.set_name(orig_name.clone());
        }
        ctx.refresh_query_meta();

        let step = outcome?;
        if let Some(resp) = ctx.ensure_decoded_response() {
            if let Some(rq) = resp.queries_mut().first_mut() {
                rq.set_name(orig_name.clone());
            }
            resp.set_authentic_data(false);
            // Strip RRSIG/NSEC/NSEC3 (invalidated by owner rewrite) and rewrite matching Answer owners.
            let kept_answers: Vec<Record> = resp
                .answers()
                .iter()
                .filter(|r| {
                    !matches!(
                        r.record_type(),
                        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
                    )
                })
                .cloned()
                .map(|mut rec| {
                    if normalize_domain(&rec.name().to_ascii()) == target_domain {
                        rec.set_name(orig_name.clone());
                    }
                    rec
                })
                .collect();
            resp.take_answers();
            for r in kept_answers {
                resp.add_answer(r);
            }
            // Strip DNSSEC & wrong-zone SOA from Authority section.
            let kept_auth: Vec<Record> = resp
                .name_servers()
                .iter()
                .filter(|r| {
                    !matches!(
                        r.record_type(),
                        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::SOA
                    )
                })
                .cloned()
                .collect();
            resp.take_name_servers();
            for r in kept_auth {
                resp.add_name_server(r);
            }
            ctx.wire_response = None;
        }
        Ok(step)
    }
}

struct RedirectFactory;
impl PluginFactory for RedirectFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "redirect".into(),
            name_zh: "域名重定向改写 (redirect)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "将 IN 类查询域名透明改写为目标域名后解析，还原原始属主名并安全清理失效签名与越权 SOA。".into(),
            default_args: serde_json::json!({ "rules": { "example.local": "example.com" } }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RedirectArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("redirect '{}': {e}", spec.tag)))?;
        let mut rules: Vec<(String, String)> = Vec::with_capacity(args.rules.len());
        for (k, v) in args.rules {
            let from = normalize_domain(&k);
            let to = normalize_domain(&v);
            if from.is_empty() || to.is_empty() {
                return Err(RigelError::Config(format!(
                    "redirect '{}': empty domain in rule '{k}' -> '{v}'",
                    spec.tag
                )));
            }
            parse_fqdn(&from)
                .map_err(|_| RigelError::Config(format!("redirect '{}': invalid source '{k}'", spec.tag)))?;
            parse_fqdn(&to)
                .map_err(|_| RigelError::Config(format!("redirect '{}': invalid target '{v}'", spec.tag)))?;
            rules.push((from, to));
        }
        rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Ok(BuiltPlugin::Action(Arc::new(RedirectAction {
            tag: spec.tag.clone(),
            rules,
        })))
    }
}

// ============================================================================
// 5. drop_resp, set_ede, filter_rdata, strip_svcb_param
// ============================================================================

#[derive(Debug)]
struct DropRespAction {
    tag: String,
}
#[async_trait]
impl ActionPlugin for DropRespAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "drop_resp"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        ctx.response = None;
        ctx.wire_response = None;
        ctx.wire_rcode = None;
        ctx.wire_answer_summary = None;
        Ok(ExecStep::Next)
    }
}
struct DropRespFactory;
impl PluginFactory for DropRespFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "drop_resp".into(),
            name_zh: "清空当前响应 (drop_resp)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "丢弃上下文中已有的响应（例如检测到污染或 Rebinding 后清空并交给后续重查）。".into(),
            default_args: serde_json::json!({}),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        Ok(BuiltPlugin::Action(Arc::new(DropRespAction {
            tag: spec.tag.clone(),
        })))
    }
}

#[derive(Debug, Deserialize)]
struct SetEdeArgs {
    code: String,
    #[serde(default)]
    text: Option<String>,
}
#[derive(Debug)]
struct SetEdeAction {
    tag: String,
    code: u16,
    text: Option<String>,
}
#[async_trait]
impl ActionPlugin for SetEdeAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "set_ede"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        if let Some(resp) = ctx.ensure_decoded_response() {
            set_ede(resp, self.code, self.text.as_deref());
            ctx.wire_response = None;
        }
        Ok(ExecStep::Next)
    }
}
struct SetEdeFactory;
impl PluginFactory for SetEdeFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "set_ede".into(),
            name_zh: "附加 EDE 原因码 (set_ede)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "向响应附加 RFC 8914 Extended DNS Error 诊断信息（如 15 Blocked / 17 Filtered）。".into(),
            default_args: serde_json::json!({ "code": "blocked", "text": "blocked by Rigel" }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: SetEdeArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("set_ede '{}': {e}", spec.tag)))?;
        let code = EdeCode::parse_name(&args.code)
            .ok_or_else(|| RigelError::Config(format!("invalid EDE code '{}'", args.code)))?;
        Ok(BuiltPlugin::Action(Arc::new(SetEdeAction {
            tag: spec.tag.clone(),
            code,
            text: args.text,
        })))
    }
}

#[derive(Debug, Deserialize, Default)]
struct FilterRdataArgs {
    #[serde(default)]
    ip_sets: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
    #[serde(default)]
    classes: Vec<String>,
    #[serde(default)]
    force_signed: bool,
}
#[derive(Debug)]
struct FilterRdataAction {
    tag: String,
    sets: Vec<Arc<dyn RulePlugin>>,
    table: IpPrefixTable,
    classes: HashSet<IpClass>,
    force_signed: bool,
}
#[async_trait]
impl ActionPlugin for FilterRdataAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "filter_rdata"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let qtype = ctx.first_qtype();
        let Some(resp) = ctx.ensure_decoded_response() else {
            return Ok(ExecStep::Next);
        };
        if !self.force_signed && has_rrsig(resp) {
            return Ok(ExecStep::Next);
        }
        let had_ip = resp.answers().iter().any(|r| record_ip(r).is_some());
        let filtered: Vec<Record> = resp
            .answers()
            .iter()
            .filter(|rec| {
                let Some(ip) = record_ip(rec) else {
                    return true;
                };
                let matched = self.table.contains(ip)
                    || self.sets.iter().any(|s| s.matches_ip(ip))
                    || self.classes.contains(&classify_ip(ip));
                !matched
            })
            .cloned()
            .collect();
        let has_remaining_ip = filtered.iter().any(|r| record_ip(r).is_some());

        // If filtering removed all A/AAAA records, drop dangling CNAMEs and attach synthetic SOA (`C04`).
        resp.take_answers();
        if had_ip && !has_remaining_ip && matches!(qtype, Some(RecordType::A | RecordType::AAAA)) {
            attach_synthetic_soa(resp, 60);
        } else {
            for r in filtered {
                resp.add_answer(r);
            }
        }
        ctx.wire_response = None;
        Ok(ExecStep::Next)
    }
}
struct FilterRdataFactory;
impl PluginFactory for FilterRdataFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "filter_rdata".into(),
            name_zh: "过滤响应记录 (filter_rdata)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "按 O(log N) IP 集合、CIDR 或语义分类剔除不良 A/AAAA 记录；清空时自动移除孤立 CNAME 并附带合成 SOA。".into(),
            default_args: serde_json::json!({ "classes": ["private", "loopback"], "cidrs": [], "ip_sets": [] }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: FilterRdataArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("filter_rdata '{}': {e}", spec.tag)))?;
        Ok(args
            .ip_sets
            .into_iter()
            .map(|t| DependencyEdge {
                source: spec.tag.clone(),
                field: "ip_sets".into(),
                target: t.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Rule,
            })
            .collect())
    }
    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: FilterRdataArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("filter_rdata '{}': {e}", spec.tag)))?;
        let mut sets = Vec::new();
        for t in &args.ip_sets {
            sets.push(ctx.rule(t.trim_start_matches('$'))?);
        }
        let table = IpPrefixTable::parse_strs(&args.cidrs)
            .map_err(|e| RigelError::Config(format!("filter_rdata '{}': {e}", spec.tag)))?;
        let mut classes = HashSet::new();
        for c in &args.classes {
            let parsed = IpClass::parse_name(c)
                .ok_or_else(|| RigelError::Config(format!("filter_rdata '{}': unknown IP class '{c}'", spec.tag)))?;
            classes.insert(parsed);
        }
        Ok(BuiltPlugin::Action(Arc::new(FilterRdataAction {
            tag: spec.tag.clone(),
            sets,
            table,
            classes,
            force_signed: args.force_signed,
        })))
    }
}

#[derive(Debug, Deserialize, Default)]
struct StripSvcbArgs {
    #[serde(default)]
    params: Vec<String>,
}
#[derive(Debug)]
struct StripSvcbAction {
    tag: String,
    keys: Vec<SvcParamKey>,
}
#[async_trait]
impl ActionPlugin for StripSvcbAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "strip_svcb_param"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        if let Some(resp) = ctx.ensure_decoded_response() {
            if strip_svcb_params(resp, &self.keys) > 0 {
                ctx.wire_response = None;
            }
        }
        Ok(ExecStep::Next)
    }
}
struct StripSvcbFactory;
impl PluginFactory for StripSvcbFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "strip_svcb_param".into(),
            name_zh: "剥离 HTTPS/SVCB 参数".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "从 HTTPS/SVCB 记录中剥离 ech、ipv6hint、ipv4hint 等指定参数（自动同步清理 Mandatory 并跳过 DNSSEC 签名报文）。".into(),
            default_args: serde_json::json!({ "params": ["ech", "ipv6hint"] }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: StripSvcbArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("strip_svcb_param '{}': {e}", spec.tag)))?;
        let mut keys = Vec::new();
        for p in &args.params {
            keys.push(
                parse_svc_param_key(p)
                    .ok_or_else(|| RigelError::Config(format!("unknown SVCB param '{p}'")))?,
            );
        }
        Ok(BuiltPlugin::Action(Arc::new(StripSvcbAction {
            tag: spec.tag.clone(),
            keys,
        })))
    }
}

// ============================================================================
// 6. hosts & local_discovery (LAN hosts + DHCP/JSON + PTR + RFC 6303 privacy)
// ============================================================================

#[derive(Debug, Default)]
struct HostTable {
    forward_v4: HashMap<String, Vec<Ipv4Addr>>,
    forward_v6: HashMap<String, Vec<Ipv6Addr>>,
    known_hosts: HashSet<String>,
    reverse: HashMap<IpAddr, String>,
}

impl HostTable {
    fn insert(&mut self, domain: &str, ip: IpAddr) {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return;
        }
        self.known_hosts.insert(norm.clone());
        match ip {
            IpAddr::V4(v4) => {
                let entry = self.forward_v4.entry(norm.clone()).or_default();
                if !entry.contains(&v4) {
                    entry.push(v4);
                }
            }
            IpAddr::V6(v6) => {
                let entry = self.forward_v6.entry(norm.clone()).or_default();
                if !entry.contains(&v6) {
                    entry.push(v6);
                }
            }
        }
        // Prefer FQDN (containing a dot) over unqualified hostname for PTR replies (`C01`).
        match self.reverse.get(&ip) {
            None => {
                self.reverse.insert(ip, norm);
            }
            Some(existing) if !existing.contains('.') && norm.contains('.') => {
                self.reverse.insert(ip, norm);
            }
            _ => {}
        }
    }

    fn load_hosts_text(&mut self, text: &str, suffix: Option<&str>) {
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else { continue };
            if let Ok(ip) = first.parse::<IpAddr>() {
                for name in parts {
                    self.insert(name, ip);
                    if let Some(sfx) = suffix
                        && !name.contains('.')
                    {
                        self.insert(&format!("{name}.{sfx}"), ip);
                    }
                }
            } else {
                for tok in parts {
                    if let Ok(ip) = tok.parse::<IpAddr>() {
                        self.insert(first, ip);
                    }
                }
            }
        }
    }

    fn answer_query(&self, ctx: &mut QueryContext, ttl: u32) -> bool {
        let Some(q) = ctx.first_query() else {
            return false;
        };
        let owner = q.name().clone();
        let qname = ctx.qname_normalized().to_string();
        match q.query_type() {
            RecordType::A => {
                if let Some(ips) = self.forward_v4.get(&qname) {
                    let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                    for ip in ips {
                        resp.add_answer(Record::from_rdata(owner.clone(), ttl, RData::A(A(*ip))));
                    }
                    ctx.set_response(resp);
                    return true;
                }
                // Known local host with only AAAA -> return local NODATA + SOA (don't leak upstream!).
                if self.known_hosts.contains(&qname) {
                    let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                    attach_synthetic_soa(&mut resp, ttl);
                    ctx.set_response(resp);
                    return true;
                }
            }
            RecordType::AAAA => {
                if let Some(ips) = self.forward_v6.get(&qname) {
                    let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                    for ip in ips {
                        resp.add_answer(Record::from_rdata(
                            owner.clone(),
                            ttl,
                            RData::AAAA(AAAA(*ip)),
                        ));
                    }
                    ctx.set_response(resp);
                    return true;
                }
                if self.known_hosts.contains(&qname) {
                    let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                    attach_synthetic_soa(&mut resp, ttl);
                    ctx.set_response(resp);
                    return true;
                }
            }
            RecordType::PTR => {
                if let Some(ip) = parse_ptr_ip_local(&qname)
                    && let Some(host) = self.reverse.get(&ip)
                    && let Ok(fqdn) = parse_fqdn(host)
                {
                    let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                    resp.add_answer(Record::from_rdata(owner, ttl, RData::PTR(PTR(fqdn))));
                    ctx.set_response(resp);
                    return true;
                }
            }
            _ => {}
        }
        false
    }
}

/// Strict RFC 3596 / RFC 1035 reverse PTR parser (enforces 1-char hex nibbles for ip6.arpa, `C01`).
pub(crate) fn parse_ptr_ip_local(qname: &str) -> Option<IpAddr> {
    let norm = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(prefix) = norm.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() == 4 {
            let a: u8 = parts[3].parse().ok()?;
            let b: u8 = parts[2].parse().ok()?;
            let c: u8 = parts[1].parse().ok()?;
            let d: u8 = parts[0].parse().ok()?;
            return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        }
    }
    if let Some(prefix) = norm.strip_suffix(".ip6.arpa") {
        let labels: Vec<&str> = prefix.split('.').collect();
        if labels.len() != 32 {
            return None;
        }
        let mut nibbles = [0u8; 32];
        for (idx, lbl) in labels.iter().rev().enumerate() {
            if lbl.len() != 1 {
                return None;
            }
            nibbles[idx] = u8::from_str_radix(lbl, 16).ok()?;
        }
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
        }
        return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
    }
    None
}

#[derive(Debug, Deserialize, Default)]
struct HostsArgs {
    #[serde(default)]
    entries: Vec<String>,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default = "default_hosts_ttl")]
    ttl: u32,
}
fn default_hosts_ttl() -> u32 {
    60
}

#[derive(Debug)]
struct HostsAction {
    tag: String,
    table: HostTable,
    ttl: u32,
}

#[async_trait]
impl ActionPlugin for HostsAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "hosts"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        if self.table.answer_query(ctx, self.ttl) {
            return Ok(ExecStep::Stop);
        }
        Ok(ExecStep::Next)
    }
}

struct HostsFactory;
impl PluginFactory for HostsFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "hosts".into(),
            name_zh: "静态 Hosts 映射 (hosts)".into(),
            category: PluginCategory::Action,
            group_zh: "本地与内网解析".into(),
            description_zh: "按内联映射或 hosts 文件直接应答 A / AAAA 及反向 PTR 查询。".into(),
            default_args: serde_json::json!({ "entries": ["192.168.1.1 router.lan"], "files": [], "ttl": 60 }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: HostsArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("hosts '{}': {e}", spec.tag)))?;
        let mut table = HostTable::default();
        for e in &args.entries {
            table.load_hosts_text(e, None);
        }
        for path in &args.files {
            let text = std::fs::read_to_string(path).map_err(|e| {
                RigelError::Config(format!("hosts '{}': failed to read file '{path}': {e}", spec.tag))
            })?;
            table.load_hosts_text(&text, None);
        }
        Ok(BuiltPlugin::Action(Arc::new(HostsAction {
            tag: spec.tag.clone(),
            table,
            ttl: args.ttl.max(1),
        })))
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
struct LocalDiscoveryArgs {
    #[serde(default = "default_lan_suffix")]
    domain_suffix: String,
    #[serde(default)]
    hosts_files: Vec<String>,
    #[serde(default)]
    leases_json_file: Option<String>,
    #[serde(default)]
    static_devices: HashMap<String, String>,
    #[serde(default = "default_hosts_ttl")]
    ttl: u32,
    /// RFC 6303: answer unknown private-IP PTR locally with NXDOMAIN instead of leaking upstream.
    #[serde(default = "default_true_bool")]
    block_private_ptr: bool,
    /// Answer unknown single-label hostnames locally with NXDOMAIN instead of leaking upstream.
    #[serde(default = "default_true_bool")]
    block_unqualified: bool,
}
fn default_lan_suffix() -> String {
    "lan".into()
}

#[derive(Debug)]
struct LocalDiscoveryAction {
    tag: String,
    args: LocalDiscoveryArgs,
    suffix: String,
    table: RwLock<HostTable>,
    last_check_unix: AtomicU64,
    last_mtime_hash: AtomicU64,
    ttl: u32,
}

impl LocalDiscoveryAction {
    fn compute_mtime_sig(args: &LocalDiscoveryArgs) -> u64 {
        let mut sig = 0u64;
        for p in &args.hosts_files {
            if let Ok(meta) = std::fs::metadata(p)
                && let Ok(m) = meta.modified()
                && let Ok(d) = m.duration_since(UNIX_EPOCH)
            {
                sig = sig.wrapping_mul(31).wrapping_add(d.as_nanos() as u64 ^ meta.len());
            }
        }
        if let Some(p) = args.leases_json_file.as_deref().filter(|s| !s.trim().is_empty())
            && let Ok(meta) = std::fs::metadata(p)
            && let Ok(m) = meta.modified()
            && let Ok(d) = m.duration_since(UNIX_EPOCH)
        {
            sig = sig.wrapping_mul(31).wrapping_add(d.as_nanos() as u64 ^ meta.len());
        }
        sig
    }

    fn build_table(args: &LocalDiscoveryArgs, suffix: &str) -> HostTable {
        let sfx = (!suffix.is_empty()).then_some(suffix);
        let mut table = HostTable::default();
        for path in &args.hosts_files {
            match std::fs::read_to_string(path) {
                Ok(text) => table.load_hosts_text(&text, sfx),
                Err(e) => warn!(path = %path, error = %e, "local_discovery could not read hosts file"),
            }
        }
        for (ip_s, name) in &args.static_devices {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                table.insert(name, ip);
                if let Some(s) = sfx
                    && !name.contains('.')
                {
                    table.insert(&format!("{name}.{s}"), ip);
                }
            }
        }
        if let Some(path) = args
            .leases_json_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            && Path::new(path).is_file()
            && let Ok(text) = std::fs::read_to_string(path)
            && let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&text)
        {
            for (ip_s, name) in map {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    table.insert(&name, ip);
                    if let Some(s) = sfx
                        && !name.contains('.')
                    {
                        table.insert(&format!("{name}.{s}"), ip);
                    }
                }
            }
        }
        table
    }

    fn maybe_reload_files(&self) {
        let now = unix_now();
        let prev = self.last_check_unix.load(Ordering::Relaxed);
        if now.saturating_sub(prev) < 5 {
            return;
        }
        if self
            .last_check_unix
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let sig = Self::compute_mtime_sig(&self.args);
        if sig != self.last_mtime_hash.load(Ordering::Acquire) {
            let next_table = Self::build_table(&self.args, &self.suffix);
            if let Ok(mut guard) = self.table.write() {
                *guard = next_table;
            }
            self.last_mtime_hash.store(sig, Ordering::Release);
        }
    }
}

#[async_trait]
impl ActionPlugin for LocalDiscoveryAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "local_discovery"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        self.maybe_reload_files();
        if let Ok(guard) = self.table.read()
            && guard.answer_query(ctx, self.ttl)
        {
            return Ok(ExecStep::Stop);
        }

        // RFC 6303 / RFC 6761 privacy shield: prevent leaking local/private queries to public upstreams.
        let qname = ctx.qname_normalized();
        let qtype = ctx.first_qtype();

        if self.args.block_private_ptr
            && qtype == Some(RecordType::PTR)
            && let Some(ip) = parse_ptr_ip_local(qname)
            && matches!(
                classify_ip(ip),
                IpClass::Private | IpClass::Loopback | IpClass::LinkLocal | IpClass::Cgnat
            )
        {
            let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
            attach_synthetic_soa(&mut resp, self.ttl);
            ctx.set_response(resp);
            return Ok(ExecStep::Stop);
        }

        if !self.suffix.is_empty()
            && (qname == self.suffix || rigel_proto::domain_matches_suffix(qname, &self.suffix))
        {
            let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
            attach_synthetic_soa(&mut resp, self.ttl);
            ctx.set_response(resp);
            return Ok(ExecStep::Stop);
        }

        if self.args.block_unqualified && !qname.is_empty() && !qname.contains('.') {
            let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
            attach_synthetic_soa(&mut resp, self.ttl);
            ctx.set_response(resp);
            return Ok(ExecStep::Stop);
        }

        Ok(ExecStep::Next)
    }
    fn status_json(&self) -> Option<serde_json::Value> {
        let count = self.table.read().map(|t| t.reverse.len()).unwrap_or(0);
        Some(serde_json::json!({ "tag": self.tag, "devices": count }))
    }
}

struct LocalDiscoveryFactory;
impl PluginFactory for LocalDiscoveryFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "local_discovery".into(),
            name_zh: "内网设备名与 PTR 解析".into(),
            category: PluginCategory::Action,
            group_zh: "本地与内网解析".into(),
            description_zh: "整合内网 Hosts、DHCP 租约表及自定义后缀，支持 mtime 热加载、严格 ip6.arpa PTR 与 RFC 6303 私网防泄漏。".into(),
            default_args: serde_json::json!({
                "domain_suffix": "lan",
                "hosts_files": ["/etc/hosts"],
                "static_devices": { "192.168.1.1": "gateway" },
                "ttl": 60,
                "block_private_ptr": true,
                "block_unqualified": true
            }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: LocalDiscoveryArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("local_discovery '{}': {e}", spec.tag)))?;
        let suffix = normalize_domain(&args.domain_suffix);
        let table = LocalDiscoveryAction::build_table(&args, &suffix);
        let sig = LocalDiscoveryAction::compute_mtime_sig(&args);
        Ok(BuiltPlugin::Action(Arc::new(LocalDiscoveryAction {
            tag: spec.tag.clone(),
            ttl: args.ttl.max(1),
            args,
            suffix,
            table: RwLock::new(table),
            last_check_unix: AtomicU64::new(unix_now()),
            last_mtime_hash: AtomicU64::new(sig),
        })))
    }
}

// ============================================================================
// 7. response (RFC 1034 CNAME target owner), ecs_handler, edns_filter, set_mark, learn_domain
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct StaticResponseArgs {
    #[serde(default)]
    a: Vec<String>,
    #[serde(default)]
    aaaa: Vec<String>,
    #[serde(default)]
    txt: Vec<String>,
    #[serde(default)]
    cname: Option<String>,
    #[serde(default = "default_hosts_ttl")]
    ttl: u32,
}
#[derive(Debug)]
struct StaticResponseAction {
    tag: String,
    args: StaticResponseArgs,
}
#[async_trait]
impl ActionPlugin for StaticResponseAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "response"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let mut resp = make_response(&ctx.request, ResponseCode::NoError);
        if let Some(q) = ctx.first_query() {
            let orig_owner = q.name().clone();
            // RFC 1034 §3.6.2: when CNAME is present, emit CNAME first and place A/AAAA/TXT under CNAME target.
            let target_owner = if let Some(cn) = &self.args.cname
                && let Ok(name) = parse_fqdn(cn)
            {
                resp.add_answer(Record::from_rdata(
                    orig_owner,
                    self.args.ttl,
                    RData::CNAME(CNAME(name.clone())),
                ));
                name
            } else {
                orig_owner
            };

            match q.query_type() {
                RecordType::A => {
                    for s in &self.args.a {
                        if let Ok(ip) = s.parse::<Ipv4Addr>() {
                            resp.add_answer(Record::from_rdata(
                                target_owner.clone(),
                                self.args.ttl,
                                RData::A(A(ip)),
                            ));
                        }
                    }
                }
                RecordType::AAAA => {
                    for s in &self.args.aaaa {
                        if let Ok(ip) = s.parse::<Ipv6Addr>() {
                            resp.add_answer(Record::from_rdata(
                                target_owner.clone(),
                                self.args.ttl,
                                RData::AAAA(AAAA(ip)),
                            ));
                        }
                    }
                }
                RecordType::TXT => {
                    for s in &self.args.txt {
                        resp.add_answer(Record::from_rdata(
                            target_owner.clone(),
                            self.args.ttl,
                            RData::TXT(TXT::new(vec![s.clone()])),
                        ));
                    }
                }
                _ => {}
            }
        }
        ctx.set_response(resp);
        Ok(ExecStep::Next)
    }
}
struct StaticResponseFactory;
impl PluginFactory for StaticResponseFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "response".into(),
            name_zh: "静态合成应答 (response)".into(),
            category: PluginCategory::Action,
            group_zh: "本地与内网解析".into(),
            description_zh: "直接合成静态 A / AAAA / TXT / CNAME 记录应答（CNAME 存在时严格遵循 RFC 1034 属主链）。".into(),
            default_args: serde_json::json!({ "a": ["127.0.0.1"], "txt": [], "ttl": 60 }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: StaticResponseArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("response '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Action(Arc::new(StaticResponseAction {
            tag: spec.tag.clone(),
            args,
        })))
    }
}

#[derive(Debug, Deserialize, Default)]
struct EcsHandlerArgs {
    /// "preset" | "client" | "strip" | "strip_and_preset"
    #[serde(default = "default_ecs_mode")]
    mode: String,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default = "default_v4_mask")]
    v4_mask: u8,
    #[serde(default = "default_v6_mask")]
    v6_mask: u8,
    #[serde(default = "default_true_bool")]
    respect_privacy_zero: bool,
}
fn default_ecs_mode() -> String {
    "preset".into()
}
fn default_v4_mask() -> u8 {
    24
}
fn default_v6_mask() -> u8 {
    56
}
fn default_true_bool() -> bool {
    true
}

#[derive(Debug)]
struct EcsHandlerAction {
    tag: String,
    mode: String,
    preset: Option<ClientSubnet>,
    v4_mask: u8,
    v6_mask: u8,
    respect_privacy_zero: bool,
}
#[async_trait]
impl ActionPlugin for EcsHandlerAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "ecs_handler"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        // Only apply ECS on IN-class queries (`E02`).
        if ctx.first_qclass() != Some(DNSClass::IN) {
            return Ok(ExecStep::Next);
        }
        if self.respect_privacy_zero && ecs_privacy_zero(&ctx.request) {
            return Ok(ExecStep::Next);
        }
        match self.mode.as_str() {
            "strip" => set_ecs(&mut ctx.request, None),
            "strip_and_preset" => {
                set_ecs(&mut ctx.request, None);
                if let Some(cs) = self.preset {
                    set_ecs(&mut ctx.request, Some(cs));
                }
            }
            "preset" => {
                if let Some(cs) = self.preset {
                    set_ecs(&mut ctx.request, Some(cs));
                }
            }
            "client" => {
                let ip = ctx.ingress.client_ip();
                // Never leak private/LAN/loopback client IPs in ECS (`C05`).
                if classify_ip(ip) == IpClass::Public {
                    let prefix = match ip {
                        IpAddr::V4(_) => self.v4_mask.min(32),
                        IpAddr::V6(_) => self.v6_mask.min(128),
                    };
                    let masked = mask_ip(ip, prefix);
                    set_ecs(&mut ctx.request, Some(ClientSubnet::new(masked, prefix, 0)));
                }
            }
            _ => {}
        }
        Ok(ExecStep::Next)
    }
}
struct EcsHandlerFactory;
impl PluginFactory for EcsHandlerFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "ecs_handler".into(),
            name_zh: "EDNS ECS 处理 (ecs_handler)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "注入、透传或剥离 EDNS Client Subnet（仅限 IN 类、自动屏蔽主机位与私网地址，遵循 RFC 7871 /0 隐私保护）。".into(),
            default_args: serde_json::json!({ "mode": "preset", "preset": "114.114.114.0/24", "respect_privacy_zero": true }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: EcsHandlerArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("ecs_handler '{}': {e}", spec.tag)))?;
        let preset = if let Some(raw) = args.preset.as_deref().filter(|s| !s.trim().is_empty()) {
            let (ip_s, p) = match raw.split_once('/') {
                Some((a, b)) => (a, b.parse::<u8>().ok()),
                None => (raw, None),
            };
            let ip: IpAddr = ip_s
                .parse()
                .map_err(|_| RigelError::Config(format!("invalid ECS preset '{raw}'")))?;
            let mask = p.unwrap_or(match ip {
                IpAddr::V4(_) => args.v4_mask,
                IpAddr::V6(_) => args.v6_mask,
            });
            let clamped = match ip {
                IpAddr::V4(_) => mask.min(32),
                IpAddr::V6(_) => mask.min(128),
            };
            Some(ClientSubnet::new(mask_ip(ip, clamped), clamped, 0))
        } else {
            None
        };
        Ok(BuiltPlugin::Action(Arc::new(EcsHandlerAction {
            tag: spec.tag.clone(),
            mode: args.mode.to_ascii_lowercase(),
            preset,
            v4_mask: args.v4_mask,
            v6_mask: args.v6_mask,
            respect_privacy_zero: args.respect_privacy_zero,
        })))
    }
}

#[derive(Debug, Deserialize, Default)]
struct EdnsFilterArgs {
    #[serde(default)]
    strip_codes: Vec<u16>,
    #[serde(default)]
    max_udp_payload: Option<u16>,
}
#[derive(Debug)]
struct EdnsFilterAction {
    tag: String,
    strip_codes: Vec<u16>,
    max_udp_payload: Option<u16>,
}
#[async_trait]
impl ActionPlugin for EdnsFilterAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "edns_filter"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        if let Some(edns) = ctx.request.extensions_mut() {
            if let Some(max) = self.max_udp_payload {
                edns.set_max_payload(edns.max_payload().min(max));
            }
            for &code in &self.strip_codes {
                edns.options_mut().remove(EdnsCode::from(code));
            }
        }
        Ok(ExecStep::Next)
    }
}
struct EdnsFilterFactory;
impl PluginFactory for EdnsFilterFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "edns_filter".into(),
            name_zh: "EDNS 选项过滤 (edns_filter)".into(),
            category: PluginCategory::Action,
            group_zh: "报文改写与拦截".into(),
            description_zh: "剥离指定 EDNS0 选项码或限制 UDP 报文尺寸。".into(),
            default_args: serde_json::json!({ "strip_codes": [8], "max_udp_payload": 1232 }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: EdnsFilterArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("edns_filter '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Action(Arc::new(EdnsFilterAction {
            tag: spec.tag.clone(),
            strip_codes: args.strip_codes,
            max_udp_payload: args.max_udp_payload,
        })))
    }
}

#[derive(Debug, Deserialize)]
struct SetMarkArgs {
    marks: Vec<u32>,
}
#[derive(Debug)]
struct SetMarkAction {
    tag: String,
    marks: Vec<u32>,
}
#[async_trait]
impl ActionPlugin for SetMarkAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "set_mark"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        for m in &self.marks {
            ctx.marks.insert(*m);
        }
        Ok(ExecStep::Next)
    }
}
struct SetMarkFactory;
impl PluginFactory for SetMarkFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "set_mark".into(),
            name_zh: "写入上下文标记 (set_mark)".into(),
            category: PluginCategory::Action,
            group_zh: "编排与控制流".into(),
            description_zh: "在当前查询上下文中打上整数标记，供下游 mark 规则条件判断。".into(),
            default_args: serde_json::json!({ "marks": [1] }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: SetMarkArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("set_mark '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Action(Arc::new(SetMarkAction {
            tag: spec.tag.clone(),
            marks: args.marks,
        })))
    }
}

#[derive(Debug, Deserialize)]
struct LearnDomainArgs {
    target: String,
    #[serde(default = "default_learn_reason")]
    reason: String,
}
fn default_learn_reason() -> String {
    "policy".into()
}
#[derive(Debug)]
struct LearnDomainAction {
    tag: String,
    target: Arc<dyn RulePlugin>,
    reason: String,
}
#[async_trait]
impl ActionPlugin for LearnDomainAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "learn_domain"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let domain = ctx.qname_normalized();
        if !domain.is_empty() {
            self.target
                .learn_domain(domain.to_string(), self.reason.clone());
        }
        Ok(ExecStep::Next)
    }
}
struct LearnDomainFactory;
impl PluginFactory for LearnDomainFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "learn_domain".into(),
            name_zh: "动态域名学习 (learn_domain)".into(),
            category: PluginCategory::Action,
            group_zh: "编排与控制流".into(),
            description_zh: "将当前查询域名写入指定的 dynamic_domain_set 实例（如检测到污染 IP 后自动记忆走海外重查）。".into(),
            default_args: serde_json::json!({ "target": "learned_foreign", "reason": "poison_detected" }),
            fields: vec![
                CatalogField {
                    key: "target".into(),
                    label: "动态域名集实例".into(),
                    kind: "plugin_ref".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("learned_foreign".into()),
                },
                CatalogField {
                    key: "reason".into(),
                    label: "学习原因标记".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("poison_detected".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }
    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: LearnDomainArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("learn_domain '{}': {e}", spec.tag)))?;
        Ok(vec![DependencyEdge {
            source: spec.tag.clone(),
            field: "target".into(),
            target: args.target.trim_start_matches('$').to_string(),
            expected_category: PluginCategory::Rule,
        }])
    }
    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: LearnDomainArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("learn_domain '{}': {e}", spec.tag)))?;
        let target = ctx.rule(args.target.trim_start_matches('$'))?;
        Ok(BuiltPlugin::Action(Arc::new(LearnDomainAction {
            tag: spec.tag.clone(),
            target,
            reason: args.reason,
        })))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(TtlFactory));
    registry.register(Arc::new(RejectFactory));
    registry.register(Arc::new(BlackHoleFactory));
    registry.register(Arc::new(RedirectFactory));
    registry.register(Arc::new(DropRespFactory));
    registry.register(Arc::new(SetEdeFactory));
    registry.register(Arc::new(FilterRdataFactory));
    registry.register(Arc::new(StripSvcbFactory));
    registry.register(Arc::new(HostsFactory));
    registry.register(Arc::new(LocalDiscoveryFactory));
    registry.register(Arc::new(StaticResponseFactory));
    registry.register(Arc::new(EcsHandlerFactory));
    registry.register(Arc::new(EdnsFilterFactory));
    registry.register(Arc::new(SetMarkFactory));
    registry.register(Arc::new(LearnDomainFactory));
}
