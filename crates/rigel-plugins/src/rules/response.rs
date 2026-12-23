use std::any::Any;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use rigel_core::{
    BuiltPlugin, CatalogField, DependencyEdge, PluginCategory, PluginFactory, PluginInitCtx,
    PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result, RigelError, RulePlugin,
};
use rigel_proto::{
    IpClass, IpPrefixTable, Query, RecordType, ResponseCode, SvcParamKey, classify_ip,
    classify_response, domain_matches_suffix, extract_all_ips, extract_cname_targets, has_rrsig,
    min_record_ttl, normalize_domain, parse_fqdn, parse_svc_param_key, svcb_has_param,
};
use serde::Deserialize;

use crate::actions::failover::HealthFallbackAction;
use crate::rules::domain::AdGuardRulePlugin;

fn build_ip_table(items: &[String]) -> Result<IpPrefixTable> {
    IpPrefixTable::parse_strs(items).map_err(RigelError::Config)
}

// ============================================================================
// 1. ip_set (O(log N) merged-interval lookup + Answer/Additional/SVCB hints)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct IpSetArgs {
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    files: Vec<String>,
}

#[derive(Debug)]
pub struct IpSetRule {
    tag: String,
    table: IpPrefixTable,
}

impl RulePlugin for IpSetRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "ip_set"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        extract_all_ips(resp)
            .into_iter()
            .any(|ip| self.matches_ip(ip))
    }
    fn matches_ip(&self, ip: IpAddr) -> bool {
        self.table.contains(ip)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct IpSetFactory;
impl PluginFactory for IpSetFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "ip_set".into(),
            name_zh: "静态 IP / CIDR 集合".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "存放 O(log N) 区间合并 IPv4/IPv6 CIDR 集合（如污染 IP 表、内网段），供 resp_ip 复用。".into(),
            default_args: serde_json::json!({ "ips": ["37.61.54.158", "31.13.64.0/18"], "files": [] }),
            fields: vec![
                CatalogField {
                    key: "ips".into(),
                    label: "IP / CIDR 列表".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("37.61.54.158 / 2001::/32".into()),
                },
                CatalogField {
                    key: "files".into(),
                    label: "CIDR 文件路径".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("/etc/rigel/poison_ips.txt".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: IpSetArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("ip_set '{}': {e}", spec.tag)))?;
        let mut all = args.ips;
        for path in &args.files {
            let text = std::fs::read_to_string(path).map_err(|e| {
                RigelError::Config(format!(
                    "ip_set '{}': failed to read file '{path}': {e}",
                    spec.tag
                ))
            })?;
            all.extend(text.lines().map(ToOwned::to_owned));
        }
        let table = build_ip_table(&all)?;
        Ok(BuiltPlugin::Rule(Arc::new(IpSetRule {
            tag: spec.tag.clone(),
            table,
        })))
    }
}

// ============================================================================
// 2. resp_ip (with explicit any / all semantics + Answer/Additional/SVCB hints)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct RespIpArgs {
    #[serde(default)]
    ip_sets: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
    /// "any" (default) or "all" (every returned IP must match; ideal for poison detection).
    #[serde(default = "default_any")]
    mode: String,
}

fn default_any() -> String {
    "any".into()
}

#[derive(Debug)]
struct RespIpRule {
    tag: String,
    sets: Vec<Arc<dyn RulePlugin>>,
    inline_table: IpPrefixTable,
    match_all: bool,
}

impl RespIpRule {
    fn ip_hit(&self, ip: IpAddr) -> bool {
        self.inline_table.contains(ip) || self.sets.iter().any(|s| s.matches_ip(ip))
    }
}

impl RulePlugin for RespIpRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "resp_ip"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        let ips = extract_all_ips(resp);
        if ips.is_empty() {
            return false;
        }
        if self.match_all {
            ips.into_iter().all(|ip| self.ip_hit(ip))
        } else {
            ips.into_iter().any(|ip| self.ip_hit(ip))
        }
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct RespIpFactory;
impl PluginFactory for RespIpFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "resp_ip".into(),
            name_zh: "响应 IP 匹配".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "检查应答 A/AAAA、Additional 胶水及 HTTPS/SVCB hint 中的 IP 是否命中指定集合。".into(),
            default_args: serde_json::json!({ "ip_sets": [], "cidrs": [], "mode": "all" }),
            fields: vec![
                CatalogField {
                    key: "mode".into(),
                    label: "匹配模式".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("any".into(), "任一 IP 命中 (any)".into()),
                        ("all".into(), "全部 IP 命中 (all)".into()),
                    ],
                    placeholder: None,
                },
                CatalogField {
                    key: "ip_sets".into(),
                    label: "引用 IP 集合实例".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("poison_ips".into()),
                },
                CatalogField {
                    key: "cidrs".into(),
                    label: "直接 CIDR 列表".into(),
                    kind: "string_list".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("10.0.0.0/8".into()),
                },
            ],
            supports_inline_rule: true,
        }
    }

    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: RespIpArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("resp_ip '{}': {e}", spec.tag)))?;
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
        let args: RespIpArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("resp_ip '{}': {e}", spec.tag)))?;
        let match_all = match args.mode.trim().to_ascii_lowercase().as_str() {
            "all" => true,
            "any" | "" => false,
            other => {
                return Err(RigelError::Config(format!(
                    "resp_ip mode must be 'any' or 'all', got '{other}'"
                )));
            }
        };
        let mut sets = Vec::new();
        for t in &args.ip_sets {
            sets.push(ctx.rule(t.trim_start_matches('$'))?);
        }
        let inline_table = build_ip_table(&args.cidrs)?;
        Ok(BuiltPlugin::Rule(Arc::new(RespIpRule {
            tag: spec.tag.clone(),
            sets,
            inline_table,
            match_all,
        })))
    }

    fn build_inline_rule(&self, expr: &str, ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut match_all = false;
        let mut sets = Vec::new();
        let mut cidrs = Vec::new();
        for tok in expr.split_whitespace() {
            if tok == "all" {
                match_all = true;
            } else if tok == "any" {
                match_all = false;
            } else if let Some(tag) = tok.strip_prefix('$') {
                sets.push(ctx.rule(tag)?);
            } else {
                cidrs.push(tok.to_string());
            }
        }
        Ok(Arc::new(RespIpRule {
            tag: format!("inline:resp_ip:{expr}"),
            sets,
            inline_table: build_ip_table(&cidrs)?,
            match_all,
        }))
    }
}

// ============================================================================
// 3. resp_ip_class (semantic IP classification: Rebinding / Bogon protection!)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct RespIpClassArgs {
    #[serde(default)]
    classes: Vec<String>,
    #[serde(default = "default_any")]
    mode: String,
}

#[derive(Debug)]
struct RespIpClassRule {
    tag: String,
    classes: HashSet<IpClass>,
    match_all: bool,
}

impl RulePlugin for RespIpClassRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "resp_ip_class"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        // Inspect Answer + Additional + SVCB/HTTPS ipv4hint/ipv6hint (`B05`).
        let ips = extract_all_ips(resp);
        if ips.is_empty() {
            return false;
        }
        if self.match_all {
            ips.into_iter()
                .all(|ip| self.classes.contains(&classify_ip(ip)))
        } else {
            ips.into_iter()
                .any(|ip| self.classes.contains(&classify_ip(ip)))
        }
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct RespIpClassFactory;
impl PluginFactory for RespIpClassFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "resp_ip_class".into(),
            name_zh: "响应 IP 语义分类".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "检查 Answer、胶水记录及 HTTPS/SVCB hint 中的私网、环回、NAT64/6to4 内嵌私网、Bogon 地址（完整 DNS Rebinding 防护）。".into(),
            default_args: serde_json::json!({ "classes": ["private", "loopback", "link_local"], "mode": "any" }),
            fields: vec![
                CatalogField {
                    key: "classes".into(),
                    label: "IP 分类".into(),
                    kind: "string_list".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("private, loopback, link_local, cgnat, bogon, nat64".into()),
                },
                CatalogField {
                    key: "mode".into(),
                    label: "匹配模式".into(),
                    kind: "select".into(),
                    required: false,
                    options: vec![
                        ("any".into(), "任一命中".into()),
                        ("all".into(), "全部命中".into()),
                    ],
                    placeholder: None,
                },
            ],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RespIpClassArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("resp_ip_class '{}': {e}", spec.tag)))?;
        let mut classes = HashSet::new();
        for c in &args.classes {
            let parsed = IpClass::parse_name(c)
                .ok_or_else(|| RigelError::Config(format!("unknown ip class '{c}'")))?;
            classes.insert(parsed);
        }
        Ok(BuiltPlugin::Rule(Arc::new(RespIpClassRule {
            tag: spec.tag.clone(),
            classes,
            match_all: args.mode.eq_ignore_ascii_case("all"),
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut match_all = false;
        let mut classes = HashSet::new();
        for tok in expr.split_whitespace() {
            if tok == "all" {
                match_all = true;
            } else if tok == "any" {
                match_all = false;
            } else {
                let parsed = IpClass::parse_name(tok)
                    .ok_or_else(|| RigelError::Config(format!("unknown ip class '{tok}'")))?;
                classes.insert(parsed);
            }
        }
        Ok(Arc::new(RespIpClassRule {
            tag: format!("inline:resp_ip_class:{expr}"),
            classes,
            match_all,
        }))
    }
}

// ============================================================================
// 4. resp_asn (ISP / BGP ASN matching from CIDR->ASN table)
// ============================================================================

#[derive(Debug, Deserialize, Default)]
struct RespAsnArgs {
    #[serde(default)]
    asns: Vec<u32>,
    /// Text file with lines `CIDR ASN` (e.g. `114.114.114.0/24 4134`).
    #[serde(default)]
    asn_file: Option<String>,
    #[serde(default)]
    entries: Vec<String>,
}

#[derive(Debug)]
struct RespAsnRule {
    tag: String,
    target_asns: HashSet<u32>,
    table: Vec<(IpNet, u32)>,
}

impl RespAsnRule {
    fn parse_lines(lines: &[String]) -> Result<Vec<(IpNet, u32)>> {
        let mut out = Vec::new();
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
        Ok(out)
    }
}

impl RulePlugin for RespAsnRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "resp_asn"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        for ip in extract_all_ips(resp) {
            if let Some((_, asn)) = self
                .table
                .iter()
                .filter(|(net, _)| net.contains(&ip))
                .max_by_key(|(net, _)| net.prefix_len())
                && self.target_asns.contains(asn)
            {
                return true;
            }
        }
        false
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct RespAsnFactory;
impl PluginFactory for RespAsnFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "resp_asn".into(),
            name_zh: "响应 IP 运营商 ASN".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "依据 BGP CIDR→ASN 映射表匹配响应 IP 所属运营商（如电信 4134、联通 4837、移动 9808）。".into(),
            default_args: serde_json::json!({ "asns": [4134, 4837, 9808], "asn_file": "", "entries": [] }),
            fields: vec![
                CatalogField {
                    key: "asns".into(),
                    label: "目标 ASN 列表".into(),
                    kind: "string_list".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("4134, 4837, 9808".into()),
                },
                CatalogField {
                    key: "asn_file".into(),
                    label: "CIDR-ASN 映射文件".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("/etc/rigel/asn.txt".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RespAsnArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("resp_asn '{}': {e}", spec.tag)))?;
        let mut table = RespAsnRule::parse_lines(&args.entries)?;
        if let Some(path) = args.asn_file.as_deref().filter(|s| !s.trim().is_empty()) {
            let text = std::fs::read_to_string(path).map_err(|e| {
                RigelError::Config(format!(
                    "resp_asn '{}': failed to read asn_file '{path}': {e}",
                    spec.tag
                ))
            })?;
            let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
            table.extend(RespAsnRule::parse_lines(&lines)?);
        }
        Ok(BuiltPlugin::Rule(Arc::new(RespAsnRule {
            tag: spec.tag.clone(),
            target_asns: args.asns.into_iter().collect(),
            table,
        })))
    }
}

// ============================================================================
// 5. rcode, has_resp, has_wanted_ans, resp_rr_type, resp_count, resp_ttl, resp_flags
// ============================================================================

fn parse_rcode(raw: &str) -> Result<ResponseCode> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<u16>() {
        if n > 4095 {
            return Err(RigelError::Config(format!("rcode '{n}' out of range")));
        }
        return Ok(ResponseCode::from(((n >> 4) & 0xff) as u8, (n & 0x0f) as u8));
    }
    Ok(match s.to_ascii_uppercase().as_str() {
        "NOERROR" => ResponseCode::NoError,
        "FORMERR" => ResponseCode::FormErr,
        "SERVFAIL" => ResponseCode::ServFail,
        "NXDOMAIN" => ResponseCode::NXDomain,
        "NOTIMP" => ResponseCode::NotImp,
        "REFUSED" => ResponseCode::Refused,
        "YXDOMAIN" => ResponseCode::YXDomain,
        other => return Err(RigelError::Config(format!("unknown rcode '{other}'"))),
    })
}

#[derive(Debug)]
struct RcodeRule {
    tag: String,
    codes: Vec<ResponseCode>,
}
impl RulePlugin for RcodeRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "rcode"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.has_response() && self.codes.contains(&ctx.effective_rcode())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct RcodeFactory;
impl PluginFactory for RcodeFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "rcode".into(),
            name_zh: "响应状态码 (rcode)".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "按上游返回状态码匹配（NOERROR / NXDOMAIN / SERVFAIL / REFUSED）。".into(),
            default_args: serde_json::json!({ "codes": ["SERVFAIL", "NXDOMAIN"] }),
            fields: vec![],
            supports_inline_rule: true,
        }
    }

    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let list = spec
            .args
            .get("codes")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut codes = Vec::new();
        for v in list {
            if let Some(s) = v.as_str() {
                codes.push(parse_rcode(s)?);
            } else if let Some(n) = v.as_u64() {
                let n = n.min(4095) as u16;
                codes.push(ResponseCode::from(((n >> 4) & 0xff) as u8, (n & 0x0f) as u8));
            }
        }
        Ok(BuiltPlugin::Rule(Arc::new(RcodeRule {
            tag: spec.tag.clone(),
            codes,
        })))
    }

    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut codes = Vec::new();
        for tok in expr.split_whitespace() {
            codes.push(parse_rcode(tok)?);
        }
        Ok(Arc::new(RcodeRule {
            tag: format!("inline:rcode:{expr}"),
            codes,
        }))
    }
}

#[derive(Debug)]
struct HasRespRule {
    tag: String,
}
impl RulePlugin for HasRespRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "has_resp"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.has_response()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct HasRespFactory;
impl PluginFactory for HasRespFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "has_resp".into(),
            name_zh: "已有响应".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "判断上下文中是否已产生 DNS 响应报文。".into(),
            default_args: serde_json::json!({}),
            fields: vec![],
            supports_inline_rule: true,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        Ok(BuiltPlugin::Rule(Arc::new(HasRespRule {
            tag: spec.tag.clone(),
        })))
    }
    fn build_inline_rule(&self, _expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        Ok(Arc::new(HasRespRule {
            tag: "inline:has_resp".into(),
        }))
    }
}

#[derive(Debug)]
struct HasWantedAnsRule {
    tag: String,
}
impl RulePlugin for HasWantedAnsRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "has_wanted_ans"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.response
            .as_ref()
            .is_some_and(|r| classify_response(r, ctx.first_query()).is_complete_positive())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct HasWantedAnsFactory;
impl PluginFactory for HasWantedAnsFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "has_wanted_ans".into(),
            name_zh: "含有效目标记录".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "判断响应是否包含客户端查询的目标类型完整有效记录（沿 CNAME 链验证）。".into(),
            default_args: serde_json::json!({}),
            fields: vec![],
            supports_inline_rule: true,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        Ok(BuiltPlugin::Rule(Arc::new(HasWantedAnsRule {
            tag: spec.tag.clone(),
        })))
    }
    fn build_inline_rule(&self, _expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        Ok(Arc::new(HasWantedAnsRule {
            tag: "inline:has_wanted_ans".into(),
        }))
    }
}

#[derive(Debug, Deserialize, Default)]
struct RespCountArgs {
    #[serde(default)]
    min: Option<usize>,
    #[serde(default)]
    max: Option<usize>,
}
#[derive(Debug)]
struct RespCountRule {
    tag: String,
    min: Option<usize>,
    max: Option<usize>,
}
impl RulePlugin for RespCountRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "resp_count"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        let n = resp.answers().len();
        if let Some(min) = self.min
            && n < min
        {
            return false;
        }
        if let Some(max) = self.max
            && n > max
        {
            return false;
        }
        true
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct RespCountFactory;
impl PluginFactory for RespCountFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "resp_count".into(),
            name_zh: "应答记录条数".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "按 Answer 段记录数区间匹配（如 >= 2 条才触发测速优选）。".into(),
            default_args: serde_json::json!({ "min": 2 }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RespCountArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("resp_count '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(RespCountRule {
            tag: spec.tag.clone(),
            min: args.min,
            max: args.max,
        })))
    }
}

#[derive(Debug, Deserialize, Default)]
struct RespTtlArgs {
    #[serde(default)]
    min: Option<u32>,
    #[serde(default)]
    max: Option<u32>,
}
#[derive(Debug)]
struct RespTtlRule {
    tag: String,
    min: Option<u32>,
    max: Option<u32>,
}
impl RulePlugin for RespTtlRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "resp_ttl"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(ttl) = ctx.response.as_ref().and_then(min_record_ttl) else {
            return false;
        };
        if let Some(min) = self.min
            && ttl < min
        {
            return false;
        }
        if let Some(max) = self.max
            && ttl > max
        {
            return false;
        }
        true
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct RespTtlFactory;
impl PluginFactory for RespTtlFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "resp_ttl".into(),
            name_zh: "应答 TTL 区间".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "判断上游返回最小 TTL 是否落在指定区间内。".into(),
            default_args: serde_json::json!({ "max": 10 }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RespTtlArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("resp_ttl '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(RespTtlRule {
            tag: spec.tag.clone(),
            min: args.min,
            max: args.max,
        })))
    }
}

#[derive(Debug, Deserialize, Default)]
struct RespFlagsArgs {
    #[serde(default)]
    tc: Option<bool>,
    #[serde(default)]
    aa: Option<bool>,
    #[serde(default)]
    ad: Option<bool>,
    #[serde(default)]
    rrsig: Option<bool>,
}
#[derive(Debug)]
struct RespFlagsRule {
    tag: String,
    args: RespFlagsArgs,
}
impl RulePlugin for RespFlagsRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "resp_flags"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        if let Some(w) = self.args.tc
            && resp.truncated() != w
        {
            return false;
        }
        if let Some(w) = self.args.aa
            && resp.authoritative() != w
        {
            return false;
        }
        if let Some(w) = self.args.ad
            && resp.authentic_data() != w
        {
            return false;
        }
        if let Some(w) = self.args.rrsig
            && has_rrsig(resp) != w
        {
            return false;
        }
        true
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct RespFlagsFactory;
impl PluginFactory for RespFlagsFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "resp_flags".into(),
            name_zh: "响应标志与签名".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "判断响应是否带 TC 截断、AA 权威、AD 已验证或 RRSIG 签名记录。".into(),
            default_args: serde_json::json!({ "rrsig": true }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: RespFlagsArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("resp_flags '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Rule(Arc::new(RespFlagsRule {
            tag: spec.tag.clone(),
            args,
        })))
    }
}

// ============================================================================
// 6. cname_cloaking (CNAME + DNAME + SVCB TargetName + qtype + $important) & svcb_param
// ============================================================================

#[derive(Debug, Deserialize)]
struct CnameCloakingArgs {
    #[serde(default)]
    rules: Vec<String>,
}
#[derive(Debug)]
struct CnameCloakingRule {
    tag: String,
    providers: Vec<Arc<dyn RulePlugin>>,
}
impl RulePlugin for CnameCloakingRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "cname_cloaking"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        let targets = extract_cname_targets(resp);
        if targets.is_empty() {
            return false;
        }
        let orig = ctx.qname_normalized();
        let qtype = ctx.first_qtype();
        let orig_allowed = !orig.is_empty()
            && self
                .providers
                .iter()
                .any(|p| p.is_explicitly_allowed(orig));

        for target in &targets {
            for provider in &self.providers {
                // Respect `$important` precedence: an `$important` block on target overrides
                // a non-important `@@` exception on the original domain (`B06`).
                if orig_allowed {
                    let important_hit = provider
                        .as_any()
                        .downcast_ref::<AdGuardRulePlugin>()
                        .is_some_and(|ag| ag.is_important_block(target, qtype));
                    if important_hit {
                        return true;
                    }
                    continue;
                }
                if let Some(qt) = qtype
                    && let Ok(name) = parse_fqdn(target)
                {
                    let q = Query::query(name, qt);
                    if provider.matches_question(&q) {
                        return true;
                    }
                }
                if provider.matches_domain(target) {
                    return true;
                }
            }
        }
        false
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct CnameCloakingFactory;
impl PluginFactory for CnameCloakingFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "cname_cloaking".into(),
            name_zh: "CNAME/SVCB 伪装复检".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "将上游返回的 CNAME、DNAME 及 HTTPS/SVCB TargetName 交给广告规则按原始 QTYPE 二次核验，遵循 $important 优先级。".into(),
            default_args: serde_json::json!({ "rules": ["ad_rules"] }),
            fields: vec![CatalogField {
                key: "rules".into(),
                label: "复检规则集实例".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("ad_rules".into()),
            }],
            supports_inline_rule: true,
        }
    }
    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: CnameCloakingArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("cname_cloaking '{}': {e}", spec.tag)))?;
        Ok(args
            .rules
            .into_iter()
            .map(|r| DependencyEdge {
                source: spec.tag.clone(),
                field: "rules".into(),
                target: r.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Rule,
            })
            .collect())
    }
    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: CnameCloakingArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("cname_cloaking '{}': {e}", spec.tag)))?;
        let mut providers = Vec::new();
        for r in &args.rules {
            providers.push(ctx.rule(r.trim_start_matches('$'))?);
        }
        Ok(BuiltPlugin::Rule(Arc::new(CnameCloakingRule {
            tag: spec.tag.clone(),
            providers,
        })))
    }
    fn build_inline_rule(&self, expr: &str, ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut providers = Vec::new();
        for tok in expr.split_whitespace() {
            providers.push(ctx.rule(tok.trim_start_matches('$'))?);
        }
        Ok(Arc::new(CnameCloakingRule {
            tag: format!("inline:cname_cloaking:{expr}"),
            providers,
        }))
    }
}

#[derive(Debug, Deserialize)]
struct SvcbParamArgs {
    #[serde(default)]
    params: Vec<String>,
}
#[derive(Debug)]
struct SvcbParamRule {
    tag: String,
    keys: Vec<SvcParamKey>,
}
impl RulePlugin for SvcbParamRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "svcb_param"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        self.keys.iter().any(|k| svcb_has_param(resp, *k))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct SvcbParamFactory;
impl PluginFactory for SvcbParamFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "svcb_param".into(),
            name_zh: "HTTPS/SVCB 参数匹配".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "检查 HTTPS/SVCB 应答中是否包含 ech、alpn、ipv4hint、ipv6hint 等参数。".into(),
            default_args: serde_json::json!({ "params": ["ech"] }),
            fields: vec![CatalogField {
                key: "params".into(),
                label: "参数键名".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("ech, ipv6hint, alpn".into()),
            }],
            supports_inline_rule: true,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: SvcbParamArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("svcb_param '{}': {e}", spec.tag)))?;
        let mut keys = Vec::new();
        for p in &args.params {
            keys.push(
                parse_svc_param_key(p)
                    .ok_or_else(|| RigelError::Config(format!("unknown SVCB param '{p}'")))?,
            );
        }
        Ok(BuiltPlugin::Rule(Arc::new(SvcbParamRule {
            tag: spec.tag.clone(),
            keys,
        })))
    }
    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let mut keys = Vec::new();
        for tok in expr.split_whitespace() {
            keys.push(
                parse_svc_param_key(tok)
                    .ok_or_else(|| RigelError::Config(format!("unknown SVCB param '{tok}'")))?,
            );
        }
        Ok(Arc::new(SvcbParamRule {
            tag: format!("inline:svcb_param:{expr}"),
            keys,
        }))
    }
}

// ============================================================================
// 7. mark, cache_hit, health_state, any_match (OR), resp_rr_type, cname
// ============================================================================

#[derive(Debug)]
struct MarkRule {
    tag: String,
    marks: Vec<u32>,
}
impl RulePlugin for MarkRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "mark"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        self.marks.iter().any(|m| ctx.marks.contains(m))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct MarkFactory;
impl PluginFactory for MarkFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "mark".into(),
            name_zh: "上下文标记匹配".into(),
            category: PluginCategory::Rule,
            group_zh: "运行态与逻辑组合".into(),
            description_zh: "判断请求上下文是否包含前序步骤打上的指定整数标记。".into(),
            default_args: serde_json::json!({ "marks": [1] }),
            fields: vec![],
            supports_inline_rule: true,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let marks: Vec<u32> = spec
            .args
            .get("marks")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        Ok(BuiltPlugin::Rule(Arc::new(MarkRule {
            tag: spec.tag.clone(),
            marks,
        })))
    }
    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        let marks = expr
            .split_whitespace()
            .map(|t| {
                t.parse::<u32>()
                    .map_err(|_| RigelError::Config(format!("invalid mark '{t}'")))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Arc::new(MarkRule {
            tag: format!("inline:mark:{expr}"),
            marks,
        }))
    }
}

#[derive(Debug)]
struct CacheHitRule {
    tag: String,
}
impl RulePlugin for CacheHitRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "cache_hit"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.cache_hit
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct CacheHitFactory;
impl PluginFactory for CacheHitFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "cache_hit".into(),
            name_zh: "缓存命中判定".into(),
            category: PluginCategory::Rule,
            group_zh: "运行态与逻辑组合".into(),
            description_zh: "判断当前响应是否来自本地缓存（避免缓存命中重复触发外置动作）。".into(),
            default_args: serde_json::json!({}),
            fields: vec![],
            supports_inline_rule: true,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        Ok(BuiltPlugin::Rule(Arc::new(CacheHitRule {
            tag: spec.tag.clone(),
        })))
    }
    fn build_inline_rule(&self, _expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        Ok(Arc::new(CacheHitRule {
            tag: "inline:cache_hit".into(),
        }))
    }
}

#[derive(Debug, Deserialize)]
struct HealthStateArgs {
    target: String,
    #[serde(default = "default_degraded")]
    state: String, // "healthy" | "degraded"
}
fn default_degraded() -> String {
    "degraded".into()
}
#[derive(Debug)]
struct HealthStateRule {
    tag: String,
    target: Arc<dyn rigel_core::ActionPlugin>,
    want_degraded: bool,
}
impl RulePlugin for HealthStateRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "health_state"
    }
    fn is_match(&self, _ctx: &mut QueryContext) -> bool {
        let Some(hf) = self.target.as_any().downcast_ref::<HealthFallbackAction>() else {
            return false;
        };
        hf.is_degraded() == self.want_degraded
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct HealthStateFactory;
impl PluginFactory for HealthStateFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "health_state".into(),
            name_zh: "链路健康状态".into(),
            category: PluginCategory::Rule,
            group_zh: "运行态与逻辑组合".into(),
            description_zh: "读取指定 health_fallback 实例当前处于正常还是故障切换状态，用于规则链条件分支。".into(),
            default_args: serde_json::json!({ "target": "foreign_safe", "state": "degraded" }),
            fields: vec![
                CatalogField {
                    key: "target".into(),
                    label: "故障切换实例".into(),
                    kind: "plugin_ref".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("foreign_safe".into()),
                },
                CatalogField {
                    key: "state".into(),
                    label: "匹配状态".into(),
                    kind: "select".into(),
                    required: true,
                    options: vec![
                        ("degraded".into(), "故障切备".into()),
                        ("healthy".into(), "正常".into()),
                    ],
                    placeholder: None,
                },
            ],
            supports_inline_rule: false,
        }
    }
    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: HealthStateArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("health_state '{}': {e}", spec.tag)))?;
        Ok(vec![DependencyEdge {
            source: spec.tag.clone(),
            field: "target".into(),
            target: args.target.trim_start_matches('$').to_string(),
            expected_category: PluginCategory::Action,
        }])
    }
    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: HealthStateArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("health_state '{}': {e}", spec.tag)))?;
        let target = ctx.action(args.target.trim_start_matches('$'))?;
        Ok(BuiltPlugin::Rule(Arc::new(HealthStateRule {
            tag: spec.tag.clone(),
            target,
            want_degraded: !args.state.eq_ignore_ascii_case("healthy"),
        })))
    }
}

#[derive(Debug, Deserialize)]
struct AnyMatchArgs {
    #[serde(default)]
    rules: Vec<String>,
}
#[derive(Debug)]
struct AnyMatchRule {
    tag: String,
    children: Vec<(bool, Arc<dyn RulePlugin>)>,
}
impl RulePlugin for AnyMatchRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "any_match"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        self.children
            .iter()
            .any(|(neg, r)| r.is_match(ctx) != *neg)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct AnyMatchFactory;
impl PluginFactory for AnyMatchFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "any_match".into(),
            name_zh: "任一命中 (OR)".into(),
            category: PluginCategory::Rule,
            group_zh: "运行态与逻辑组合".into(),
            description_zh: "逻辑或（OR）组合器：多个子规则只要满足任意一条即命中。".into(),
            default_args: serde_json::json!({ "rules": [] }),
            fields: vec![CatalogField {
                key: "rules".into(),
                label: "子规则列表".into(),
                kind: "string_list".into(),
                required: true,
                options: vec![],
                placeholder: Some("$rule_a, qtype 65".into()),
            }],
            supports_inline_rule: false,
        }
    }
    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: AnyMatchArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("any_match '{}': {e}", spec.tag)))?;
        let mut edges = Vec::new();
        for raw in args.rules {
            let trimmed = raw.trim().trim_start_matches('!').trim();
            if let Some(tag) = trimmed.strip_prefix('$') {
                edges.push(DependencyEdge {
                    source: spec.tag.clone(),
                    field: "rules".into(),
                    target: tag.to_string(),
                    expected_category: PluginCategory::Rule,
                });
            }
        }
        Ok(edges)
    }
    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: AnyMatchArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("any_match '{}': {e}", spec.tag)))?;
        let mut children = Vec::new();
        for raw in &args.rules {
            children.push(crate::actions::sequence::resolve_rule_expr(raw, ctx)?);
        }
        Ok(BuiltPlugin::Rule(Arc::new(AnyMatchRule {
            tag: spec.tag.clone(),
            children,
        })))
    }
}

#[derive(Debug)]
struct RespRrTypeRule {
    tag: String,
    types: Vec<RecordType>,
}
impl RulePlugin for RespRrTypeRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "resp_rr_type"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        ctx.response.as_ref().is_some_and(|r| {
            r.answers()
                .iter()
                .any(|rec| self.types.contains(&rec.record_type()))
        })
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct RespRrTypeFactory;
impl PluginFactory for RespRrTypeFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "resp_rr_type".into(),
            name_zh: "应答记录类型".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "判断响应 Answer 段是否实际包含指定记录类型（如 A / AAAA / CNAME）。".into(),
            default_args: serde_json::json!({ "types": ["A", "AAAA"] }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let list = spec
            .args
            .get("types")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut types = Vec::new();
        for v in list {
            if let Some(s) = v.as_str()
                && let Ok(rt) = s.to_ascii_uppercase().parse::<RecordType>()
            {
                types.push(rt);
            }
        }
        Ok(BuiltPlugin::Rule(Arc::new(RespRrTypeRule {
            tag: spec.tag.clone(),
            types,
        })))
    }
}

#[derive(Debug)]
struct CnameRule {
    tag: String,
    suffixes: Vec<String>,
}
impl RulePlugin for CnameRule {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "cname"
    }
    fn is_match(&self, ctx: &mut QueryContext) -> bool {
        let Some(resp) = ctx.response.as_ref() else {
            return false;
        };
        extract_cname_targets(resp)
            .iter()
            .any(|t| self.suffixes.iter().any(|s| domain_matches_suffix(t, s)))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
struct CnameFactory;
impl PluginFactory for CnameFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "cname".into(),
            name_zh: "CNAME 目标匹配".into(),
            category: PluginCategory::Rule,
            group_zh: "响应与安全判定".into(),
            description_zh: "按应答中的 CNAME/DNAME/SVCB 目标域名后缀匹配（如识别特定 CDN）。".into(),
            default_args: serde_json::json!({ "suffixes": ["akamai.net"] }),
            fields: vec![],
            supports_inline_rule: true,
        }
    }
    fn build(&self, spec: &PluginSpec, _ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let suffixes: Vec<String> = spec
            .args
            .get("suffixes")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
            .unwrap_or_default()
            .into_iter()
            .map(|s| normalize_domain(&s))
            .collect();
        Ok(BuiltPlugin::Rule(Arc::new(CnameRule {
            tag: spec.tag.clone(),
            suffixes,
        })))
    }
    fn build_inline_rule(&self, expr: &str, _ctx: &PluginInitCtx<'_>) -> Result<Arc<dyn RulePlugin>> {
        Ok(Arc::new(CnameRule {
            tag: format!("inline:cname:{expr}"),
            suffixes: expr.split_whitespace().map(normalize_domain).collect(),
        }))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(IpSetFactory));
    registry.register(Arc::new(RespIpFactory));
    registry.register(Arc::new(RespIpClassFactory));
    registry.register(Arc::new(RespAsnFactory));
    registry.register(Arc::new(RcodeFactory));
    registry.register(Arc::new(HasRespFactory));
    registry.register(Arc::new(HasWantedAnsFactory));
    registry.register(Arc::new(RespRrTypeFactory));
    registry.register(Arc::new(RespCountFactory));
    registry.register(Arc::new(RespTtlFactory));
    registry.register(Arc::new(RespFlagsFactory));
    registry.register(Arc::new(CnameFactory));
    registry.register(Arc::new(CnameCloakingFactory));
    registry.register(Arc::new(SvcbParamFactory));
    registry.register(Arc::new(MarkFactory));
    registry.register(Arc::new(CacheHitFactory));
    registry.register(Arc::new(HealthStateFactory));
    registry.register(Arc::new(AnyMatchFactory));
}
