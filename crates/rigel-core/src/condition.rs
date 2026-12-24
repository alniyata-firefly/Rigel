use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use rigel_proto::{
    DNSClass, EdnsCode, IpClass, IpPrefixTable, RecordType, ResponseCode, SvcParamKey,
    classify_ip, classify_response, domain_matches_suffix, ecs_privacy_zero, extract_all_ips,
    extract_cname_targets, extract_ecs, has_rrsig, min_record_ttl, normalize_domain,
    parse_record_type, parse_response_code, parse_svc_param_key, request_do_bit, svcb_has_param,
};

use crate::config::{ConditionExpr, LeafCondition};
use crate::context::{Protocol, QueryContext};
use crate::error::{Result, RigelError};

pub const MAX_REGEX_COMPILED_BYTES: usize = 10 * 1024 * 1024;

/// Zero-overhead read-only lookup bridge from compiled condition predicates into live resources.
pub trait ResourceLookup: Send + Sync {
    fn domain_set_matches(&self, id: &str, domain: &str) -> bool;
    /// Classify a domain against a classifier `domain_set`, returning `"cn"` or `"foreign"`.
    fn domain_set_classify(&self, id: &str, domain: &str) -> Option<&'static str>;
    fn adblock_matches(&self, id: &str, domain: &str, qtype: Option<RecordType>) -> bool;
    fn adblock_cname_cloaking(
        &self,
        id: &str,
        orig_domain: &str,
        targets: &[String],
        qtype: Option<RecordType>,
    ) -> bool;
    fn ip_set_contains(&self, id: &str, ip: IpAddr) -> bool;
    fn ip_set_lookup_asn(&self, id: &str, ip: IpAddr) -> Option<u32>;
    fn ip_set_matches_target_asn(&self, id: &str, ip: IpAddr) -> bool;
    /// Check whether a `Query` node (`"workflow_id:node_id"` or `node_id`) is currently degraded.
    fn is_query_node_degraded(&self, key: &str) -> bool;
    /// Check whether `domain` falls under an enabled authoritative zone (empty `zone_id` = any zone).
    fn auth_zone_matches(&self, _zone_id: &str, _domain: &str) -> bool {
        false
    }
}

/// Precompiled strongly-typed condition AST evaluated with zero string parsing on the hot path.
#[derive(Debug)]
pub enum CompiledPredicate {
    All(Vec<CompiledPredicate>),
    Any(Vec<CompiledPredicate>),
    Not(Box<CompiledPredicate>),
    Leaf(CompiledLeaf),
}

#[derive(Debug)]
pub enum CompiledLeaf {
    ClientIpCidr { table: IpPrefixTable, negate: bool },
    ClientIpSet { id: String, negate: bool },
    ListenerId { values: Vec<String>, negate: bool },
    Protocol { values: Vec<Protocol>, negate: bool },
    ConnIpFamily { want_v6: bool },
    TlsSni { matcher: StringMatcher, negate: bool },
    DohPath { matcher: StringMatcher, negate: bool },
    DohHeader { header_lower: String, matcher: StringMatcher, negate: bool },
    QnameString { matcher: StringMatcher, negate: bool },
    QnameDomainSet { id: String, negate: bool },
    QnameAuthZone { zone_id: String, negate: bool },
    QnameClassifierGroup { id: String, group: String, negate: bool },
    QnameAdBlock { id: String, negate: bool },
    QnameLabels { op: NumOp, rhs: usize },
    QnameLength { op: NumOp, rhs: usize },
    QnameIsSingleLabel(bool),
    QnameIsPunycode(bool),
    QnameIsLanTld { want: bool, suffixes: Vec<String> },
    Qtype { types: Vec<RecordType>, negate: bool },
    Qclass { classes: Vec<DNSClass>, negate: bool },
    PtrIpCidr { table: IpPrefixTable, negate: bool },
    PtrIpSet { id: String, negate: bool },
    EdnsPresent(bool),
    EdnsDo(bool),
    EdnsCd(bool),
    EdnsEcsZero(bool),
    EdnsOption { code: u16, negate: bool },
    EdnsEcsCidr { table: IpPrefixTable, negate: bool },
    HasResp(bool),
    HasWantedAns(bool),
    Rcode { codes: Vec<ResponseCode>, negate: bool },
    RespIpCidr { table: IpPrefixTable, match_all: bool, negate: bool },
    RespIpSet { id: String, match_all: bool, negate: bool },
    RespIpClass { classes: Vec<IpClass>, match_all: bool, negate: bool },
    RespAsn { id: String, asns: Vec<u32>, match_all: bool, negate: bool },
    RespRrType { types: Vec<RecordType>, negate: bool },
    RespCount { op: NumOp, rhs: usize },
    RespMinTtl { op: NumOp, rhs: u32 },
    RespFlagTc(bool),
    RespFlagAa(bool),
    RespFlagAd(bool),
    RespHasRrsig(bool),
    RespCname { matcher: StringMatcher, negate: bool },
    RespAdBlockCloak { id: String, negate: bool },
    RespSvcbParam { keys: Vec<SvcParamKey>, negate: bool },
    CacheHit(bool),
    UpstreamDegraded { key: String, want: bool },
    Mark { values: Vec<u32>, negate: bool },
    ClientDevice { matcher: StringMatcher, negate: bool },
    TimeWindow { start_min: u16, end_min: u16, weekdays: u8, negate: bool },
}

#[derive(Debug, Clone, Copy)]
pub enum NumOp {
    Eq,
    Ne,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Debug)]
pub enum StringMatcher {
    Exact(Vec<String>),
    Suffix(Vec<String>),
    Contains(Vec<String>),
    Regex(Regex),
    RegexSet(RegexSet),
}

impl StringMatcher {
    pub fn is_match(&self, input: &str) -> bool {
        let lower = input.to_ascii_lowercase();
        match self {
            Self::Exact(list) => list.iter().any(|v| v == &lower),
            Self::Suffix(list) => list.iter().any(|s| domain_matches_suffix(&lower, s)),
            Self::Contains(list) => list.iter().any(|k| lower.contains(k.as_str())),
            Self::Regex(re) => re.is_match(input) || re.is_match(&lower),
            Self::RegexSet(set) => set.is_match(input) || set.is_match(&lower),
        }
    }
}

impl CompiledPredicate {
    pub fn compile(expr: &ConditionExpr) -> Result<Self> {
        match expr {
            ConditionExpr::All { items } => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::compile(item)?);
                }
                Ok(Self::All(out))
            }
            ConditionExpr::Any { items } => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::compile(item)?);
                }
                Ok(Self::Any(out))
            }
            ConditionExpr::Not { item } => Ok(Self::Not(Box::new(Self::compile(item)?))),
            ConditionExpr::Rule(leaf) => Ok(Self::Leaf(compile_leaf(leaf)?)),
        }
    }

    pub fn eval(&self, ctx: &mut QueryContext, res: &dyn ResourceLookup) -> bool {
        match self {
            Self::All(items) => items.iter().all(|c| c.eval(ctx, res)),
            Self::Any(items) => items.iter().any(|c| c.eval(ctx, res)),
            Self::Not(inner) => !inner.eval(ctx, res),
            Self::Leaf(leaf) => eval_leaf(leaf, ctx, res),
        }
    }
}

fn compile_regex(pat: &str) -> Result<Regex> {
    RegexBuilder::new(pat)
        .size_limit(MAX_REGEX_COMPILED_BYTES)
        .dfa_size_limit(MAX_REGEX_COMPILED_BYTES)
        .build()
        .map_err(|e| RigelError::Config(format!("invalid or oversized regex '{pat}': {e}")))
}

fn compile_string_matcher(op: &str, value: &serde_json::Value) -> Result<(StringMatcher, bool)> {
    let vals = value_to_strings(value);
    if vals.is_empty() {
        return Err(RigelError::Config(format!(
            "string operator '{op}' requires at least one non-empty value"
        )));
    }
    match op {
        "eq" | "in" => Ok((
            StringMatcher::Exact(vals.into_iter().map(|s| s.to_ascii_lowercase()).collect()),
            false,
        )),
        "ne" | "not_in" => Ok((
            StringMatcher::Exact(vals.into_iter().map(|s| s.to_ascii_lowercase()).collect()),
            true,
        )),
        "suffix" => Ok((
            StringMatcher::Suffix(vals.into_iter().map(|s| normalize_domain(&s)).collect()),
            false,
        )),
        "not_suffix" => Ok((
            StringMatcher::Suffix(vals.into_iter().map(|s| normalize_domain(&s)).collect()),
            true,
        )),
        "contains" => Ok((
            StringMatcher::Contains(vals.into_iter().map(|s| s.to_ascii_lowercase()).collect()),
            false,
        )),
        "not_contains" => Ok((
            StringMatcher::Contains(vals.into_iter().map(|s| s.to_ascii_lowercase()).collect()),
            true,
        )),
        "regex" | "not_regex" => {
            let negate = op == "not_regex";
            if vals.len() == 1 {
                Ok((StringMatcher::Regex(compile_regex(&vals[0])?), negate))
            } else {
                let set = RegexSetBuilder::new(&vals)
                    .size_limit(MAX_REGEX_COMPILED_BYTES)
                    .dfa_size_limit(MAX_REGEX_COMPILED_BYTES)
                    .build()
                    .map_err(|e| RigelError::Config(format!("invalid regex set: {e}")))?;
                Ok((StringMatcher::RegexSet(set), negate))
            }
        }
        other => Err(RigelError::Config(format!(
            "unsupported string operator '{other}'"
        ))),
    }
}

fn parse_num_op(op: &str) -> Result<NumOp> {
    match op {
        "eq" => Ok(NumOp::Eq),
        "ne" => Ok(NumOp::Ne),
        "gt" => Ok(NumOp::Gt),
        "gte" => Ok(NumOp::Gte),
        "lt" => Ok(NumOp::Lt),
        "lte" => Ok(NumOp::Lte),
        other => Err(RigelError::Config(format!(
            "unsupported numeric operator '{other}'"
        ))),
    }
}

fn eval_num<T: Ord>(lhs: T, op: NumOp, rhs: T) -> bool {
    match op {
        NumOp::Eq => lhs == rhs,
        NumOp::Ne => lhs != rhs,
        NumOp::Gt => lhs > rhs,
        NumOp::Gte => lhs >= rhs,
        NumOp::Lt => lhs < rhs,
        NumOp::Lte => lhs <= rhs,
    }
}

fn value_to_strings(v: &serde_json::Value) -> Vec<String> {
    match v {
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            }
        }
        serde_json::Value::Array(arr) => arr
            .iter()
            .filter_map(|x| match x {
                serde_json::Value::String(s) => {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_string())
                }
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        serde_json::Value::Number(n) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn value_to_u64(v: &serde_json::Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn value_to_u32_list(v: &serde_json::Value) -> Result<Vec<u32>> {
    let mut out = Vec::new();
    match v {
        serde_json::Value::Number(n) => {
            let x = n
                .as_u64()
                .ok_or_else(|| RigelError::Config(format!("expected unsigned integer, got '{n}'")))?;
            out.push(x as u32);
        }
        serde_json::Value::String(s) => {
            for tok in s.split(|c: char| c == ',' || c.is_whitespace()) {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                let x: u32 = t
                    .trim_start_matches("AS")
                    .trim_start_matches("as")
                    .parse()
                    .map_err(|_| RigelError::Config(format!("invalid integer '{t}'")))?;
                out.push(x);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(n) = item.as_u64() {
                    out.push(n as u32);
                } else if let Some(s) = item.as_str() {
                    let t = s.trim().trim_start_matches("AS").trim_start_matches("as");
                    let x: u32 = t
                        .parse()
                        .map_err(|_| RigelError::Config(format!("invalid integer '{s}'")))?;
                    out.push(x);
                }
            }
        }
        _ => {}
    }
    Ok(out)
}

fn value_to_bool(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        serde_json::Value::Number(n) => n.as_u64().unwrap_or(0) != 0,
        _ => true,
    }
}

fn is_match_all(op: &str, extra: Option<&str>) -> bool {
    op == "match_all"
        || op == "all_in_cidr"
        || op == "all_in_dataset"
        || extra.is_some_and(|e| e.eq_ignore_ascii_case("all"))
}

fn compile_leaf(leaf: &LeafCondition) -> Result<CompiledLeaf> {
    let field = leaf.field.trim().to_ascii_lowercase();
    let op = leaf.op.trim().to_ascii_lowercase();
    let extra = leaf.extra.as_deref().map(str::trim).filter(|s| !s.is_empty());

    match field.as_str() {
        "client_ip" => match op.as_str() {
            "in_dataset" | "not_in_dataset" => {
                let id = value_to_strings(&leaf.value)
                    .into_iter()
                    .next()
                    .ok_or_else(|| RigelError::Config("client_ip in_dataset requires ip_set id".into()))?;
                Ok(CompiledLeaf::ClientIpSet {
                    id,
                    negate: op == "not_in_dataset",
                })
            }
            "in_cidr" | "not_in_cidr" | "eq" | "ne" | "in" | "not_in" => {
                let items = value_to_strings(&leaf.value);
                let table = IpPrefixTable::parse_strs(&items).map_err(RigelError::Config)?;
                Ok(CompiledLeaf::ClientIpCidr {
                    table,
                    negate: matches!(op.as_str(), "not_in_cidr" | "ne" | "not_in"),
                })
            }
            other => Err(RigelError::Config(format!("client_ip unsupported op '{other}'"))),
        },
        "listener_id" => Ok(CompiledLeaf::ListenerId {
            values: value_to_strings(&leaf.value),
            negate: matches!(op.as_str(), "ne" | "not_in"),
        }),
        "protocol" => {
            let mut values = Vec::new();
            for s in value_to_strings(&leaf.value) {
                let p = Protocol::parse(&s)
                    .ok_or_else(|| RigelError::Config(format!("unknown protocol '{s}'")))?;
                values.push(p);
            }
            Ok(CompiledLeaf::Protocol {
                values,
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "conn_ip_family" => {
            let s = value_to_strings(&leaf.value)
                .into_iter()
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let mut want_v6 = match s.as_str() {
                "v6" | "ipv6" | "6" => true,
                "v4" | "ipv4" | "4" => false,
                other => {
                    return Err(RigelError::Config(format!(
                        "conn_ip_family expects v4 or v6, got '{other}'"
                    )));
                }
            };
            if op == "ne" {
                want_v6 = !want_v6;
            }
            Ok(CompiledLeaf::ConnIpFamily { want_v6 })
        }
        "tls_sni" => {
            let (matcher, negate) = compile_string_matcher(&op, &leaf.value)?;
            Ok(CompiledLeaf::TlsSni { matcher, negate })
        }
        "doh_path" => {
            let (matcher, negate) = compile_string_matcher(&op, &leaf.value)?;
            Ok(CompiledLeaf::DohPath { matcher, negate })
        }
        "doh_header" => {
            let header_lower = extra
                .ok_or_else(|| RigelError::Config("doh_header condition requires extra header name".into()))?
                .to_ascii_lowercase();
            let (matcher, negate) = compile_string_matcher(&op, &leaf.value)?;
            Ok(CompiledLeaf::DohHeader {
                header_lower,
                matcher,
                negate,
            })
        }
        "qname" => match op.as_str() {
            "in_dataset" | "not_in_dataset" => {
                let id = value_to_strings(&leaf.value)
                    .into_iter()
                    .next()
                    .ok_or_else(|| RigelError::Config("qname in_dataset requires domain_set id".into()))?;
                Ok(CompiledLeaf::QnameDomainSet {
                    id,
                    negate: op == "not_in_dataset",
                })
            }
            "in_adblock" | "not_in_adblock" => {
                let id = value_to_strings(&leaf.value)
                    .into_iter()
                    .next()
                    .ok_or_else(|| RigelError::Config("qname in_adblock requires adblock id".into()))?;
                Ok(CompiledLeaf::QnameAdBlock {
                    id,
                    negate: op == "not_in_adblock",
                })
            }
            "in_auth_zone" | "not_in_auth_zone" => {
                let zone_id = value_to_strings(&leaf.value)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                Ok(CompiledLeaf::QnameAuthZone {
                    zone_id,
                    negate: op == "not_in_auth_zone",
                })
            }
            "classifier_group" | "not_classifier_group" => {
                let id = extra
                    .ok_or_else(|| RigelError::Config("qname classifier_group requires extra classifier domain_set id".into()))?
                    .to_string();
                let group = value_to_strings(&leaf.value)
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "foreign".into())
                    .to_ascii_lowercase();
                Ok(CompiledLeaf::QnameClassifierGroup {
                    id,
                    group,
                    negate: op == "not_classifier_group",
                })
            }
            _ => {
                let (matcher, negate) = compile_string_matcher(&op, &leaf.value)?;
                Ok(CompiledLeaf::QnameString { matcher, negate })
            }
        },
        "qname_labels" => Ok(CompiledLeaf::QnameLabels {
            op: parse_num_op(&op)?,
            rhs: value_to_u64(&leaf.value).unwrap_or(1) as usize,
        }),
        "qname_length" => Ok(CompiledLeaf::QnameLength {
            op: parse_num_op(&op)?,
            rhs: value_to_u64(&leaf.value).unwrap_or(0) as usize,
        }),
        "qname_is_single_label" => {
            let mut want = value_to_bool(&leaf.value);
            if op == "ne" {
                want = !want;
            }
            Ok(CompiledLeaf::QnameIsSingleLabel(want))
        }
        "qname_is_punycode" => {
            let mut want = value_to_bool(&leaf.value);
            if op == "ne" {
                want = !want;
            }
            Ok(CompiledLeaf::QnameIsPunycode(want))
        }
        "qname_is_lan_tld" => {
            let mut want = value_to_bool(&leaf.value);
            if op == "ne" {
                want = !want;
            }
            let mut suffixes = vec!["local".into(), "lan".into(), "home.arpa".into()];
            if let Some(custom) = extra {
                for tok in custom.split(|c: char| c == ',' || c.is_whitespace()) {
                    let norm = normalize_domain(tok);
                    if !norm.is_empty() && !suffixes.contains(&norm) {
                        suffixes.push(norm);
                    }
                }
            }
            Ok(CompiledLeaf::QnameIsLanTld { want, suffixes })
        }
        "qtype" => {
            let mut types = Vec::new();
            for s in value_to_strings(&leaf.value) {
                types.push(parse_record_type(&s)?);
            }
            Ok(CompiledLeaf::Qtype {
                types,
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "qclass" => {
            let mut classes = Vec::new();
            for s in value_to_strings(&leaf.value) {
                let c = match s.trim().to_ascii_uppercase().as_str() {
                    "IN" | "1" => DNSClass::IN,
                    "CH" | "3" => DNSClass::CH,
                    "HS" | "4" => DNSClass::HS,
                    other => return Err(RigelError::Config(format!("unknown qclass '{other}'"))),
                };
                classes.push(c);
            }
            Ok(CompiledLeaf::Qclass {
                classes,
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "ptr_ip" => match op.as_str() {
            "in_dataset" | "not_in_dataset" => {
                let id = value_to_strings(&leaf.value)
                    .into_iter()
                    .next()
                    .ok_or_else(|| RigelError::Config("ptr_ip in_dataset requires ip_set id".into()))?;
                Ok(CompiledLeaf::PtrIpSet {
                    id,
                    negate: op == "not_in_dataset",
                })
            }
            _ => {
                let items = value_to_strings(&leaf.value);
                let table = IpPrefixTable::parse_strs(&items).map_err(RigelError::Config)?;
                Ok(CompiledLeaf::PtrIpCidr {
                    table,
                    negate: matches!(op.as_str(), "not_in_cidr" | "ne" | "not_in"),
                })
            }
        },
        "edns_present" => Ok(CompiledLeaf::EdnsPresent(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "edns_do" => Ok(CompiledLeaf::EdnsDo(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "edns_cd" => Ok(CompiledLeaf::EdnsCd(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "edns_ecs_zero" => Ok(CompiledLeaf::EdnsEcsZero(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "edns_option" => {
            let code = value_to_u64(&leaf.value)
                .ok_or_else(|| RigelError::Config("edns_option requires numeric option code".into()))?
                as u16;
            Ok(CompiledLeaf::EdnsOption {
                code,
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "edns_ecs_ip" => {
            let items = value_to_strings(&leaf.value);
            let table = IpPrefixTable::parse_strs(&items).map_err(RigelError::Config)?;
            Ok(CompiledLeaf::EdnsEcsCidr {
                table,
                negate: matches!(op.as_str(), "not_in_cidr" | "ne" | "not_in"),
            })
        }
        "has_resp" => Ok(CompiledLeaf::HasResp(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "has_wanted_ans" => Ok(CompiledLeaf::HasWantedAns(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "rcode" => {
            let mut codes = Vec::new();
            for s in value_to_strings(&leaf.value) {
                codes.push(parse_response_code(&s)?);
            }
            Ok(CompiledLeaf::Rcode {
                codes,
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "resp_ip" => {
            let match_all = is_match_all(&op, extra);
            match op.as_str() {
                "in_dataset" | "not_in_dataset" | "all_in_dataset" => {
                    let id = value_to_strings(&leaf.value)
                        .into_iter()
                        .next()
                        .ok_or_else(|| RigelError::Config("resp_ip in_dataset requires ip_set id".into()))?;
                    Ok(CompiledLeaf::RespIpSet {
                        id,
                        match_all,
                        negate: op == "not_in_dataset",
                    })
                }
                _ => {
                    let items = value_to_strings(&leaf.value);
                    let table = IpPrefixTable::parse_strs(&items).map_err(RigelError::Config)?;
                    Ok(CompiledLeaf::RespIpCidr {
                        table,
                        match_all,
                        negate: matches!(op.as_str(), "not_in_cidr" | "ne" | "not_in"),
                    })
                }
            }
        }
        "resp_ip_class" => {
            let mut classes = Vec::new();
            for s in value_to_strings(&leaf.value) {
                let c = IpClass::parse_name(&s)
                    .ok_or_else(|| RigelError::Config(format!("unknown IP class '{s}'")))?;
                classes.push(c);
            }
            Ok(CompiledLeaf::RespIpClass {
                classes,
                match_all: is_match_all(&op, extra),
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "resp_asn" => {
            let id = extra
                .ok_or_else(|| RigelError::Config("resp_asn requires extra ip_set id".into()))?
                .to_string();
            let asns = value_to_u32_list(&leaf.value)?;
            Ok(CompiledLeaf::RespAsn {
                id,
                asns,
                match_all: is_match_all(&op, extra),
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "resp_rr_type" => {
            let mut types = Vec::new();
            for s in value_to_strings(&leaf.value) {
                types.push(parse_record_type(&s)?);
            }
            Ok(CompiledLeaf::RespRrType {
                types,
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "resp_count" => Ok(CompiledLeaf::RespCount {
            op: parse_num_op(&op)?,
            rhs: value_to_u64(&leaf.value).unwrap_or(0) as usize,
        }),
        "resp_min_ttl" => Ok(CompiledLeaf::RespMinTtl {
            op: parse_num_op(&op)?,
            rhs: value_to_u64(&leaf.value).unwrap_or(0) as u32,
        }),
        "resp_flag_tc" => Ok(CompiledLeaf::RespFlagTc(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "resp_flag_aa" => Ok(CompiledLeaf::RespFlagAa(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "resp_flag_ad" => Ok(CompiledLeaf::RespFlagAd(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "resp_has_rrsig" => Ok(CompiledLeaf::RespHasRrsig(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "resp_cname" => {
            let (matcher, negate) = compile_string_matcher(&op, &leaf.value)?;
            Ok(CompiledLeaf::RespCname { matcher, negate })
        }
        "resp_adblock_cloak" => {
            let id = value_to_strings(&leaf.value)
                .into_iter()
                .next()
                .ok_or_else(|| RigelError::Config("resp_adblock_cloak requires adblock id".into()))?;
            Ok(CompiledLeaf::RespAdBlockCloak {
                id,
                negate: matches!(op.as_str(), "ne" | "not_in_adblock"),
            })
        }
        "resp_svcb_param" => {
            let mut keys = Vec::new();
            for s in value_to_strings(&leaf.value) {
                let k = parse_svc_param_key(&s)
                    .ok_or_else(|| RigelError::Config(format!("unknown SVCB param '{s}'")))?;
                keys.push(k);
            }
            Ok(CompiledLeaf::RespSvcbParam {
                keys,
                negate: matches!(op.as_str(), "ne" | "not_in"),
            })
        }
        "cache_hit" => Ok(CompiledLeaf::CacheHit(value_to_bool(&leaf.value) ^ (op == "ne"))),
        "upstream_degraded" => {
            let key = value_to_strings(&leaf.value)
                .into_iter()
                .next()
                .ok_or_else(|| RigelError::Config("upstream_degraded requires query node key".into()))?;
            Ok(CompiledLeaf::UpstreamDegraded {
                key,
                want: op != "ne",
            })
        }
        "mark" => Ok(CompiledLeaf::Mark {
            values: value_to_u32_list(&leaf.value)?,
            negate: matches!(op.as_str(), "ne" | "not_in"),
        }),
        "client_device" => {
            let (matcher, negate) = compile_string_matcher(&op, &leaf.value)?;
            Ok(CompiledLeaf::ClientDevice { matcher, negate })
        }
        "time_window" => {
            let raw = value_to_strings(&leaf.value)
                .into_iter()
                .next()
                .ok_or_else(|| RigelError::Config("time_window requires 'HH:MM-HH:MM'".into()))?;
            let (start_min, end_min) = parse_time_window(&raw)?;
            let weekdays = parse_weekdays(leaf.extra.as_deref())?;
            Ok(CompiledLeaf::TimeWindow {
                start_min,
                end_min,
                weekdays,
                negate: op == "ne",
            })
        }
        other => Err(RigelError::Config(format!(
            "unknown condition field '{other}'"
        ))),
    }
}

fn eval_leaf(leaf: &CompiledLeaf, ctx: &mut QueryContext, res: &dyn ResourceLookup) -> bool {
    match leaf {
        CompiledLeaf::ClientIpCidr { table, negate } => {
            let hit = table.contains(ctx.ingress.client_ip()) ^ *negate;
            if hit {
                ctx.client_scoped = true;
            }
            hit
        }
        CompiledLeaf::ClientIpSet { id, negate } => {
            let hit = res.ip_set_contains(id, ctx.ingress.client_ip()) ^ *negate;
            if hit {
                ctx.client_scoped = true;
            }
            hit
        }
        CompiledLeaf::ListenerId { values, negate } => {
            values.iter().any(|v| v == ctx.ingress.listener_id.as_ref()) ^ *negate
        }
        CompiledLeaf::Protocol { values, negate } => {
            values.contains(&ctx.ingress.protocol) ^ *negate
        }
        CompiledLeaf::ConnIpFamily { want_v6 } => ctx.ingress.is_ipv6() == *want_v6,
        CompiledLeaf::TlsSni { matcher, negate } => {
            ctx.ingress
                .server_name
                .as_deref()
                .is_some_and(|s| matcher.is_match(s))
                ^ *negate
        }
        CompiledLeaf::DohPath { matcher, negate } => {
            ctx.ingress
                .url_path
                .as_deref()
                .is_some_and(|s| matcher.is_match(s))
                ^ *negate
        }
        CompiledLeaf::DohHeader {
            header_lower,
            matcher,
            negate,
        } => {
            ctx.ingress
                .doh_headers
                .get(header_lower)
                .is_some_and(|v| matcher.is_match(v))
                ^ *negate
        }
        CompiledLeaf::QnameString { matcher, negate } => {
            let d = ctx.qname_normalized();
            (!d.is_empty() && matcher.is_match(d)) ^ *negate
        }
        CompiledLeaf::QnameDomainSet { id, negate } => {
            let d = ctx.qname_normalized();
            (!d.is_empty() && res.domain_set_matches(id, d)) ^ *negate
        }
        CompiledLeaf::QnameAuthZone { zone_id, negate } => {
            let d = ctx.qname_normalized();
            (!d.is_empty() && res.auth_zone_matches(zone_id, d)) ^ *negate
        }
        CompiledLeaf::QnameClassifierGroup { id, group, negate } => {
            let d = ctx.qname_normalized();
            let hit = !d.is_empty()
                && res
                    .domain_set_classify(id, d)
                    .is_some_and(|g| g.eq_ignore_ascii_case(group));
            hit ^ *negate
        }
        CompiledLeaf::QnameAdBlock { id, negate } => {
            let d = ctx.qname_normalized();
            (!d.is_empty() && res.adblock_matches(id, d, ctx.first_qtype())) ^ *negate
        }
        CompiledLeaf::QnameLabels { op, rhs } => {
            let d = ctx.qname_normalized();
            let n = if d.is_empty() { 0 } else { d.split('.').count() };
            eval_num(n, *op, *rhs)
        }
        CompiledLeaf::QnameLength { op, rhs } => eval_num(ctx.qname_normalized().len(), *op, *rhs),
        CompiledLeaf::QnameIsSingleLabel(want) => {
            let d = ctx.qname_normalized();
            (!d.is_empty() && !d.contains('.')) == *want
        }
        CompiledLeaf::QnameIsPunycode(want) => {
            let d = ctx.qname_normalized();
            d.split('.').any(|l| l.starts_with("xn--")) == *want
        }
        CompiledLeaf::QnameIsLanTld { want, suffixes } => {
            let d = ctx.qname_normalized();
            let is_lan = suffixes.iter().any(|s| domain_matches_suffix(d, s));
            is_lan == *want
        }
        CompiledLeaf::Qtype { types, negate } => {
            ctx.first_qtype().is_some_and(|qt| types.contains(&qt)) ^ *negate
        }
        CompiledLeaf::Qclass { classes, negate } => {
            ctx.first_qclass().is_some_and(|qc| classes.contains(&qc)) ^ *negate
        }
        CompiledLeaf::PtrIpCidr { table, negate } => {
            if ctx.first_qtype() != Some(RecordType::PTR) {
                return false;
            }
            parse_ptr_ip(ctx.qname_normalized()).is_some_and(|ip| table.contains(ip)) ^ *negate
        }
        CompiledLeaf::PtrIpSet { id, negate } => {
            if ctx.first_qtype() != Some(RecordType::PTR) {
                return false;
            }
            parse_ptr_ip(ctx.qname_normalized()).is_some_and(|ip| res.ip_set_contains(id, ip))
                ^ *negate
        }
        CompiledLeaf::EdnsPresent(want) => ctx.request.extensions().is_some() == *want,
        CompiledLeaf::EdnsDo(want) => request_do_bit(&ctx.request) == *want,
        CompiledLeaf::EdnsCd(want) => ctx.request.checking_disabled() == *want,
        CompiledLeaf::EdnsEcsZero(want) => ecs_privacy_zero(&ctx.request) == *want,
        CompiledLeaf::EdnsOption { code, negate } => {
            ctx.request
                .extensions()
                .as_ref()
                .and_then(|e| e.option(EdnsCode::from(*code)))
                .is_some()
                ^ *negate
        }
        CompiledLeaf::EdnsEcsCidr { table, negate } => {
            extract_ecs(&ctx.request).is_some_and(|cs| table.contains(cs.addr())) ^ *negate
        }
        CompiledLeaf::HasResp(want) => ctx.has_response() == *want,
        CompiledLeaf::HasWantedAns(want) => {
            let q = ctx.first_query().cloned();
            let hit = ctx
                .ensure_decoded_response()
                .is_some_and(|r| classify_response(r, q.as_ref()).is_complete_positive());
            hit == *want
        }
        CompiledLeaf::Rcode { codes, negate } => {
            if !ctx.has_response() {
                return false;
            }
            codes.contains(&ctx.effective_rcode()) ^ *negate
        }
        CompiledLeaf::RespIpCidr {
            table,
            match_all,
            negate,
        } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            let ips = extract_all_ips(resp);
            if ips.is_empty() {
                return false;
            }
            let hit = if *match_all {
                ips.into_iter().all(|ip| table.contains(ip))
            } else {
                ips.into_iter().any(|ip| table.contains(ip))
            };
            hit ^ *negate
        }
        CompiledLeaf::RespIpSet {
            id,
            match_all,
            negate,
        } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            let ips = extract_all_ips(resp);
            if ips.is_empty() {
                return false;
            }
            let hit = if *match_all {
                ips.into_iter().all(|ip| res.ip_set_contains(id, ip))
            } else {
                ips.into_iter().any(|ip| res.ip_set_contains(id, ip))
            };
            hit ^ *negate
        }
        CompiledLeaf::RespIpClass {
            classes,
            match_all,
            negate,
        } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            let ips = extract_all_ips(resp);
            if ips.is_empty() {
                return false;
            }
            let hit = if *match_all {
                ips.into_iter().all(|ip| classes.contains(&classify_ip(ip)))
            } else {
                ips.into_iter().any(|ip| classes.contains(&classify_ip(ip)))
            };
            hit ^ *negate
        }
        CompiledLeaf::RespAsn {
            id,
            asns,
            match_all,
            negate,
        } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            let ips = extract_all_ips(resp);
            if ips.is_empty() {
                return false;
            }
            let check = |ip: IpAddr| -> bool {
                if asns.is_empty() {
                    res.ip_set_matches_target_asn(id, ip)
                } else {
                    res.ip_set_lookup_asn(id, ip)
                        .is_some_and(|asn| asns.contains(&asn))
                }
            };
            let hit = if *match_all {
                ips.into_iter().all(check)
            } else {
                ips.into_iter().any(check)
            };
            hit ^ *negate
        }
        CompiledLeaf::RespRrType { types, negate } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            resp.answers()
                .iter()
                .any(|r| types.contains(&r.record_type()))
                ^ *negate
        }
        CompiledLeaf::RespCount { op, rhs } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            eval_num(resp.answers().len(), *op, *rhs)
        }
        CompiledLeaf::RespMinTtl { op, rhs } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            let Some(ttl) = min_record_ttl(resp) else {
                return false;
            };
            eval_num(ttl, *op, *rhs)
        }
        CompiledLeaf::RespFlagTc(want) => ctx
            .ensure_decoded_response()
            .is_some_and(|r| r.truncated() == *want),
        CompiledLeaf::RespFlagAa(want) => ctx
            .ensure_decoded_response()
            .is_some_and(|r| r.authoritative() == *want),
        CompiledLeaf::RespFlagAd(want) => ctx
            .ensure_decoded_response()
            .is_some_and(|r| r.authentic_data() == *want),
        CompiledLeaf::RespHasRrsig(want) => ctx
            .ensure_decoded_response()
            .is_some_and(|r| has_rrsig(r) == *want),
        CompiledLeaf::RespCname { matcher, negate } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            let targets = extract_cname_targets(resp);
            (!targets.is_empty() && targets.iter().any(|t| matcher.is_match(t))) ^ *negate
        }
        CompiledLeaf::RespAdBlockCloak { id, negate } => {
            let orig = ctx.qname_normalized().to_string();
            let qtype = ctx.first_qtype();
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            let targets = extract_cname_targets(resp);
            if targets.is_empty() {
                return *negate;
            }
            res.adblock_cname_cloaking(id, &orig, &targets, qtype) ^ *negate
        }
        CompiledLeaf::RespSvcbParam { keys, negate } => {
            let Some(resp) = ctx.ensure_decoded_response() else {
                return false;
            };
            keys.iter().any(|k| svcb_has_param(resp, *k)) ^ *negate
        }
        CompiledLeaf::CacheHit(want) => ctx.cache_hit == *want,
        CompiledLeaf::UpstreamDegraded { key, want } => res.is_query_node_degraded(key) == *want,
        CompiledLeaf::Mark { values, negate } => {
            values.iter().any(|m| ctx.marks.contains(m)) ^ *negate
        }
        CompiledLeaf::ClientDevice { matcher, negate } => {
            let hit = ctx
                .device_name
                .as_deref()
                .is_some_and(|d| matcher.is_match(d));
            if hit ^ *negate {
                ctx.client_scoped = true;
            }
            hit ^ *negate
        }
        CompiledLeaf::TimeWindow {
            start_min,
            end_min,
            weekdays,
            negate,
        } => {
            use chrono::{Datelike, Local, Timelike};
            let now = Local::now();
            let wd_bit = 1u8 << (now.weekday().num_days_from_monday() as u8);
            let now_min = (now.hour() * 60 + now.minute()) as u16;
            let time_ok = if *start_min <= *end_min {
                now_min >= *start_min && now_min < *end_min
            } else {
                // Overnight window (e.g. 22:00-07:00)
                now_min >= *start_min || now_min < *end_min
            };
            let hit = (weekdays & wd_bit != 0) && time_ok;
            hit ^ *negate
        }
    }
}

fn parse_hhmm(raw: &str) -> Result<u16> {
    let (h_str, m_str) = raw
        .trim()
        .split_once(':')
        .ok_or_else(|| RigelError::Config(format!("invalid time '{raw}', expected HH:MM")))?;
    let h: u16 = h_str
        .parse()
        .map_err(|_| RigelError::Config(format!("invalid hour in '{raw}'")))?;
    let m: u16 = m_str
        .parse()
        .map_err(|_| RigelError::Config(format!("invalid minute in '{raw}'")))?;
    if h > 24 || m >= 60 || (h == 24 && m > 0) {
        return Err(RigelError::Config(format!("time '{raw}' out of range")));
    }
    Ok(h * 60 + m)
}

fn parse_time_window(raw: &str) -> Result<(u16, u16)> {
    let (start_s, end_s) = raw
        .trim()
        .split_once('-')
        .ok_or_else(|| RigelError::Config(format!("invalid time_window '{raw}', expected HH:MM-HH:MM")))?;
    Ok((parse_hhmm(start_s)?, parse_hhmm(end_s)?))
}

fn parse_weekdays(extra: Option<&str>) -> Result<u8> {
    let Some(raw) = extra.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0b0111_1111); // All 7 days (Mon..Sun)
    };
    let mut mask = 0u8;
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        let bit = match t.as_str() {
            "1" | "mon" => 0,
            "2" | "tue" => 1,
            "3" | "wed" => 2,
            "4" | "thu" => 3,
            "5" | "fri" => 4,
            "6" | "sat" => 5,
            "7" | "0" | "sun" => 6,
            _ => {
                return Err(RigelError::Config(format!(
                    "invalid weekday '{tok}' (use 1..7 or mon..sun)"
                )));
            }
        };
        mask |= 1u8 << bit;
    }
    if mask == 0 {
        mask = 0b0111_1111;
    }
    Ok(mask)
}

/// Strict RFC 3596 / RFC 1035 reverse PTR IP parser.
pub fn parse_ptr_ip(qname: &str) -> Option<IpAddr> {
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

/// Collect resource IDs referenced inside a `ConditionExpr` so the validator can verify them.
pub fn collect_condition_refs(expr: &ConditionExpr, out: &mut Vec<(String, String)>) {
    match expr {
        ConditionExpr::All { items } | ConditionExpr::Any { items } => {
            for item in items {
                collect_condition_refs(item, out);
            }
        }
        ConditionExpr::Not { item } => collect_condition_refs(item, out),
        ConditionExpr::Rule(leaf) => {
            let field = leaf.field.trim().to_ascii_lowercase();
            let op = leaf.op.trim().to_ascii_lowercase();
            let extra = leaf.extra.as_deref().map(str::trim).filter(|s| !s.is_empty());
            match (field.as_str(), op.as_str()) {
                ("qname", "in_dataset" | "not_in_dataset") => {
                    for id in value_to_strings(&leaf.value) {
                        out.push(("domain_set".into(), id));
                    }
                }
                ("qname", "classifier_group" | "not_classifier_group") => {
                    if let Some(id) = extra {
                        out.push(("domain_set".into(), id.to_string()));
                    }
                }
                ("qname", "in_adblock" | "not_in_adblock") | ("resp_adblock_cloak", _) => {
                    for id in value_to_strings(&leaf.value) {
                        out.push(("adblock".into(), id));
                    }
                }
                ("client_ip" | "ptr_ip" | "resp_ip", "in_dataset" | "not_in_dataset" | "all_in_dataset") => {
                    for id in value_to_strings(&leaf.value) {
                        out.push(("ip_set".into(), id));
                    }
                }
                ("resp_asn", _) => {
                    if let Some(id) = extra {
                        out.push(("ip_set".into(), id.to_string()));
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use rigel_proto::{Message, Query, parse_fqdn};

    use super::*;
    use crate::context::IngressMeta;

    struct DummyRes;
    impl ResourceLookup for DummyRes {
        fn domain_set_matches(&self, _: &str, _: &str) -> bool { false }
        fn domain_set_classify(&self, _: &str, _: &str) -> Option<&'static str> { None }
        fn adblock_matches(&self, _: &str, _: &str, _: Option<RecordType>) -> bool { false }
        fn adblock_cname_cloaking(&self, _: &str, _: &str, _: &[String], _: Option<RecordType>) -> bool { false }
        fn ip_set_contains(&self, _: &str, _: IpAddr) -> bool { false }
        fn ip_set_lookup_asn(&self, _: &str, _: IpAddr) -> Option<u32> { None }
        fn ip_set_matches_target_asn(&self, _: &str, _: IpAddr) -> bool { false }
        fn is_query_node_degraded(&self, _: &str) -> bool { false }
    }

    #[test]
    fn condition_supports_regex_and_rejects_invalid_regex() {
        let expr = ConditionExpr::Rule(LeafCondition {
            field: "qname".into(),
            op: "regex".into(),
            value: serde_json::json!(r"^cdn-[0-9]+\.example\.com$"),
            extra: None,
        });
        let pred = CompiledPredicate::compile(&expr).unwrap();

        let mut req = Message::new();
        req.add_query(Query::query(parse_fqdn("cdn-42.example.com").unwrap(), RecordType::A));
        let mut ctx = QueryContext::new(
            IngressMeta::simple("udp0", SocketAddr::from(([127, 0, 0, 1], 53000)), Protocol::Udp),
            req,
        );
        assert!(pred.eval(&mut ctx, &DummyRes));

        let bad = ConditionExpr::Rule(LeafCondition {
            field: "qname".into(),
            op: "regex".into(),
            value: serde_json::json!("[unclosed"),
            extra: None,
        });
        assert!(CompiledPredicate::compile(&bad).is_err());
    }
}
