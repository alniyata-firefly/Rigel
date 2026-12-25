//! Compiled 8-node DAG workflow executor:
//! `entry` / `rate_limit` / `switch` / `cache` / `query` / `optimize` / `transform` / `respond`
//!
//! Preserves:
//! - Single-token deterministic DAG traversal with zero-allocation node index jumps
//! - Scoped Cache `hit`/`miss` write-back with Singleflight + `skip_parent_cache` isolation
//!   + non-stale active hot-entry prefetch
//! - Query `ok`/`error`/`degraded` branching + built-in `race_merge` & `weighted` strategies
//! - Full hop trace `(workflow, node_id, node_type, out_port, elapsed_us)` for canvas highlight

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rigel_core::{
    CompiledPredicate, EcsTransformConfig, NodeConfig, QueryContext, Result, RigelConfig,
    RigelError, WorkflowConfig,
};
use rigel_proto::{
    A, AAAA, ClientSubnet, DNSClass, EdeCode, EdnsCode, IpClass, IpPrefixTable, RData, Record,
    RecordType, ResponseCode, ResponseDisposition, SvcParamKey, attach_synthetic_soa,
    build_static_rdata, clamp_ttls, classify_ip, classify_response, decode_message,
    ecs_privacy_zero, extract_ecs, has_rrsig, make_response, mask_ip, normalize_domain,
    parse_fqdn, parse_record_type, parse_response_code, parse_svc_param_key, record_ip, set_ecs,
    set_ede, strip_svcb_params,
};

use crate::resources::ResourceHub;
use crate::resources::cache::{CacheKey, CacheResource, SingleflightAcquire};
use crate::resources::rate_limit::RateLimitDecision;
use crate::resources::upstreams::{
    BgProbeMerge, UpstreamGroupResource, race_merge_groups, race_merge_probe_branches_with_mode,
};

const MAX_RECURSION_DEPTH: u8 = 16;

pub struct CompiledWorkflowSet {
    pub workflows: HashMap<String, CompiledWorkflow>,
}

pub struct CompiledWorkflow {
    pub id: String,
    pub entry_idx: usize,
    pub nodes: Vec<CompiledNode>,
    pub out_edges: Vec<HashMap<String, usize>>,
}

pub struct CompiledNode {
    pub id: String,
    pub node_type: &'static str,
    pub body: CompiledNodeBody,
}

pub struct CompiledSwitchCase {
    pub port_id: String,
    pub pred: CompiledPredicate,
}

enum RedirectMatcher {
    Domain(String, String),
    Full(String, String),
    Regex(regex::Regex, String),
}

pub struct CompiledTransform {
    redirect: Vec<RedirectMatcher>,
    ecs: Option<CompiledEcs>,
    strip_edns_codes: Vec<u16>,
    max_udp_payload: Option<u16>,
    drop_resp: bool,
    flatten_cname: bool,
    filter_rdata: Option<CompiledFilterRdata>,
    strip_svcb_params: Vec<SvcParamKey>,
    ttl_min: Option<u32>,
    ttl_max: Option<u32>,
    ede_code: Option<u16>,
    ede_text: Option<String>,
    skip_parent_cache: bool,
    bypass_cache: bool,
    learn_domain_set_ids: Vec<String>,
    learn_reason: String,
    add_marks: Vec<u32>,
    route_label: Option<String>,
    call_subflow_id: Option<String>,
}

struct CompiledEcs {
    mode: String,
    preset: Option<ClientSubnet>,
    probe_id: Option<String>,
    v4_mask: u8,
    v6_mask: u8,
    respect_privacy_zero: bool,
    allow_private_client: bool,
}

struct CompiledFilterRdata {
    ip_set_ids: Vec<String>,
    table: IpPrefixTable,
    classes: HashSet<IpClass>,
    force_signed: bool,
}

pub enum CompiledRespond {
    Passthrough,
    LocalDns {
        local_dns_id: String,
    },
    AdBlockRewrite {
        adblock_id: String,
        fallback_rcode: ResponseCode,
        ede_code: Option<u16>,
        ede_text: Option<String>,
        ttl: u32,
    },
    Reject {
        rcode: ResponseCode,
        ede_code: Option<u16>,
        ede_text: Option<String>,
        soa_ttl: Option<u32>,
        mark_blocked: bool,
    },
    BlackHole {
        ips: Vec<IpAddr>,
        ttl: u32,
        ede_code: Option<u16>,
    },
    StaticRr {
        records: Vec<(RecordType, RData, u32)>,
        ttl: u32,
    },
    AuthZone {
        auth_zone_ids: Vec<String>,
        authoritative_only: bool,
        view_ip_sets: HashMap<String, String>,
    },
    Drop,
}

pub enum CompiledNodeBody {
    Entry {
        log_store_id: Option<String>,
    },
    RateLimit {
        rate_limit_id: String,
    },
    Switch {
        cases: Vec<CompiledSwitchCase>,
    },
    Cache {
        cache_id: String,
    },
    Query {
        upstream_ids: Vec<String>,
        backup_upstream_ids: Vec<String>,
        skip_cache_on_failover: bool,
        weighted_ring: Vec<String>,
        rr_cursor: AtomicU64,
        strategy: String,
        hedge_delay: Duration,
        egress_probe_ids: Vec<String>,
        apply_probe_egress_binding: bool,
        aggregate_background: bool,
        aggregate_window: Duration,
        max_merge_ips: usize,
        health_key: Option<String>,
        route_label: Option<String>,
    },
    Optimize {
        optimizer_id: String,
    },
    Transform(Box<CompiledTransform>),
    Respond(CompiledRespond),
}

impl CompiledWorkflowSet {
    pub fn compile(cfg: &RigelConfig) -> Result<Self> {
        let mut workflows = HashMap::with_capacity(cfg.workflows.len());
        for wf in &cfg.workflows {
            workflows.insert(wf.id.clone(), compile_workflow(wf)?);
        }
        Ok(Self { workflows })
    }
}

fn compile_workflow(wf: &WorkflowConfig) -> Result<CompiledWorkflow> {
    let mut id_to_idx = HashMap::with_capacity(wf.nodes.len());
    let mut nodes = Vec::with_capacity(wf.nodes.len());
    let mut entry_idx = 0usize;

    for (idx, n) in wf.nodes.iter().enumerate() {
        id_to_idx.insert(n.id.clone(), idx);
        let node_type = n.config.type_str();
        let body = match &n.config {
            NodeConfig::Entry { log_store_id } => {
                entry_idx = idx;
                CompiledNodeBody::Entry {
                    log_store_id: log_store_id.clone().filter(|s| !s.trim().is_empty()),
                }
            }
            NodeConfig::RateLimit { rate_limit_id } => CompiledNodeBody::RateLimit {
                rate_limit_id: rate_limit_id.clone(),
            },
            NodeConfig::Switch { cases } => {
                let mut compiled_cases = Vec::with_capacity(cases.len());
                for c in cases {
                    compiled_cases.push(CompiledSwitchCase {
                        port_id: c.id.clone(),
                        pred: CompiledPredicate::compile(&c.condition)?,
                    });
                }
                CompiledNodeBody::Switch {
                    cases: compiled_cases,
                }
            }
            NodeConfig::Cache { cache_id } => CompiledNodeBody::Cache {
                cache_id: cache_id.clone(),
            },
            NodeConfig::Query {
                upstreams,
                backup_upstreams,
                skip_cache_on_failover,
                strategy,
                hedge_delay_ms,
                egress_probe_ids,
                apply_probe_egress_binding,
                aggregate_mode,
                aggregate_window_ms,
                max_merge_ips,
                health,
                route_label,
            } => {
                let upstream_ids: Vec<String> =
                    upstreams.iter().map(|u| u.upstream_id.clone()).collect();
                let backup_upstream_ids: Vec<String> = backup_upstreams
                    .iter()
                    .map(|u| u.upstream_id.clone())
                    .collect();
                let mut weighted_ring = Vec::new();
                for u in upstreams {
                    for _ in 0..u.weight.clamp(1, 32) {
                        weighted_ring.push(u.upstream_id.clone());
                    }
                }
                if weighted_ring.is_empty() && !upstream_ids.is_empty() {
                    weighted_ring.push(upstream_ids[0].clone());
                }
                CompiledNodeBody::Query {
                    upstream_ids,
                    backup_upstream_ids,
                    skip_cache_on_failover: *skip_cache_on_failover,
                    weighted_ring,
                    rr_cursor: AtomicU64::new(0),
                    strategy: strategy.trim().to_ascii_lowercase(),
                    hedge_delay: Duration::from_millis((*hedge_delay_ms).clamp(10, 10_000)),
                    egress_probe_ids: egress_probe_ids
                        .iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    apply_probe_egress_binding: *apply_probe_egress_binding,
                    aggregate_background: aggregate_mode
                        .trim()
                        .eq_ignore_ascii_case("background"),
                    aggregate_window: Duration::from_millis((*aggregate_window_ms).min(2000)),
                    max_merge_ips: (*max_merge_ips).clamp(1, 64),
                    health_key: health.enabled.then(|| format!("{}:{}", wf.id, n.id)),
                    route_label: route_label.clone().filter(|s| !s.trim().is_empty()),
                }
            }
            NodeConfig::Optimize { optimizer_id } => CompiledNodeBody::Optimize {
                optimizer_id: optimizer_id.clone(),
            },
            NodeConfig::Transform {
                redirect,
                redirect_files,
                ecs,
                strip_edns_codes,
                max_udp_payload,
                drop_resp,
                flatten_cname,
                filter_rdata,
                strip_svcb_params,
                ttl_min,
                ttl_max,
                ede_code,
                ede_text,
                skip_parent_cache,
                bypass_cache,
                learn_domain_set_id,
                learn_domain_set_ids,
                learn_reason,
                add_marks,
                route_label,
                call_subflow_id,
            } => {
                let mut domain_rules: Vec<(String, String)> = Vec::new();
                let mut full_rules: Vec<(String, String)> = Vec::new();
                let mut regex_rules: Vec<(regex::Regex, String)> = Vec::new();

                let mut push_redir = |raw_key: &str, raw_val: &str| -> Result<()> {
                    let to = normalize_domain(raw_val);
                    parse_fqdn(&to)?;
                    let trimmed = raw_key.trim();
                    if let Some(pat) = trimmed
                        .strip_prefix("regexp:")
                        .or_else(|| trimmed.strip_prefix("regex:"))
                    {
                        let re = regex::RegexBuilder::new(pat)
                            .size_limit(256 * 1024)
                            .build()
                            .map_err(|e| {
                                RigelError::Config(format!("invalid redirect regex '{pat}': {e}"))
                            })?;
                        regex_rules.push((re, to));
                    } else if let Some(exact) = trimmed.strip_prefix("full:") {
                        let from = normalize_domain(exact);
                        parse_fqdn(&from)?;
                        full_rules.push((from, to));
                    } else {
                        let raw_dom = trimmed
                            .strip_prefix("domain:")
                            .or_else(|| trimmed.strip_prefix("suffix:"))
                            .unwrap_or(trimmed);
                        let from = normalize_domain(raw_dom);
                        parse_fqdn(&from)?;
                        domain_rules.push((from, to));
                    }
                    Ok(())
                };

                for (k, v) in redirect {
                    push_redir(k, v)?;
                }
                for path in redirect_files {
                    if let Ok(text) = std::fs::read_to_string(path) {
                        for line in text.lines() {
                            let clean = line.split('#').next().unwrap_or("").trim();
                            if clean.is_empty() {
                                continue;
                            }
                            let mut parts = clean.split_whitespace();
                            if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                                let _ = push_redir(k, v);
                            }
                        }
                    }
                }
                domain_rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
                let mut redir: Vec<RedirectMatcher> =
                    Vec::with_capacity(full_rules.len() + domain_rules.len() + regex_rules.len());
                for (f, t) in full_rules {
                    redir.push(RedirectMatcher::Full(f, t));
                }
                for (f, t) in domain_rules {
                    redir.push(RedirectMatcher::Domain(f, t));
                }
                for (re, t) in regex_rules {
                    redir.push(RedirectMatcher::Regex(re, t));
                }

                let mut merged_learn_ids: Vec<String> = Vec::new();
                for id in learn_domain_set_id
                    .iter()
                    .chain(learn_domain_set_ids.iter())
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    if !merged_learn_ids.iter().any(|x| x == id) {
                        merged_learn_ids.push(id.to_string());
                    }
                }

                let compiled_ecs = ecs.as_ref().map(compile_ecs).transpose()?;
                let compiled_fr = if let Some(fr) = filter_rdata {
                    let table = IpPrefixTable::parse_strs(&fr.cidrs).map_err(RigelError::Config)?;
                    let mut classes = HashSet::new();
                    for c in &fr.classes {
                        let parsed = IpClass::parse_name(c)
                            .ok_or_else(|| RigelError::Config(format!("unknown IP class '{c}'")))?;
                        classes.insert(parsed);
                    }
                    Some(CompiledFilterRdata {
                        ip_set_ids: fr.ip_set_ids.clone(),
                        table,
                        classes,
                        force_signed: fr.force_signed,
                    })
                } else {
                    None
                };
                let mut svcb_keys = Vec::new();
                for p in strip_svcb_params {
                    svcb_keys.push(
                        parse_svc_param_key(p)
                            .ok_or_else(|| RigelError::Config(format!("unknown SVCB param '{p}'")))?,
                    );
                }
                let parsed_ede = ede_code
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| {
                        EdeCode::parse_name(s)
                            .ok_or_else(|| RigelError::Config(format!("unknown EDE code '{s}'")))
                    })
                    .transpose()?;

                CompiledNodeBody::Transform(Box::new(CompiledTransform {
                    redirect: redir,
                    ecs: compiled_ecs,
                    strip_edns_codes: strip_edns_codes.clone(),
                    max_udp_payload: *max_udp_payload,
                    drop_resp: *drop_resp,
                    flatten_cname: *flatten_cname,
                    filter_rdata: compiled_fr,
                    strip_svcb_params: svcb_keys,
                    ttl_min: *ttl_min,
                    ttl_max: *ttl_max,
                    ede_code: parsed_ede,
                    ede_text: ede_text.clone(),
                    skip_parent_cache: *skip_parent_cache,
                    bypass_cache: *bypass_cache,
                    learn_domain_set_ids: merged_learn_ids,
                    learn_reason: learn_reason
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "policy".into()),
                    add_marks: add_marks.clone(),
                    route_label: route_label.clone().filter(|s| !s.trim().is_empty()),
                    call_subflow_id: call_subflow_id.clone().filter(|s| !s.trim().is_empty()),
                }))
            }
            NodeConfig::Respond {
                mode,
                local_dns_id,
                adblock_id,
                auth_zone_ids,
                authoritative_only,
                view_ip_sets,
                rcode,
                ede_code,
                ede_text,
                soa_ttl,
                mark_blocked,
                black_hole_ips,
                static_records,
                ttl,
            } => {
                let parsed_ede = ede_code
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| {
                        EdeCode::parse_name(s)
                            .ok_or_else(|| RigelError::Config(format!("unknown EDE code '{s}'")))
                    })
                    .transpose()?;
                let compiled_resp = match mode.trim().to_ascii_lowercase().as_str() {
                    "passthrough" | "" => CompiledRespond::Passthrough,
                    "drop" => CompiledRespond::Drop,
                    "local_dns" => CompiledRespond::LocalDns {
                        local_dns_id: local_dns_id.clone().unwrap_or_default(),
                    },
                    "auth_zone" => CompiledRespond::AuthZone {
                        auth_zone_ids: auth_zone_ids.clone(),
                        authoritative_only: *authoritative_only,
                        view_ip_sets: view_ip_sets.clone(),
                    },
                    "adblock_rewrite" => CompiledRespond::AdBlockRewrite {
                        adblock_id: adblock_id.clone().unwrap_or_default(),
                        fallback_rcode: rcode
                            .as_deref()
                            .map(parse_response_code)
                            .transpose()?
                            .unwrap_or(ResponseCode::NXDomain),
                        ede_code: parsed_ede,
                        ede_text: ede_text.clone(),
                        ttl: (*ttl).max(1),
                    },
                    "reject" => {
                        let rc = rcode
                            .as_deref()
                            .map(parse_response_code)
                            .transpose()?
                            .unwrap_or(ResponseCode::NXDomain);
                        let def_blocked = matches!(rc, ResponseCode::NXDomain | ResponseCode::Refused)
                            || parsed_ede.is_some_and(|c| (15..=18).contains(&c));
                        CompiledRespond::Reject {
                            rcode: rc,
                            ede_code: parsed_ede,
                            ede_text: ede_text.clone(),
                            soa_ttl: soa_ttl.or_else(|| {
                                matches!(rc, ResponseCode::NXDomain | ResponseCode::NoError)
                                    .then_some(60)
                            }),
                            mark_blocked: mark_blocked.unwrap_or(def_blocked),
                        }
                    }
                    "black_hole" => {
                        let mut ips = Vec::new();
                        for s in black_hole_ips {
                            ips.push(s.parse::<IpAddr>().map_err(|_| {
                                RigelError::Config(format!("invalid black_hole IP '{s}'"))
                            })?);
                        }
                        if ips.is_empty() {
                            ips.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                            ips.push(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
                        }
                        CompiledRespond::BlackHole {
                            ips,
                            ttl: (*ttl).max(1),
                            ede_code: parsed_ede,
                        }
                    }
                    "static_rr" => {
                        let mut recs = Vec::with_capacity(static_records.len());
                        for r in static_records {
                            let rt = parse_record_type(&r.rtype)?;
                            let rd = build_static_rdata(rt, &r.value)?;
                            recs.push((rt, rd, r.ttl.unwrap_or(*ttl).max(1)));
                        }
                        CompiledRespond::StaticRr {
                            records: recs,
                            ttl: (*ttl).max(1),
                        }
                    }
                    other => {
                        return Err(RigelError::Config(format!(
                            "respond node '{}': unknown mode '{other}'",
                            n.id
                        )));
                    }
                };
                CompiledNodeBody::Respond(compiled_resp)
            }
        };
        nodes.push(CompiledNode {
            id: n.id.clone(),
            node_type,
            body,
        });
    }

    let mut out_edges: Vec<HashMap<String, usize>> = vec![HashMap::new(); nodes.len()];
    for edge in &wf.edges {
        let from_idx = id_to_idx[&edge.from_node];
        let to_idx = id_to_idx[&edge.to_node];
        out_edges[from_idx].insert(edge.from_port.clone(), to_idx);
    }

    Ok(CompiledWorkflow {
        id: wf.id.clone(),
        entry_idx,
        nodes,
        out_edges,
    })
}

fn compile_ecs(cfg: &EcsTransformConfig) -> Result<CompiledEcs> {
    let preset = if let Some(raw) = cfg.preset.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let (ip_s, p) = match raw.split_once('/') {
            Some((a, b)) => (a, b.parse::<u8>().ok()),
            None => (raw, None),
        };
        let ip: IpAddr = ip_s
            .parse()
            .map_err(|_| RigelError::Config(format!("invalid ECS preset '{raw}'")))?;
        let mask = p.unwrap_or(match ip {
            IpAddr::V4(_) => cfg.v4_mask,
            IpAddr::V6(_) => cfg.v6_mask,
        });
        let clamped = match ip {
            IpAddr::V4(_) => mask.min(32),
            IpAddr::V6(_) => mask.min(128),
        };
        Some(ClientSubnet::new(mask_ip(ip, clamped), clamped, 0))
    } else {
        None
    };
    Ok(CompiledEcs {
        mode: cfg.mode.trim().to_ascii_lowercase(),
        preset,
        probe_id: cfg.probe_id.clone().filter(|s| !s.trim().is_empty()),
        v4_mask: cfg.v4_mask,
        v6_mask: cfg.v6_mask,
        respect_privacy_zero: cfg.respect_privacy_zero,
        allow_private_client: cfg.allow_private_client,
    })
}

fn is_acceptable_query_reply(ctx: &QueryContext) -> bool {
    if ctx.wire_response.is_some() {
        return !matches!(
            ctx.wire_rcode,
            Some(ResponseCode::ServFail | ResponseCode::Refused)
        );
    }
    let Some(resp) = ctx.response.as_ref() else {
        return false;
    };
    if matches!(
        resp.response_code(),
        ResponseCode::ServFail | ResponseCode::Refused
    ) {
        return false;
    }
    !matches!(
        classify_response(resp, ctx.first_query()),
        ResponseDisposition::IncompleteAlias
    )
}

/// Execute a compiled workflow starting from its Entry node.
pub fn run_workflow<'a>(
    workflows: &'a Arc<CompiledWorkflowSet>,
    resources: &'a Arc<ResourceHub>,
    workflow_id: &'a str,
    ctx: &'a mut QueryContext,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if ctx.recursion_depth >= MAX_RECURSION_DEPTH {
            return Err(RigelError::Runtime(format!(
                "workflow '{workflow_id}' exceeded max recursion depth"
            )));
        }
        let Some(wf) = workflows.workflows.get(workflow_id) else {
            return Err(RigelError::Runtime(format!(
                "workflow '{workflow_id}' not found"
            )));
        };

        let log_store = match &wf.nodes[wf.entry_idx].body {
            CompiledNodeBody::Entry { log_store_id } => log_store_id
                .as_deref()
                .and_then(|id| resources.log_stores.get(id))
                .cloned(),
            _ => None,
        };
        if let Some(ref ls) = log_store
            && ls.enable_trace
        {
            ctx.trace_enabled = true;
        }

        ctx.recursion_depth += 1;
        let outcome = run_from_node(workflows, resources, wf, wf.entry_idx, ctx, None).await;
        ctx.recursion_depth -= 1;

        if let Some(ref ls) = log_store {
            ls.record(ctx);
        }
        outcome
    })
}

#[derive(Clone)]
struct ActiveCacheScope {
    cache: Arc<CacheResource>,
    key: CacheKey,
    fg_done_rx: tokio::sync::watch::Receiver<bool>,
}

fn run_from_node<'a>(
    workflows: &'a Arc<CompiledWorkflowSet>,
    resources: &'a Arc<ResourceHub>,
    wf: &'a CompiledWorkflow,
    start_idx: usize,
    ctx: &'a mut QueryContext,
    parent_cache: Option<ActiveCacheScope>,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let mut cur = Some(start_idx);
        let mut steps = 0usize;
        let max_steps = wf.nodes.len().saturating_mul(2).max(16);

        while let Some(idx) = cur {
            steps += 1;
            if steps > max_steps {
                return Err(RigelError::Runtime(format!(
                    "workflow '{}' exceeded step guard",
                    wf.id
                )));
            }
            let node = &wf.nodes[idx];
            let edges = &wf.out_edges[idx];

            match &node.body {
                CompiledNodeBody::Entry { .. } => {
                    ctx.record_hop(&wf.id, &node.id, node.node_type, "out", "");
                    cur = edges.get("out").copied();
                }

                CompiledNodeBody::RateLimit { rate_limit_id } => {
                    let Some(rl) = resources.rate_limits.get(rate_limit_id) else {
                        cur = edges.get("pass").copied();
                        continue;
                    };
                    match rl.evaluate(ctx) {
                        RateLimitDecision::Pass => {
                            ctx.record_hop(&wf.id, &node.id, node.node_type, "pass", rate_limit_id);
                            cur = edges.get("pass").copied();
                        }
                        RateLimitDecision::ExceededQps => {
                            ctx.record_hop(&wf.id, &node.id, node.node_type, "exceeded", "qps");
                            if let Some(&next) = edges.get("exceeded") {
                                cur = Some(next);
                            } else {
                                ctx.set_response(make_response(&ctx.request, ResponseCode::Refused));
                                ctx.blocked = true;
                                cur = None;
                            }
                        }
                        RateLimitDecision::RrlSlipTc => {
                            ctx.record_hop(&wf.id, &node.id, node.node_type, "exceeded", "rrl_slip_tc");
                            let mut slip_resp = make_response(&ctx.request, ResponseCode::NoError);
                            slip_resp.set_truncated(true);
                            ctx.set_response(slip_resp);
                            cur = edges.get("exceeded").copied();
                        }
                        RateLimitDecision::RrlDrop => {
                            ctx.record_hop(&wf.id, &node.id, node.node_type, "exceeded", "rrl_drop");
                            ctx.drop_response = true;
                            cur = edges.get("exceeded").copied();
                        }
                    }
                }

                CompiledNodeBody::Switch { cases } => {
                    let mut chosen_port = "default";
                    for c in cases {
                        if c.pred.eval(ctx, resources.as_ref()) {
                            chosen_port = c.port_id.as_str();
                            break;
                        }
                    }
                    ctx.record_hop(&wf.id, &node.id, node.node_type, chosen_port, "");
                    cur = edges.get(chosen_port).copied();
                }

                CompiledNodeBody::Cache { cache_id } => {
                    let Some(cache) = resources.caches.get(cache_id).cloned() else {
                        cur = edges.get("miss").copied();
                        continue;
                    };
                    let key_opt = if ctx.bypass_cache || ctx.client_scoped {
                        None
                    } else {
                        CacheKey::from_ctx(ctx)
                    };

                    if let Some(ref key) = key_opt
                        && let Some(hit) = cache.lookup(key, Instant::now())
                        && cache.apply_hit_to_ctx(ctx, &hit)
                    {
                        cache.record_hit();
                        ctx.record_hop(&wf.id, &node.id, node.node_type, "hit", cache_id);

                        // Active non-stale hot-entry prefetch (background single-shot refresh while unexpired).
                        if hit.should_prefetch
                            && let Some(&miss_idx) = edges.get("miss")
                            && let Some(permit) = cache.try_acquire_prefetch_permit()
                        {
                            let wfs = workflows.clone();
                            let res = resources.clone();
                            let wf_id = wf.id.clone();
                            let cache_bg = cache.clone();
                            let key_bg = key.clone();
                            let mut bg_ctx = ctx.fork_for_subquery(ctx.request.clone());
                            bg_ctx.trace_enabled = false;
                            bg_ctx.allow_wire_fastpath = false;
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Some(wf_bg) = wfs.workflows.get(&wf_id) {
                                    let r = run_from_node(
                                        &wfs,
                                        &res,
                                        wf_bg,
                                        miss_idx,
                                        &mut bg_ctx,
                                        None,
                                    )
                                    .await;
                                    if r.is_ok() {
                                        let _ = cache_bg.store_from_ctx(&key_bg, &mut bg_ctx, false);
                                    }
                                }
                            });
                        }

                        cur = edges.get("hit").copied();
                        continue;
                    }

                    // Cache miss: run `miss` subgraph inside Singleflight scope and write back on return!
                    ctx.record_hop(&wf.id, &node.id, node.node_type, "miss", cache_id);
                    let Some(&miss_idx) = edges.get("miss") else {
                        return Ok(());
                    };

                    let Some(key) = key_opt else {
                        return run_from_node(workflows, resources, wf, miss_idx, ctx, None).await;
                    };

                    match cache.acquire_singleflight(key.clone()) {
                        SingleflightAcquire::Follower(mut rx) => {
                            if let Ok(Ok(Some(shared))) =
                                tokio::time::timeout(Duration::from_secs(4), rx.recv()).await
                                && let Ok(mut msg) = decode_message(&shared.wire)
                            {
                                msg.set_id(ctx.request.id());
                                msg.set_checking_disabled(ctx.request.checking_disabled());
                                msg.take_queries();
                                for q in ctx.request.queries() {
                                    msg.add_query(q.clone());
                                }
                                if let (Some(req_ecs), Some(scope)) =
                                    (extract_ecs(&ctx.request), shared.ecs_scope)
                                {
                                    let echoed = ClientSubnet::new(
                                        mask_ip(req_ecs.addr(), req_ecs.source_prefix()),
                                        req_ecs.source_prefix(),
                                        scope.min(req_ecs.source_prefix()),
                                    );
                                    set_ecs(&mut msg, Some(echoed));
                                }
                                cache.record_coalesced();
                                ctx.set_response(msg);
                                ctx.cache_hit = true;
                                cur = edges.get("hit").copied();
                                continue;
                            }
                            return run_from_node(workflows, resources, wf, miss_idx, ctx, None).await;
                        }
                        SingleflightAcquire::Leader(guard) => {
                            cache.record_miss();
                            let prev_skip = ctx.skip_parent_cache;
                            ctx.skip_parent_cache = false;
                            let (fg_done_tx, fg_done_rx) = tokio::sync::watch::channel(false);
                            let scope = ActiveCacheScope {
                                cache: cache.clone(),
                                key: key.clone(),
                                fg_done_rx,
                            };
                            let res = run_from_node(
                                workflows,
                                resources,
                                wf,
                                miss_idx,
                                ctx,
                                Some(scope),
                            )
                            .await;
                            let shared = cache.store_from_ctx(&key, ctx, res.is_err());
                            let _ = fg_done_tx.send(true);
                            guard.finish(shared);
                            ctx.skip_parent_cache |= prev_skip;
                            return res;
                        }
                    }
                }

                CompiledNodeBody::Query {
                    upstream_ids,
                    backup_upstream_ids,
                    skip_cache_on_failover,
                    weighted_ring,
                    rr_cursor,
                    strategy,
                    hedge_delay,
                    egress_probe_ids,
                    apply_probe_egress_binding,
                    aggregate_background,
                    aggregate_window,
                    max_merge_ips,
                    health_key,
                    route_label,
                } => {
                    if let Some(rl) = route_label {
                        ctx.route_label = Some(rl.clone());
                    }
                    let health = health_key
                        .as_deref()
                        .and_then(|k| resources.query_healths.get(k));

                    // Stateful degraded short-circuit: 0ms immediate failover with cache isolation.
                    if let Some(h) = health
                        && h.is_degraded()
                    {
                        if *skip_cache_on_failover {
                            ctx.skip_parent_cache = true;
                        }
                        if !backup_upstream_ids.is_empty() {
                            let b_groups: Vec<Arc<UpstreamGroupResource>> = backup_upstream_ids
                                .iter()
                                .filter_map(|id| resources.upstreams.get(id).cloned())
                                .collect();
                            let mut b_sub = ctx.fork_for_subquery(ctx.request.clone());
                            let b_res = if strategy == "race_merge" && b_groups.len() > 1 {
                                race_merge_groups(&b_groups, &mut b_sub, *aggregate_window, *max_merge_ips).await
                            } else if let Some(first) = b_groups.first() {
                                first.query_ctx(&mut b_sub).await
                            } else {
                                Err(RigelError::Runtime("backup upstream group missing".into()))
                            };
                            match b_res {
                                Ok(()) => {
                                    ctx.merge_from_branch(b_sub);
                                    ctx.record_hop(&wf.id, &node.id, node.node_type, "ok", "backup_failover");
                                    cur = edges.get("ok").copied();
                                }
                                Err(e) => {
                                    ctx.record_hop(&wf.id, &node.id, node.node_type, "error", e.to_string());
                                    cur = edges.get("error").copied();
                                }
                            }
                            continue;
                        }
                        ctx.record_hop(&wf.id, &node.id, node.node_type, "degraded", "active_failover");
                        cur = edges.get("degraded").or_else(|| edges.get("error")).copied();
                        continue;
                    }

                    let groups: Vec<Arc<UpstreamGroupResource>> = upstream_ids
                        .iter()
                        .filter_map(|id| resources.upstreams.get(id).cloned())
                        .collect();

                    let mut sub = ctx.fork_for_subquery(ctx.request.clone());
                    let mut served_by_backup = false;
                    let mut pending_bg_merge: Option<BgProbeMerge> = None;
                    let use_bg_merge = *aggregate_background && parent_cache.is_some();
                    let query_fut = async {
                        if !egress_probe_ids.is_empty() && !groups.is_empty() {
                            let qtype = ctx.first_qtype();
                            let respect_priv = ecs_privacy_zero(&ctx.request);
                            let can_merge_multi_isp =
                                matches!(qtype, Some(RecordType::A | RecordType::AAAA));
                            let probe_slice: Vec<&String> =
                                if can_merge_multi_isp || egress_probe_ids.len() == 1 {
                                    egress_probe_ids.iter().collect()
                                } else {
                                    let idx = (rr_cursor.fetch_add(1, Ordering::Relaxed) as usize)
                                        % egress_probe_ids.len();
                                    vec![&egress_probe_ids[idx]]
                                };
                            let mut branches: Vec<(Arc<UpstreamGroupResource>, Option<ClientSubnet>)> =
                                Vec::new();
                            for pid in probe_slice {
                                let ecs_opt = if respect_priv {
                                    None
                                } else {
                                    resources
                                        .egress_probes
                                        .get(pid)
                                        .and_then(|p| p.current_ecs_for(qtype))
                                };
                                for (uid, base_grp) in upstream_ids.iter().zip(groups.iter()) {
                                    let target_grp = if *apply_probe_egress_binding {
                                        resources
                                            .probe_bound_upstreams
                                            .get(&(uid.clone(), pid.clone()))
                                            .cloned()
                                            .unwrap_or_else(|| base_grp.clone())
                                    } else {
                                        base_grp.clone()
                                    };
                                    branches.push((target_grp, ecs_opt));
                                    if strategy != "race_merge" {
                                        break;
                                    }
                                }
                            }
                            if branches.len() == 1 {
                                let (grp, ecs_opt) = branches.into_iter().next().unwrap();
                                if let Some(cs) = ecs_opt {
                                    set_ecs(&mut sub.request, Some(cs));
                                }
                                grp.query_ctx(&mut sub).await
                            } else if !branches.is_empty() {
                                let agg = if aggregate_window.is_zero() && !use_bg_merge {
                                    Duration::from_millis(30)
                                } else {
                                    *aggregate_window
                                };
                                let bg_opt = race_merge_probe_branches_with_mode(
                                    branches,
                                    &mut sub,
                                    agg,
                                    *max_merge_ips,
                                    use_bg_merge,
                                )
                                .await?;
                                pending_bg_merge = bg_opt;
                                Ok(())
                            } else {
                                groups[0].query_ctx(&mut sub).await
                            }
                        } else if strategy == "hedged" && !backup_upstream_ids.is_empty() {
                            let b_groups: Vec<Arc<UpstreamGroupResource>> = backup_upstream_ids
                                .iter()
                                .filter_map(|id| resources.upstreams.get(id).cloned())
                                .collect();
                            let Some(primary_group) = groups.first().cloned() else {
                                return Err(RigelError::Runtime(
                                    "query node has no primary upstream group".into(),
                                ));
                            };
                            let mut p_sub = ctx.fork_for_subquery(ctx.request.clone());
                            let mut p_fut = Box::pin(async move {
                                let r = primary_group.query_ctx(&mut p_sub).await;
                                (p_sub, r)
                            });
                            let primary_early = tokio::select! {
                                out = &mut p_fut => Some(out),
                                _ = tokio::time::sleep(*hedge_delay) => None,
                            };
                            if let Some((p_done_sub, Ok(()))) = primary_early {
                                if is_acceptable_query_reply(&p_done_sub) {
                                    sub = p_done_sub;
                                    return Ok(());
                                }
                                let mut b_sub = ctx.fork_for_subquery(ctx.request.clone());
                                let b_res = if let Some(bg) = b_groups.first() {
                                    bg.query_ctx(&mut b_sub).await
                                } else {
                                    Err(RigelError::Runtime("backup upstream group missing".into()))
                                };
                                return match b_res {
                                    Ok(()) => {
                                        served_by_backup = true;
                                        sub = b_sub;
                                        Ok(())
                                    }
                                    Err(_) => {
                                        sub = p_done_sub;
                                        Ok(())
                                    }
                                };
                            }
                            if let Some((_, Err(pe))) = primary_early {
                                let mut b_sub = ctx.fork_for_subquery(ctx.request.clone());
                                let b_res = if let Some(bg) = b_groups.first() {
                                    bg.query_ctx(&mut b_sub).await
                                } else {
                                    Err(pe)
                                };
                                return match b_res {
                                    Ok(()) => {
                                        served_by_backup = true;
                                        sub = b_sub;
                                        Ok(())
                                    }
                                    Err(be) => Err(be),
                                };
                            }

                            let backup_group = b_groups.first().cloned();
                            let mut b_sub = ctx.fork_for_subquery(ctx.request.clone());
                            let mut b_fut = Box::pin(async move {
                                let r = if let Some(bg) = backup_group {
                                    bg.query_ctx(&mut b_sub).await
                                } else {
                                    Err(RigelError::Runtime("backup upstream group missing".into()))
                                };
                                (b_sub, r)
                            });

                            tokio::select! {
                                (p_done_sub, p_res) = &mut p_fut => {
                                    if p_res.is_ok() && is_acceptable_query_reply(&p_done_sub) {
                                        sub = p_done_sub;
                                        Ok(())
                                    } else {
                                        let (b_done_sub, b_res) = b_fut.await;
                                        match b_res {
                                            Ok(()) => {
                                                served_by_backup = true;
                                                sub = b_done_sub;
                                                Ok(())
                                            }
                                            Err(be) => {
                                                if p_res.is_ok() {
                                                    sub = p_done_sub;
                                                    Ok(())
                                                } else {
                                                    p_res.or(Err(be))
                                                }
                                            }
                                        }
                                    }
                                }
                                (b_done_sub, b_res) = &mut b_fut => {
                                    if b_res.is_ok() && is_acceptable_query_reply(&b_done_sub) {
                                        served_by_backup = true;
                                        sub = b_done_sub;
                                        Ok(())
                                    } else {
                                        let (p_done_sub, p_res) = p_fut.await;
                                        match p_res {
                                            Ok(()) => {
                                                sub = p_done_sub;
                                                Ok(())
                                            }
                                            Err(pe) => {
                                                if b_res.is_ok() {
                                                    served_by_backup = true;
                                                    sub = b_done_sub;
                                                    Ok(())
                                                } else {
                                                    b_res.or(Err(pe))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else if strategy == "race_merge" && groups.len() > 1 {
                            race_merge_groups(&groups, &mut sub, *aggregate_window, *max_merge_ips)
                                .await
                        } else if strategy == "weighted" && !weighted_ring.is_empty() {
                            let idx = (rr_cursor.fetch_add(1, Ordering::Relaxed) as usize)
                                % weighted_ring.len();
                            let target = &weighted_ring[idx];
                            match resources.upstreams.get(target) {
                                Some(g) => g.query_ctx(&mut sub).await,
                                None => Err(RigelError::Runtime(format!(
                                    "missing upstream group '{target}'"
                                ))),
                            }
                        } else if let Some(first) = groups.first() {
                            first.query_ctx(&mut sub).await
                        } else {
                            Err(RigelError::Runtime("query node has no upstream groups".into()))
                        }
                    };

                    let res = if let Some(h) = health {
                        match tokio::time::timeout(h.timeout, query_fut).await {
                            Ok(r) => r,
                            Err(_) => Err(RigelError::Network(format!(
                                "query node '{}' timed out after {}ms",
                                node.id,
                                h.timeout.as_millis()
                            ))),
                        }
                    } else {
                        query_fut.await
                    };

                    if served_by_backup && *skip_cache_on_failover {
                        ctx.skip_parent_cache = true;
                    }

                    let mut fallback_handled = false;
                    let needs_fallback = match &res {
                        Ok(()) => !is_acceptable_query_reply(&sub),
                        Err(_) => true,
                    };
                    if needs_fallback {
                        if let Some(h) = health {
                            match &res {
                                Ok(()) => h.record_failure("upstream returned SERVFAIL/REFUSED".into()),
                                Err(err) if !err.is_spoof_mismatch() => h.record_failure(err.to_string()),
                                Err(_) => {}
                            }
                        }
                        if !served_by_backup && !backup_upstream_ids.is_empty() {
                            let b_groups: Vec<Arc<UpstreamGroupResource>> = backup_upstream_ids
                                .iter()
                                .filter_map(|id| resources.upstreams.get(id).cloned())
                                .collect();
                            let mut b_sub = ctx.fork_for_subquery(ctx.request.clone());
                            let b_res = if strategy == "race_merge" && b_groups.len() > 1 {
                                race_merge_groups(
                                    &b_groups,
                                    &mut b_sub,
                                    *aggregate_window,
                                    *max_merge_ips,
                                )
                                .await
                            } else if let Some(first) = b_groups.first() {
                                first.query_ctx(&mut b_sub).await
                            } else {
                                Err(RigelError::Runtime("backup upstream group missing".into()))
                            };
                            if b_res.is_ok() && is_acceptable_query_reply(&b_sub) {
                                if *skip_cache_on_failover {
                                    ctx.skip_parent_cache = true;
                                }
                                ctx.merge_from_branch(b_sub);
                                ctx.record_hop(
                                    &wf.id,
                                    &node.id,
                                    node.node_type,
                                    "ok",
                                    "backup_fallback",
                                );
                                cur = edges.get("ok").copied();
                                fallback_handled = true;
                            }
                        }
                    }

                    if fallback_handled {
                        continue;
                    }

                    match res {
                        Ok(()) if is_acceptable_query_reply(&sub) => {
                            if let Some(h) = health {
                                h.record_success();
                            }
                            ctx.merge_from_branch(sub);
                            ctx.record_hop(&wf.id, &node.id, node.node_type, "ok", "");
                            let ok_next = edges.get("ok").copied();
                            if !served_by_backup
                                && !ctx.skip_parent_cache
                                && let Some(bg_merge) = pending_bg_merge.take()
                                && let Some(scope) = parent_cache.clone()
                                && let Some(permit) = scope.cache.try_acquire_prefetch_permit()
                            {
                                let wfs = workflows.clone();
                                let res_hub = resources.clone();
                                let wf_id = wf.id.clone();
                                let mut bg_ctx = ctx.fork_for_subquery(ctx.request.clone());
                                bg_ctx.trace_enabled = false;
                                bg_ctx.allow_wire_fastpath = false;
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let Some(merged_msg) = bg_merge.collect().await else {
                                        return;
                                    };
                                    bg_ctx.set_response(merged_msg);
                                    if let (Some(next_idx), Some(wf_bg)) =
                                        (ok_next, wfs.workflows.get(&wf_id))
                                    {
                                        let r = run_from_node(
                                            &wfs,
                                            &res_hub,
                                            wf_bg,
                                            next_idx,
                                            &mut bg_ctx,
                                            None,
                                        )
                                        .await;
                                        if r.is_err()
                                            || bg_ctx.skip_parent_cache
                                            || bg_ctx.drop_response
                                        {
                                            return;
                                        }
                                    }
                                    let mut rx = scope.fg_done_rx;
                                    let _ = rx.wait_for(|&done| done).await;
                                    let _ = scope.cache.store_from_ctx(&scope.key, &mut bg_ctx, false);
                                });
                            }
                            cur = ok_next;
                        }
                        Ok(()) => {
                            if let Some(&err_next) = edges.get("error") {
                                ctx.merge_from_branch(sub);
                                ctx.record_hop(&wf.id, &node.id, node.node_type, "error", "bad_rcode");
                                cur = Some(err_next);
                            } else if let Some(&deg_next) = edges.get("degraded") {
                                ctx.skip_parent_cache = true;
                                ctx.record_hop(&wf.id, &node.id, node.node_type, "degraded", "fallback");
                                cur = Some(deg_next);
                            } else {
                                ctx.merge_from_branch(sub);
                                cur = None;
                            }
                        }
                        Err(err) => {
                            if let Some(&err_next) = edges.get("error") {
                                ctx.record_hop(&wf.id, &node.id, node.node_type, "error", err.to_string());
                                cur = Some(err_next);
                            } else if let Some(&deg_next) = edges.get("degraded") {
                                ctx.skip_parent_cache = true;
                                ctx.record_hop(&wf.id, &node.id, node.node_type, "degraded", err.to_string());
                                cur = Some(deg_next);
                            } else {
                                return Err(err);
                            }
                        }
                    }
                }

                CompiledNodeBody::Optimize { optimizer_id } => {
                    if let Some(opt) = resources.optimizers.get(optimizer_id) {
                        opt.optimize(ctx).await;
                    }
                    ctx.record_hop(&wf.id, &node.id, node.node_type, "out", optimizer_id);
                    cur = edges.get("out").copied();
                }

                CompiledNodeBody::Transform(tr) => {
                    let orig_redirect = apply_transform_pre(tr, resources, ctx);
                    if let Some(ref sf_id) = tr.call_subflow_id {
                        run_workflow(workflows, resources, sf_id, ctx).await?;
                    }
                    if let Some((orig_name, target_domain)) = orig_redirect {
                        // Continue downstream with redirected name if there is a next node, then restore!
                        if let Some(&next_idx) = edges.get("out") {
                            ctx.record_hop(&wf.id, &node.id, node.node_type, "out", "redirect");
                            let res = run_from_node(
                                workflows,
                                resources,
                                wf,
                                next_idx,
                                ctx,
                                parent_cache.clone(),
                            )
                            .await;
                            restore_redirect(ctx, orig_name, &target_domain);
                            return res;
                        }
                        restore_redirect(ctx, orig_name, &target_domain);
                    }
                    apply_transform_post(tr, resources, ctx);
                    ctx.record_hop(&wf.id, &node.id, node.node_type, "out", "");
                    cur = edges.get("out").copied();
                }

                CompiledNodeBody::Respond(resp_kind) => {
                    apply_respond(resp_kind, resources, ctx);
                    ctx.record_hop(&wf.id, &node.id, node.node_type, "end", "");
                    cur = None;
                }
            }
        }
        Ok(())
    })
}

fn apply_transform_pre(
    tr: &CompiledTransform,
    resources: &ResourceHub,
    ctx: &mut QueryContext,
) -> Option<(rigel_proto::Name, String)> {
    if tr.skip_parent_cache {
        ctx.skip_parent_cache = true;
    }
    if tr.bypass_cache {
        ctx.bypass_cache = true;
    }
    if let Some(ref lbl) = tr.route_label {
        ctx.route_label = Some(lbl.clone());
    }
    for &m in &tr.add_marks {
        ctx.marks.insert(m);
    }

    if let Some(ecs) = &tr.ecs
        && ctx.first_qclass() == Some(DNSClass::IN)
        && !(ecs.respect_privacy_zero && ecs_privacy_zero(&ctx.request))
    {
        match ecs.mode.as_str() {
            "strip" => set_ecs(&mut ctx.request, None),
            "strip_and_preset" => {
                set_ecs(&mut ctx.request, None);
                if let Some(cs) = ecs.preset {
                    set_ecs(&mut ctx.request, Some(cs));
                }
            }
            "preset" => {
                if let Some(cs) = ecs.preset {
                    set_ecs(&mut ctx.request, Some(cs));
                }
            }
            "probe" => {
                if let Some(pid) = ecs.probe_id.as_deref()
                    && let Some(probe) = resources.egress_probes.get(pid)
                    && let Some(cs) = probe.current_ecs_for(ctx.first_qtype())
                {
                    set_ecs(&mut ctx.request, Some(cs));
                }
            }
            "client" => {
                let ip = ctx.ingress.client_ip();
                if ecs.allow_private_client || classify_ip(ip) == IpClass::Public {
                    let prefix = match ip {
                        IpAddr::V4(_) => ecs.v4_mask.min(32),
                        IpAddr::V6(_) => ecs.v6_mask.min(128),
                    };
                    set_ecs(
                        &mut ctx.request,
                        Some(ClientSubnet::new(mask_ip(ip, prefix), prefix, 0)),
                    );
                }
            }
            _ => {}
        }
    }

    if !tr.strip_edns_codes.is_empty() || tr.max_udp_payload.is_some() {
        if let Some(edns) = ctx.request.extensions_mut() {
            if let Some(max) = tr.max_udp_payload {
                edns.set_max_payload(edns.max_payload().min(max));
            }
            for &code in &tr.strip_edns_codes {
                edns.options_mut().remove(EdnsCode::from(code));
            }
        }
    }

    if !tr.redirect.is_empty()
        && let Some(orig_q) = ctx.first_query().cloned()
        && orig_q.query_class() == DNSClass::IN
    {
        let norm = ctx.qname_normalized().to_string();
        if let Some(target_domain) = tr.redirect.iter().find_map(|rule| match rule {
            RedirectMatcher::Full(from, to) => (norm == *from).then(|| to.clone()),
            RedirectMatcher::Domain(from, to) => {
                if norm == *from {
                    Some(to.clone())
                } else {
                    norm.strip_suffix(&format!(".{from}"))
                        .map(|prefix| format!("{prefix}.{to}"))
                }
            }
            RedirectMatcher::Regex(re, to) => re.is_match(&norm).then(|| to.clone()),
        }) {
            if target_domain.len() <= 253
                && let Ok(target_name) = parse_fqdn(&target_domain)
            {
                let orig_name = orig_q.name().clone();
                if let Some(q) = ctx.request.queries_mut().first_mut() {
                    q.set_name(target_name);
                }
                ctx.refresh_query_meta();
                return Some((orig_name, target_domain));
            }
        }
    }
    None
}

fn restore_redirect(ctx: &mut QueryContext, orig_name: rigel_proto::Name, target_domain: &str) {
    if let Some(q) = ctx.request.queries_mut().first_mut() {
        q.set_name(orig_name.clone());
    }
    ctx.refresh_query_meta();
    if let Some(resp) = ctx.ensure_decoded_response() {
        if let Some(rq) = resp.queries_mut().first_mut() {
            rq.set_name(orig_name.clone());
        }
        resp.set_authentic_data(false);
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
}

fn apply_transform_post(
    tr: &CompiledTransform,
    resources: &ResourceHub,
    ctx: &mut QueryContext,
) {
    if !tr.learn_domain_set_ids.is_empty() {
        let dom = ctx.qname_normalized().to_string();
        if !dom.is_empty() {
            for ds_id in &tr.learn_domain_set_ids {
                if let Some(ds) = resources.domain_sets.get(ds_id) {
                    ds.learn(&dom, tr.learn_reason.clone());
                }
            }
        }
    }

    if tr.drop_resp {
        ctx.clear_response();
    }

    if tr.flatten_cname
        && let Some(orig_q) = ctx.first_query().cloned()
        && let Some(resp) = ctx.ensure_decoded_response()
        && !has_rrsig(resp)
        && resp.response_code() == ResponseCode::NoError
    {
        flatten_response_cnames(resp, orig_q.name());
        ctx.wire_response = None;
    }

    if let Some(fr) = &tr.filter_rdata {
        let qtype = ctx.first_qtype();
        if let Some(resp) = ctx.ensure_decoded_response()
            && (fr.force_signed || !has_rrsig(resp))
        {
            let had_ip = resp.answers().iter().any(|r| record_ip(r).is_some());
            let filtered: Vec<Record> = resp
                .answers()
                .iter()
                .filter(|rec| {
                    let Some(ip) = record_ip(rec) else {
                        return true;
                    };
                    let hit = fr.table.contains(ip)
                        || fr.classes.contains(&classify_ip(ip))
                        || fr
                            .ip_set_ids
                            .iter()
                            .any(|id| resources.ip_sets.get(id).is_some_and(|s| s.contains(ip)));
                    !hit
                })
                .cloned()
                .collect();
            let has_rem = filtered.iter().any(|r| record_ip(r).is_some());
            resp.take_answers();
            if had_ip && !has_rem && matches!(qtype, Some(RecordType::A | RecordType::AAAA)) {
                attach_synthetic_soa(resp, 60);
            } else {
                for r in filtered {
                    resp.add_answer(r);
                }
            }
            ctx.wire_response = None;
        }
    }

    if !tr.strip_svcb_params.is_empty()
        && let Some(resp) = ctx.ensure_decoded_response()
        && strip_svcb_params(resp, &tr.strip_svcb_params) > 0
    {
        ctx.wire_response = None;
    }

    if (tr.ttl_min.is_some() || tr.ttl_max.is_some())
        && let Some(resp) = ctx.ensure_decoded_response()
    {
        clamp_ttls(resp, tr.ttl_min, tr.ttl_max);
        ctx.wire_response = None;
    }

    if let Some(code) = tr.ede_code
        && let Some(resp) = ctx.ensure_decoded_response()
    {
        set_ede(resp, code, tr.ede_text.as_deref());
        ctx.wire_response = None;
    }
}

fn apply_respond(kind: &CompiledRespond, resources: &ResourceHub, ctx: &mut QueryContext) {
    match kind {
        CompiledRespond::Passthrough => {
            if !ctx.has_response() && !ctx.drop_response {
                ctx.set_response(make_response(&ctx.request, ResponseCode::ServFail));
            }
        }
        CompiledRespond::Drop => {
            ctx.drop_response = true;
            ctx.blocked = true;
        }
        CompiledRespond::LocalDns { local_dns_id } => {
            if let Some(local) = resources.local_dns.get(local_dns_id)
                && local.answer(ctx)
            {
                return;
            }
            let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
            attach_synthetic_soa(&mut resp, 60);
            ctx.set_response(resp);
        }
        CompiledRespond::AuthZone {
            auth_zone_ids,
            authoritative_only,
            view_ip_sets,
        } => {
            if resources.auth_zones.answer_query(
                ctx,
                auth_zone_ids,
                *authoritative_only,
                view_ip_sets,
                &resources.ip_sets,
            ) {
                return;
            }
            let resp = make_response(&ctx.request, ResponseCode::Refused);
            ctx.set_response(resp);
            ctx.authoritative_flags = Some((false, !*authoritative_only));
        }
        CompiledRespond::AdBlockRewrite {
            adblock_id,
            fallback_rcode,
            ede_code,
            ede_text,
            ttl,
        } => {
            if let Some(ab) = resources.adblocks.get(adblock_id)
                && let Some(rewritten) = ab.evaluate_rewrite(
                    &ctx.request,
                    ctx.qname_normalized(),
                    ctx.first_qtype(),
                    *ttl,
                )
            {
                ctx.set_response(rewritten);
                ctx.blocked = true;
                return;
            }
            let mut resp = make_response(&ctx.request, *fallback_rcode);
            if matches!(fallback_rcode, ResponseCode::NXDomain | ResponseCode::NoError) {
                attach_synthetic_soa(&mut resp, *ttl);
            }
            if let Some(code) = ede_code {
                set_ede(&mut resp, *code, ede_text.as_deref());
            }
            ctx.set_response(resp);
            ctx.blocked = true;
        }
        CompiledRespond::Reject {
            rcode,
            ede_code,
            ede_text,
            soa_ttl,
            mark_blocked,
        } => {
            let mut resp = make_response(&ctx.request, *rcode);
            if let Some(ttl) = soa_ttl
                && matches!(rcode, ResponseCode::NXDomain | ResponseCode::NoError)
            {
                attach_synthetic_soa(&mut resp, *ttl);
            }
            if let Some(code) = ede_code {
                set_ede(&mut resp, *code, ede_text.as_deref());
            }
            ctx.set_response(resp);
            if *mark_blocked {
                ctx.blocked = true;
            }
        }
        CompiledRespond::BlackHole { ips, ttl, ede_code } => {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            if let Some(q) = ctx.first_query() {
                let owner = q.name().clone();
                let qtype = q.query_type();
                for ip in ips {
                    match (qtype, ip) {
                        (RecordType::A, IpAddr::V4(v4)) => {
                            resp.add_answer(Record::from_rdata(
                                owner.clone(),
                                *ttl,
                                RData::A(A(*v4)),
                            ));
                        }
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            resp.add_answer(Record::from_rdata(
                                owner.clone(),
                                *ttl,
                                RData::AAAA(AAAA(*v6)),
                            ));
                        }
                        _ => {}
                    }
                }
                if resp.answers().is_empty() {
                    attach_synthetic_soa(&mut resp, *ttl);
                }
            }
            if let Some(code) = ede_code {
                set_ede(&mut resp, *code, Some("blackholed"));
            }
            ctx.set_response(resp);
            ctx.blocked = true;
        }
        CompiledRespond::StaticRr { records, ttl } => {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            if let Some(q) = ctx.first_query() {
                let owner = q.name().clone();
                let qtype = q.query_type();
                for (rt, rd, rec_ttl) in records {
                    if *rt == qtype || *rt == RecordType::CNAME {
                        resp.add_answer(Record::from_rdata(owner.clone(), *rec_ttl, rd.clone()));
                    }
                }
                if resp.answers().is_empty() {
                    attach_synthetic_soa(&mut resp, *ttl);
                }
            }
            ctx.set_response(resp);
        }
    }
}

/// Remove intermediate CNAME records from a positive NOERROR response and rewrite terminal
/// answer records to the original query name. Pure-CNAME responses with no terminal records
/// are left untouched so resolvers never receive a synthetic empty answer.
fn flatten_response_cnames(resp: &mut rigel_proto::Message, orig_qname: &rigel_proto::Name) {
    let orig_norm = normalize_domain(&orig_qname.to_ascii());
    if orig_norm.is_empty() {
        return;
    }

    let mut cname_map: HashMap<String, String> = HashMap::new();
    for rec in resp.answers() {
        if let RData::CNAME(cn) = rec.data() {
            let owner = normalize_domain(&rec.name().to_ascii());
            let target = normalize_domain(&cn.0.to_ascii());
            if !owner.is_empty() && !target.is_empty() {
                cname_map.insert(owner, target);
            }
        }
    }
    if cname_map.is_empty() {
        return;
    }

    // Walk CNAME chain with cycle guard (max 16 hops) to find terminal canonical owner.
    let mut current = orig_norm.clone();
    let mut visited = HashSet::new();
    visited.insert(current.clone());
    for _ in 0..16 {
        let Some(next) = cname_map.get(&current) else {
            break;
        };
        if !visited.insert(next.clone()) {
            return;
        }
        current = next.clone();
    }
    if current == orig_norm {
        return;
    }

    let terminal_records: Vec<Record> = resp
        .answers()
        .iter()
        .filter(|r| {
            r.record_type() != RecordType::CNAME
                && normalize_domain(&r.name().to_ascii()) == current
        })
        .cloned()
        .map(|mut rec| {
            rec.set_name(orig_qname.clone());
            rec
        })
        .collect();

    if terminal_records.is_empty() {
        return;
    }

    let non_chain_extras: Vec<Record> = resp
        .answers()
        .iter()
        .filter(|r| {
            let owner = normalize_domain(&r.name().to_ascii());
            r.record_type() != RecordType::CNAME && owner != current && !visited.contains(&owner)
        })
        .cloned()
        .collect();

    resp.take_answers();
    for rec in terminal_records {
        resp.add_answer(rec);
    }
    for rec in non_chain_extras {
        resp.add_answer(rec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rigel_proto::{CNAME, Message, Name, Query};

    #[test]
    fn flatten_cname_rewrites_terminal_a_and_preserves_pure_cname() {
        let orig = Name::from_ascii("www.example.com.").unwrap();
        let mid = Name::from_ascii("cdn.edge.example.net.").unwrap();
        let end = Name::from_ascii("node1.edge.example.net.").unwrap();

        let mut msg = Message::new();
        msg.add_query(Query::query(orig.clone(), RecordType::A));
        msg.set_response_code(ResponseCode::NoError);
        msg.add_answer(Record::from_rdata(orig.clone(), 60, RData::CNAME(CNAME(mid.clone()))));
        msg.add_answer(Record::from_rdata(mid.clone(), 60, RData::CNAME(CNAME(end.clone()))));
        msg.add_answer(Record::from_rdata(
            end.clone(),
            60,
            RData::A(A(std::net::Ipv4Addr::new(198, 51, 100, 42))),
        ));

        flatten_response_cnames(&mut msg, &orig);
        assert_eq!(msg.answers().len(), 1);
        assert_eq!(msg.answers()[0].name(), &orig);
        assert_eq!(msg.answers()[0].record_type(), RecordType::A);

        // Pure CNAME with no terminal A record must NOT be stripped.
        let mut pure = Message::new();
        pure.add_query(Query::query(orig.clone(), RecordType::A));
        pure.set_response_code(ResponseCode::NoError);
        pure.add_answer(Record::from_rdata(orig.clone(), 60, RData::CNAME(CNAME(mid))));
        flatten_response_cnames(&mut pure, &orig);
        assert_eq!(pure.answers().len(), 1);
        assert_eq!(pure.answers()[0].record_type(), RecordType::CNAME);
    }
}
