use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

use crate::condition::{CompiledPredicate, collect_condition_refs};
use crate::config::{NodeConfig, RigelConfig, WorkflowConfig};
use crate::error::{Result, RigelError};

#[derive(Debug, Clone, Serialize)]
pub struct WorkflowReport {
    pub id: String,
    pub name: String,
    pub is_subflow: bool,
    pub entry_node_id: Option<String>,
    pub topological_order: Vec<String>,
    pub node_count: usize,
    pub edge_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidationReport {
    pub workflows: Vec<WorkflowReport>,
    pub warnings: Vec<String>,
}

/// Validate all resource IDs, references, condition predicates/regexes,
/// per-workflow DAG acyclicity (Kahn sort), and subflow call acyclicity.
pub fn validate_config_graph(cfg: &RigelConfig) -> Result<ValidationReport> {
    let mut warnings = Vec::new();

    // 1. Collect unique resource ID sets.
    let upstream_ids = unique_ids(cfg.resources.upstreams.iter().map(|r| r.id.as_str()), "upstream")?;
    let egress_probe_ids = unique_ids(cfg.resources.egress_probes.iter().map(|r| r.id.as_str()), "egress_probe")?;
    let domain_set_ids = unique_ids(cfg.resources.domain_sets.iter().map(|r| r.id.as_str()), "domain_set")?;
    let ip_set_ids = unique_ids(cfg.resources.ip_sets.iter().map(|r| r.id.as_str()), "ip_set")?;
    let adblock_ids = unique_ids(cfg.resources.adblocks.iter().map(|r| r.id.as_str()), "adblock")?;
    let local_dns_ids = unique_ids(cfg.resources.local_dns.iter().map(|r| r.id.as_str()), "local_dns")?;
    let cache_ids = unique_ids(cfg.resources.caches.iter().map(|r| r.id.as_str()), "cache")?;
    let optimizer_ids = unique_ids(cfg.resources.optimizers.iter().map(|r| r.id.as_str()), "optimizer")?;
    let rate_limit_ids = unique_ids(cfg.resources.rate_limits.iter().map(|r| r.id.as_str()), "rate_limit")?;
    let log_store_ids = unique_ids(cfg.resources.log_stores.iter().map(|r| r.id.as_str()), "log_store")?;

    let workflow_ids = unique_ids(cfg.workflows.iter().map(|w| w.id.as_str()), "workflow")?;
    let _listener_ids = unique_ids(cfg.listeners.iter().map(|l| l.id.as_str()), "listener")?;

    // Check egress_probe parameter bounds.
    for ep in &cfg.resources.egress_probes {
        if let Some(d) = ep.dscp
            && d > 63
        {
            return Err(RigelError::Config(format!(
                "egress_probe '{}': dscp {} exceeds 63",
                ep.id, d
            )));
        }
        if ep.v4_prefix > 32 {
            return Err(RigelError::Config(format!(
                "egress_probe '{}': v4_prefix {} exceeds 32",
                ep.id, ep.v4_prefix
            )));
        }
        if ep.v6_prefix > 128 {
            return Err(RigelError::Config(format!(
                "egress_probe '{}': v6_prefix {} exceeds 128",
                ep.id, ep.v6_prefix
            )));
        }
    }

    // Check rate_limit prefix ranges cleanly.
    for rl in &cfg.resources.rate_limits {
        if rl.v4_prefix > 32 {
            return Err(RigelError::Config(format!(
                "rate_limit '{}': v4_prefix {} exceeds 32",
                rl.id, rl.v4_prefix
            )));
        }
        if rl.v6_prefix > 128 {
            return Err(RigelError::Config(format!(
                "rate_limit '{}': v6_prefix {} exceeds 128",
                rl.id, rl.v6_prefix
            )));
        }
    }

    // Validate listeners reference existing non-subflow workflows.
    let wf_map: HashMap<&str, &WorkflowConfig> =
        cfg.workflows.iter().map(|w| (w.id.as_str(), w)).collect();
    for l in &cfg.listeners {
        let Some(wf) = wf_map.get(l.workflow.as_str()) else {
            return Err(RigelError::Config(format!(
                "listener '{}' references missing workflow '{}'",
                l.id, l.workflow
            )));
        };
        if wf.is_subflow {
            return Err(RigelError::Config(format!(
                "listener '{}' cannot bind directly to subflow '{}'",
                l.id, l.workflow
            )));
        }
    }

    // 2. Validate each workflow as a DAG + validate all node references & condition regexes.
    let mut subflow_edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut reports = Vec::with_capacity(cfg.workflows.len());

    for wf in &cfg.workflows {
        let node_ids = unique_ids(wf.nodes.iter().map(|n| n.id.as_str()), &format!("workflow '{}'.node", wf.id))?;
        let node_map: HashMap<&str, &NodeConfig> = wf
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), &n.config))
            .collect();

        let mut entry_nodes = Vec::new();
        for node in &wf.nodes {
            match &node.config {
                NodeConfig::Entry { log_store_id } => {
                    entry_nodes.push(node.id.clone());
                    if let Some(lid) = log_store_id.as_deref().filter(|s| !s.is_empty())
                        && !log_store_ids.contains(lid)
                    {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' node '{}' references missing log_store '{lid}'",
                            wf.id, node.id
                        )));
                    }
                }
                NodeConfig::RateLimit { rate_limit_id } => {
                    if !rate_limit_ids.contains(rate_limit_id.as_str()) {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' node '{}' references missing rate_limit '{rate_limit_id}'",
                            wf.id, node.id
                        )));
                    }
                }
                NodeConfig::Switch { cases } => {
                    let mut case_ids = HashSet::new();
                    for c in cases {
                        if c.id.trim().is_empty() || c.id == "default" {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' switch '{}' has invalid case id '{}'",
                                wf.id, node.id, c.id
                            )));
                        }
                        if !case_ids.insert(c.id.as_str()) {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' switch '{}' has duplicate case id '{}'",
                                wf.id, node.id, c.id
                            )));
                        }
                        // Compile condition now so bad regex / bad field / bad op fails validation immediately.
                        CompiledPredicate::compile(&c.condition).map_err(|e| {
                            RigelError::Config(format!(
                                "workflow '{}' switch '{}' case '{}': {e}",
                                wf.id, node.id, c.id
                            ))
                        })?;
                        let mut refs = Vec::new();
                        collect_condition_refs(&c.condition, &mut refs);
                        for (kind, target) in refs {
                            let ok = match kind.as_str() {
                                "domain_set" => domain_set_ids.contains(target.as_str()),
                                "ip_set" => ip_set_ids.contains(target.as_str()),
                                "adblock" => adblock_ids.contains(target.as_str()),
                                _ => true,
                            };
                            if !ok {
                                return Err(RigelError::Config(format!(
                                    "workflow '{}' switch '{}' case '{}' references missing {kind} '{target}'",
                                    wf.id, node.id, c.id
                                )));
                            }
                        }
                    }
                }
                NodeConfig::Cache { cache_id } => {
                    if !cache_ids.contains(cache_id.as_str()) {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' node '{}' references missing cache '{cache_id}'",
                            wf.id, node.id
                        )));
                    }
                }
                NodeConfig::Query {
                    upstreams,
                    backup_upstreams,
                    strategy,
                    hedge_delay_ms,
                    egress_probe_ids: node_probe_ids,
                    aggregate_mode,
                    ..
                } => {
                    let am = aggregate_mode.trim().to_ascii_lowercase();
                    if !matches!(am.as_str(), "" | "sync" | "background") {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' query node '{}' has invalid aggregate_mode '{}' (use sync/background)",
                            wf.id, node.id, aggregate_mode
                        )));
                    }
                    if upstreams.is_empty() {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' query node '{}' requires at least one upstream group",
                            wf.id, node.id
                        )));
                    }
                    for pid in node_probe_ids {
                        if !egress_probe_ids.contains(pid.as_str()) {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' query node '{}' references missing egress_probe '{pid}'",
                                wf.id, node.id
                            )));
                        }
                    }
                    if strategy.eq_ignore_ascii_case("hedged") {
                        if backup_upstreams.is_empty() {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' query node '{}' with strategy 'hedged' requires at least one backup_upstreams entry",
                                wf.id, node.id
                            )));
                        }
                        if *hedge_delay_ms < 10 || *hedge_delay_ms > 10_000 {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' query node '{}' hedge_delay_ms {} out of range (10..=10000)",
                                wf.id, node.id, hedge_delay_ms
                            )));
                        }
                    }
                    for u in upstreams.iter().chain(backup_upstreams.iter()) {
                        if !upstream_ids.contains(u.upstream_id.as_str()) {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' query node '{}' references missing upstream '{}'",
                                wf.id, node.id, u.upstream_id
                            )));
                        }
                    }
                }
                NodeConfig::Optimize { optimizer_id } => {
                    if !optimizer_ids.contains(optimizer_id.as_str()) {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' node '{}' references missing optimizer '{optimizer_id}'",
                            wf.id, node.id
                        )));
                    }
                }
                NodeConfig::Transform {
                    ecs,
                    filter_rdata,
                    learn_domain_set_id,
                    learn_domain_set_ids,
                    call_subflow_id,
                    ..
                } => {
                    if let Some(ecs_cfg) = ecs
                        && ecs_cfg.mode.trim().eq_ignore_ascii_case("probe")
                    {
                        let pid = ecs_cfg.probe_id.as_deref().map(str::trim).unwrap_or("");
                        if pid.is_empty() || !egress_probe_ids.contains(pid) {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' transform '{}' ECS probe mode references missing egress_probe '{pid}'",
                                wf.id, node.id
                            )));
                        }
                    }
                    if let Some(fr) = filter_rdata {
                        for id in &fr.ip_set_ids {
                            if !ip_set_ids.contains(id.as_str()) {
                                return Err(RigelError::Config(format!(
                                    "workflow '{}' transform '{}' references missing ip_set '{id}'",
                                    wf.id, node.id
                                )));
                            }
                        }
                    }
                    for did in learn_domain_set_id
                        .iter()
                        .chain(learn_domain_set_ids.iter())
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                    {
                        if !domain_set_ids.contains(did) {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' transform '{}' references missing domain_set '{did}'",
                                wf.id, node.id
                            )));
                        }
                    }
                    if let Some(sf) = call_subflow_id.as_deref().filter(|s| !s.is_empty()) {
                        if !workflow_ids.contains(sf) {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' transform '{}' references missing subflow '{sf}'",
                                wf.id, node.id
                            )));
                        }
                        subflow_edges
                            .entry(wf.id.clone())
                            .or_default()
                            .push(sf.to_string());
                    }
                }
                NodeConfig::Respond {
                    local_dns_id,
                    adblock_id,
                    view_ip_sets,
                    ..
                } => {
                    if let Some(lid) = local_dns_id.as_deref().filter(|s| !s.is_empty())
                        && !local_dns_ids.contains(lid)
                    {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' respond '{}' references missing local_dns '{lid}'",
                            wf.id, node.id
                        )));
                    }
                    if let Some(aid) = adblock_id.as_deref().filter(|s| !s.is_empty())
                        && !adblock_ids.contains(aid)
                    {
                        return Err(RigelError::Config(format!(
                            "workflow '{}' respond '{}' references missing adblock '{aid}'",
                            wf.id, node.id
                        )));
                    }
                    for (view_name, ip_set_id) in view_ip_sets {
                        if !ip_set_ids.contains(ip_set_id.as_str()) {
                            return Err(RigelError::Config(format!(
                                "workflow '{}' respond '{}' view '{view_name}' references missing ip_set '{ip_set_id}'",
                                wf.id, node.id
                            )));
                        }
                    }
                }
            }
        }

        if entry_nodes.len() != 1 {
            return Err(RigelError::Config(format!(
                "workflow '{}' must have exactly 1 entry node, found {}",
                wf.id,
                entry_nodes.len()
            )));
        }

        // Validate edges, ports, and duplicate outgoing port bindings.
        let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut indegree: HashMap<&str, usize> =
            node_ids.iter().map(|id| (*id, 0usize)).collect();
        let mut used_ports: HashSet<(&str, &str)> = HashSet::new();

        for edge in &wf.edges {
            if !node_ids.contains(edge.from_node.as_str()) {
                return Err(RigelError::Config(format!(
                    "workflow '{}' edge '{}' has unknown from_node '{}'",
                    wf.id, edge.id, edge.from_node
                )));
            }
            if !node_ids.contains(edge.to_node.as_str()) {
                return Err(RigelError::Config(format!(
                    "workflow '{}' edge '{}' has unknown to_node '{}'",
                    wf.id, edge.id, edge.to_node
                )));
            }
            let valid_ports = node_map[edge.from_node.as_str()].valid_out_ports();
            if !valid_ports.iter().any(|p| p == &edge.from_port) {
                return Err(RigelError::Config(format!(
                    "workflow '{}' edge '{}' uses invalid port '{}' on node '{}' (valid: {:?})",
                    wf.id, edge.id, edge.from_port, edge.from_node, valid_ports
                )));
            }
            if !used_ports.insert((edge.from_node.as_str(), edge.from_port.as_str())) {
                return Err(RigelError::Config(format!(
                    "workflow '{}' port '{}.{}' cannot have multiple outgoing edges (single-token flow)",
                    wf.id, edge.from_node, edge.from_port
                )));
            }
            adj.entry(edge.from_node.as_str())
                .or_default()
                .push(edge.to_node.as_str());
            *indegree.entry(edge.to_node.as_str()).or_insert(0) += 1;
        }

        // Kahn topological sort to guarantee strict DAG acyclicity.
        let mut q: VecDeque<&str> = indegree
            .iter()
            .filter(|&(_, &deg)| deg == 0)
            .map(|(&id, _)| id)
            .collect();
        let mut topo = Vec::with_capacity(wf.nodes.len());
        while let Some(u) = q.pop_front() {
            topo.push(u.to_string());
            if let Some(nexts) = adj.get(u) {
                for &v in nexts {
                    let deg = indegree.get_mut(v).unwrap();
                    *deg -= 1;
                    if *deg == 0 {
                        q.push_back(v);
                    }
                }
            }
        }
        if topo.len() != wf.nodes.len() {
            return Err(RigelError::Config(format!(
                "workflow '{}' contains a cycle (flow graphs must be acyclic DAGs)",
                wf.id
            )));
        }

        // Collect helpful non-fatal dangling-port warnings.
        for node in &wf.nodes {
            let has_inline_backup = matches!(
                &node.config,
                NodeConfig::Query { backup_upstreams, .. } if !backup_upstreams.is_empty()
            );
            for port in node.config.valid_out_ports() {
                if !used_ports.contains(&(node.id.as_str(), port.as_str()))
                    && !(node.config.type_str() == "query" && port == "error")
                    && !(has_inline_backup && port == "degraded")
                {
                    warnings.push(format!(
                        "工作流 '{}' 节点 '{}' 的出口 '{}' 未连线",
                        wf.id, node.id, port
                    ));
                }
            }
        }

        reports.push(WorkflowReport {
            id: wf.id.clone(),
            name: if wf.name.is_empty() {
                wf.id.clone()
            } else {
                wf.name.clone()
            },
            is_subflow: wf.is_subflow,
            entry_node_id: entry_nodes.into_iter().next(),
            topological_order: topo,
            node_count: wf.nodes.len(),
            edge_count: wf.edges.len(),
        });
    }

    // 3. Ensure subflow calls are also acyclic.
    detect_subflow_cycles(&subflow_edges)?;

    Ok(ValidationReport {
        workflows: reports,
        warnings,
    })
}

fn unique_ids<'a>(iter: impl Iterator<Item = &'a str>, kind: &str) -> Result<HashSet<&'a str>> {
    let mut set = HashSet::new();
    for id in iter {
        if id.trim().is_empty() {
            return Err(RigelError::Config(format!("{kind} id cannot be empty")));
        }
        if !set.insert(id) {
            return Err(RigelError::Config(format!("duplicate {kind} id '{id}'")));
        }
    }
    Ok(set)
}

fn detect_subflow_cycles(edges: &HashMap<String, Vec<String>>) -> Result<()> {
    let mut state: HashMap<&str, u8> = HashMap::new(); // 0=unvisited, 1=visiting, 2=done
    fn dfs<'a>(
        u: &'a str,
        edges: &'a HashMap<String, Vec<String>>,
        state: &mut HashMap<&'a str, u8>,
    ) -> Result<()> {
        state.insert(u, 1);
        if let Some(nexts) = edges.get(u) {
            for v in nexts {
                match state.get(v.as_str()).copied().unwrap_or(0) {
                    1 => {
                        return Err(RigelError::Config(format!(
                            "cyclic subflow invocation detected: '{u}' -> '{v}'"
                        )));
                    }
                    0 => dfs(v.as_str(), edges, state)?,
                    _ => {}
                }
            }
        }
        state.insert(u, 2);
        Ok(())
    }
    for k in edges.keys() {
        if state.get(k.as_str()).copied().unwrap_or(0) == 0 {
            dfs(k.as_str(), edges, &mut state)?;
        }
    }
    Ok(())
}

// ============================================================================
// Self-describing Schema Catalog for `GET /api/schema`
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct NodeTypeSchema {
    pub id: &'static str,
    pub label: &'static str,
    pub group: &'static str,
    pub description: &'static str,
    pub default_ports: Vec<(&'static str, &'static str)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConditionFieldSchema {
    pub id: &'static str,
    pub label: &'static str,
    pub group: &'static str,
    pub value_kind: &'static str,
    pub operators: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchemaCatalog {
    pub version: &'static str,
    pub nodes: Vec<NodeTypeSchema>,
    pub condition_fields: Vec<ConditionFieldSchema>,
    pub operators: Vec<(&'static str, &'static str)>,
}

pub fn build_schema_catalog() -> SchemaCatalog {
    SchemaCatalog {
        version: crate::config::CONFIG_SCHEMA_VERSION,
        nodes: vec![
            NodeTypeSchema {
                id: "entry",
                label: "请求入口",
                group: "流程控制",
                description: "绑定监听端口进入流程，并关联查询日志记录。",
                default_ports: vec![("out", "下一步")],
            },
            NodeTypeSchema {
                id: "rate_limit",
                label: "速率限制",
                group: "安全防护",
                description: "执行客户端 QPS 限速或 UDP 响应速率限制 (RRL)，支持任意 IPv4/IPv6 掩码。",
                default_ports: vec![("pass", "放行"), ("exceeded", "超限")],
            },
            NodeTypeSchema {
                id: "switch",
                label: "条件分支",
                group: "流程控制",
                description: "按顺序短路评估多组条件，命中首条分支流出。",
                default_ports: vec![("default", "默认分支")],
            },
            NodeTypeSchema {
                id: "cache",
                label: "DNS 缓存",
                group: "性能与优选",
                description: "严格 TTL 内存 LRU 缓存，未命中分支返回后自动回写。",
                default_ports: vec![("hit", "命中"), ("miss", "未命中")],
            },
            NodeTypeSchema {
                id: "query",
                label: "上游查询",
                group: "上游解析",
                description: "向主用上游组并发查询，支持多线合并与内置主备故障转移。",
                default_ports: vec![("ok", "成功"), ("error", "失败")],
            },
            NodeTypeSchema {
                id: "optimize",
                label: "IP 优选",
                group: "性能与优选",
                description: "对解析 IP 进行 TCP/ICMP 探测排序及双栈延迟择优。",
                default_ports: vec![("out", "下一步")],
            },
            NodeTypeSchema {
                id: "transform",
                label: "报文处理",
                group: "报文处理",
                description: "执行 TTL 钳制、异常 IP 过滤、SVCB 参数移除、重定向、ECS、动态学习或调用子流程。",
                default_ports: vec![("out", "下一步")],
            },
            NodeTypeSchema {
                id: "respond",
                label: "响应输出",
                group: "流程控制",
                description: "输出最终 DNS 响应（透传、本地解析、权威区域、规则拦截、拒答、黑洞、静态记录或丢弃）。",
                default_ports: vec![],
            },
        ],
        condition_fields: vec![
            ConditionFieldSchema { id: "qname", label: "查询域名", group: "请求特征", value_kind: "string", operators: vec!["in_dataset", "not_in_dataset", "in_auth_zone", "not_in_auth_zone", "classifier_group", "in_adblock", "suffix", "eq", "contains", "regex", "not_regex"] },
            ConditionFieldSchema { id: "qtype", label: "记录类型", group: "请求特征", value_kind: "qtype_list", operators: vec!["in", "not_in"] },
            ConditionFieldSchema { id: "qclass", label: "查询类", group: "请求特征", value_kind: "qclass_list", operators: vec!["in", "not_in"] },
            ConditionFieldSchema { id: "client_ip", label: "客户端 IP", group: "请求特征", value_kind: "cidr_or_dataset", operators: vec!["in_cidr", "not_in_cidr", "in_dataset", "not_in_dataset"] },
            ConditionFieldSchema { id: "client_device", label: "局域网设备名", group: "请求特征", value_kind: "string", operators: vec!["eq", "contains", "regex", "not_regex"] },
            ConditionFieldSchema { id: "listener_id", label: "监听端口", group: "请求特征", value_kind: "listener_list", operators: vec!["in", "not_in"] },
            ConditionFieldSchema { id: "protocol", label: "接入协议", group: "请求特征", value_kind: "protocol_list", operators: vec!["in", "not_in"] },
            ConditionFieldSchema { id: "conn_ip_family", label: "接入地址族", group: "请求特征", value_kind: "select_family", operators: vec!["eq", "ne"] },
            ConditionFieldSchema { id: "time_window", label: "本地时间段", group: "请求特征", value_kind: "time_window", operators: vec!["eq", "ne"] },
            ConditionFieldSchema { id: "tls_sni", label: "TLS SNI", group: "请求特征", value_kind: "string", operators: vec!["eq", "suffix", "contains", "regex", "not_regex"] },
            ConditionFieldSchema { id: "doh_path", label: "DoH 请求路径", group: "请求特征", value_kind: "string", operators: vec!["eq", "contains", "regex", "not_regex"] },
            ConditionFieldSchema { id: "doh_header", label: "DoH 请求头", group: "请求特征", value_kind: "doh_header", operators: vec!["eq", "contains", "regex", "not_regex"] },
            ConditionFieldSchema { id: "ptr_ip", label: "PTR 反查 IP", group: "请求特征", value_kind: "cidr_or_dataset", operators: vec!["in_cidr", "not_in_cidr", "in_dataset", "not_in_dataset"] },
            ConditionFieldSchema { id: "qname_is_single_label", label: "无后缀短主机名", group: "请求特征", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "qname_is_lan_tld", label: "局域网后缀域名", group: "请求特征", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "qname_is_punycode", label: "国际化编码域名 (IDN)", group: "请求特征", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "qname_labels", label: "域名标签层级数", group: "请求特征", value_kind: "number", operators: vec!["eq", "gt", "gte", "lt", "lte"] },
            ConditionFieldSchema { id: "qname_length", label: "域名字符长度", group: "请求特征", value_kind: "number", operators: vec!["eq", "gt", "gte", "lt", "lte"] },
            ConditionFieldSchema { id: "edns_present", label: "携带 EDNS0", group: "请求特征", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "edns_do", label: "请求 DNSSEC (DO=1)", group: "请求特征", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "edns_cd", label: "禁用 DNSSEC 验证 (CD=1)", group: "请求特征", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "edns_ecs", label: "客户端 ECS 网段", group: "请求特征", value_kind: "cidr_list", operators: vec!["in_cidr", "not_in_cidr"] },
            ConditionFieldSchema { id: "edns_ecs_zero", label: "客户端隐藏来源网段 (ECS /0)", group: "请求特征", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "has_resp", label: "已有解析响应", group: "响应复判", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "has_wanted_ans", label: "包含有效目标记录", group: "响应复判", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "rcode", label: "响应状态码", group: "响应复判", value_kind: "rcode_list", operators: vec!["in", "not_in"] },
            ConditionFieldSchema { id: "resp_rr_type", label: "响应记录类型", group: "响应复判", value_kind: "qtype_list", operators: vec!["in", "not_in"] },
            ConditionFieldSchema { id: "resp_ip", label: "解析结果 IP", group: "响应复判", value_kind: "cidr_or_dataset", operators: vec!["in_dataset", "all_in_dataset", "not_in_dataset", "in_cidr", "all_in_cidr", "not_in_cidr"] },
            ConditionFieldSchema { id: "resp_ip_class", label: "解析 IP 地址类型", group: "响应复判", value_kind: "ip_class_list", operators: vec!["in", "match_all", "not_in"] },
            ConditionFieldSchema { id: "resp_asn", label: "解析 IP 运营商 ASN", group: "响应复判", value_kind: "number_list", operators: vec!["in", "match_all", "not_in"] },
            ConditionFieldSchema { id: "resp_adblock_cloak", label: "CNAME/SVCB 广告伪装", group: "响应复判", value_kind: "adblock_ref", operators: vec!["in_adblock", "not_in_adblock"] },
            ConditionFieldSchema { id: "resp_cname", label: "CNAME 目标域名", group: "响应复判", value_kind: "string", operators: vec!["suffix", "contains", "regex", "not_regex"] },
            ConditionFieldSchema { id: "resp_svcb_param", label: "HTTPS/SVCB 参数", group: "响应复判", value_kind: "svcb_list", operators: vec!["in", "not_in"] },
            ConditionFieldSchema { id: "resp_count", label: "响应记录条数", group: "响应复判", value_kind: "number", operators: vec!["eq", "gt", "gte", "lt", "lte"] },
            ConditionFieldSchema { id: "resp_min_ttl", label: "响应最小 TTL", group: "响应复判", value_kind: "number", operators: vec!["eq", "gt", "gte", "lt", "lte"] },
            ConditionFieldSchema { id: "resp_flag_tc", label: "响应截断标志 (TC=1)", group: "响应复判", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "resp_flag_aa", label: "权威应答标志 (AA=1)", group: "响应复判", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "resp_flag_ad", label: "DNSSEC 验证通过 (AD=1)", group: "响应复判", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "resp_has_rrsig", label: "携带 DNSSEC 签名", group: "响应复判", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "cache_hit", label: "缓存命中", group: "运行状态", value_kind: "boolean", operators: vec!["eq"] },
            ConditionFieldSchema { id: "upstream_degraded", label: "查询节点故障转移中", group: "运行状态", value_kind: "failover_node", operators: vec!["eq", "ne"] },
            ConditionFieldSchema { id: "mark", label: "流程标签", group: "运行状态", value_kind: "number_list", operators: vec!["in", "not_in"] },
        ],
        operators: vec![
            ("eq", "等于"),
            ("ne", "不等于"),
            ("in", "属于以下任一项"),
            ("not_in", "不属于以下项"),
            ("in_cidr", "任一命中网段"),
            ("all_in_cidr", "全部命中网段"),
            ("not_in_cidr", "未命中网段"),
            ("in_dataset", "命中规则集"),
            ("all_in_dataset", "全部命中规则集"),
            ("not_in_dataset", "未命中规则集"),
            ("classifier_group", "国内外分流归属"),
            ("in_adblock", "命中广告规则"),
            ("not_in_adblock", "未命中广告规则"),
            ("in_auth_zone", "命中权威区域"),
            ("not_in_auth_zone", "未命中权威区域"),
            ("match_all", "全部属于"),
            ("suffix", "域名后缀匹配"),
            ("contains", "包含关键词"),
            ("regex", "匹配正则"),
            ("not_regex", "不匹配正则"),
            ("gt", "大于"),
            ("gte", "大于等于"),
            ("lt", "小于"),
            ("lte", "小于等于"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    #[test]
    fn dag_validator_rejects_cycles_and_accepts_valid_workflow() {
        let mut cfg = RigelConfig::default();
        cfg.workflows.push(WorkflowConfig {
            id: "main".into(),
            name: "Main".into(),
            is_subflow: false,
            nodes: vec![
                WorkflowNode {
                    id: "n_entry".into(),
                    label: "Entry".into(),
                    position: Default::default(),
                    config: NodeConfig::Entry { log_store_id: None },
                },
                WorkflowNode {
                    id: "n_t".into(),
                    label: "T".into(),
                    position: Default::default(),
                    config: NodeConfig::Transform {
                        redirect: Default::default(),
                        redirect_files: vec![],
                        ecs: None,
                        strip_edns_codes: vec![],
                        max_udp_payload: None,
                        drop_resp: false,
                        flatten_cname: false,
                        filter_rdata: None,
                        strip_svcb_params: vec![],
                        ttl_min: None,
                        ttl_max: None,
                        ede_code: None,
                        ede_text: None,
                        skip_parent_cache: false,
                        bypass_cache: false,
                        learn_domain_set_id: None,
                        learn_domain_set_ids: vec![],
                        learn_reason: None,
                        add_marks: vec![],
                        route_label: None,
                        call_subflow_id: None,
                    },
                },
                WorkflowNode {
                    id: "n_resp".into(),
                    label: "Resp".into(),
                    position: Default::default(),
                    config: NodeConfig::Respond {
                        mode: "passthrough".into(),
                        local_dns_id: None,
                        auth_zone_ids: vec![],
                        authoritative_only: false,
                        view_ip_sets: Default::default(),
                        adblock_id: None,
                        rcode: None,
                        ede_code: None,
                        ede_text: None,
                        soa_ttl: None,
                        mark_blocked: None,
                        black_hole_ips: vec![],
                        static_records: vec![],
                        ttl: 60,
                    },
                },
            ],
            edges: vec![
                WorkflowEdge {
                    id: "e1".into(),
                    from_node: "n_entry".into(),
                    from_port: "out".into(),
                    to_node: "n_t".into(),
                },
                WorkflowEdge {
                    id: "e2".into(),
                    from_node: "n_t".into(),
                    from_port: "out".into(),
                    to_node: "n_resp".into(),
                },
            ],
        });

        let report = validate_config_graph(&cfg).unwrap();
        assert_eq!(report.workflows[0].topological_order.len(), 3);

        // Create cycle: n_t -> n_t
        cfg.workflows[0].edges[1].to_node = "n_t".into();
        assert!(validate_config_graph(&cfg).is_err());
    }
}
