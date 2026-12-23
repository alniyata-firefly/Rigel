use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use rigel_proto::Query;
use serde::{Deserialize, Serialize};

use crate::config::{PluginSpec, RigelConfig, ServerConfig};
use crate::context::{ExecStep, QueryContext};
use crate::error::{Result, RigelError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCategory {
    Rule,
    Action,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogField {
    pub key: String,
    pub label: String,
    pub kind: String, // "string" | "number" | "boolean" | "select" | "string_list" | "json" | "plugin_ref"
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub options: Vec<(String, String)>,
    #[serde(default)]
    pub placeholder: Option<String>,
}

/// Self-describing metadata emitted by every built-in atomic plugin for
/// `/api/catalog`, keeping the WebUI completely free of hardcoded plugin lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginMeta {
    pub id: String,
    pub name_zh: String,
    pub category: PluginCategory,
    pub group_zh: String,
    pub description_zh: String,
    pub default_args: serde_json::Value,
    #[serde(default)]
    pub fields: Vec<CatalogField>,
    #[serde(default)]
    pub supports_inline_rule: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub source: String,
    pub field: String,
    pub target: String,
    pub expected_category: PluginCategory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyNode {
    pub tag: String,
    pub plugin_type: String,
    pub category: PluginCategory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequenceStepReport {
    pub index: usize,
    pub matches: Vec<String>,
    pub exec: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequenceFlowReport {
    pub tag: String,
    pub steps: Vec<SequenceStepReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DependencyGraph {
    pub nodes: Vec<DependencyNode>,
    pub edges: Vec<DependencyEdge>,
    pub init_order: Vec<String>,
    pub sequence_flows: Vec<SequenceFlowReport>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

pub type CacheInvalidator = Arc<dyn Fn(Option<&[String]>) + Send + Sync>;

/// Rule-class atomic plugin: pure predicate with zero side effects (except marking client scope).
pub trait RulePlugin: Send + Sync + std::fmt::Debug {
    fn tag(&self) -> &str;
    fn plugin_type(&self) -> &str;
    fn is_match(&self, ctx: &mut QueryContext) -> bool;
    fn as_any(&self) -> &dyn Any;

    /// Optional domain matching interface for cross-plugin reuse (e.g. CNAME cloaking).
    fn matches_domain(&self, _domain: &str) -> bool {
        false
    }

    /// Optional question matching interface (e.g. AdGuard dnstype rules).
    fn matches_question(&self, _query: &Query) -> bool {
        false
    }

    /// Optional IP matching interface (e.g. `ip_set` / `resp_ip`).
    fn matches_ip(&self, _ip: IpAddr) -> bool {
        false
    }

    /// Optional domain classifier group (`1 = cn`, `2 = foreign`).
    fn classify_group(&self, _domain: &str) -> Option<(u8, &'static str, String)> {
        None
    }

    /// Optional explicit whitelist exception check (e.g. AdGuard `@@||domain^`)
    /// so post-response rules like `cname_cloaking` respect user exceptions.
    fn is_explicitly_allowed(&self, _domain: &str) -> bool {
        false
    }

    /// Optional dynamic domain insertion hook (for `dynamic_domain_set`).
    fn learn_domain(&self, _domain: String, _reason: String) {}

    /// Optional background task startup hook (e.g. AdGuard subscription auto-updater).
    fn start_background(&self) {}

    /// Optional background task shutdown hook.
    fn stop_background(&self) {}

    /// Optional cache invalidation callback registered by the runtime.
    fn set_cache_invalidator(&self, _cb: CacheInvalidator) {}

    /// Optional Prometheus metric export hook.
    fn collect_metrics(&self, _out: &mut String) {}

    /// Optional runtime status JSON.
    fn status_json(&self) -> Option<serde_json::Value> {
        None
    }
}

/// Continuation handle passed to middleware-style Action plugins (like `cache`,
/// `ip_selector`, `query_recorder`, `smart_dualstack`).
pub struct NextStep {
    runner: Box<
        dyn for<'b> FnOnce(&'b mut QueryContext) -> futures_box::BoxFuture<'b, Result<ExecStep>>
            + Send,
    >,
}

mod futures_box {
    use std::future::Future;
    use std::pin::Pin;
    pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
}

impl NextStep {
    pub fn new<F>(f: F) -> Self
    where
        F: for<'b> FnOnce(&'b mut QueryContext) -> futures_box::BoxFuture<'b, Result<ExecStep>>
            + Send
            + 'static,
    {
        Self {
            runner: Box::new(f),
        }
    }

    pub async fn run(self, ctx: &mut QueryContext) -> Result<ExecStep> {
        (self.runner)(ctx).await
    }
}

/// Action-class atomic plugin: performs one focused operation.
#[async_trait]
pub trait ActionPlugin: Send + Sync + std::fmt::Debug {
    fn tag(&self) -> &str;
    fn plugin_type(&self) -> &str;
    fn as_any(&self) -> &dyn Any;

    /// Whether this action wraps the remaining steps of a sequence (`next`).
    fn wraps_next(&self) -> bool {
        false
    }

    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep>;

    /// Optional background startup hook called after all plugins are constructed.
    async fn start(&self) -> Result<()> {
        Ok(())
    }

    /// Optional graceful shutdown hook called when a runtime is retired.
    async fn stop(&self) {}

    /// Optional cache invalidation hook (None = flush all, Some(domains) = flush matching).
    fn invalidate_cache(&self, _domains: Option<&[String]>) -> usize {
        0
    }

    /// Optional Prometheus metric export hook.
    fn collect_metrics(&self, _out: &mut String) {}

    /// Optional runtime status JSON for control-plane APIs.
    fn status_json(&self) -> Option<serde_json::Value> {
        None
    }
}

pub enum BuiltPlugin {
    Rule(Arc<dyn RulePlugin>),
    Action(Arc<dyn ActionPlugin>),
}

/// Initialization lookup context passed to factories in topological order.
pub struct PluginInitCtx<'a> {
    pub rules: &'a HashMap<String, Arc<dyn RulePlugin>>,
    pub actions: &'a HashMap<String, Arc<dyn ActionPlugin>>,
    pub registry: &'a PluginRegistry,
    pub reload_stash: &'a ReloadStash,
    pub server: &'a ServerConfig,
}

impl<'a> PluginInitCtx<'a> {
    pub fn rule(&self, tag: &str) -> Result<Arc<dyn RulePlugin>> {
        self.rules
            .get(tag)
            .cloned()
            .ok_or_else(|| RigelError::Config(format!("unknown rule plugin '{tag}'")))
    }

    pub fn action(&self, tag: &str) -> Result<Arc<dyn ActionPlugin>> {
        self.actions
            .get(tag)
            .cloned()
            .ok_or_else(|| RigelError::Config(format!("unknown action plugin '{tag}'")))
    }
}

/// Runtime state carried smoothly across zero-downtime hot reloads.
#[derive(Debug, Default)]
pub struct ReloadStash {
    pub failover_modes: HashMap<String, String>,
    pub failover_degraded: HashMap<String, bool>,
    pub dynamic_ecs: HashMap<String, serde_json::Value>,
    pub audit_tails: HashMap<String, serde_json::Value>,
    pub learned_domains: HashMap<String, serde_json::Value>,
    /// Live cache storage handles reused across hot reloads to prevent cold-cache spikes.
    pub cache_stores: HashMap<String, Arc<dyn Any + Send + Sync>>,
}

pub trait PluginFactory: Send + Sync {
    fn meta(&self) -> PluginMeta;

    fn dependencies(&self, _spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        Ok(Vec::new())
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin>;

    /// Optional inline expression constructor for rule plugins used directly
    /// inside `sequence.matches` (e.g. `"qtype 65 64"`, `"client_ip 192.168.1.0/24"`).
    fn build_inline_rule(
        &self,
        _expr: &str,
        _ctx: &PluginInitCtx<'_>,
    ) -> Result<Arc<dyn RulePlugin>> {
        Err(RigelError::Config(format!(
            "plugin '{}' does not support inline rule expressions",
            self.meta().id
        )))
    }
}

pub struct PluginRegistry {
    factories: HashMap<String, Arc<dyn PluginFactory>>,
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self {
            factories: HashMap::new(),
        }
    }

    pub fn register(&mut self, factory: Arc<dyn PluginFactory>) {
        let id = factory.meta().id;
        self.factories.insert(id, factory);
    }

    pub fn get(&self, id: &str) -> Option<&Arc<dyn PluginFactory>> {
        self.factories.get(id)
    }

    pub fn catalog(&self) -> Vec<PluginMeta> {
        let mut items: Vec<PluginMeta> = self.factories.values().map(|f| f.meta()).collect();
        items.sort_by(|a, b| a.group_zh.cmp(&b.group_zh).then_with(|| a.id.cmp(&b.id)));
        items
    }

    /// Validate full configuration, build dependency graph, check cycles, and emit static lints.
    pub fn validate_graph(&self, cfg: &RigelConfig) -> Result<DependencyGraph> {
        let mut seen_tags = HashSet::new();
        let mut tag_category: HashMap<String, PluginCategory> = HashMap::new();
        let mut tag_type: HashMap<String, String> = HashMap::new();
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let mut sequence_flows = Vec::new();
        let mut warnings = Vec::new();

        for spec in &cfg.plugins {
            let tag = spec.tag.trim();
            if tag.is_empty() {
                return Err(RigelError::Config("plugin tag cannot be empty".into()));
            }
            if !seen_tags.insert(tag.to_string()) {
                return Err(RigelError::Config(format!("duplicate plugin tag '{tag}'")));
            }
            let factory = self.get(&spec.plugin_type).ok_or_else(|| {
                RigelError::Config(format!(
                    "plugin '{tag}' references unknown type '{}'",
                    spec.plugin_type
                ))
            })?;
            let meta = factory.meta();
            tag_category.insert(tag.to_string(), meta.category);
            tag_type.insert(tag.to_string(), spec.plugin_type.clone());
            nodes.push(DependencyNode {
                tag: tag.to_string(),
                plugin_type: spec.plugin_type.clone(),
                category: meta.category,
            });
        }

        for spec in &cfg.plugins {
            let factory = self.get(&spec.plugin_type).unwrap();
            let spec_edges = factory.dependencies(spec)?;
            for edge in spec_edges {
                let actual = tag_category.get(&edge.target).ok_or_else(|| {
                    RigelError::Config(format!(
                        "plugin '{}' field '{}' references unknown plugin '{}'",
                        edge.source, edge.field, edge.target
                    ))
                })?;
                if *actual != edge.expected_category {
                    return Err(RigelError::Config(format!(
                        "plugin '{}' field '{}' expects {:?} plugin '{}', found {:?}",
                        edge.source, edge.field, edge.expected_category, edge.target, actual
                    )));
                }
                edges.push(edge);
            }
            if spec.plugin_type == "sequence" {
                let steps = extract_sequence_flow(spec);
                // Static pipeline lint: detect `cache` placed before client-scoped rules (`rate_limiter` / client ACL).
                let mut seen_cache: Option<String> = None;
                for st in &steps {
                    let exec_tag = st
                        .exec
                        .trim()
                        .strip_prefix('$')
                        .unwrap_or(st.exec.trim())
                        .split_whitespace()
                        .next()
                        .unwrap_or("");
                    if let Some(cache_tag) = &seen_cache {
                        for m in &st.matches {
                            let tok = m.trim().trim_start_matches('!').trim();
                            let rule_key = tok.split_whitespace().next().unwrap_or("");
                            let rule_tag = rule_key.strip_prefix('$').unwrap_or(rule_key);
                            let is_client_rule = matches!(
                                rule_key,
                                "rate_limiter" | "client_ip" | "client_subnet" | "listen_tag" | "ingress"
                            ) || matches!(
                                tag_type.get(rule_tag).map(String::as_str),
                                Some(
                                    "rate_limiter"
                                        | "client_ip"
                                        | "client_subnet"
                                        | "listen_tag"
                                        | "ingress"
                                )
                            );
                            if is_client_rule {
                                warnings.push(format!(
                                    "sequence '{}': cache '{}' precedes client-scoped rule '{}' at step {}; cache hits will bypass that rule",
                                    spec.tag, cache_tag, tok, st.index
                                ));
                            }
                        }
                    }
                    if tag_type.get(exec_tag).map(String::as_str) == Some("cache")
                        && seen_cache.is_none()
                    {
                        seen_cache = Some(exec_tag.to_string());
                    }
                }
                sequence_flows.push(SequenceFlowReport {
                    tag: spec.tag.clone(),
                    steps,
                });
            }
        }

        // Validate listener entries reference Action plugins.
        let mut seen_listeners = HashSet::new();
        for l in &cfg.listeners {
            if !seen_listeners.insert(l.tag.clone()) {
                return Err(RigelError::Config(format!(
                    "duplicate listener tag '{}'",
                    l.tag
                )));
            }
            match tag_category.get(&l.entry) {
                Some(PluginCategory::Action) => {}
                Some(PluginCategory::Rule) => {
                    return Err(RigelError::Config(format!(
                        "listener '{}' entry '{}' must be an action plugin",
                        l.tag, l.entry
                    )));
                }
                None => {
                    return Err(RigelError::Config(format!(
                        "listener '{}' references unknown entry plugin '{}'",
                        l.tag, l.entry
                    )));
                }
            }
        }

        // Kahn topological sort: dependencies initialize before dependents.
        let mut in_degree: HashMap<String, usize> =
            nodes.iter().map(|n| (n.tag.clone(), 0usize)).collect();
        let mut dependents: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &edges {
            if edge.source == edge.target {
                return Err(RigelError::Config(format!(
                    "self-referential dependency detected on plugin '{}'",
                    edge.source
                )));
            }
            *in_degree.entry(edge.source.clone()).or_insert(0) += 1;
            dependents
                .entry(edge.target.clone())
                .or_default()
                .push(edge.source.clone());
        }

        let mut queue: VecDeque<String> = nodes
            .iter()
            .filter(|n| in_degree.get(&n.tag).copied().unwrap_or(0) == 0)
            .map(|n| n.tag.clone())
            .collect();
        let mut init_order = Vec::with_capacity(nodes.len());
        while let Some(tag) = queue.pop_front() {
            init_order.push(tag.clone());
            if let Some(children) = dependents.get(&tag) {
                for child in children {
                    let deg = in_degree.get_mut(child).unwrap();
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child.clone());
                    }
                }
            }
        }

        if init_order.len() != nodes.len() {
            let stuck: Vec<String> = in_degree
                .into_iter()
                .filter(|(_, d)| *d > 0)
                .map(|(k, _)| k)
                .collect();
            return Err(RigelError::Config(format!(
                "circular plugin dependency detected involving: {}",
                stuck.join(", ")
            )));
        }

        Ok(DependencyGraph {
            nodes,
            edges,
            init_order,
            sequence_flows,
            warnings,
        })
    }
}

fn extract_sequence_flow(spec: &PluginSpec) -> Vec<SequenceStepReport> {
    let Some(arr) = spec.args.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .enumerate()
        .map(|(index, item)| {
            let matches = match item.get("matches") {
                Some(serde_json::Value::String(s)) => vec![s.clone()],
                Some(serde_json::Value::Array(list)) => list
                    .iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect(),
                _ => Vec::new(),
            };
            let exec = item
                .get("exec")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            SequenceStepReport {
                index,
                matches,
                exec,
            }
        })
        .collect()
}
