use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use rigel_proto::{
    DNSClass, Message, RecordType, ResponseCode, decode_message, finalize_response, make_response,
    set_ede, validate_ingress_query,
};
use serde::Serialize;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::config::{AnyPolicy, RigelConfig, config_version, parse_config_str};
use crate::context::{IngressMeta, Protocol, QueryContext};
use crate::error::{Result, RigelError};
use crate::plugin::{
    ActionPlugin, BuiltPlugin, DependencyGraph, PluginInitCtx, PluginRegistry, ReloadStash,
    RulePlugin,
};
use crate::telemetry::{InflightGuard, ServerStats};

/// Reply returned by the fast-path runtime handler.
pub enum DnsReply {
    /// Pre-encoded DNS wire payload (e.g. zero-AST cache fast path).
    Wire { bytes: Vec<u8>, rcode: ResponseCode },
    /// Structured DNS message to be encoded for the active transport.
    Message(Message),
}

impl DnsReply {
    pub fn rcode(&self) -> ResponseCode {
        match self {
            Self::Wire { rcode, .. } => *rcode,
            Self::Message(m) => m.response_code(),
        }
    }

    pub fn into_message(self) -> Message {
        match self {
            Self::Message(m) => m,
            Self::Wire { bytes, rcode } => decode_message(&bytes).unwrap_or_else(|_| {
                let mut m = Message::new();
                m.set_response_code(rcode);
                m
            }),
        }
    }
}

/// Immutable live runtime snapshot swapped atomically on hot reload.
pub struct Runtime {
    pub config: RigelConfig,
    pub raw_config: String,
    pub version: String,
    pub graph: DependencyGraph,
    pub rules: HashMap<String, Arc<dyn RulePlugin>>,
    pub actions: HashMap<String, Arc<dyn ActionPlugin>>,
    pub stats: Arc<ServerStats>,
}

impl Runtime {
    pub async fn build(
        raw_config: String,
        config: RigelConfig,
        registry: &PluginRegistry,
        stash: &ReloadStash,
        stats: Arc<ServerStats>,
    ) -> Result<Self> {
        let graph = registry.validate_graph(&config)?;
        for warning in &graph.warnings {
            warn!(warning = %warning, "configuration pipeline lint warning");
        }

        let spec_map: HashMap<&str, _> = config
            .plugins
            .iter()
            .map(|p| (p.tag.as_str(), p))
            .collect();

        let mut rules: HashMap<String, Arc<dyn RulePlugin>> = HashMap::new();
        let mut actions: HashMap<String, Arc<dyn ActionPlugin>> = HashMap::new();

        for tag in &graph.init_order {
            let spec = spec_map[tag.as_str()];
            let factory = registry
                .get(&spec.plugin_type)
                .ok_or_else(|| RigelError::Config(format!("missing factory {}", spec.plugin_type)))?;
            let init_ctx = PluginInitCtx {
                rules: &rules,
                actions: &actions,
                registry,
                reload_stash: stash,
                server: &config.server,
            };
            match factory.build(spec, &init_ctx)? {
                BuiltPlugin::Rule(r) => {
                    rules.insert(tag.clone(), r);
                }
                BuiltPlugin::Action(a) => {
                    actions.insert(tag.clone(), a);
                }
            }
        }

        // Wire cache invalidation callback into Rule plugins (e.g. AdGuard auto-updater, dynamic sets).
        let cache_actions: Vec<Arc<dyn ActionPlugin>> = actions
            .values()
            .filter(|a| a.plugin_type() == "cache")
            .cloned()
            .collect();
        if !cache_actions.is_empty() {
            let invalidator: crate::plugin::CacheInvalidator =
                Arc::new(move |domains: Option<&[String]>| {
                    for cache in &cache_actions {
                        let _ = cache.invalidate_cache(domains);
                    }
                });
            for rule in rules.values() {
                rule.set_cache_invalidator(invalidator.clone());
            }
        }

        // Start action background loops (probe tasks, cache persistence, remote exporters).
        for tag in &graph.init_order {
            if let Some(action) = actions.get(tag)
                && let Err(err) = action.start().await
            {
                for started_tag in &graph.init_order {
                    if let Some(a) = actions.get(started_tag) {
                        a.stop().await;
                    }
                    if started_tag == tag {
                        break;
                    }
                }
                return Err(err);
            }
        }

        // Start rule background loops (e.g. AdGuard subscription auto-sync).
        for tag in &graph.init_order {
            if let Some(rule) = rules.get(tag) {
                rule.start_background();
            }
        }

        let version = config_version(&raw_config);
        Ok(Self {
            config,
            raw_config,
            version,
            graph,
            rules,
            actions,
            stats,
        })
    }

    pub async fn stop_all(&self) {
        for tag in self.graph.init_order.iter().rev() {
            if let Some(rule) = self.rules.get(tag) {
                rule.stop_background();
            }
            if let Some(action) = self.actions.get(tag) {
                action.stop().await;
            }
        }
    }

    /// Invalidate matching domain entries (or all entries if `domains` is None) across all caches.
    pub fn invalidate_caches(&self, domains: Option<&[String]>) -> usize {
        let mut total = 0usize;
        for action in self.actions.values() {
            if action.plugin_type() == "cache" {
                total += action.invalidate_cache(domains);
            }
        }
        total
    }

    /// Execute a DNS request and return either a pre-encoded wire fast-path buffer or a `Message`.
    pub async fn handle_dns_reply(
        &self,
        entry_tag: &str,
        ingress: IngressMeta,
        request: Message,
        allow_wire_fastpath: bool,
    ) -> DnsReply {
        let start = Instant::now();
        let mut inflight = InflightGuard::new(&self.stats);

        // RFC 9619 / RFC 8906 / RFC 6891 ingress validation.
        if let Some((rcode, ede_code)) = validate_ingress_query(&request) {
            let mut resp = make_response(&request, rcode);
            if let Some(code) = ede_code {
                set_ede(&mut resp, code, None);
            }
            finalize_response(&request, &mut resp);
            inflight.finish_early(start.elapsed(), &ingress, &request, resp.response_code());
            return DnsReply::Message(resp);
        }

        let first_qtype = request.queries().first().map(|q| q.query_type());
        let first_qclass = request.queries().first().map(|q| q.query_class());

        // Configurable ANY query policy (defaults to BIND 9 9.21.29 REFUSED + EDE 21).
        if first_qtype == Some(RecordType::ANY) {
            match self.config.server.any_policy {
                AnyPolicy::Refuse => {
                    let mut resp = make_response(&request, ResponseCode::Refused);
                    set_ede(&mut resp, 21, Some("ANY queries are refused"));
                    finalize_response(&request, &mut resp);
                    inflight.finish_early(
                        start.elapsed(),
                        &ingress,
                        &request,
                        resp.response_code(),
                    );
                    return DnsReply::Message(resp);
                }
                AnyPolicy::UdpTc if ingress.protocol == Protocol::Udp => {
                    let mut resp = make_response(&request, ResponseCode::NoError);
                    resp.set_truncated(true);
                    finalize_response(&request, &mut resp);
                    inflight.finish_early(
                        start.elapsed(),
                        &ingress,
                        &request,
                        resp.response_code(),
                    );
                    return DnsReply::Message(resp);
                }
                _ => {}
            }
        }

        // Reject non-IN class recursive queries (CH/HS/NONE) unless explicitly permitted.
        if self.config.server.block_non_in_recursion
            && first_qclass.is_some_and(|c| c != DNSClass::IN)
        {
            let mut resp = make_response(&request, ResponseCode::Refused);
            set_ede(&mut resp, 21, Some("non-IN class queries are not supported"));
            finalize_response(&request, &mut resp);
            inflight.finish_early(start.elapsed(), &ingress, &request, resp.response_code());
            return DnsReply::Message(resp);
        }

        let mut ctx = QueryContext::new(ingress, request.clone());
        ctx.allow_wire_fastpath = allow_wire_fastpath;

        match self.actions.get(entry_tag) {
            Some(entry) => match entry.execute(&mut ctx, None).await {
                Ok(_) => {
                    if ctx.response.is_none()
                        && let Some(wire) = ctx.wire_response.take()
                    {
                        let rcode = ctx.wire_rcode.unwrap_or(ResponseCode::NoError);
                        inflight.finish_with_rcode(start.elapsed(), &ctx, rcode, false);
                        return DnsReply::Wire {
                            bytes: wire,
                            rcode,
                        };
                    }
                    let mut resp = ctx
                        .response
                        .take()
                        .unwrap_or_else(|| make_response(&request, ResponseCode::NoError));
                    finalize_response(&request, &mut resp);
                    inflight.finish_with_rcode(start.elapsed(), &ctx, resp.response_code(), false);
                    DnsReply::Message(resp)
                }
                Err(err) => {
                    warn!(entry = %entry_tag, error = %err, "entry execution failed");
                    let mut resp = make_response(&request, ResponseCode::ServFail);
                    finalize_response(&request, &mut resp);
                    inflight.finish_with_rcode(start.elapsed(), &ctx, resp.response_code(), true);
                    DnsReply::Message(resp)
                }
            },
            None => {
                warn!(entry = %entry_tag, "entry action missing in runtime");
                let mut resp = make_response(&request, ResponseCode::ServFail);
                finalize_response(&request, &mut resp);
                inflight.finish_with_rcode(start.elapsed(), &ctx, resp.response_code(), true);
                DnsReply::Message(resp)
            }
        }
    }

    /// Execute a DNS request and always return a decoded `Message`.
    pub async fn handle_dns(
        &self,
        entry_tag: &str,
        ingress: IngressMeta,
        request: Message,
    ) -> Message {
        self.handle_dns_reply(entry_tag, ingress, request, false)
            .await
            .into_message()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReloadState {
    pub status: String,
    pub in_progress: bool,
    pub running_version: String,
    pub last_reload_unix: u64,
    pub last_error: Option<String>,
}

/// Candidate runtime built in Phase 1 of a 2-phase transactional hot reload.
pub struct PreparedReload {
    pub runtime: Arc<Runtime>,
    old: Arc<Runtime>,
}

pub type StashExtractor = Arc<dyn Fn(&Runtime, &mut ReloadStash) + Send + Sync>;

/// Owns the live `ArcSwap<Runtime>` and performs zero-downtime hot reloads.
pub struct RuntimeManager {
    config_path: PathBuf,
    registry: Arc<PluginRegistry>,
    current: ArcSwap<Runtime>,
    reload_lock: Mutex<()>,
    reload_state: std::sync::Mutex<ReloadState>,
    started_at: Instant,
    stash_extractors: std::sync::Mutex<Vec<StashExtractor>>,
}

impl RuntimeManager {
    pub async fn initialize(
        config_path: PathBuf,
        registry: Arc<PluginRegistry>,
    ) -> Result<Arc<Self>> {
        let raw = std::fs::read_to_string(&config_path).map_err(|e| {
            RigelError::Config(format!(
                "failed to read config {}: {e}",
                config_path.display()
            ))
        })?;
        let cfg = parse_config_str(&raw)?;
        let stats = Arc::new(ServerStats::new());
        let stash = ReloadStash::default();
        let runtime = Runtime::build(raw, cfg, &registry, &stash, stats).await?;
        let version = runtime.version.clone();

        Ok(Arc::new(Self {
            config_path,
            registry,
            current: ArcSwap::from_pointee(runtime),
            reload_lock: Mutex::new(()),
            reload_state: std::sync::Mutex::new(ReloadState {
                status: "ok".into(),
                in_progress: false,
                running_version: version,
                last_reload_unix: 0,
                last_error: None,
            }),
            started_at: Instant::now(),
            stash_extractors: std::sync::Mutex::new(Vec::new()),
        }))
    }

    pub fn add_stash_extractor(&self, extractor: StashExtractor) {
        self.stash_extractors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(extractor);
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn registry(&self) -> &Arc<PluginRegistry> {
        &self.registry
    }

    #[inline]
    pub fn current(&self) -> Arc<Runtime> {
        self.current.load_full()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn reload_state(&self) -> ReloadState {
        self.reload_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn validate_raw(&self, content: &str) -> Result<(RigelConfig, DependencyGraph)> {
        let cfg = parse_config_str(content)?;
        let graph = self.registry.validate_graph(&cfg)?;
        // Dry-run construct every plugin to catch argument schema errors without starting tasks.
        let spec_map: HashMap<&str, _> = cfg.plugins.iter().map(|p| (p.tag.as_str(), p)).collect();
        let mut rules: HashMap<String, Arc<dyn RulePlugin>> = HashMap::new();
        let mut actions: HashMap<String, Arc<dyn ActionPlugin>> = HashMap::new();
        let stash = ReloadStash::default();
        for tag in &graph.init_order {
            let spec = spec_map[tag.as_str()];
            let factory = self.registry.get(&spec.plugin_type).unwrap();
            let init_ctx = PluginInitCtx {
                rules: &rules,
                actions: &actions,
                registry: &self.registry,
                reload_stash: &stash,
                server: &cfg.server,
            };
            match factory.build(spec, &init_ctx)? {
                BuiltPlugin::Rule(r) => {
                    rules.insert(tag.clone(), r);
                }
                BuiltPlugin::Action(a) => {
                    actions.insert(tag.clone(), a);
                }
            }
        }
        Ok((cfg, graph))
    }

    /// Serialize reload operations across API saves, explicit reload calls, and SIGHUP.
    pub async fn lock_reload(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.lock().await
    }

    /// Phase 1 of 2-phase reload: build & start candidate runtime using a raw config string,
    /// without swapping the live `ArcSwap` yet. Caller must hold `lock_reload()`.
    pub async fn prepare_reload_locked(&self, raw: String) -> Result<PreparedReload> {
        {
            let mut st = self.reload_state.lock().unwrap_or_else(|e| e.into_inner());
            st.in_progress = true;
            st.status = "in_progress".into();
            st.last_error = None;
        }
        let cfg = match parse_config_str(&raw) {
            Ok(c) => c,
            Err(err) => {
                self.mark_reload_error(&err.to_string());
                return Err(err);
            }
        };
        let old = self.current.load_full();
        let mut stash = ReloadStash::default();
        {
            let extractors = self
                .stash_extractors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for ext in extractors.iter() {
                ext(&old, &mut stash);
            }
        }
        match Runtime::build(raw, cfg, &self.registry, &stash, old.stats.clone()).await {
            Ok(new_runtime) => Ok(PreparedReload {
                runtime: Arc::new(new_runtime),
                old,
            }),
            Err(err) => {
                self.mark_reload_error(&err.to_string());
                Err(err)
            }
        }
    }

    /// Phase 2 (commit): atomically swap `ArcSwap`, retire old runtime, and record success.
    pub async fn commit_reload_locked(&self, prepared: PreparedReload) -> ReloadState {
        let new_version = prepared.runtime.version.clone();
        self.current.store(prepared.runtime);
        info!(version = %new_version, "zero-downtime runtime swap complete");

        // Gracefully retire old runtime background tasks after swap.
        prepared.old.stop_all().await;

        let now = now_unix();
        let mut st = self.reload_state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_progress = false;
        st.last_reload_unix = now;
        st.status = "ok".into();
        st.running_version = new_version;
        st.last_error = None;
        st.clone()
    }

    /// Phase 2 (abort): stop the candidate runtime cleanly and record the failure reason.
    pub async fn abort_reload_locked(&self, prepared: PreparedReload, reason: &str) {
        prepared.runtime.stop_all().await;
        self.mark_reload_error(reason);
    }

    fn mark_reload_error(&self, reason: &str) {
        let now = now_unix();
        let mut st = self.reload_state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_progress = false;
        st.last_reload_unix = now;
        st.status = "error".into();
        st.last_error = Some(reason.to_string());
    }

    /// Convenience single-call reload from disk (used by SIGHUP and simple API reload).
    pub async fn reload_from_disk(&self) -> Result<ReloadState> {
        let _guard = self.lock_reload().await;
        let raw = std::fs::read_to_string(&self.config_path).map_err(|e| {
            let msg = format!("failed to read config {}: {e}", self.config_path.display());
            self.mark_reload_error(&msg);
            RigelError::Config(msg)
        })?;
        let prepared = self.prepare_reload_locked(raw).await?;
        Ok(self.commit_reload_locked(prepared).await)
    }

    pub async fn shutdown(&self) {
        self.current.load_full().stop_all().await;
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
