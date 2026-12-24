use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;

use crate::config::RigelConfig;
use crate::context::{IngressMeta, QueryContext};
use crate::dag::ValidationReport;
use crate::error::Result;
use crate::telemetry::ServerStats;

/// Live runtime state carried seamlessly across zero-downtime hot reloads.
#[derive(Default)]
pub struct ReloadStash {
    /// Key: `"workflow_id:node_id"` -> failover mode (`auto` | `force_primary` | `force_secondary`).
    pub failover_modes: HashMap<String, String>,
    /// Key: `"workflow_id:node_id"` -> current auto-degraded boolean.
    pub failover_degraded: HashMap<String, bool>,
    /// Key: cache resource `id` -> live `Arc<ShardedLru>` for zero-cold-start handoff.
    pub cache_stores: HashMap<String, Arc<dyn Any + Send + Sync>>,
    /// Key: upstream group `id` -> serialized `Vec<DynamicEcsState>`.
    pub dynamic_ecs: HashMap<String, serde_json::Value>,
    /// Key: egress probe `id` -> serialized `EgressProbeStatus`.
    pub egress_probes: HashMap<String, serde_json::Value>,
    /// Key: log store `id` -> serialized recent `Vec<QueryRecord>`.
    pub audit_tails: HashMap<String, serde_json::Value>,
    /// Key: dynamic domain_set `id` -> serialized `Vec<LearnedDomainEntry>`.
    pub learned_domains: HashMap<String, serde_json::Value>,
    /// Key: adblock `id` -> remaining `paused_until_ms` Unix ms timestamp.
    pub adblock_paused_until_ms: HashMap<String, u64>,
}

/// Abstract execution engine built from a validated `RigelConfig` (`resources` + `workflows`).
#[async_trait]
pub trait DnsEngine: Send + Sync {
    async fn execute_workflow(&self, workflow_id: &str, ctx: &mut QueryContext) -> Result<()>;

    /// Handle special wire messages (RFC 1996 NOTIFY, RFC 2136 UPDATE, RFC 1995 AXFR/IXFR)
    /// directly before standard recursive query validation. Returns one or more raw DNS wire
    /// frames if handled, or `None` to fall through to normal query processing.
    async fn handle_special_wire(
        &self,
        _wire: &[u8],
        _ingress: &IngressMeta,
    ) -> Option<Vec<Vec<u8>>> {
        None
    }

    async fn start(&self) -> Result<()>;

    async fn stop(&self);

    fn collect_metrics(&self, out: &mut String);

    fn export_stash(&self, stash: &mut ReloadStash);

    fn overview_json(&self) -> serde_json::Value;

    fn summary_json(&self) -> serde_json::Value;

    fn as_any(&self) -> &dyn Any;
}

/// Factory creating a `DnsEngine` from a validated `RigelConfig`.
pub trait EngineBuilder: Send + Sync {
    fn build(
        &self,
        config: &RigelConfig,
        validation: &ValidationReport,
        stash: &ReloadStash,
        stats: Arc<ServerStats>,
    ) -> Result<Arc<dyn DnsEngine>>;

    /// Dry-run construction for `rigel check` and `/api/config/validate` without starting tasks.
    fn dry_run_validate(&self, config: &RigelConfig, validation: &ValidationReport) -> Result<()>;
}
