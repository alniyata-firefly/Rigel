//! Rigel 0.1.0 execution engine: global resources + compiled 8-node DAG workflows.

pub mod executor;
pub mod resources;

use std::any::Any;
use std::sync::Arc;

use async_trait::async_trait;
use rigel_core::{
    DnsEngine, EngineBuilder, IngressMeta, Protocol, QueryContext, ReloadStash, Result,
    RigelConfig, ServerStats, ValidationReport,
};

use crate::executor::{CompiledWorkflowSet, run_workflow};
use crate::resources::ResourceHub;

pub use resources::cache::CacheEntryView;
pub use resources::egress_probe::EgressProbeStatus;
pub use resources::local_dns::DeviceProfile;
pub use resources::log_store::{QueryRecord, RecordQueryFilter, RecordQueryPage};
pub use resources::optimizer::IpProbeView;
pub use resources::rulesets::{ClassifierOverrides, LearnedDomainEntry, SubscriptionStatus};
pub use resources::upstreams::DynamicEcsState;
pub use rigel_storage::{
    AuthRrRow, AuthTsigKeyRow, AuthZoneBundle, AuthZoneRevisionRow, AuthZoneRow,
};

pub struct RigelEngine {
    pub resources: Arc<ResourceHub>,
    pub workflows: Arc<CompiledWorkflowSet>,
    stats: Arc<ServerStats>,
}

#[async_trait]
impl DnsEngine for RigelEngine {
    async fn execute_workflow(&self, workflow_id: &str, ctx: &mut QueryContext) -> Result<()> {
        run_workflow(&self.workflows, &self.resources, workflow_id, ctx).await
    }

    async fn handle_special_wire(
        &self,
        wire: &[u8],
        ingress: &IngressMeta,
    ) -> Option<Vec<Vec<u8>>> {
        self.resources
            .auth_zones
            .handle_special_wire(
                wire,
                ingress.client_ip(),
                matches!(ingress.protocol, Protocol::Tcp | Protocol::Dot),
            )
            .await
    }

    async fn start(&self) -> Result<()> {
        self.resources.start_all(self.stats.clone()).await
    }

    async fn stop(&self) {
        self.resources.stop_all().await;
    }

    fn collect_metrics(&self, out: &mut String) {
        self.resources.collect_metrics(out);
    }

    fn export_stash(&self, stash: &mut ReloadStash) {
        self.resources.export_stash(stash);
    }

    fn overview_json(&self) -> serde_json::Value {
        let mut upstreams: Vec<_> = self
            .resources
            .upstreams
            .values()
            .map(|u| u.status_json())
            .collect();
        upstreams.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut egress_probes: Vec<_> = self
            .resources
            .egress_probes
            .values()
            .map(|p| p.status_json())
            .collect();
        egress_probes.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut caches: Vec<_> = self
            .resources
            .caches
            .values()
            .map(|c| c.stats_json())
            .collect();
        caches.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut optimizers: Vec<_> = self
            .resources
            .optimizers
            .values()
            .map(|o| o.stats_json())
            .collect();
        optimizers.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut adblocks: Vec<_> = self
            .resources
            .adblocks
            .values()
            .map(|a| a.summary_json())
            .collect();
        adblocks.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut domain_sets: Vec<_> = self
            .resources
            .domain_sets
            .values()
            .map(|d| d.summary_json())
            .collect();
        domain_sets.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut ip_sets: Vec<_> = self
            .resources
            .ip_sets
            .values()
            .map(|i| i.summary_json())
            .collect();
        ip_sets.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut local_dns: Vec<_> = self
            .resources
            .local_dns
            .values()
            .map(|l| l.stats_json())
            .collect();
        local_dns.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut rate_limits: Vec<_> = self
            .resources
            .rate_limits
            .values()
            .map(|r| r.stats_json())
            .collect();
        rate_limits.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut log_stores: Vec<_> = self
            .resources
            .log_stores
            .values()
            .map(|l| l.status_json())
            .collect();
        log_stores.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));

        let mut failovers: Vec<_> = self
            .resources
            .query_healths
            .values()
            .map(|q| q.status_json())
            .collect();
        failovers.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));

        serde_json::json!({
            "upstreams": upstreams,
            "egress_probes": egress_probes,
            "caches": caches,
            "optimizers": optimizers,
            "adblocks": adblocks,
            "domain_sets": domain_sets,
            "ip_sets": ip_sets,
            "local_dns": local_dns,
            "rate_limits": rate_limits,
            "log_stores": log_stores,
            "failovers": failovers,
            "auth_zones": self.resources.auth_zones.summary_json(),
        })
    }

    fn summary_json(&self) -> serde_json::Value {
        let snap = self.stats.snapshot();
        let total = snap.total_queries;
        let hit_rate = if total > 0 {
            snap.cache_hits as f64 / total as f64
        } else {
            0.0
        };
        let block_rate = if total > 0 {
            snap.blocked_total as f64 / total as f64
        } else {
            0.0
        };
        let any_degraded = self
            .resources
            .query_healths
            .values()
            .any(|q| q.is_degraded());
        let adblock_paused_secs = self
            .resources
            .adblocks
            .values()
            .map(|a| a.paused_remaining_secs())
            .max()
            .unwrap_or(0);

        serde_json::json!({
            "total_queries": total,
            "inflight": snap.inflight,
            "cache_hit_rate": hit_rate,
            "block_rate": block_rate,
            "avg_latency_ms": snap.avg_latency_ms,
            "any_failover_degraded": any_degraded,
            "adblock_paused": adblock_paused_secs > 0,
            "adblock_paused_remaining_secs": adblock_paused_secs,
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub struct RigelEngineBuilder;

impl EngineBuilder for RigelEngineBuilder {
    fn build(
        &self,
        config: &RigelConfig,
        _validation: &ValidationReport,
        stash: &ReloadStash,
        stats: Arc<ServerStats>,
    ) -> Result<Arc<dyn DnsEngine>> {
        let resources = Arc::new(ResourceHub::build(config, stash, &stats)?);
        let workflows = Arc::new(CompiledWorkflowSet::compile(config)?);
        Ok(Arc::new(RigelEngine {
            resources,
            workflows,
            stats,
        }))
    }

    fn dry_run_validate(&self, config: &RigelConfig, _validation: &ValidationReport) -> Result<()> {
        let dummy_stats = Arc::new(ServerStats::new());
        let _ = ResourceHub::build(config, &ReloadStash::default(), &dummy_stats)?;
        let _ = CompiledWorkflowSet::compile(config)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use rigel_core::{IngressMeta, Protocol, Runtime, parse_config_str};
    use rigel_proto::{Message, Query, RecordType, ResponseCode, get_ede_codes, parse_fqdn};

    use super::*;

    fn make_req(domain: &str, qtype: RecordType) -> Message {
        let mut msg = Message::new();
        msg.set_id(0x4242);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(parse_fqdn(domain).unwrap(), qtype));
        let mut edns = rigel_proto::Edns::new();
        edns.set_max_payload(1232);
        msg.set_edns(edns);
        msg
    }

    #[tokio::test]
    async fn eight_node_dag_executes_adblock_regex_local_wildcard_and_cache_isolation() {
        let cfg_str = r#"{
            "version": "0.1.0",
            "resources": {
                "adblocks": [
                    {
                        "id": "ad_main",
                        "rules": [
                            "||ads.evil.com^",
                            "||rw.evil.com^$dnsrewrite=NOERROR;A;192.0.2.88"
                        ]
                    }
                ],
                "local_dns": [
                    {
                        "id": "lan",
                        "domain_suffix": "lan",
                        "records": [
                            { "domain": "*.lan", "type": "A", "value": "192.168.10.1" },
                            { "domain": "svc.lan", "type": "SRV", "value": "10 5 443 host.lan" }
                        ]
                    }
                ],
                "caches": [
                    { "id": "main_cache", "max_memory_mb": 16, "min_ttl_secs": 10, "max_ttl_secs": 300 }
                ],
                "log_stores": [
                    { "id": "logs", "storage": "memory", "ring_size": 128, "enable_trace": true }
                ]
            },
            "workflows": [
                {
                    "id": "main",
                    "name": "Main",
                    "nodes": [
                        { "id": "entry", "config": { "type": "entry", "log_store_id": "logs" } },
                        {
                            "id": "router",
                            "config": {
                                "type": "switch",
                                "cases": [
                                    {
                                        "id": "ad",
                                        "label": "AdBlock",
                                        "condition": { "logic": "rule", "field": "qname", "op": "in_adblock", "value": "ad_main" }
                                    },
                                    {
                                        "id": "regex_hit",
                                        "label": "Regex",
                                        "condition": { "logic": "rule", "field": "qname", "op": "regex", "value": "^api-[0-9]+\\.internal$" }
                                    },
                                    {
                                        "id": "lan_hit",
                                        "label": "LAN",
                                        "condition": { "logic": "rule", "field": "qname_is_lan_tld", "op": "eq", "value": true }
                                    }
                                ]
                            }
                        },
                        { "id": "ad_resp", "config": { "type": "respond", "mode": "adblock_rewrite", "adblock_id": "ad_main", "rcode": "NXDOMAIN", "ede_code": "blocked" } },
                        { "id": "regex_resp", "config": { "type": "respond", "mode": "static_rr", "static_records": [{ "domain": ".", "type": "A", "value": "198.51.100.7" }], "ttl": 60 } },
                        { "id": "lan_resp", "config": { "type": "respond", "mode": "local_dns", "local_dns_id": "lan" } },
                        { "id": "cache_node", "config": { "type": "cache", "cache_id": "main_cache" } },
                        { "id": "default_resp", "config": { "type": "respond", "mode": "static_rr", "static_records": [{ "domain": ".", "type": "A", "value": "203.0.113.9" }], "ttl": 120 } },
                        { "id": "pass_resp", "config": { "type": "respond", "mode": "passthrough" } }
                    ],
                    "edges": [
                        { "id": "e1", "from_node": "entry", "from_port": "out", "to_node": "router" },
                        { "id": "e2", "from_node": "router", "from_port": "ad", "to_node": "ad_resp" },
                        { "id": "e3", "from_node": "router", "from_port": "regex_hit", "to_node": "regex_resp" },
                        { "id": "e4", "from_node": "router", "from_port": "lan_hit", "to_node": "lan_resp" },
                        { "id": "e5", "from_node": "router", "from_port": "default", "to_node": "cache_node" },
                        { "id": "e6", "from_node": "cache_node", "from_port": "hit", "to_node": "pass_resp" },
                        { "id": "e7", "from_node": "cache_node", "from_port": "miss", "to_node": "default_resp" }
                    ]
                }
            ]
        }"#;

        let cfg = parse_config_str(cfg_str).unwrap();
        let rt = Runtime::build(
            cfg_str.into(),
            cfg,
            &RigelEngineBuilder,
            &ReloadStash::default(),
            Arc::new(ServerStats::new()),
        )
        .await
        .unwrap();

        let ingress = IngressMeta::simple(
            "udp0",
            SocketAddr::from(([192, 168, 1, 50], 54321)),
            Protocol::Udp,
        );

        // 1. AdBlock NXDOMAIN + EDE 15
        let r1 = rt
            .handle_dns("main", ingress.clone(), make_req("sub.ads.evil.com", RecordType::A))
            .await;
        assert_eq!(r1.response_code(), ResponseCode::NXDomain);
        assert!(get_ede_codes(&r1).contains(&15));

        // 2. AdBlock $dnsrewrite
        let r2 = rt
            .handle_dns("main", ingress.clone(), make_req("rw.evil.com", RecordType::A))
            .await;
        assert_eq!(r2.response_code(), ResponseCode::NoError);
        assert_eq!(r2.answers()[0].data().to_string(), "192.0.2.88");

        // 3. Switch regex branch
        let r3 = rt
            .handle_dns("main", ingress.clone(), make_req("api-99.internal", RecordType::A))
            .await;
        assert_eq!(r3.answers()[0].data().to_string(), "198.51.100.7");

        // 4. Local wildcard *.lan + SRV record
        let r4 = rt
            .handle_dns("main", ingress.clone(), make_req("nas.lan", RecordType::A))
            .await;
        assert_eq!(r4.answers()[0].data().to_string(), "192.168.10.1");
        let r5 = rt
            .handle_dns("main", ingress.clone(), make_req("svc.lan", RecordType::SRV))
            .await;
        assert_eq!(r5.answers().len(), 1);

        // 5. Cache miss -> auto write-back -> second query hits cache!
        let r6 = rt
            .handle_dns("main", ingress.clone(), make_req("cache.example.org", RecordType::A))
            .await;
        assert_eq!(r6.answers()[0].data().to_string(), "203.0.113.9");
        let r7 = rt
            .handle_dns("main", ingress, make_req("cache.example.org", RecordType::A))
            .await;
        assert_eq!(r7.answers()[0].data().to_string(), "203.0.113.9");
        assert_eq!(rt.stats.snapshot().cache_hits, 1);

        rt.stop_all().await;
    }
}
