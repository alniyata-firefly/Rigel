pub mod auth_zone;
pub mod cache;
pub mod egress_probe;
pub mod geo_formats;
pub mod local_dns;
pub mod log_store;
pub mod optimizer;
pub mod rate_limit;
pub mod rulesets;
pub mod upstreams;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use rigel_core::{
    DeviceNameResolver, NodeConfig, ReloadStash, ResourceLookup, Result, RigelConfig, ServerStats,
};
use rigel_proto::RecordType;
use tokio::sync::Semaphore;

use self::auth_zone::AuthZoneHub;
use self::cache::CacheResource;
use self::egress_probe::EgressProbeResource;
use self::local_dns::LocalDnsResource;
use self::log_store::LogStoreResource;
use self::optimizer::OptimizerResource;
use self::rate_limit::RateLimitResource;
use self::rulesets::{AdBlockResource, CacheInvalidator, DomainSetResource, IpSetResource};
use self::upstreams::{QueryNodeHealth, UpstreamGroupResource};

/// Central container owning all Layer-1 global resources and per-Query-node health trackers.
pub struct ResourceHub {
    pub upstreams: HashMap<String, Arc<UpstreamGroupResource>>,
    pub egress_probes: HashMap<String, Arc<EgressProbeResource>>,
    /// Prebuilt `(upstream_id, probe_id)` clones for `Query` nodes with `apply_probe_egress_binding == true`.
    pub probe_bound_upstreams: HashMap<(String, String), Arc<UpstreamGroupResource>>,
    pub domain_sets: HashMap<String, Arc<DomainSetResource>>,
    pub ip_sets: HashMap<String, Arc<IpSetResource>>,
    pub adblocks: HashMap<String, Arc<AdBlockResource>>,
    pub local_dns: HashMap<String, Arc<LocalDnsResource>>,
    pub caches: HashMap<String, Arc<CacheResource>>,
    pub optimizers: HashMap<String, Arc<OptimizerResource>>,
    pub rate_limits: HashMap<String, Arc<RateLimitResource>>,
    pub log_stores: HashMap<String, Arc<LogStoreResource>>,
    pub auth_zones: Arc<AuthZoneHub>,
    /// Key: `"workflow_id:node_id"` -> stateful failover health tracker.
    pub query_healths: HashMap<String, Arc<QueryNodeHealth>>,
}

impl ResourceHub {
    pub fn build(cfg: &RigelConfig, stash: &ReloadStash, stats: &Arc<ServerStats>) -> Result<Self> {
        let global_sem = Arc::new(Semaphore::new(cfg.server.max_outbound_inflight.max(64)));

        let mut upstreams = HashMap::new();
        for u in &cfg.resources.upstreams {
            upstreams.insert(
                u.id.clone(),
                Arc::new(UpstreamGroupResource::build(
                    u,
                    &cfg.server,
                    global_sem.clone(),
                    stash,
                )?),
            );
        }

        let mut egress_probes = HashMap::new();
        for ep in &cfg.resources.egress_probes {
            egress_probes.insert(
                ep.id.clone(),
                Arc::new(EgressProbeResource::build(
                    ep,
                    &cfg.server.bootstrap_dns,
                    stash,
                )?),
            );
        }

        // Prebuild egress-bound upstream group clones for Query nodes with `apply_probe_egress_binding == true`.
        let mut probe_bound_upstreams = HashMap::new();
        let upstream_cfg_map: HashMap<&str, &rigel_core::UpstreamGroupConfig> = cfg
            .resources
            .upstreams
            .iter()
            .map(|u| (u.id.as_str(), u))
            .collect();
        for wf in &cfg.workflows {
            for node in &wf.nodes {
                if let NodeConfig::Query {
                    upstreams: refs,
                    egress_probe_ids,
                    apply_probe_egress_binding: true,
                    ..
                } = &node.config
                {
                    for pid in egress_probe_ids {
                        let Some(probe) = egress_probes.get(pid) else {
                            continue;
                        };
                        for uref in refs {
                            let key = (uref.upstream_id.clone(), pid.clone());
                            if probe_bound_upstreams.contains_key(&key) {
                                continue;
                            }
                            let Some(base_cfg) = upstream_cfg_map.get(uref.upstream_id.as_str()) else {
                                continue;
                            };
                            let mut cloned = (*base_cfg).clone();
                            for srv in &mut cloned.servers {
                                if probe.spec.dscp.is_some() {
                                    srv.dscp = probe.spec.dscp;
                                }
                                if probe.spec.so_mark.is_some() {
                                    srv.so_mark = probe.spec.so_mark;
                                }
                                if probe.spec.bind_interface.is_some() {
                                    srv.bind_interface = probe.spec.bind_interface.clone();
                                }
                                if probe.spec.bind_ip.is_some() {
                                    srv.bind_ip = probe.spec.bind_ip.clone();
                                }
                                if probe.spec.bind_ip_v6.is_some() {
                                    srv.bind_ip_v6 = probe.spec.bind_ip_v6.clone();
                                }
                                // Let the global probe supply ECS instead of duplicated per-slot probes.
                                srv.ecs = None;
                                srv.ecs_v4 = None;
                                srv.ecs_v6 = None;
                                srv.ecs_probe_url = None;
                                srv.ecs_probe_urls_v4.clear();
                                srv.ecs_probe_urls_v6.clear();
                            }
                            let built = UpstreamGroupResource::build(
                                &cloned,
                                &cfg.server,
                                global_sem.clone(),
                                &ReloadStash::default(),
                            )?;
                            probe_bound_upstreams.insert(key, Arc::new(built));
                        }
                    }
                }
            }
        }

        let mut domain_sets = HashMap::new();
        for d in &cfg.resources.domain_sets {
            domain_sets.insert(d.id.clone(), Arc::new(DomainSetResource::build(d, stash)?));
        }

        let mut ip_sets = HashMap::new();
        for i in &cfg.resources.ip_sets {
            ip_sets.insert(i.id.clone(), Arc::new(IpSetResource::build(i)?));
        }

        let mut adblocks = HashMap::new();
        for a in &cfg.resources.adblocks {
            adblocks.insert(a.id.clone(), Arc::new(AdBlockResource::build(a, stash)));
        }

        let mut local_dns = HashMap::new();
        for l in &cfg.resources.local_dns {
            local_dns.insert(l.id.clone(), Arc::new(LocalDnsResource::build(l)?));
        }

        let mut caches = HashMap::new();
        for c in &cfg.resources.caches {
            caches.insert(c.id.clone(), Arc::new(CacheResource::build(c, stash)));
        }

        let mut optimizers = HashMap::new();
        for o in &cfg.resources.optimizers {
            optimizers.insert(o.id.clone(), Arc::new(OptimizerResource::build(o)?));
        }

        let mut rate_limits = HashMap::new();
        for r in &cfg.resources.rate_limits {
            rate_limits.insert(r.id.clone(), Arc::new(RateLimitResource::build(r)?));
        }

        let mut log_stores = HashMap::new();
        for l in &cfg.resources.log_stores {
            log_stores.insert(l.id.clone(), Arc::new(LogStoreResource::build(l, stash)));
        }

        // Share primary SQLite StateStore with dynamic domain sets, local_dns & authoritative zones.
        let primary_state_store = log_stores.values().find_map(|ls| ls.state_store());
        if let Some(ref state_store) = primary_state_store {
            for ds in domain_sets.values() {
                ds.attach_state_store(state_store.clone());
            }
            let trait_store: Arc<dyn rigel_storage::StateStore> = state_store.clone();
            for ld in local_dns.values() {
                ld.attach_state_store(trait_store.clone());
            }
        }
        let auth_zones = Arc::new(AuthZoneHub::new(
            primary_state_store.map(|s| s as Arc<dyn rigel_storage::StateStore>),
        ));

        // Build per-Query-node health trackers for every Query node with `health.enabled == true`.
        let mut query_healths = HashMap::new();
        for wf in &cfg.workflows {
            for node in &wf.nodes {
                if let NodeConfig::Query {
                    upstreams: refs,
                    health,
                    ..
                } = &node.config
                    && health.enabled
                {
                    let groups: Vec<Arc<UpstreamGroupResource>> = refs
                        .iter()
                        .filter_map(|r| upstreams.get(&r.upstream_id).cloned())
                        .collect();
                    let label = if node.label.is_empty() {
                        node.id.clone()
                    } else {
                        node.label.clone()
                    };
                    let tracker = Arc::new(QueryNodeHealth::build(
                        wf.id.clone(),
                        node.id.clone(),
                        label,
                        groups,
                        health,
                        stash,
                    ));
                    query_healths.insert(tracker.key.clone(), tracker);
                }
            }
        }

        // Wire cache invalidation callback into domain_sets & adblocks.
        if !caches.is_empty() {
            let cache_list: Vec<Arc<CacheResource>> = caches.values().cloned().collect();
            let invalidator: CacheInvalidator = Arc::new(move |domains: Option<&[String]>| {
                for c in &cache_list {
                    match domains {
                        None => {
                            let _ = c.flush_all();
                        }
                        Some(list) => {
                            for d in list {
                                let _ = c.flush_domain(d);
                            }
                        }
                    }
                }
            });
            for ds in domain_sets.values() {
                ds.set_cache_invalidator(invalidator.clone());
            }
            for ab in adblocks.values() {
                ab.set_cache_invalidator(invalidator.clone());
            }
        }

        // Wire LAN device name resolver into ServerStats for Top Clients & query logs.
        if !local_dns.is_empty() {
            let local_list: Vec<Arc<LocalDnsResource>> = local_dns.values().cloned().collect();
            let resolver: DeviceNameResolver = Arc::new(move |ip: IpAddr| {
                for l in &local_list {
                    if let Some(name) = l.resolve_device_name(ip) {
                        return Some(name);
                    }
                }
                None
            });
            stats.set_device_resolver(Some(resolver));
        } else {
            stats.set_device_resolver(None);
        }

        Ok(Self {
            upstreams,
            egress_probes,
            probe_bound_upstreams,
            domain_sets,
            ip_sets,
            adblocks,
            local_dns,
            caches,
            optimizers,
            rate_limits,
            log_stores,
            auth_zones,
            query_healths,
        })
    }

    pub async fn start_all(&self, stats: Arc<ServerStats>) -> Result<()> {
        self.auth_zones.reload_from_store().await?;
        self.auth_zones.start_background();
        for ep in self.egress_probes.values() {
            ep.start_background();
        }
        for u in self.upstreams.values() {
            u.start_background();
        }
        for u in self.probe_bound_upstreams.values() {
            u.start_background();
        }
        for d in self.domain_sets.values() {
            d.restore_from_state_store().await;
            d.start_background();
        }
        for i in self.ip_sets.values() {
            i.start_background();
        }
        for a in self.adblocks.values() {
            a.start_background();
        }
        for l in self.local_dns.values() {
            l.restore_from_state_store().await;
            l.start_background();
        }
        for c in self.caches.values() {
            c.start().await?;
        }
        for ls in self.log_stores.values() {
            ls.start(stats.clone()).await;
        }
        for qh in self.query_healths.values() {
            qh.start_background();
        }
        Ok(())
    }

    pub async fn stop_all(&self) {
        self.auth_zones.stop_background();
        for qh in self.query_healths.values() {
            qh.stop_background();
        }
        for d in self.domain_sets.values() {
            d.stop_background();
            d.flush_pending_routes().await;
        }
        for ls in self.log_stores.values() {
            ls.stop().await;
        }
        for c in self.caches.values() {
            c.stop().await;
        }
        for l in self.local_dns.values() {
            l.stop_background();
            l.flush_to_state_store().await;
        }
        for a in self.adblocks.values() {
            a.stop_background();
        }
        for i in self.ip_sets.values() {
            i.stop_background();
        }
        for d in self.domain_sets.values() {
            d.stop_background();
        }
        for u in self.probe_bound_upstreams.values() {
            u.stop_background();
        }
        for u in self.upstreams.values() {
            u.stop_background();
        }
        for ep in self.egress_probes.values() {
            ep.stop_background();
        }
    }

    pub fn export_stash(&self, stash: &mut ReloadStash) {
        for (k, qh) in &self.query_healths {
            stash.failover_modes.insert(k.clone(), qh.mode_string());
            stash.failover_degraded.insert(k.clone(), qh.raw_degraded());
        }
        for (id, c) in &self.caches {
            stash.cache_stores.insert(id.clone(), c.export_live_store());
        }
        for (id, u) in &self.upstreams {
            stash.dynamic_ecs.insert(id.clone(), u.export_dynamic_ecs());
        }
        for (id, ep) in &self.egress_probes {
            stash.egress_probes.insert(id.clone(), ep.export_stash());
        }
        for (id, ls) in &self.log_stores {
            stash.audit_tails.insert(id.clone(), ls.export_stash());
        }
        for (id, ds) in &self.domain_sets {
            if ds.kind == rigel_core::DomainSetKind::Dynamic {
                stash
                    .learned_domains
                    .insert(id.clone(), ds.export_learned_stash());
            }
        }
        for (id, ab) in &self.adblocks {
            let until = ab.raw_paused_until_ms();
            if until > 0 {
                stash.adblock_paused_until_ms.insert(id.clone(), until);
            }
        }
    }

    pub fn collect_metrics(&self, out: &mut String) {
        for u in self.upstreams.values() {
            u.collect_metrics(out);
        }
        for c in self.caches.values() {
            c.collect_metrics(out);
        }
        for rl in self.rate_limits.values() {
            rl.collect_metrics(out);
        }
        for qh in self.query_healths.values() {
            qh.collect_metrics(out);
        }
    }
}

impl ResourceLookup for ResourceHub {
    fn domain_set_matches(&self, id: &str, domain: &str) -> bool {
        self.domain_sets
            .get(id)
            .is_some_and(|ds| ds.matches(domain))
    }

    fn domain_set_classify(&self, id: &str, domain: &str) -> Option<&'static str> {
        self.domain_sets
            .get(id)
            .and_then(|ds| ds.classify(domain))
            .map(|(g, _, _)| g)
    }

    fn adblock_matches(&self, id: &str, domain: &str, qtype: Option<RecordType>) -> bool {
        self.adblocks
            .get(id)
            .is_some_and(|ab| ab.evaluate(domain, qtype).0)
    }

    fn adblock_cname_cloaking(
        &self,
        id: &str,
        orig_domain: &str,
        targets: &[String],
        qtype: Option<RecordType>,
    ) -> bool {
        self.adblocks
            .get(id)
            .is_some_and(|ab| ab.check_cname_cloaking(orig_domain, targets, qtype))
    }

    fn ip_set_contains(&self, id: &str, ip: IpAddr) -> bool {
        self.ip_sets.get(id).is_some_and(|set| set.contains(ip))
    }

    fn ip_set_lookup_asn(&self, id: &str, ip: IpAddr) -> Option<u32> {
        self.ip_sets.get(id).and_then(|set| set.lookup_asn(ip))
    }

    fn ip_set_matches_target_asn(&self, id: &str, ip: IpAddr) -> bool {
        self.ip_sets
            .get(id)
            .is_some_and(|set| set.matches_target_asn(ip))
    }

    fn is_query_node_degraded(&self, key: &str) -> bool {
        if let Some(qh) = self.query_healths.get(key) {
            return qh.is_degraded();
        }
        self.query_healths
            .values()
            .find(|qh| qh.node_id == key)
            .is_some_and(|qh| qh.is_degraded())
    }

    fn auth_zone_matches(&self, zone_id: &str, domain: &str) -> bool {
        self.auth_zones.matches_domain(zone_id, domain)
    }
}
