//! Built-in atomic Rule-class and Action-class plugins for Rigel.

pub mod actions;
pub mod rules;

use std::sync::Arc;

use rigel_core::{PluginRegistry, RuntimeManager};

pub use actions::audit::{QueryRecord, QueryRecorderAction};
pub use actions::cache::{CacheAction, CacheEntryView};
pub use actions::failover::HealthFallbackAction;
pub use actions::forward::{DynamicEcsState, ForwardAction};
pub use actions::selector::{IpProbeView, IpSelectorAction, SmartDualstackAction};
pub use rules::domain::{
    AdGuardRulePlugin, ClassifierOverrides, DomainClassifierRule, DynamicDomainSetRule,
    LearnedDomainEntry,
};

pub fn build_default_registry() -> PluginRegistry {
    let mut registry = PluginRegistry::new();
    rules::register_all_rules(&mut registry);
    actions::register_all(&mut registry);
    registry
}

/// Register live state extractors so zero-downtime hot reloads preserve
/// manual failover modes, dynamic ECS snapshots, audit ring tails, and learned domains.
pub fn install_reload_extractors(manager: &RuntimeManager) {
    manager.add_stash_extractor(Arc::new(|runtime, stash| {
        for (tag, action) in &runtime.actions {
            if let Some(hf) = action.as_any().downcast_ref::<HealthFallbackAction>() {
                stash.failover_modes.insert(tag.clone(), hf.mode_string());
                stash
                    .failover_degraded
                    .insert(tag.clone(), hf.raw_degraded());
            }
            if let Some(cache) = action.as_any().downcast_ref::<CacheAction>() {
                stash
                    .cache_stores
                    .insert(tag.clone(), cache.export_live_store());
            }
            if let Some(fwd) = action.as_any().downcast_ref::<ForwardAction>() {
                stash
                    .dynamic_ecs
                    .insert(tag.clone(), fwd.export_dynamic_ecs());
            }
            if let Some(rec) = action.as_any().downcast_ref::<QueryRecorderAction>() {
                stash.audit_tails.insert(tag.clone(), rec.export_stash());
            }
        }
        for (tag, rule) in &runtime.rules {
            if let Some(dyn_set) = rule.as_any().downcast_ref::<DynamicDomainSetRule>() {
                stash
                    .learned_domains
                    .insert(tag.clone(), dyn_set.export_stash());
            }
        }
    }));
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use rigel_core::{
        IngressMeta, Protocol, ReloadStash, RulePlugin, Runtime, ServerStats, parse_config_str,
    };
    use rigel_proto::{
        Message, Query, RecordType, ResponseCode, get_ede_codes, parse_fqdn,
    };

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
    async fn atomic_adguard_and_cname_cloaking_and_rebinding_work_together() {
        let cfg_str = r#"{
            "plugins": [
                {
                    "tag": "ad_rules",
                    "type": "adguard_rule",
                    "args": {
                        "rules": ["||tracker.evil.com^", "||ads.example.com^"]
                    }
                },
                {
                    "tag": "reject_ad",
                    "type": "reject",
                    "args": { "rcode": "NXDOMAIN", "ede_code": "blocked", "ede_text": "ad blocked" }
                },
                {
                    "tag": "reject_rebind",
                    "type": "reject",
                    "args": { "rcode": "REFUSED", "ede_code": "filtered", "ede_text": "rebinding" }
                },
                {
                    "tag": "fake_cname_upstream",
                    "type": "response",
                    "args": { "cname": "a.tracker.evil.com", "a": ["1.2.3.4"], "ttl": 60 }
                },
                {
                    "tag": "fake_private_upstream",
                    "type": "response",
                    "args": { "a": ["192.168.1.50"], "ttl": 60 }
                },
                {
                    "tag": "cname_check",
                    "type": "cname_cloaking",
                    "args": { "rules": ["ad_rules"] }
                },
                {
                    "tag": "rebind_check",
                    "type": "resp_ip_class",
                    "args": { "classes": ["private", "loopback", "link_local"], "mode": "any" }
                },
                {
                    "tag": "recorder",
                    "type": "query_recorder",
                    "args": {
                        "storage": "remote",
                        "remote_url": "http://127.0.0.1:1/unreachable",
                        "ring_size": 128
                    }
                },
                {
                    "tag": "main",
                    "type": "sequence",
                    "args": [
                        { "exec": "$recorder" },
                        { "matches": ["$ad_rules"], "exec": "$reject_ad" },
                        { "matches": ["qname cloak.site.com"], "exec": "$fake_cname_upstream" },
                        { "matches": ["$cname_check"], "exec": "$reject_ad" },
                        { "matches": ["qname rebind.site.com"], "exec": "$fake_private_upstream" },
                        { "matches": ["$rebind_check"], "exec": "$reject_rebind" }
                    ]
                }
            ]
        }"#;

        let registry = build_default_registry();
        let cfg = parse_config_str(cfg_str).unwrap();
        let rt = Runtime::build(
            cfg_str.into(),
            cfg,
            &registry,
            &ReloadStash::default(),
            Arc::new(ServerStats::new()),
        )
        .await
        .unwrap();

        let ingress = IngressMeta::simple(
            "test",
            SocketAddr::from(([10, 0, 2, 88], 55555)),
            Protocol::Udp,
        );

        // 1. Direct AdGuard block
        let r1 = rt
            .handle_dns("main", ingress.clone(), make_req("sub.ads.example.com", RecordType::A))
            .await;
        assert_eq!(r1.response_code(), ResponseCode::NXDomain);
        assert!(get_ede_codes(&r1).contains(&15));

        // 2. CNAME cloaking detection
        let r2 = rt
            .handle_dns("main", ingress.clone(), make_req("cloak.site.com", RecordType::A))
            .await;
        assert_eq!(r2.response_code(), ResponseCode::NXDomain);
        assert!(get_ede_codes(&r2).contains(&15));

        // 3. DNS Rebinding protection via resp_ip_class
        let r3 = rt
            .handle_dns("main", ingress.clone(), make_req("rebind.site.com", RecordType::A))
            .await;
        assert_eq!(r3.response_code(), ResponseCode::Refused);
        assert!(get_ede_codes(&r3).contains(&17));

        // 4. Recorder ring populated immediately despite unreachable remote collector
        let rec = rt
            .actions
            .get("recorder")
            .unwrap()
            .as_any()
            .downcast_ref::<QueryRecorderAction>()
            .unwrap();
        let recent = rec.recent(10, None, None, false);
        assert_eq!(recent.len(), 3);
        assert!(recent.iter().all(|r| r.blocked));

        rt.stop_all().await;
    }

    #[tokio::test]
    async fn failover_degraded_chain_skips_cache_and_clamps_ttl() {
        let cfg_str = r#"{
            "plugins": [
                {
                    "tag": "broken_foreign",
                    "type": "reject",
                    "args": { "rcode": "SERVFAIL" }
                },
                {
                    "tag": "cn_resp",
                    "type": "response",
                    "args": { "a": ["223.5.5.5"], "ttl": 600 }
                },
                {
                    "tag": "cn_cache",
                    "type": "cache",
                    "args": { "max_memory_mb": 16 }
                },
                {
                    "tag": "ttl_15s",
                    "type": "ttl",
                    "args": { "max": 15 }
                },
                {
                    "tag": "cn_degraded_seq",
                    "type": "sequence",
                    "args": [
                        { "exec": "$cn_resp" },
                        { "exec": "$ttl_15s" }
                    ]
                },
                {
                    "tag": "foreign_safe",
                    "type": "health_fallback",
                    "args": {
                        "primary": "broken_foreign",
                        "secondary": "cn_degraded_seq",
                        "failure_threshold": 2,
                        "timeout_ms": 1000
                    }
                },
                {
                    "tag": "is_degraded",
                    "type": "health_state",
                    "args": { "target": "foreign_safe", "state": "degraded" }
                },
                {
                    "tag": "main",
                    "type": "sequence",
                    "args": [
                        { "exec": "$foreign_safe" }
                    ]
                }
            ]
        }"#;

        let registry = build_default_registry();
        let cfg = parse_config_str(cfg_str).unwrap();
        let rt = Runtime::build(
            cfg_str.into(),
            cfg,
            &registry,
            &ReloadStash::default(),
            Arc::new(ServerStats::new()),
        )
        .await
        .unwrap();

        let ingress = IngressMeta::simple(
            "test",
            SocketAddr::from(([10, 0, 2, 10], 12345)),
            Protocol::Udp,
        );

        let r1 = rt
            .handle_dns("main", ingress.clone(), make_req("google.com", RecordType::A))
            .await;
        assert_eq!(r1.response_code(), ResponseCode::NoError);
        assert_eq!(r1.answers()[0].ttl(), 15);

        let r2 = rt
            .handle_dns("main", ingress.clone(), make_req("github.com", RecordType::A))
            .await;
        assert_eq!(r2.answers()[0].ttl(), 15);

        // After 2 failures, health_fallback is degraded and health_state matches!
        let hf = rt
            .actions
            .get("foreign_safe")
            .unwrap()
            .as_any()
            .downcast_ref::<HealthFallbackAction>()
            .unwrap();
        assert!(hf.is_degraded());

        // cn_cache was NEVER polluted by degraded foreign queries
        let cache = rt
            .actions
            .get("cn_cache")
            .unwrap()
            .as_any()
            .downcast_ref::<CacheAction>()
            .unwrap();
        assert_eq!(cache.list_entries(10, None).len(), 0);

        rt.stop_all().await;
    }

    #[test]
    fn cycle_detection_rejects_circular_sequence() {
        let cfg_str = r#"{
            "plugins": [
                { "tag": "seq_a", "type": "sequence", "args": [{ "exec": "$seq_b" }] },
                { "tag": "seq_b", "type": "sequence", "args": [{ "exec": "$seq_a" }] }
            ]
        }"#;
        let registry = build_default_registry();
        let cfg = parse_config_str(cfg_str).unwrap();
        let err = registry.validate_graph(&cfg).unwrap_err().to_string();
        assert!(err.contains("circular"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn cache_strict_ttl_no_stale_and_hosts_ptr_and_dualstack() {
        let cfg_str = r#"{
            "plugins": [
                {
                    "tag": "lan",
                    "type": "local_discovery",
                    "args": {
                        "domain_suffix": "lan",
                        "static_devices": { "10.0.2.1": "gateway", "fd00::1": "gw6" },
                        "ttl": 60
                    }
                },
                {
                    "tag": "mem_cache",
                    "type": "cache",
                    "args": { "max_memory_mb": 16, "min_ttl_secs": 1, "max_ttl_secs": 60 }
                },
                {
                    "tag": "ds_block6",
                    "type": "smart_dualstack",
                    "args": { "mode": "block_aaaa" }
                },
                {
                    "tag": "origin",
                    "type": "response",
                    "args": { "a": ["93.184.216.34"], "aaaa": ["2606:2800:220:1::1"], "ttl": 1 }
                },
                {
                    "tag": "learned",
                    "type": "dynamic_domain_set",
                    "args": { "ttl_secs": 600 }
                },
                {
                    "tag": "learn_it",
                    "type": "learn_domain",
                    "args": { "target": "learned", "reason": "test" }
                },
                {
                    "tag": "main",
                    "type": "sequence",
                    "args": [
                        { "exec": "$lan" },
                        { "exec": "$ds_block6" },
                        { "exec": "$mem_cache" },
                        { "exec": "$origin" },
                        { "exec": "$learn_it" }
                    ]
                }
            ]
        }"#;

        let registry = build_default_registry();
        let cfg = parse_config_str(cfg_str).unwrap();
        let rt = Runtime::build(
            cfg_str.into(),
            cfg,
            &registry,
            &ReloadStash::default(),
            Arc::new(ServerStats::new()),
        )
        .await
        .unwrap();

        let ingress = IngressMeta::simple(
            "test",
            SocketAddr::from(([10, 0, 2, 20], 40000)),
            Protocol::Udp,
        );

        // 1. Local discovery forward + reverse PTR
        let r_lan = rt
            .handle_dns("main", ingress.clone(), make_req("gateway.lan", RecordType::A))
            .await;
        assert_eq!(r_lan.answers().len(), 1);
        let r_ptr = rt
            .handle_dns("main", ingress.clone(), make_req("1.2.0.10.in-addr.arpa", RecordType::PTR))
            .await;
        assert_eq!(r_ptr.answers().len(), 1);

        // 2. Smart dualstack block_aaaa suppresses AAAA with NOERROR NODATA
        let r_aaaa = rt
            .handle_dns("main", ingress.clone(), make_req("example.org", RecordType::AAAA))
            .await;
        assert_eq!(r_aaaa.response_code(), ResponseCode::NoError);
        assert!(r_aaaa.answers().is_empty());

        // 3. Cache miss -> hit -> strict expiry after 1.1s (never serves stale!)
        let _ = rt
            .handle_dns("main", ingress.clone(), make_req("ttl-check.org", RecordType::A))
            .await;
        let _ = rt
            .handle_dns("main", ingress.clone(), make_req("ttl-check.org", RecordType::A))
            .await;
        let cache = rt
            .actions
            .get("mem_cache")
            .unwrap()
            .as_any()
            .downcast_ref::<CacheAction>()
            .unwrap();
        assert_eq!(cache.stats()["hits"].as_u64().unwrap(), 1);

        tokio::time::sleep(std::time::Duration::from_millis(1150)).await;
        let _ = rt
            .handle_dns("main", ingress.clone(), make_req("ttl-check.org", RecordType::A))
            .await;
        // Must be a cache miss (misses increased to 2, hits stayed 1)
        assert_eq!(cache.stats()["misses"].as_u64().unwrap(), 2);
        assert_eq!(cache.stats()["hits"].as_u64().unwrap(), 1);

        // 4. Dynamic learned domain set recorded the domain
        let dyn_set = rt
            .rules
            .get("learned")
            .unwrap()
            .as_any()
            .downcast_ref::<DynamicDomainSetRule>()
            .unwrap();
        assert!(dyn_set.matches_domain("ttl-check.org"));

        rt.stop_all().await;
    }

    #[tokio::test]
    async fn cache_preserves_0x20_case_strips_opt_and_cname_respects_adguard_exception() {
        let cfg_str = r#"{
            "plugins": [
                {
                    "tag": "ad_rules",
                    "type": "adguard_rule",
                    "args": {
                        "rules": [
                            "||tracker.evil.com^",
                            "@@||allowed-firstparty.site.com^"
                        ]
                    }
                },
                {
                    "tag": "cname_check",
                    "type": "cname_cloaking",
                    "args": { "rules": ["ad_rules"] }
                },
                {
                    "tag": "reject_ad",
                    "type": "reject",
                    "args": { "rcode": "NXDOMAIN", "ede_code": "blocked" }
                },
                {
                    "tag": "mem_cache",
                    "type": "cache",
                    "args": { "max_memory_mb": 16 }
                },
                {
                    "tag": "origin",
                    "type": "response",
                    "args": { "cname": "m.tracker.evil.com", "a": ["93.184.216.34"], "ttl": 120 }
                },
                {
                    "tag": "main",
                    "type": "sequence",
                    "args": [
                        { "exec": "$mem_cache" },
                        { "exec": "$origin" },
                        { "matches": ["$cname_check"], "exec": "$reject_ad" }
                    ]
                }
            ]
        }"#;

        let registry = build_default_registry();
        let cfg = parse_config_str(cfg_str).unwrap();
        let rt = Runtime::build(
            cfg_str.into(),
            cfg,
            &registry,
            &ReloadStash::default(),
            Arc::new(ServerStats::new()),
        )
        .await
        .unwrap();

        let ingress = IngressMeta::simple(
            "test",
            SocketAddr::from(([10, 0, 2, 22], 51000)),
            Protocol::Udp,
        );

        // 1. AdGuardHome regression: @@||allowed-firstparty.site.com^ bypasses CNAME cloaking block!
        let r_allow = rt
            .handle_dns(
                "main",
                ingress.clone(),
                make_req("allowed-firstparty.site.com", RecordType::A),
            )
            .await;
        assert_eq!(r_allow.response_code(), ResponseCode::NoError);

        // 2. Unbound 0x20 case preservation on cache hit: query with mixed case hits lowercase cache
        //    and returns exact caller Question capitalization!
        let r_0x20 = rt
            .handle_dns(
                "main",
                ingress.clone(),
                make_req("AlLoWeD-FiRsTpArTy.SiTe.CoM", RecordType::A),
            )
            .await;
        assert_eq!(r_0x20.response_code(), ResponseCode::NoError);
        assert_eq!(
            r_0x20.queries()[0].name().to_ascii(),
            "AlLoWeD-FiRsTpArTy.SiTe.CoM."
        );

        let cache = rt
            .actions
            .get("mem_cache")
            .unwrap()
            .as_any()
            .downcast_ref::<CacheAction>()
            .unwrap();
        assert_eq!(cache.stats()["hits"].as_u64().unwrap(), 1);

        // 3. Hickory GHSA-926f-jw6j-vrhh: non-EDNS client hitting cache gets zero OPT records!
        let mut plain_req = Message::new();
        plain_req.set_id(0x7777);
        plain_req.set_recursion_desired(true);
        plain_req.add_query(Query::query(
            parse_fqdn("allowed-firstparty.site.com").unwrap(),
            RecordType::A,
        ));
        let r_plain = rt.handle_dns("main", ingress, plain_req).await;
        assert!(r_plain.extensions().is_none());

        // 4. ShardedLru re-insert & domain flush integrity check
        assert_eq!(cache.flush_domain("site.com"), 1);
        assert_eq!(cache.list_entries(10, None).len(), 0);
        // Empty domain flush must NOT wipe cache (`H03`)
        assert_eq!(cache.flush_domain(""), 0);

        rt.stop_all().await;
    }

    #[tokio::test]
    async fn regression_p0_fallback_no_double_poll_and_any_refuse_and_inflight_guard() {
        let cfg_str = r#"{
            "plugins": [
                {
                    "tag": "primary_servfail",
                    "type": "reject",
                    "args": { "rcode": "SERVFAIL" }
                },
                {
                    "tag": "backup_ok",
                    "type": "response",
                    "args": { "a": ["1.1.1.1"], "ttl": 60 }
                },
                {
                    "tag": "fb",
                    "type": "fallback",
                    "args": {
                        "primary": "primary_servfail",
                        "secondary": "backup_ok",
                        "threshold_ms": 500
                    }
                },
                {
                    "tag": "main",
                    "type": "sequence",
                    "args": [{ "exec": "$fb" }]
                }
            ]
        }"#;

        let registry = build_default_registry();
        let cfg = parse_config_str(cfg_str).unwrap();
        let stats = Arc::new(ServerStats::new());
        let rt = Runtime::build(
            cfg_str.into(),
            cfg,
            &registry,
            &ReloadStash::default(),
            stats.clone(),
        )
        .await
        .unwrap();

        let ingress = IngressMeta::simple(
            "test",
            SocketAddr::from(([10, 0, 2, 33], 52000)),
            Protocol::Udp,
        );

        // A01: Primary immediately finishes with SERVFAIL inside threshold -> MUST NOT panic/double-poll!
        let r = rt
            .handle_dns("main", ingress.clone(), make_req("fallback-test.example", RecordType::A))
            .await;
        assert_eq!(r.response_code(), ResponseCode::NoError);
        assert_eq!(r.answers().len(), 1);

        // F04: Default any_policy="refuse" returns REFUSED + EDE 21 (NotSupported).
        let r_any = rt
            .handle_dns("main", ingress.clone(), make_req("example.com", RecordType::ANY))
            .await;
        assert_eq!(r_any.response_code(), ResponseCode::Refused);
        assert!(get_ede_codes(&r_any).contains(&21));

        // B04: Early BADVERS/FORMERR/REFUSED MUST NOT leak stats.inflight.
        let mut bad_ver = make_req("example.com", RecordType::A);
        bad_ver.extensions_mut().as_mut().unwrap().set_version(1);
        let r_bv = rt.handle_dns("main", ingress.clone(), bad_ver).await;
        assert_eq!(u16::from(r_bv.response_code()), 16);
        assert_eq!(stats.snapshot().inflight, 0);

        rt.stop_all().await;
    }

    #[tokio::test]
    async fn regression_adguard_modifiers_badfilter_denyallow_hosts_and_ratelimit_v6() {
        let cfg_str = r#"{
            "plugins": [
                {
                    "tag": "ad",
                    "type": "adguard_rule",
                    "args": {
                        "rules": [
                            "||overblock-http.example^$third-party",
                            "||cancelled.example^",
                            "||cancelled.example^$badfilter",
                            "||tracker.example^$denyallow=good.tracker.example",
                            "||no-v6.example^$dnstype=AAAA",
                            "||only-v4.example^$dnstype=~A",
                            "0.0.0.0 hosts-ad.example",
                            "||ads.*.wild.example^"
                        ]
                    }
                },
                {
                    "tag": "rl",
                    "type": "rate_limiter",
                    "args": {
                        "qps": 1,
                        "burst": 2,
                        "v6_prefix": 56,
                        "allowlist": ["10.0.2.1/32"]
                    }
                },
                {
                    "tag": "lan",
                    "type": "local_discovery",
                    "args": {
                        "domain_suffix": "lan",
                        "static_devices": { "10.0.2.1": "gateway" },
                        "ttl": 60,
                        "block_private_ptr": true,
                        "block_unqualified": true
                    }
                },
                {
                    "tag": "ok_resp",
                    "type": "response",
                    "args": { "a": ["93.184.216.34"], "ttl": 60 }
                },
                {
                    "tag": "main",
                    "type": "sequence",
                    "args": [
                        { "matches": ["$rl"], "exec": "reject REFUSED" },
                        { "exec": "$lan" },
                        { "matches": ["$ad"], "exec": "reject NXDOMAIN blocked" },
                        { "exec": "$ok_resp" }
                    ]
                }
            ]
        }"#;

        let registry = build_default_registry();
        let cfg = parse_config_str(cfg_str).unwrap();
        let rt = Runtime::build(
            cfg_str.into(),
            cfg,
            &registry,
            &ReloadStash::default(),
            Arc::new(ServerStats::new()),
        )
        .await
        .unwrap();

        let allow_ingress = IngressMeta::simple(
            "test",
            SocketAddr::from(([10, 0, 2, 1], 40000)),
            Protocol::Udp,
        );

        // Unknown HTTP modifier $third-party must be ignored (not over-blocked).
        let r_http = rt
            .handle_dns("main", allow_ingress.clone(), make_req("overblock-http.example", RecordType::A))
            .await;
        assert_eq!(r_http.response_code(), ResponseCode::NoError);

        // $badfilter cancels base rule.
        let r_bf = rt
            .handle_dns("main", allow_ingress.clone(), make_req("cancelled.example", RecordType::A))
            .await;
        assert_eq!(r_bf.response_code(), ResponseCode::NoError);

        // $denyallow exempts sub-domain while blocking sibling.
        let r_da_ok = rt
            .handle_dns("main", allow_ingress.clone(), make_req("good.tracker.example", RecordType::A))
            .await;
        assert_eq!(r_da_ok.response_code(), ResponseCode::NoError);
        let r_da_blk = rt
            .handle_dns("main", allow_ingress.clone(), make_req("bad.tracker.example", RecordType::A))
            .await;
        assert_eq!(r_da_blk.response_code(), ResponseCode::NXDomain);

        // Positive and negated $dnstype.
        assert_eq!(
            rt.handle_dns("main", allow_ingress.clone(), make_req("no-v6.example", RecordType::AAAA))
                .await
                .response_code(),
            ResponseCode::NXDomain
        );
        assert_eq!(
            rt.handle_dns("main", allow_ingress.clone(), make_req("no-v6.example", RecordType::A))
                .await
                .response_code(),
            ResponseCode::NoError
        );
        assert_eq!(
            rt.handle_dns("main", allow_ingress.clone(), make_req("only-v4.example", RecordType::A))
                .await
                .response_code(),
            ResponseCode::NoError
        );
        assert_eq!(
            rt.handle_dns("main", allow_ingress.clone(), make_req("only-v4.example", RecordType::AAAA))
                .await
                .response_code(),
            ResponseCode::NXDomain
        );

        // Hosts syntax + wildcard syntax.
        assert_eq!(
            rt.handle_dns("main", allow_ingress.clone(), make_req("hosts-ad.example", RecordType::A))
                .await
                .response_code(),
            ResponseCode::NXDomain
        );
        assert_eq!(
            rt.handle_dns("main", allow_ingress.clone(), make_req("ads.foo.wild.example", RecordType::A))
                .await
                .response_code(),
            ResponseCode::NXDomain
        );

        // Local discovery: RFC 6303 private PTR & unknown unqualified name -> NXDOMAIN + SOA;
        // known host missing AAAA -> local NODATA + SOA; PTR prefers FQDN gateway.lan.
        let r_priv_ptr = rt
            .handle_dns("main", allow_ingress.clone(), make_req("99.2.0.10.in-addr.arpa", RecordType::PTR))
            .await;
        assert_eq!(r_priv_ptr.response_code(), ResponseCode::NXDomain);
        assert!(!r_priv_ptr.name_servers().is_empty());

        let r_gw_aaaa = rt
            .handle_dns("main", allow_ingress.clone(), make_req("gateway.lan", RecordType::AAAA))
            .await;
        assert_eq!(r_gw_aaaa.response_code(), ResponseCode::NoError);
        assert!(r_gw_aaaa.answers().is_empty());
        assert!(!r_gw_aaaa.name_servers().is_empty());

        let r_gw_ptr = rt
            .handle_dns("main", allow_ingress.clone(), make_req("1.2.0.10.in-addr.arpa", RecordType::PTR))
            .await;
        assert_eq!(r_gw_ptr.answers()[0].data().to_string(), "gateway.lan.");

        // RateLimiter IPv6 /56 aggregation: 3 different /64 hosts in same /56 share 1 bucket (burst=2 -> 3rd refused).
        let v6_a = IngressMeta::simple("test", "[2001:db8:1:1::1]:5000".parse().unwrap(), Protocol::Udp);
        let v6_b = IngressMeta::simple("test", "[2001:db8:1:2::2]:5000".parse().unwrap(), Protocol::Udp);
        let v6_c = IngressMeta::simple("test", "[2001:db8:1:3::3]:5000".parse().unwrap(), Protocol::Udp);
        assert_eq!(rt.handle_dns("main", v6_a, make_req("a.example", RecordType::A)).await.response_code(), ResponseCode::NoError);
        assert_eq!(rt.handle_dns("main", v6_b, make_req("b.example", RecordType::A)).await.response_code(), ResponseCode::NoError);
        assert_eq!(rt.handle_dns("main", v6_c, make_req("c.example", RecordType::A)).await.response_code(), ResponseCode::Refused);

        rt.stop_all().await;
    }
}
