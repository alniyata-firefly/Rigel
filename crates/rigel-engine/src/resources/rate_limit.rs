//! Sharded O(1) bounded rate limiter supporting BOTH:
//! - Ingress QPS token bucket (`ingress_qps`)
//! - UDP Response Rate Limiting (`udp_rrl`) with arbitrary IPv4 (0..=32) & IPv6 (0..=128) masks,
//!   configurable bucket cap, per-response-class limits, allowlist, and `slip` (TC=1).

use std::collections::VecDeque;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ahash::{AHashMap, RandomState};
use rigel_core::{
    Protocol, QueryContext, RateLimitConfig, RateLimitMode, Result, RigelError, escape_prom_label,
};
use rigel_proto::{IpPrefixTable, ResponseCode, mask_ip};

const SHARDS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Pass,
    /// Exceeded ingress QPS limit.
    ExceededQps,
    /// Exceeded UDP RRL limit; should reply with TC=1 truncated response (slip).
    RrlSlipTc,
    /// Exceeded UDP RRL limit; should silently drop UDP reply.
    RrlDrop,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct RlKey {
    subnet: IpAddr,
    /// Empty for ingress_qps; response class + qname for udp_rrl.
    scope: String,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
    epoch: u64,
}

#[derive(Debug, Default)]
struct BucketShard {
    map: AHashMap<RlKey, Bucket>,
    order: VecDeque<(RlKey, u64)>,
    seq: u64,
}

impl BucketShard {
    fn check_exceeded(
        &mut self,
        key: RlKey,
        rate_per_sec: f64,
        burst: f64,
        cap: usize,
        now: Instant,
    ) -> bool {
        self.seq = self.seq.wrapping_add(1);
        let epoch = self.seq;
        let exceeded = if let Some(b) = self.map.get_mut(&key) {
            let elapsed = now.duration_since(b.last).as_secs_f64();
            b.tokens = (b.tokens + elapsed * rate_per_sec).min(burst);
            b.last = now;
            b.epoch = epoch;
            if b.tokens >= 1.0 {
                b.tokens -= 1.0;
                false
            } else {
                true
            }
        } else {
            self.map.insert(
                key.clone(),
                Bucket {
                    tokens: (burst - 1.0).max(0.0),
                    last: now,
                    epoch,
                },
            );
            false
        };
        self.order.push_back((key, epoch));

        while self.map.len() > cap {
            let Some((old_k, old_e)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old_k).is_some_and(|b| b.epoch == old_e) {
                self.map.remove(&old_k);
            }
        }
        if self.order.len() > cap.saturating_mul(3).saturating_add(64) {
            self.order
                .retain(|(k, e)| self.map.get(k).is_some_and(|b| b.epoch == *e));
        }
        exceeded
    }
}

#[derive(Debug)]
pub struct RateLimitResource {
    pub id: String,
    pub mode: RateLimitMode,
    qps: f64,
    burst: f64,
    rps: f64,
    nxdomains_ps: f64,
    errors_ps: f64,
    nodata_ps: f64,
    window_secs: f64,
    v4_prefix: u8,
    v6_prefix: u8,
    slip: u32,
    per_shard_cap: usize,
    allowlist: IpPrefixTable,
    shards: [Mutex<BucketShard>; SHARDS],
    hasher: RandomState,
    slip_counter: AtomicU64,
    exceeded_total: AtomicU64,
    rrl_dropped_total: AtomicU64,
    rrl_slipped_total: AtomicU64,
}

impl RateLimitResource {
    pub fn build(cfg: &RateLimitConfig) -> Result<Self> {
        let allowlist = IpPrefixTable::parse_strs(&cfg.allowlist).map_err(|e| {
            RigelError::Config(format!("rate_limit '{}' allowlist: {e}", cfg.id))
        })?;
        // 0 means unlimited for QPS and RRL per-class rates.
        let qps = cfg.qps as f64;
        let burst = if cfg.qps == 0 {
            0.0
        } else {
            cfg.burst.max(cfg.qps).max(1) as f64
        };
        let rps = cfg.responses_per_second as f64;
        let nxdomains_ps = cfg.nxdomains_per_second.unwrap_or(cfg.responses_per_second) as f64;
        let errors_ps = cfg.errors_per_second.unwrap_or(cfg.responses_per_second) as f64;
        let nodata_ps = cfg.nodata_per_second.unwrap_or(cfg.responses_per_second) as f64;
        let window_secs = cfg.window_secs.clamp(1, 60) as f64;
        let max_buckets = cfg.max_buckets.clamp(64, 1_000_000);
        let per_shard_cap = (max_buckets / SHARDS).max(16);

        Ok(Self {
            id: cfg.id.clone(),
            mode: cfg.mode,
            qps,
            burst,
            rps,
            nxdomains_ps,
            errors_ps,
            nodata_ps,
            window_secs,
            v4_prefix: cfg.v4_prefix.min(32),
            v6_prefix: cfg.v6_prefix.min(128),
            slip: cfg.slip,
            per_shard_cap,
            allowlist,
            shards: std::array::from_fn(|_| Mutex::new(BucketShard::default())),
            hasher: RandomState::new(),
            slip_counter: AtomicU64::new(0),
            exceeded_total: AtomicU64::new(0),
            rrl_dropped_total: AtomicU64::new(0),
            rrl_slipped_total: AtomicU64::new(0),
        })
    }

    pub fn evaluate(&self, ctx: &mut QueryContext) -> RateLimitDecision {
        let ip = ctx.ingress.client_ip();
        if self.allowlist.contains(ip) {
            return RateLimitDecision::Pass;
        }
        let prefix = match ip {
            IpAddr::V4(_) => self.v4_prefix,
            IpAddr::V6(_) => self.v6_prefix,
        };
        let subnet = mask_ip(ip, prefix);

        match self.mode {
            RateLimitMode::IngressQps => {
                if self.qps <= 0.0 {
                    return RateLimitDecision::Pass;
                }
                let key = RlKey {
                    subnet,
                    scope: String::new(),
                };
                let idx = (self.hasher.hash_one(&key) as usize) & (SHARDS - 1);
                let exceeded = self.shards[idx]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_exceeded(key, self.qps, self.burst, self.per_shard_cap, Instant::now());
                if exceeded {
                    ctx.client_scoped = true;
                    self.exceeded_total.fetch_add(1, Ordering::Relaxed);
                    RateLimitDecision::ExceededQps
                } else {
                    RateLimitDecision::Pass
                }
            }
            RateLimitMode::UdpRrl => {
                // RRL applies strictly to UDP (TCP/DoT/DoH/DoH3/DoQ are immune to spoofed reflection).
                if ctx.ingress.protocol != Protocol::Udp {
                    return RateLimitDecision::Pass;
                }
                let rcode = ctx.effective_rcode();
                let (cls, rate) = match rcode {
                    ResponseCode::NXDomain => ("nx", self.nxdomains_ps),
                    ResponseCode::ServFail | ResponseCode::Refused | ResponseCode::FormErr => {
                        ("err", self.errors_ps)
                    }
                    ResponseCode::NoError => {
                        let empty_ans = ctx
                            .response
                            .as_ref()
                            .is_some_and(|r| r.answers().is_empty());
                        if empty_ans {
                            ("nodata", self.nodata_ps)
                        } else {
                            ("pos", self.rps)
                        }
                    }
                    _ => ("err", self.errors_ps),
                };
                if rate <= 0.0 {
                    return RateLimitDecision::Pass;
                }
                let qname = ctx.qname_normalized();
                let scope = format!("{cls}:{qname}");
                let key = RlKey { subnet, scope };
                let burst = (rate * self.window_secs).max(1.0);
                let idx = (self.hasher.hash_one(&key) as usize) & (SHARDS - 1);
                let exceeded = self.shards[idx]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_exceeded(key, rate, burst, self.per_shard_cap, Instant::now());
                if !exceeded {
                    return RateLimitDecision::Pass;
                }
                ctx.client_scoped = true;
                self.exceeded_total.fetch_add(1, Ordering::Relaxed);
                if self.slip == 0 {
                    self.rrl_dropped_total.fetch_add(1, Ordering::Relaxed);
                    RateLimitDecision::RrlDrop
                } else if self.slip == 1 {
                    self.rrl_slipped_total.fetch_add(1, Ordering::Relaxed);
                    RateLimitDecision::RrlSlipTc
                } else {
                    let tick = self.slip_counter.fetch_add(1, Ordering::Relaxed);
                    if tick % (self.slip as u64) == 0 {
                        self.rrl_slipped_total.fetch_add(1, Ordering::Relaxed);
                        RateLimitDecision::RrlSlipTc
                    } else {
                        self.rrl_dropped_total.fetch_add(1, Ordering::Relaxed);
                        RateLimitDecision::RrlDrop
                    }
                }
            }
        }
    }

    pub fn stats_json(&self) -> serde_json::Value {
        let active_buckets: usize = self
            .shards
            .iter()
            .map(|s| s.lock().map(|g| g.map.len()).unwrap_or(0))
            .sum();
        serde_json::json!({
            "id": self.id,
            "mode": match self.mode {
                RateLimitMode::IngressQps => "ingress_qps",
                RateLimitMode::UdpRrl => "udp_rrl",
            },
            "v4_prefix": self.v4_prefix,
            "v6_prefix": self.v6_prefix,
            "slip": self.slip,
            "active_buckets": active_buckets,
            "exceeded_total": self.exceeded_total.load(Ordering::Relaxed),
            "rrl_dropped_total": self.rrl_dropped_total.load(Ordering::Relaxed),
            "rrl_slipped_total": self.rrl_slipped_total.load(Ordering::Relaxed),
        })
    }

    pub fn collect_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let id = escape_prom_label(&self.id);
        let _ = writeln!(
            out,
            "rigel_ratelimit_exceeded_total{{id=\"{id}\"}} {}",
            self.exceeded_total.load(Ordering::Relaxed)
        );
        if self.mode == RateLimitMode::UdpRrl {
            let _ = writeln!(
                out,
                "rigel_rrl_dropped_total{{id=\"{id}\"}} {}",
                self.rrl_dropped_total.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "rigel_rrl_slipped_total{{id=\"{id}\"}} {}",
                self.rrl_slipped_total.load(Ordering::Relaxed)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use rigel_core::IngressMeta;
    use rigel_proto::{Message, Query, RecordType, parse_fqdn};

    use super::*;

    #[test]
    fn rrl_honors_arbitrary_v4_v6_masks_and_slip_ratio() {
        let cfg = RateLimitConfig {
            id: "rrl_test".into(),
            name: String::new(),
            mode: RateLimitMode::UdpRrl,
            qps: 10,
            burst: 10,
            responses_per_second: 1,
            nxdomains_per_second: None,
            errors_per_second: None,
            nodata_per_second: None,
            window_secs: 1,
            v4_prefix: 24,
            v6_prefix: 64,
            slip: 2,
            max_buckets: 1024,
            allowlist: vec!["10.0.0.0/8".into()],
        };
        let rl = RateLimitResource::build(&cfg).unwrap();

        let make_ctx = |ip: &str, proto: Protocol| {
            let mut req = Message::new();
            req.add_query(Query::query(parse_fqdn("target.example").unwrap(), RecordType::A));
            let mut ctx = QueryContext::new(
                IngressMeta::simple("udp0", SocketAddr::new(ip.parse().unwrap(), 53000), proto),
                req.clone(),
            );
            ctx.set_response(rigel_proto::make_response(&req, ResponseCode::NoError));
            ctx
        };

        // Two different hosts in same /64 share one RRL bucket!
        assert_eq!(rl.evaluate(&mut make_ctx("2001:db8:abcd:1::1", Protocol::Udp)), RateLimitDecision::Pass);
        let d2 = rl.evaluate(&mut make_ctx("2001:db8:abcd:1::99", Protocol::Udp));
        let d3 = rl.evaluate(&mut make_ctx("2001:db8:abcd:1::aa", Protocol::Udp));
        assert!(matches!(d2, RateLimitDecision::RrlSlipTc));
        assert!(matches!(d3, RateLimitDecision::RrlDrop));

        // Different /64 gets its own bucket.
        assert_eq!(rl.evaluate(&mut make_ctx("2001:db8:abcd:2::1", Protocol::Udp)), RateLimitDecision::Pass);
        // TCP always bypasses UDP RRL.
        assert_eq!(rl.evaluate(&mut make_ctx("2001:db8:abcd:1::1", Protocol::Tcp)), RateLimitDecision::Pass);
        // Allowlist bypasses RRL.
        assert_eq!(rl.evaluate(&mut make_ctx("10.1.2.3", Protocol::Udp)), RateLimitDecision::Pass);
    }

    #[test]
    fn rate_limit_zero_means_unlimited() {
        let mut cfg = RateLimitConfig {
            id: "rl_zero".into(),
            name: String::new(),
            mode: RateLimitMode::IngressQps,
            qps: 0,
            burst: 0,
            responses_per_second: 0,
            nxdomains_per_second: Some(0),
            errors_per_second: Some(0),
            nodata_per_second: Some(0),
            window_secs: 5,
            v4_prefix: 24,
            v6_prefix: 64,
            slip: 0,
            max_buckets: 1024,
            allowlist: vec![],
        };
        let make_ctx = || {
            let mut req = Message::new();
            req.add_query(Query::query(parse_fqdn("a.example").unwrap(), RecordType::A));
            let mut ctx = QueryContext::new(
                IngressMeta::simple("udp0", SocketAddr::from(([198, 51, 100, 9], 53000)), Protocol::Udp),
                req.clone(),
            );
            ctx.set_response(rigel_proto::make_response(&req, ResponseCode::NoError));
            ctx
        };

        let rl_qps = RateLimitResource::build(&cfg).unwrap();
        for _ in 0..50 {
            assert_eq!(rl_qps.evaluate(&mut make_ctx()), RateLimitDecision::Pass);
        }

        cfg.mode = RateLimitMode::UdpRrl;
        let rl_rrl = RateLimitResource::build(&cfg).unwrap();
        for _ in 0..50 {
            assert_eq!(rl_rrl.evaluate(&mut make_ctx()), RateLimitDecision::Pass);
        }
    }
}
