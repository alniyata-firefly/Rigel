use std::any::Any;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use rigel_core::{
    ActionPlugin, BuiltPlugin, CatalogField, DependencyEdge, ExecStep, IngressMeta, NextStep,
    PluginCategory, PluginFactory, PluginInitCtx, PluginMeta, PluginRegistry, PluginSpec, Protocol,
    QueryContext, Result, RigelError, escape_prom_label,
};
use rigel_proto::{
    Message, Query, RecordType, ResponseCode, ResponseDisposition, classify_response, parse_fqdn,
};
use serde::Deserialize;
use tokio::sync::Notify;
use tracing::{info, warn};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_acceptable_fallback_reply(ctx: &QueryContext) -> bool {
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

// ============================================================================
// 1. health_fallback (auto failover + probe backoff + manual mode + stash)
// ============================================================================

const MODE_AUTO: u8 = 0;
const MODE_FORCE_PRIMARY: u8 = 1;
const MODE_FORCE_SECONDARY: u8 = 2;

#[derive(Debug, Deserialize)]
struct HealthFallbackArgs {
    primary: String,
    secondary: String,
    #[serde(default = "default_failure_threshold")]
    failure_threshold: u32,
    #[serde(default = "default_recovery_successes")]
    recovery_successes: u32,
    #[serde(default = "default_probe_interval")]
    probe_interval_secs: u64,
    #[serde(default = "default_max_backoff")]
    max_backoff_secs: u64,
    #[serde(default = "default_probe_domain")]
    probe_domain: String,
    #[serde(default = "default_probe_qtype")]
    probe_qtype: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    /// Defaults to `true` so degraded fallback traffic never pollutes normal secondary cache.
    #[serde(default = "default_true")]
    bypass_secondary_cache: bool,
}

fn default_failure_threshold() -> u32 {
    3
}
fn default_recovery_successes() -> u32 {
    2
}
fn default_probe_interval() -> u64 {
    15
}
fn default_max_backoff() -> u64 {
    120
}
fn default_probe_domain() -> String {
    "www.gstatic.com".into()
}
fn default_probe_qtype() -> String {
    "A".into()
}
fn default_timeout_ms() -> u64 {
    3000
}
fn default_true() -> bool {
    true
}

#[derive(Debug)]
pub struct HealthFallbackAction {
    tag: String,
    primary_tag: String,
    secondary_tag: String,
    primary: Arc<dyn ActionPlugin>,
    secondary: Arc<dyn ActionPlugin>,
    failure_threshold: u32,
    recovery_successes: u32,
    probe_interval_secs: u64,
    max_backoff_secs: u64,
    probe_domain: String,
    probe_qtype: RecordType,
    timeout: Duration,
    bypass_secondary_cache: bool,
    mode: Arc<AtomicU8>,
    degraded: Arc<AtomicBool>,
    consecutive_failures: Arc<AtomicU32>,
    consecutive_probe_ok: Arc<AtomicU32>,
    last_transition_unix: Arc<AtomicU64>,
    last_probe_unix: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl HealthFallbackAction {
    pub fn is_degraded(&self) -> bool {
        match self.mode.load(Ordering::Acquire) {
            MODE_FORCE_PRIMARY => false,
            MODE_FORCE_SECONDARY => true,
            _ => self.degraded.load(Ordering::Acquire),
        }
    }

    pub fn raw_degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    pub fn mode_string(&self) -> String {
        match self.mode.load(Ordering::Acquire) {
            MODE_FORCE_PRIMARY => "force_primary".into(),
            MODE_FORCE_SECONDARY => "force_secondary".into(),
            _ => "auto".into(),
        }
    }

    pub fn set_mode(&self, mode: &str) -> Result<serde_json::Value> {
        let code = match mode.trim().to_ascii_lowercase().as_str() {
            "auto" => MODE_AUTO,
            "force_primary" => MODE_FORCE_PRIMARY,
            "force_secondary" => MODE_FORCE_SECONDARY,
            other => {
                return Err(RigelError::Config(format!(
                    "health_fallback mode must be auto/force_primary/force_secondary, got '{other}'"
                )));
            }
        };
        self.mode.store(code, Ordering::Release);
        self.last_transition_unix.store(unix_now(), Ordering::Relaxed);
        info!(tag = %self.tag, mode = %self.mode_string(), "health_fallback mode updated");
        Ok(self.status())
    }

    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "tag": self.tag,
            "primary": self.primary_tag,
            "secondary": self.secondary_tag,
            "mode": self.mode_string(),
            "degraded": self.is_degraded(),
            "auto_degraded": self.degraded.load(Ordering::Acquire),
            "consecutive_failures": self.consecutive_failures.load(Ordering::Relaxed),
            "failure_threshold": self.failure_threshold,
            "consecutive_probe_ok": self.consecutive_probe_ok.load(Ordering::Relaxed),
            "recovery_successes": self.recovery_successes,
            "last_transition_unix": self.last_transition_unix.load(Ordering::Relaxed),
            "last_probe_unix": self.last_probe_unix.load(Ordering::Relaxed),
            "last_error": self.last_error.lock().ok().and_then(|g| g.clone()),
        })
    }

    fn record_primary_failure(&self, reason: String) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(reason);
        }
        let fails = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        self.consecutive_probe_ok.store(0, Ordering::Relaxed);
        if fails >= self.failure_threshold && !self.degraded.swap(true, Ordering::AcqRel) {
            self.last_transition_unix.store(unix_now(), Ordering::Relaxed);
            warn!(
                tag = %self.tag,
                primary = %self.primary_tag,
                secondary = %self.secondary_tag,
                fails,
                "health_fallback switched to secondary (degraded)"
            );
        }
    }

    fn record_primary_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    async fn run_probe(
        primary: &Arc<dyn ActionPlugin>,
        domain: &str,
        qtype: RecordType,
        timeout: Duration,
    ) -> Result<()> {
        let mut req = Message::new();
        req.set_id(0xBEEF);
        req.set_recursion_desired(true);
        req.add_query(Query::query(parse_fqdn(domain)?, qtype));
        let ingress = IngressMeta::simple(
            "health_probe",
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Protocol::Udp,
        );
        let mut ctx = QueryContext::new(ingress, req);
        ctx.bypass_cache = true;
        ctx.single_upstream_probe = true;

        match tokio::time::timeout(timeout, primary.execute(&mut ctx, None)).await {
            Ok(Ok(_)) => match ctx.response.as_ref() {
                Some(resp)
                    if !matches!(
                        resp.response_code(),
                        ResponseCode::ServFail | ResponseCode::Refused
                    ) =>
                {
                    Ok(())
                }
                Some(resp) => Err(RigelError::Network(format!(
                    "probe returned {}",
                    resp.response_code()
                ))),
                None => Err(RigelError::Network("probe produced empty response".into())),
            },
            Ok(Err(e)) => Err(e),
            Err(_) => Err(RigelError::Network("probe timed out".into())),
        }
    }
}

#[async_trait]
impl ActionPlugin for HealthFallbackAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "health_fallback"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn start(&self) -> Result<()> {
        self.running.store(true, Ordering::Release);
        let tag = self.tag.clone();
        let primary = self.primary.clone();
        let domain = self.probe_domain.clone();
        let qtype = self.probe_qtype;
        let timeout = self.timeout;
        let base_secs = self.probe_interval_secs.clamp(5, 600);
        let max_secs = self.max_backoff_secs.max(base_secs);
        let recovery_needed = self.recovery_successes.max(1);
        let degraded = self.degraded.clone();
        let consecutive_failures = self.consecutive_failures.clone();
        let consecutive_probe_ok = self.consecutive_probe_ok.clone();
        let last_transition = self.last_transition_unix.clone();
        let last_probe = self.last_probe_unix.clone();
        let last_error = self.last_error.clone();
        let running = self.running.clone();
        let stop = self.stop_notify.clone();

        tokio::spawn(async move {
            let mut backoff_secs = base_secs;
            while running.load(Ordering::Acquire) {
                let wait = if degraded.load(Ordering::Acquire) {
                    Duration::from_secs(backoff_secs)
                } else {
                    Duration::from_secs(base_secs)
                };
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(wait) => {}
                }
                if !running.load(Ordering::Acquire) {
                    break;
                }
                if !degraded.load(Ordering::Acquire) {
                    backoff_secs = base_secs;
                    continue;
                }
                last_probe.store(unix_now(), Ordering::Relaxed);
                match Self::run_probe(&primary, &domain, qtype, timeout).await {
                    Ok(()) => {
                        backoff_secs = base_secs;
                        let ok_count = consecutive_probe_ok.fetch_add(1, Ordering::AcqRel) + 1;
                        if ok_count >= recovery_needed {
                            degraded.store(false, Ordering::Release);
                            consecutive_failures.store(0, Ordering::Relaxed);
                            consecutive_probe_ok.store(0, Ordering::Relaxed);
                            last_transition.store(unix_now(), Ordering::Relaxed);
                            if let Ok(mut g) = last_error.lock() {
                                *g = None;
                            }
                            info!(tag = %tag, "health_fallback primary recovered");
                        }
                    }
                    Err(e) => {
                        consecutive_probe_ok.store(0, Ordering::Relaxed);
                        if let Ok(mut g) = last_error.lock() {
                            *g = Some(e.to_string());
                        }
                        backoff_secs = (backoff_secs.saturating_mul(2)).min(max_secs);
                    }
                }
            }
        });
        Ok(())
    }

    async fn stop(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        if self.is_degraded() {
            let prev_bypass = ctx.bypass_cache;
            if self.bypass_secondary_cache {
                ctx.bypass_cache = true;
            }
            let res = self.secondary.execute(ctx, None).await;
            ctx.bypass_cache = prev_bypass;
            return res;
        }

        // Execute primary on a forked context so partial mutations never leak into secondary on failure.
        let mut p_ctx = ctx.fork_for_subquery(ctx.request.clone());
        let res = tokio::time::timeout(self.timeout, self.primary.execute(&mut p_ctx, None)).await;
        match res {
            Ok(Ok(step)) => {
                if is_acceptable_fallback_reply(&p_ctx) {
                    if !p_ctx.cache_hit {
                        self.record_primary_success();
                    }
                    ctx.merge_from_branch(p_ctx);
                    return Ok(step);
                }
                if !p_ctx.cache_hit {
                    self.record_primary_failure("primary returned SERVFAIL/REFUSED".into());
                }
            }
            Ok(Err(e)) => {
                // Off-path UDP spoof mismatch must NOT trip the circuit breaker (BIND 9 rule).
                if !p_ctx.cache_hit && !e.is_spoof_mismatch() {
                    self.record_primary_failure(e.to_string());
                }
            }
            Err(_) => {
                if !p_ctx.cache_hit {
                    self.record_primary_failure(format!(
                        "primary timed out after {}ms",
                        self.timeout.as_millis()
                    ));
                }
            }
        }

        // Primary failed on this query -> fall back cleanly to secondary without polluted state.
        let prev_bypass = ctx.bypass_cache;
        if self.bypass_secondary_cache {
            ctx.bypass_cache = true;
        }
        let res = self.secondary.execute(ctx, None).await;
        ctx.bypass_cache = prev_bypass;
        res
    }

    fn collect_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let _ = writeln!(
            out,
            "rigel_failover_degraded{{tag=\"{}\"}} {}",
            escape_prom_label(&self.tag),
            if self.is_degraded() { 1 } else { 0 }
        );
    }

    fn status_json(&self) -> Option<serde_json::Value> {
        Some(self.status())
    }
}

struct HealthFallbackFactory;
impl PluginFactory for HealthFallbackFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "health_fallback".into(),
            name_zh: "健康探测与故障切换 (health_fallback)".into(),
            category: PluginCategory::Action,
            group_zh: "上游与高可用".into(),
            description_zh: "主链路连续失败自动切至备用链路，后台指数退避探测恢复后自动回切，默认隔离备用缓存并支持热重载状态保留。".into(),
            default_args: serde_json::json!({
                "primary": "foreign_forward",
                "secondary": "cn_degraded_seq",
                "failure_threshold": 3,
                "recovery_successes": 2,
                "probe_interval_secs": 15,
                "max_backoff_secs": 120,
                "probe_domain": "www.gstatic.com",
                "timeout_ms": 3000,
                "bypass_secondary_cache": true
            }),
            fields: vec![
                CatalogField {
                    key: "primary".into(),
                    label: "主链路动作".into(),
                    kind: "plugin_ref".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("foreign_forward".into()),
                },
                CatalogField {
                    key: "secondary".into(),
                    label: "备用链路动作".into(),
                    kind: "plugin_ref".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("cn_degraded_seq".into()),
                },
                CatalogField {
                    key: "failure_threshold".into(),
                    label: "触发切备连续失败次数".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("3".into()),
                },
                CatalogField {
                    key: "probe_domain".into(),
                    label: "恢复探测域名".into(),
                    kind: "string".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("www.gstatic.com".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: HealthFallbackArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("health_fallback '{}': {e}", spec.tag)))?;
        Ok(vec![
            DependencyEdge {
                source: spec.tag.clone(),
                field: "primary".into(),
                target: args.primary.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Action,
            },
            DependencyEdge {
                source: spec.tag.clone(),
                field: "secondary".into(),
                target: args.secondary.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Action,
            },
        ])
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: HealthFallbackArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("health_fallback '{}': {e}", spec.tag)))?;
        let primary_tag = args.primary.trim_start_matches('$').to_string();
        let secondary_tag = args.secondary.trim_start_matches('$').to_string();
        let primary = ctx.action(&primary_tag)?;
        let secondary = ctx.action(&secondary_tag)?;
        let probe_qtype = args
            .probe_qtype
            .to_ascii_uppercase()
            .parse::<RecordType>()
            .unwrap_or(RecordType::A);
        let initial_mode = match ctx
            .reload_stash
            .failover_modes
            .get(&spec.tag)
            .map(String::as_str)
        {
            Some("force_primary") => MODE_FORCE_PRIMARY,
            Some("force_secondary") => MODE_FORCE_SECONDARY,
            _ => MODE_AUTO,
        };
        let initial_degraded = ctx
            .reload_stash
            .failover_degraded
            .get(&spec.tag)
            .copied()
            .unwrap_or(false);

        Ok(BuiltPlugin::Action(Arc::new(HealthFallbackAction {
            tag: spec.tag.clone(),
            primary_tag,
            secondary_tag,
            primary,
            secondary,
            failure_threshold: args.failure_threshold.clamp(1, 50),
            recovery_successes: args.recovery_successes.clamp(1, 20),
            probe_interval_secs: args.probe_interval_secs.clamp(5, 600),
            max_backoff_secs: args.max_backoff_secs.clamp(10, 3600),
            probe_domain: args.probe_domain,
            probe_qtype,
            timeout: Duration::from_millis(args.timeout_ms.clamp(200, 30_000)),
            bypass_secondary_cache: args.bypass_secondary_cache,
            mode: Arc::new(AtomicU8::new(initial_mode)),
            degraded: Arc::new(AtomicBool::new(initial_degraded)),
            consecutive_failures: Arc::new(AtomicU32::new(0)),
            consecutive_probe_ok: Arc::new(AtomicU32::new(0)),
            last_transition_unix: Arc::new(AtomicU64::new(0)),
            last_probe_unix: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })))
    }
}

// ============================================================================
// 2. fallback (stateless latency threshold fallback — panic-free future state)
// ============================================================================

#[derive(Debug, Deserialize)]
struct FallbackArgs {
    primary: String,
    secondary: String,
    #[serde(default = "default_threshold_ms")]
    threshold_ms: u64,
}
fn default_threshold_ms() -> u64 {
    500
}

#[derive(Debug)]
struct FallbackAction {
    tag: String,
    primary: Arc<dyn ActionPlugin>,
    secondary: Arc<dyn ActionPlugin>,
    threshold: Duration,
}

#[async_trait]
impl ActionPlugin for FallbackAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "fallback"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn execute(&self, ctx: &mut QueryContext, _next: Option<NextStep>) -> Result<ExecStep> {
        let primary = self.primary.clone();
        let mut p_ctx = ctx.fork_for_subquery(ctx.request.clone());
        let p_fut = async move {
            let res = primary.execute(&mut p_ctx, None).await;
            (res, p_ctx)
        };
        tokio::pin!(p_fut);

        // If threshold > 0, wait up to threshold for primary first.
        // CRITICAL: if primary finishes within threshold (even with Err or SERVFAIL),
        // `p_fut` is COMPLETED and MUST NEVER be polled again!
        if !self.threshold.is_zero() {
            match tokio::time::timeout(self.threshold, &mut p_fut).await {
                Ok((Ok(step), p_ctx)) if is_acceptable_fallback_reply(&p_ctx) => {
                    ctx.merge_from_branch(p_ctx);
                    return Ok(step);
                }
                Ok((p_res, p_ctx)) => {
                    // Primary already completed with unacceptable reply or error -> invoke secondary directly.
                    let mut s_ctx = ctx.fork_for_subquery(ctx.request.clone());
                    match self.secondary.execute(&mut s_ctx, None).await {
                        Ok(step) if is_acceptable_fallback_reply(&s_ctx) => {
                            ctx.merge_from_branch(s_ctx);
                            return Ok(step);
                        }
                        Ok(step) if s_ctx.has_response() => {
                            ctx.merge_from_branch(s_ctx);
                            return Ok(step);
                        }
                        _ => {
                            if let Ok(step) = p_res
                                && p_ctx.has_response()
                            {
                                ctx.merge_from_branch(p_ctx);
                                return Ok(step);
                            }
                            return p_res.and_then(|_| {
                                Err(RigelError::Network(format!(
                                    "fallback '{}' both primary and secondary failed",
                                    self.tag
                                )))
                            });
                        }
                    }
                }
                Err(_) => {
                    // Threshold elapsed and `p_fut` is still Pending -> safe to race below.
                }
            }
        }

        // Primary is still Pending (or threshold == 0): race primary against secondary.
        let secondary = self.secondary.clone();
        let mut s_ctx = ctx.fork_for_subquery(ctx.request.clone());
        let s_fut = async move {
            let res = secondary.execute(&mut s_ctx, None).await;
            (res, s_ctx)
        };
        tokio::pin!(s_fut);

        tokio::select! {
            (p_res, p_ctx) = &mut p_fut => {
                if let Ok(step) = p_res && is_acceptable_fallback_reply(&p_ctx) {
                    ctx.merge_from_branch(p_ctx);
                    return Ok(step);
                }
                let (s_res, s_ctx) = s_fut.await;
                if let Ok(step) = s_res && s_ctx.has_response() {
                    ctx.merge_from_branch(s_ctx);
                    return Ok(step);
                }
                if let Ok(step) = p_res && p_ctx.has_response() {
                    ctx.merge_from_branch(p_ctx);
                    return Ok(step);
                }
                s_res
            }
            (s_res, s_ctx) = &mut s_fut => {
                if let Ok(step) = s_res && is_acceptable_fallback_reply(&s_ctx) {
                    ctx.merge_from_branch(s_ctx);
                    return Ok(step);
                }
                let (p_res, p_ctx) = p_fut.await;
                if let Ok(step) = p_res && p_ctx.has_response() {
                    ctx.merge_from_branch(p_ctx);
                    return Ok(step);
                }
                if let Ok(step) = s_res && s_ctx.has_response() {
                    ctx.merge_from_branch(s_ctx);
                    return Ok(step);
                }
                p_res
            }
        }
    }
}

struct FallbackFactory;
impl PluginFactory for FallbackFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "fallback".into(),
            name_zh: "延迟阈值回退 (fallback)".into(),
            category: PluginCategory::Action,
            group_zh: "上游与高可用".into(),
            description_zh: "无状态超时补发：主链路超过阈值毫秒（支持 0ms 立即并发）或返回无效结果时并发补发备用链路，取先到有效响应。".into(),
            default_args: serde_json::json!({
                "primary": "primary_forward",
                "secondary": "backup_forward",
                "threshold_ms": 500
            }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: FallbackArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("fallback '{}': {e}", spec.tag)))?;
        Ok(vec![
            DependencyEdge {
                source: spec.tag.clone(),
                field: "primary".into(),
                target: args.primary.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Action,
            },
            DependencyEdge {
                source: spec.tag.clone(),
                field: "secondary".into(),
                target: args.secondary.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Action,
            },
        ])
    }
    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: FallbackArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("fallback '{}': {e}", spec.tag)))?;
        Ok(BuiltPlugin::Action(Arc::new(FallbackAction {
            tag: spec.tag.clone(),
            primary: ctx.action(args.primary.trim_start_matches('$'))?,
            secondary: ctx.action(args.secondary.trim_start_matches('$'))?,
            threshold: Duration::from_millis(args.threshold_ms.min(10_000)),
        })))
    }
}

// ============================================================================
// 3. load_balance (weighted round-robin across target actions)
// ============================================================================

#[derive(Debug, Deserialize)]
struct LbTarget {
    tag: String,
    #[serde(default = "default_weight")]
    weight: u32,
}
fn default_weight() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
struct LoadBalanceArgs {
    targets: Vec<LbTarget>,
}

#[derive(Debug)]
struct LoadBalanceAction {
    tag: String,
    ring: Vec<Arc<dyn ActionPlugin>>,
    cursor: AtomicU64,
}

#[async_trait]
impl ActionPlugin for LoadBalanceAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "load_balance"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep> {
        let idx = (self.cursor.fetch_add(1, Ordering::Relaxed) as usize) % self.ring.len();
        self.ring[idx].execute(ctx, next).await
    }
}

struct LoadBalanceFactory;
impl PluginFactory for LoadBalanceFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "load_balance".into(),
            name_zh: "加权负载均衡 (load_balance)".into(),
            category: PluginCategory::Action,
            group_zh: "上游与高可用".into(),
            description_zh: "按权重轮询将查询流量分发到多个上游动作实例。".into(),
            default_args: serde_json::json!({
                "targets": [
                    { "tag": "forward_a", "weight": 2 },
                    { "tag": "forward_b", "weight": 1 }
                ]
            }),
            fields: vec![],
            supports_inline_rule: false,
        }
    }
    fn dependencies(&self, spec: &PluginSpec) -> Result<Vec<DependencyEdge>> {
        let args: LoadBalanceArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("load_balance '{}': {e}", spec.tag)))?;
        Ok(args
            .targets
            .into_iter()
            .map(|t| DependencyEdge {
                source: spec.tag.clone(),
                field: "targets".into(),
                target: t.tag.trim_start_matches('$').to_string(),
                expected_category: PluginCategory::Action,
            })
            .collect())
    }
    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: LoadBalanceArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("load_balance '{}': {e}", spec.tag)))?;
        let mut ring = Vec::new();
        for t in args.targets {
            let act = ctx.action(t.tag.trim_start_matches('$'))?;
            for _ in 0..t.weight.clamp(1, 32) {
                ring.push(act.clone());
            }
        }
        if ring.is_empty() {
            return Err(RigelError::Config(format!(
                "load_balance '{}' requires at least one target",
                spec.tag
            )));
        }
        Ok(BuiltPlugin::Action(Arc::new(LoadBalanceAction {
            tag: spec.tag.clone(),
            ring,
            cursor: AtomicU64::new(0),
        })))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(HealthFallbackFactory));
    registry.register(Arc::new(FallbackFactory));
    registry.register(Arc::new(LoadBalanceFactory));
}
