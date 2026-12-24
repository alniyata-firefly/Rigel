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
use crate::dag::{ValidationReport, validate_config_graph};
use crate::engine::{DnsEngine, EngineBuilder, ReloadStash};
use crate::error::{Result, RigelError};
use crate::telemetry::{InflightGuard, ServerStats};

/// Reply returned by the fast-path runtime handler.
pub enum DnsReply {
    /// Pre-encoded DNS wire payload (e.g. zero-AST cache fast path).
    Wire { bytes: Vec<u8>, rcode: ResponseCode },
    /// Structured DNS message to be encoded for the active transport.
    Message(Message),
    /// Explicitly dropped response (e.g. UDP RRL silent drop or `Respond(drop)`).
    Drop,
}

impl DnsReply {
    pub fn rcode(&self) -> ResponseCode {
        match self {
            Self::Wire { rcode, .. } => *rcode,
            Self::Message(m) => m.response_code(),
            Self::Drop => ResponseCode::Refused,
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
            Self::Drop => {
                let mut m = Message::new();
                m.set_response_code(ResponseCode::Refused);
                m
            }
        }
    }
}

/// Immutable live runtime snapshot swapped atomically on hot reload.
pub struct Runtime {
    pub config: RigelConfig,
    pub raw_config: String,
    pub version: String,
    pub validation: ValidationReport,
    pub engine: Arc<dyn DnsEngine>,
    pub stats: Arc<ServerStats>,
}

impl Runtime {
    pub async fn build(
        raw_config: String,
        config: RigelConfig,
        builder: &dyn EngineBuilder,
        stash: &ReloadStash,
        stats: Arc<ServerStats>,
    ) -> Result<Self> {
        let validation = validate_config_graph(&config)?;
        for warning in &validation.warnings {
            warn!(warning = %warning, "workflow validation warning");
        }
        let engine = builder.build(&config, &validation, stash, stats.clone())?;
        engine.start().await?;
        let version = config_version(&raw_config);
        Ok(Self {
            config,
            raw_config,
            version,
            validation,
            engine,
            stats,
        })
    }

    pub async fn stop_all(&self) {
        self.engine.stop().await;
    }

    pub async fn handle_dns_reply(
        &self,
        workflow_id: &str,
        ingress: IngressMeta,
        request: Message,
        allow_wire_fastpath: bool,
    ) -> DnsReply {
        let start = Instant::now();
        let mut inflight = InflightGuard::new(&self.stats);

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
        if let Some(dev) = self.stats.resolve_device_name(ctx.ingress.client_ip()) {
            ctx.device_name = Some(Arc::from(dev.as_str()));
        }

        match self.engine.execute_workflow(workflow_id, &mut ctx).await {
            Ok(()) => {
                if ctx.drop_response {
                    inflight.finish_with_rcode(start.elapsed(), &ctx, ResponseCode::Refused, false);
                    return DnsReply::Drop;
                }
                if ctx.response.is_none()
                    && let Some(wire) = ctx.wire_response.take()
                {
                    let rcode = ctx.wire_rcode.unwrap_or(ResponseCode::NoError);
                    inflight.finish_with_rcode(start.elapsed(), &ctx, rcode, false);
                    return DnsReply::Wire { bytes: wire, rcode };
                }
                let mut resp = ctx
                    .response
                    .take()
                    .unwrap_or_else(|| make_response(&request, ResponseCode::NoError));
                finalize_response(&request, &mut resp);
                if let Some((aa, ra)) = ctx.authoritative_flags {
                    resp.set_authoritative(aa);
                    resp.set_recursion_available(ra);
                }
                inflight.finish_with_rcode(start.elapsed(), &ctx, resp.response_code(), false);
                DnsReply::Message(resp)
            }
            Err(err) => {
                warn!(workflow = %workflow_id, error = %err, "workflow execution failed");
                let mut resp = make_response(&request, ResponseCode::ServFail);
                set_ede(&mut resp, 23, Some("workflow execution error"));
                finalize_response(&request, &mut resp);
                inflight.finish_with_rcode(start.elapsed(), &ctx, resp.response_code(), true);
                DnsReply::Message(resp)
            }
        }
    }

    pub async fn handle_dns(
        &self,
        workflow_id: &str,
        ingress: IngressMeta,
        request: Message,
    ) -> Message {
        self.handle_dns_reply(workflow_id, ingress, request, false)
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

pub struct PreparedReload {
    pub runtime: Arc<Runtime>,
    old: Arc<Runtime>,
}

/// Owns the live `ArcSwap<Runtime>` and performs 2-phase zero-downtime hot reloads.
pub struct RuntimeManager {
    config_path: PathBuf,
    builder: Arc<dyn EngineBuilder>,
    current: ArcSwap<Runtime>,
    reload_lock: Mutex<()>,
    reload_state: std::sync::Mutex<ReloadState>,
    started_at: Instant,
}

impl RuntimeManager {
    pub async fn initialize(
        config_path: PathBuf,
        builder: Arc<dyn EngineBuilder>,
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
        let runtime = Runtime::build(raw, cfg, builder.as_ref(), &stash, stats).await?;
        let version = runtime.version.clone();

        Ok(Arc::new(Self {
            config_path,
            builder,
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
        }))
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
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

    pub fn validate_raw(&self, content: &str) -> Result<(RigelConfig, ValidationReport)> {
        let cfg = parse_config_str(content)?;
        let report = validate_config_graph(&cfg)?;
        self.builder.dry_run_validate(&cfg, &report)?;
        Ok((cfg, report))
    }

    pub async fn lock_reload(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.lock().await
    }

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
        old.engine.export_stash(&mut stash);
        match Runtime::build(raw, cfg, self.builder.as_ref(), &stash, old.stats.clone()).await {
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

    pub async fn commit_reload_locked(&self, prepared: PreparedReload) -> ReloadState {
        let new_version = prepared.runtime.version.clone();
        self.current.store(prepared.runtime);
        info!(version = %new_version, "zero-downtime runtime swap complete");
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
