//! Core runtime, atomic plugin contracts, dependency graph validation,
//! zero-downtime ArcSwap hot reload, and observability primitives for Rigel.

pub mod config;
pub mod context;
pub mod error;
pub mod plugin;
pub mod runtime;
pub mod telemetry;

pub use config::{
    AnyPolicy, ApiAuthConfig, ApiConfig, ListenerConfig, PluginSpec, RigelConfig, ServerConfig,
    load_config_file, parse_config_str,
};
pub use context::{ExecStep, IngressMeta, Protocol, QueryContext, TraceEvent};
pub use error::{Result, RigelError};
pub use plugin::{
    ActionPlugin, BuiltPlugin, CatalogField, DependencyEdge, DependencyGraph, NextStep,
    PluginCategory, PluginFactory, PluginInitCtx, PluginMeta, PluginRegistry, ReloadStash,
    RulePlugin, SequenceFlowReport,
};
pub use runtime::{DnsReply, PreparedReload, ReloadState, Runtime, RuntimeManager};
pub use telemetry::{
    LogBuffer, LogEntry, RingLogLayer, ServerStats, escape_prom_label, global_log_buffer,
};
