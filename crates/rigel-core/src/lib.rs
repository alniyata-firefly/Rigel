//! Rigel 0.1.0 core: 3-layer declarative config schema, precompiled condition engine,
//! 8-node DAG validator, zero-downtime ArcSwap runtime, and observability primitives.

pub mod condition;
pub mod config;
pub mod context;
pub mod dag;
pub mod engine;
pub mod error;
pub mod runtime;
pub mod telemetry;

pub use condition::{CompiledPredicate, ResourceLookup, collect_condition_refs, parse_ptr_ip};
pub use config::{
    AdBlockConfig, AnyPolicy, ApiAuthConfig, ApiConfig, ApiTokenConfig, CONFIG_SCHEMA_VERSION,
    CacheConfig, ConditionExpr, DomainSetConfig, DomainSetKind, EcsTransformConfig,
    EgressProbeConfig, FilterRdataTransformConfig, IpSetConfig, LeafCondition, ListenerConfig,
    LocalDnsConfig,
    LocalRrConfig, LogConfig, LogStoreConfig, NodeConfig, NodePosition, OptimizerConfig,
    QueryHealthConfig, RateLimitConfig, RateLimitMode, RemoteLogReaderConfig,
    RemoteLogTargetConfig, ResourcesConfig,
    RigelConfig, ServerConfig, SubscriptionSource, SwitchCase, UpstreamGroupConfig,
    UpstreamServerConfig, WeightedUpstreamRef, WorkflowConfig, WorkflowEdge, WorkflowNode,
    config_version, load_config_file, parse_config_str,
};
pub use context::{IngressMeta, Protocol, QueryContext, QueryRecord, TraceHop};
pub use dag::{SchemaCatalog, ValidationReport, WorkflowReport, build_schema_catalog, validate_config_graph};
pub use engine::{DnsEngine, EngineBuilder, ReloadStash};
pub use error::{Result, RigelError};
pub use runtime::{DnsReply, PreparedReload, ReloadState, Runtime, RuntimeManager};
pub use telemetry::{
    DeviceNameResolver, LogBuffer, LogEntry, OverviewStatsSnapshot, RingLogLayer, ServerStats,
    TimeSeriesPoint, TimeSeriesSnapshot, TopItem, escape_prom_label, global_log_buffer,
};
