//! Dual-stack DNS listeners (UDP/TCP/DoT/DoH/DoQ) and upstream transports
//! with persistent zero-downtime listener management across hot reloads.

pub mod listener;
pub mod tls;
pub mod upstream;

pub use listener::{ListenerHost, PreparedListenerSync};
pub use upstream::{
    UpstreamConfig, UpstreamMetricsSnapshot, UpstreamTransport, probe_http_egress_ip,
};
