use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::context::Protocol;
use crate::error::{Result, RigelError};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RigelConfig {
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub api: Option<ApiConfig>,
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    #[serde(default)]
    pub plugins: Vec<PluginSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnyPolicy {
    /// BIND 9 9.21.29 default: refuse ANY queries with EDE 21 (NotSupported).
    #[default]
    Refuse,
    /// RFC 8482 style: reply empty TC=1 on UDP to force TCP, and send outbound ANY over TCP.
    UdpTc,
    /// Allow ANY queries through the pipeline (outbound still forced over TCP).
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default)]
    pub any_policy: AnyPolicy,
    #[serde(default = "default_max_inflight_queries")]
    pub max_inflight_queries: usize,
    #[serde(default = "default_max_outbound_inflight")]
    pub max_outbound_inflight: usize,
    #[serde(default)]
    pub bootstrap_dns: Vec<String>,
    #[serde(default = "default_true")]
    pub block_non_in_recursion: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            any_policy: AnyPolicy::Refuse,
            max_inflight_queries: default_max_inflight_queries(),
            max_outbound_inflight: default_max_outbound_inflight(),
            bootstrap_dns: Vec::new(),
            block_non_in_recursion: true,
        }
    }
}

fn default_max_inflight_queries() -> usize {
    4096
}

fn default_max_outbound_inflight() -> usize {
    2048
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    pub listen: String,
    #[serde(default)]
    pub auth: Option<ApiAuthConfig>,
    #[serde(default)]
    pub webui_root: Option<String>,
    #[serde(default)]
    pub cors_origins: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApiAuthConfig {
    Basic { username: String, password: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListenerConfig {
    pub tag: String,
    pub protocol: Protocol,
    pub listen: String,
    pub entry: String,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default)]
    pub url_path: Option<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub udp_workers: Option<usize>,
    #[serde(default)]
    pub max_conns: Option<usize>,
    #[serde(default)]
    pub max_conns_per_ip: Option<usize>,
    #[serde(default)]
    pub pad_encrypted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSpec {
    pub tag: String,
    #[serde(rename = "type")]
    pub plugin_type: String,
    #[serde(default)]
    pub args: serde_json::Value,
}

pub fn config_version(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn parse_config_str(content: &str) -> Result<RigelConfig> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(RigelError::Config("configuration is empty".into()));
    }
    let cfg: RigelConfig = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)
            .map_err(|e| RigelError::Config(format!("invalid JSON configuration: {e}")))?
    } else {
        serde_yaml_ng::from_str(trimmed)
            .map_err(|e| RigelError::Config(format!("invalid YAML configuration: {e}")))?
    };

    // Validate security-critical configuration invariants.
    if let Some(api) = &cfg.api
        && let Some(ApiAuthConfig::Basic { username, password }) = &api.auth
        && (username.trim().is_empty() || password.is_empty())
    {
        return Err(RigelError::Config(
            "api.auth.basic requires non-empty username and password".into(),
        ));
    }

    Ok(cfg)
}

pub fn load_config_file(path: &Path) -> Result<(String, RigelConfig)> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        RigelError::Config(format!("failed to read config {}: {e}", path.display()))
    })?;
    let cfg = parse_config_str(&raw)?;
    Ok((raw, cfg))
}
