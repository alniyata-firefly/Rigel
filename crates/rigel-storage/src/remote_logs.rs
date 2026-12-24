//! Remote centralized query log client (VictoriaLogs HTTP JSONLine + gzip compression +
//! bounded local disk spool on network outage + LogsQL read-only query support).

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use rigel_core::{QueryRecord, Result, RigelError};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{LogQueryFilter, LogQueryPage};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteLogReaderSpec {
    /// "victorialogs" | "clickhouse"
    pub kind: String,
    pub endpoint: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
}

#[derive(Debug)]
pub struct VictoriaLogsClient {
    client: reqwest::Client,
    spec: RemoteLogReaderSpec,
    spool_path: Option<PathBuf>,
    max_spool_bytes: u64,
}

impl VictoriaLogsClient {
    pub fn new(spec: RemoteLogReaderSpec, spool_path: Option<PathBuf>, max_spool_bytes: u64) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            client,
            spec,
            spool_path,
            max_spool_bytes: max_spool_bytes.max(1024 * 1024),
        }
    }

    /// Push a batch of query records to VictoriaLogs `/insert/jsonline` using gzip compression
    /// and strict low-cardinality `_stream_fields=site,node_id,protocol`.
    pub async fn push_batch(&self, records: &[QueryRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let site = self.spec.site.as_deref().unwrap_or("default");
        let node_id = self.spec.node_id.as_deref().unwrap_or("standalone");

        let mut payload = String::with_capacity(records.len() * 256);
        for rec in records {
            let line = serde_json::json!({
                "_time": rec.timestamp,
                "_msg": format!("{} {} {}", rec.domain, rec.qtype, rec.rcode),
                "site": site,
                "node_id": node_id,
                "protocol": rec.protocol,
                "listener_id": rec.listener_id,
                "client_ip": rec.client_ip,
                "device_name": rec.device_name,
                "domain": rec.domain,
                "qtype": rec.qtype,
                "rcode": rec.rcode,
                "answers": rec.answers.join(","),
                "upstream": rec.upstream,
                "route": rec.route,
                "cache_hit": rec.cache_hit,
                "blocked": rec.blocked,
                "latency_ms": rec.latency_ms,
            });
            payload.push_str(&line.to_string());
            payload.push('\n');
        }

        // Try draining any previously spooled lines first.
        self.drain_spool_if_any().await;

        if let Err(err) = self.send_jsonline_gzip(payload.as_bytes()).await {
            self.append_spool(payload.as_bytes());
            return Err(err);
        }
        Ok(())
    }

    async fn send_jsonline_gzip(&self, raw: &[u8]) -> Result<()> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw)
            .map_err(|e| RigelError::Runtime(format!("gzip encode failed: {e}")))?;
        let compressed = enc
            .finish()
            .map_err(|e| RigelError::Runtime(format!("gzip finish failed: {e}")))?;

        let base = self.spec.endpoint.trim_end_matches('/');
        let url = if base.contains("/insert/jsonline") {
            base.to_string()
        } else {
            format!(
                "{base}/insert/jsonline?_stream_fields=site,node_id,protocol&_time_field=_time&_msg_field=_msg"
            )
        };

        let mut req = self
            .client
            .post(url)
            .header("Content-Type", "application/stream+json")
            .header("Content-Encoding", "gzip")
            .body(compressed);
        if let Some(tok) = self.spec.token.as_deref().filter(|s| !s.is_empty()) {
            req = req.bearer_auth(tok);
        }
        for (k, v) in &self.spec.headers {
            req = req.header(k.as_str(), v.as_str());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| RigelError::Network(format!("VictoriaLogs push failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(RigelError::Network(format!(
                "VictoriaLogs push returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    fn append_spool(&self, raw: &[u8]) {
        let Some(ref path) = self.spool_path else {
            return;
        };
        if let Ok(meta) = std::fs::metadata(path)
            && meta.len().saturating_add(raw.len() as u64) > self.max_spool_bytes
        {
            warn!(path = %path.display(), "remote log spool full; dropping oldest overflow");
            return;
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = f.write_all(raw);
        }
    }

    async fn drain_spool_if_any(&self) {
        let Some(ref path) = self.spool_path else {
            return;
        };
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        if bytes.is_empty() {
            return;
        }
        if self.send_jsonline_gzip(&bytes).await.is_ok() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Read-only LogsQL query for WebUI 90-day search against VictoriaLogs.
    pub async fn query_page(&self, filter: &LogQueryFilter) -> Result<LogQueryPage> {
        let limit = filter.limit.clamp(1, 500);
        let mut parts: Vec<String> = Vec::new();
        if let Some(ref since) = filter.since.as_deref().filter(|s| !s.trim().is_empty()) {
            let until = filter
                .until
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("now");
            parts.push(format!("_time:[{}, {}]", since.trim(), until.trim()));
        } else {
            parts.push("_time:30d".into());
        }
        if let Some(site) = self.spec.site.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(format!("site:={}", quote_logsql(site)));
        }
        if let Some(dom) = filter.domain.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(format!("domain:~{}", quote_logsql(dom.trim())));
        }
        if let Some(cli) = filter.client.as_deref().filter(|s| !s.trim().is_empty()) {
            let q = quote_logsql(cli.trim());
            parts.push(format!("(client_ip:={q} OR device_name:~{q})"));
        }
        if let Some(qt) = filter.qtype.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(format!("qtype:={}", quote_logsql(&qt.trim().to_ascii_uppercase())));
        }
        if let Some(rc) = filter.rcode.as_deref().filter(|s| !s.trim().is_empty()) {
            parts.push(format!("rcode:={}", quote_logsql(&rc.trim().to_ascii_uppercase())));
        }
        if filter.only_blocked {
            parts.push("blocked:=\"true\"".into());
        }

        let query = format!("{} | sort by (_time) desc | limit {limit}", parts.join(" AND "));
        let base = self.spec.endpoint.trim_end_matches('/');
        let url = format!("{base}/select/logsql/query");

        let mut req = self.client.post(url).form(&[("query", query)]);
        if let Some(tok) = self.spec.token.as_deref().filter(|s| !s.is_empty()) {
            req = req.bearer_auth(tok);
        }
        for (k, v) in &self.spec.headers {
            req = req.header(k.as_str(), v.as_str());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| RigelError::Network(format!("VictoriaLogs query failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(RigelError::Network(format!(
                "VictoriaLogs query HTTP {}",
                resp.status()
            )));
        }
        let text = resp
            .text()
            .await
            .map_err(|e| RigelError::Network(format!("VictoriaLogs body failed: {e}")))?;

        let mut items = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };
            let str_field = |k: &str| {
                v.get(k)
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let opt_str = |k: &str| {
                v.get(k)
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            };
            let bool_field = |k: &str| {
                v.get(k).is_some_and(|x| {
                    x.as_bool().unwrap_or_else(|| {
                        x.as_str().is_some_and(|s| s.eq_ignore_ascii_case("true"))
                    })
                })
            };
            let latency_ms = v
                .get("latency_ms")
                .and_then(|x| x.as_f64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
                .unwrap_or(0.0);
            let answers = str_field("answers")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            items.push(QueryRecord {
                id: (idx + 1) as u64,
                timestamp: str_field("_time"),
                client_ip: str_field("client_ip"),
                device_name: opt_str("device_name"),
                protocol: str_field("protocol"),
                listener_id: str_field("listener_id"),
                domain: str_field("domain"),
                qtype: str_field("qtype"),
                rcode: str_field("rcode"),
                answers,
                upstream: opt_str("upstream"),
                route: opt_str("route"),
                cache_hit: bool_field("cache_hit"),
                blocked: bool_field("blocked"),
                latency_ms,
                ede_codes: Vec::new(),
                trace: Vec::new(),
            });
        }

        Ok(LogQueryPage {
            source: "victorialogs".into(),
            items,
            next_cursor_id: None,
            total_hint: None,
        })
    }
}

fn quote_logsql(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}
