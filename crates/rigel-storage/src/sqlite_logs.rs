//! Monthly-sharded SQLite query log backend (`logs-YYYY-MM.db`):
//! - Compact schema: `INT64` ms timestamps, binary IP `BLOB`, integer `qtype`/`rcode`/`proto`,
//!   `rev_domain` for B-Tree suffix range scans, optional `trace_blob`
//! - Zero `AUTOINCREMENT`, `prepare_cached`, memory-adaptive PRAGMAs
//! - Clean month rotation (`TRUNCATE` checkpoint + `PRAGMA optimize` on closed month)
//! - Instant file-unlink retention (`std::fs::remove_file`, zero `DELETE`/`VACUUM` amplification)
//! - Read-only fallback to legacy single-file `queries.db` when present

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, TimeZone, Utc};
use rigel_core::{QueryRecord, Result, RigelError, TraceHop};
use rusqlite::{Connection, OpenFlags, params};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

use crate::{
    CompactLogRow, LogQueryFilter, LogQueryPage, QueryLogBackend, SqliteMemoryProfile,
    code_to_proto, decode_ip_blob, detect_sqlite_memory_profile, encode_ip_blob, proto_to_code,
    qtype_to_u16, rcode_to_u8, reverse_domain, reverse_domain_suffix_range, u8_to_rcode,
    u16_to_qtype,
};

enum LogWriteCmd {
    Append(Vec<CompactLogRow>, oneshot::Sender<Result<usize>>),
    EnforceRetention(u32, oneshot::Sender<Result<u64>>),
    Shutdown(oneshot::Sender<()>),
}

pub struct SqliteMonthlyLogStore {
    base_dir: PathBuf,
    legacy_file: Option<PathBuf>,
    profile: SqliteMemoryProfile,
    tx: mpsc::Sender<LogWriteCmd>,
    _worker: Arc<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for SqliteMonthlyLogStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteMonthlyLogStore")
            .field("base_dir", &self.base_dir)
            .finish()
    }
}

impl SqliteMonthlyLogStore {
    pub fn open(base_dir: &Path, legacy_file: Option<PathBuf>) -> Result<Self> {
        std::fs::create_dir_all(base_dir).map_err(|e| {
            RigelError::Runtime(format!(
                "failed to create log storage dir {}: {e}",
                base_dir.display()
            ))
        })?;
        let profile = detect_sqlite_memory_profile();
        let (tx, mut rx) = mpsc::channel::<LogWriteCmd>(256);

        let dir_clone = base_dir.to_path_buf();
        let handle = std::thread::Builder::new()
            .name("rigel-logs-db".into())
            .spawn(move || {
                let mut active: Option<(String, Connection)> = None;
                let mut writes_since_ckpt = 0u64;

                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        LogWriteCmd::Append(rows, reply) => {
                            let res = append_rows_sharded(
                                &dir_clone,
                                profile,
                                &mut active,
                                &rows,
                                &mut writes_since_ckpt,
                            );
                            let _ = reply.send(res);
                        }
                        LogWriteCmd::EnforceRetention(days, reply) => {
                            let active_key = active.as_ref().map(|(k, _)| k.clone());
                            let res =
                                prune_expired_month_files(&dir_clone, days, active_key.as_deref());
                            let _ = reply.send(res);
                        }
                        LogWriteCmd::Shutdown(reply) => {
                            if let Some((_, conn)) = active.take() {
                                let _ = conn.execute_batch(
                                    "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;",
                                );
                            }
                            let _ = reply.send(());
                            break;
                        }
                    }
                }
                if let Some((_, conn)) = active.take() {
                    let _ =
                        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
                }
            })
            .map_err(|e| RigelError::Runtime(format!("failed to spawn logs db thread: {e}")))?;

        Ok(Self {
            base_dir: base_dir.to_path_buf(),
            legacy_file,
            profile,
            tx,
            _worker: Arc::new(handle),
        })
    }

    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(LogWriteCmd::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }
}

fn month_key_from_ms(ts_ms: i64) -> String {
    let dt = Utc
        .timestamp_millis_opt(ts_ms)
        .single()
        .unwrap_or_else(Utc::now);
    format!("{:04}-{:02}", dt.year(), dt.month())
}

fn month_db_path(base_dir: &Path, month_key: &str) -> PathBuf {
    base_dir.join(format!("logs-{month_key}.db"))
}

fn open_month_rw(path: &Path, profile: SqliteMemoryProfile) -> Result<Connection> {
    let conn = Connection::open(path)
        .map_err(|e| RigelError::Runtime(format!("open {} failed: {e}", path.display())))?;
    let _ = conn.busy_timeout(Duration::from_secs(5));
    let pragmas = format!(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA temp_store=MEMORY;
         PRAGMA cache_size={};
         PRAGMA mmap_size={};",
        profile.cache_size_kib, profile.mmap_size_bytes
    );
    conn.execute_batch(&pragmas)
        .map_err(|e| RigelError::Runtime(format!("month db pragma failed: {e}")))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS query_logs (
           id          INTEGER PRIMARY KEY,
           ts_ms       INTEGER NOT NULL,
           client_ip   BLOB    NOT NULL,
           device_name TEXT,
           proto_code  INTEGER NOT NULL,
           listener_id TEXT    NOT NULL,
           domain      TEXT    NOT NULL,
           rev_domain  TEXT    NOT NULL,
           qtype_u16   INTEGER NOT NULL,
           rcode_u8    INTEGER NOT NULL,
           answers     TEXT    NOT NULL,
           upstream    TEXT,
           route       TEXT,
           flags       INTEGER NOT NULL,
           latency_ms  REAL    NOT NULL,
           trace_blob  BLOB
         );
         CREATE INDEX IF NOT EXISTS idx_ql_ts ON query_logs(ts_ms DESC);
         CREATE INDEX IF NOT EXISTS idx_ql_rev_dom_ts ON query_logs(rev_domain, ts_ms DESC);
         CREATE INDEX IF NOT EXISTS idx_ql_client_ts ON query_logs(client_ip, ts_ms DESC);",
    )
    .map_err(|e| RigelError::Runtime(format!("init month db schema failed: {e}")))?;
    Ok(conn)
}

fn open_ro(path: &Path, profile: SqliteMemoryProfile) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| RigelError::Runtime(format!("open ro {} failed: {e}", path.display())))?;
    let _ = conn.busy_timeout(Duration::from_secs(3));
    let pragmas = format!(
        "PRAGMA temp_store=MEMORY;
         PRAGMA cache_size={};
         PRAGMA mmap_size={};",
        profile.cache_size_kib, profile.mmap_size_bytes
    );
    let _ = conn.execute_batch(&pragmas);
    Ok(conn)
}

fn append_rows_sharded(
    base_dir: &Path,
    profile: SqliteMemoryProfile,
    active: &mut Option<(String, Connection)>,
    rows: &[CompactLogRow],
    writes_since_ckpt: &mut u64,
) -> Result<usize> {
    if rows.is_empty() {
        return Ok(0);
    }
    let mut by_month: BTreeMap<String, Vec<&CompactLogRow>> = BTreeMap::new();
    for r in rows {
        by_month.entry(month_key_from_ms(r.ts_ms)).or_default().push(r);
    }

    let mut total_written = 0usize;
    for (mkey, batch) in by_month {
        let need_switch = active.as_ref().is_none_or(|(k, _)| k != &mkey);
        if need_switch {
            if let Some((old_key, old_conn)) = active.take() {
                debug!(month = %old_key, "rotating monthly query log shard");
                let _ = old_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
            }
            let path = month_db_path(base_dir, &mkey);
            let conn = open_month_rw(&path, profile)?;
            *active = Some((mkey, conn));
        }

        if let Some((_, conn)) = active.as_mut() {
            let tx = conn
                .transaction()
                .map_err(|e| RigelError::Runtime(format!("month log tx failed: {e}")))?;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO query_logs
                         (ts_ms, client_ip, device_name, proto_code, listener_id, domain, rev_domain, qtype_u16, rcode_u8, answers, upstream, route, flags, latency_ms, trace_blob)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    )
                    .map_err(|e| RigelError::Runtime(format!("prepare month insert failed: {e}")))?;

                for item in &batch {
                    let ip_blob = encode_ip_blob(&item.client_ip);
                    let rev = reverse_domain(&item.domain);
                    let proto_code = proto_to_code(&item.protocol) as i64;
                    let qtype_u16 = qtype_to_u16(&item.qtype) as i64;
                    let rcode_u8 = rcode_to_u8(&item.rcode) as i64;
                    let answers = item.answers.join(",");
                    let flags = (i64::from(item.cache_hit)) | (i64::from(item.blocked) << 1);
                    let trace_blob: Option<Vec<u8>> = if item.trace.is_empty() {
                        None
                    } else {
                        serde_json::to_vec(&item.trace).ok()
                    };
                    stmt.execute(params![
                        item.ts_ms,
                        ip_blob,
                        item.device_name,
                        proto_code,
                        item.listener_id,
                        item.domain,
                        rev,
                        qtype_u16,
                        rcode_u8,
                        answers,
                        item.upstream,
                        item.route,
                        flags,
                        item.latency_ms,
                        trace_blob,
                    ])
                    .map_err(|e| RigelError::Runtime(format!("month log insert failed: {e}")))?;
                }
            }
            tx.commit()
                .map_err(|e| RigelError::Runtime(format!("month log commit failed: {e}")))?;
            total_written += batch.len();
            *writes_since_ckpt += batch.len() as u64;
            if *writes_since_ckpt >= 5000 {
                *writes_since_ckpt = 0;
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
        }
    }

    Ok(total_written)
}

fn prune_expired_month_files(
    base_dir: &Path,
    retention_days: u32,
    active_month: Option<&str>,
) -> Result<u64> {
    let cutoff = Utc::now() - chrono::Duration::days(retention_days.max(1) as i64);
    let cutoff_key = format!("{:04}-{:02}", cutoff.year(), cutoff.month());
    let mut removed = 0u64;
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return Ok(0);
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(mkey) = s.strip_prefix("logs-").and_then(|x| x.strip_suffix(".db")) else {
            continue;
        };
        if mkey.len() != 7 || Some(mkey) == active_month {
            continue;
        }
        // Keep the month containing cutoff and anything newer; delete strictly older whole months.
        if mkey < cutoff_key.as_str() {
            let p = ent.path();
            if std::fs::remove_file(&p).is_ok() {
                removed += 1;
                let _ = std::fs::remove_file(format!("{}-wal", p.display()));
                let _ = std::fs::remove_file(format!("{}-shm", p.display()));
            }
        }
    }
    Ok(removed)
}

fn list_month_shards_desc(base_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut shards = Vec::new();
    if let Ok(entries) = std::fs::read_dir(base_dir) {
        for ent in entries.flatten() {
            let name = ent.file_name();
            let Some(s) = name.to_str() else { continue };
            let Some(mkey) = s.strip_prefix("logs-").and_then(|x| x.strip_suffix(".db")) else {
                continue;
            };
            if mkey.len() == 7 {
                shards.push((mkey.to_string(), ent.path()));
            }
        }
    }
    shards.sort_by(|a, b| b.0.cmp(&a.0));
    shards
}

fn parse_rfc3339_ms(raw: Option<&str>) -> Option<i64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.timestamp_millis())
        .or_else(|| s.parse::<i64>().ok())
}

fn query_single_shard(
    path: &Path,
    profile: SqliteMemoryProfile,
    filter: &LogQueryFilter,
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    limit: usize,
) -> Vec<(i64, QueryRecord)> {
    let Ok(conn) = open_ro(path, profile) else {
        return Vec::new();
    };

    let mut clauses: Vec<String> = Vec::new();
    let mut vals: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(cts) = filter.cursor_ts_ms {
        clauses.push("ts_ms < ?".into());
        vals.push(rusqlite::types::Value::Integer(cts));
    }
    if let Some(s) = since_ms {
        clauses.push("ts_ms >= ?".into());
        vals.push(rusqlite::types::Value::Integer(s));
    }
    if let Some(u) = until_ms {
        clauses.push("ts_ms <= ?".into());
        vals.push(rusqlite::types::Value::Integer(u));
    }
    if let Some(dom) = filter.domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        // Suffix/domain-like pattern uses B-Tree range scan on `rev_domain`; free substring falls back to LIKE.
        let looks_like_domain = dom.contains('.') && !dom.contains('%') && !dom.contains(' ');
        if looks_like_domain
            && let Some((sub_start, sub_end)) = reverse_domain_suffix_range(dom)
        {
            let exact_rev = reverse_domain(dom.trim_start_matches("*."));
            clauses.push("(rev_domain = ? OR (rev_domain >= ? AND rev_domain < ?))".into());
            vals.push(rusqlite::types::Value::Text(exact_rev));
            vals.push(rusqlite::types::Value::Text(sub_start));
            vals.push(rusqlite::types::Value::Text(sub_end));
        } else {
            clauses.push("domain LIKE ?".into());
            vals.push(rusqlite::types::Value::Text(format!(
                "%{}%",
                dom.to_ascii_lowercase()
            )));
        }
    }
    if let Some(cli) = filter.client.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if cli.parse::<IpAddr>().is_ok() {
            clauses.push("client_ip = ?".into());
            vals.push(rusqlite::types::Value::Blob(encode_ip_blob(cli)));
        } else {
            clauses.push("IFNULL(device_name, '') LIKE ?".into());
            vals.push(rusqlite::types::Value::Text(format!("%{cli}%")));
        }
    }
    if let Some(qt) = filter.qtype.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let code = qtype_to_u16(qt);
        if code > 0 {
            clauses.push("qtype_u16 = ?".into());
            vals.push(rusqlite::types::Value::Integer(code as i64));
        }
    }
    if let Some(rc) = filter.rcode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let code = rcode_to_u8(rc);
        if code != 255 {
            clauses.push("rcode_u8 = ?".into());
            vals.push(rusqlite::types::Value::Integer(code as i64));
        }
    }
    if filter.only_blocked {
        clauses.push("(flags & 2) != 0".into());
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let sql = format!(
        "SELECT id, ts_ms, client_ip, device_name, proto_code, listener_id, domain, qtype_u16, rcode_u8, answers, upstream, route, flags, latency_ms, trace_blob
         FROM query_logs {where_sql}
         ORDER BY ts_ms DESC, id DESC
         LIMIT {limit}"
    );

    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return out;
    };
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    if let Ok(rows) = stmt.query_map(refs.as_slice(), |r| {
        let ts_ms: i64 = r.get(1)?;
        let ip_blob: Vec<u8> = r.get(2)?;
        let proto_code: i64 = r.get(4)?;
        let qtype_u16: i64 = r.get(7)?;
        let rcode_u8: i64 = r.get(8)?;
        let ans_str: String = r.get(9)?;
        let flags: i64 = r.get(12)?;
        let trace_blob: Option<Vec<u8>> = r.get(14)?;
        let trace: Vec<TraceHop> = trace_blob
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or_default();
        let ts = Utc
            .timestamp_millis_opt(ts_ms)
            .single()
            .unwrap_or_else(Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let answers = ans_str
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Ok((
            ts_ms,
            QueryRecord {
                id: ts_ms.max(0) as u64,
                timestamp: ts,
                client_ip: decode_ip_blob(&ip_blob),
                device_name: r.get(3)?,
                protocol: code_to_proto(proto_code as u8).into(),
                listener_id: r.get(5)?,
                domain: r.get(6)?,
                qtype: u16_to_qtype(qtype_u16 as u16),
                rcode: u8_to_rcode(rcode_u8 as u8).into(),
                answers,
                upstream: r.get(10)?,
                route: r.get(11)?,
                cache_hit: (flags & 1) != 0,
                blocked: (flags & 2) != 0,
                latency_ms: r.get(13)?,
                ede_codes: Vec::new(),
                trace,
            },
        ))
    }) {
        out.extend(rows.flatten());
    }
    out
}

fn query_legacy_file(
    path: &Path,
    profile: SqliteMemoryProfile,
    filter: &LogQueryFilter,
    limit: usize,
) -> Vec<(i64, QueryRecord)> {
    if !path.is_file() {
        return Vec::new();
    }
    let Ok(conn) = open_ro(path, profile) else {
        return Vec::new();
    };
    let mut clauses: Vec<String> = Vec::new();
    let mut vals: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(cts) = filter.cursor_ts_ms
        && let Some(dt) = Utc.timestamp_millis_opt(cts).single()
    {
        clauses.push("ts < ?".into());
        vals.push(rusqlite::types::Value::Text(
            dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        ));
    }
    if let Some(since) = filter.since.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("ts >= ?".into());
        vals.push(rusqlite::types::Value::Text(since.trim().to_string()));
    }
    if let Some(until) = filter.until.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("ts <= ?".into());
        vals.push(rusqlite::types::Value::Text(until.trim().to_string()));
    }
    if let Some(dom) = filter.domain.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("domain LIKE ?".into());
        vals.push(rusqlite::types::Value::Text(format!(
            "%{}%",
            dom.trim().trim_start_matches("*.").to_ascii_lowercase()
        )));
    }
    if let Some(cli) = filter.client.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("(client_ip LIKE ? OR IFNULL(device_name, '') LIKE ?)".into());
        let pat = format!("%{}%", cli.trim());
        vals.push(rusqlite::types::Value::Text(pat.clone()));
        vals.push(rusqlite::types::Value::Text(pat));
    }
    if let Some(qt) = filter.qtype.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("UPPER(qtype) = ?".into());
        vals.push(rusqlite::types::Value::Text(qt.trim().to_ascii_uppercase()));
    }
    if let Some(rc) = filter.rcode.as_deref().filter(|s| !s.trim().is_empty()) {
        clauses.push("UPPER(rcode) = ?".into());
        vals.push(rusqlite::types::Value::Text(rc.trim().to_ascii_uppercase()));
    }
    if filter.only_blocked {
        clauses.push("blocked = 1".into());
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let sql = format!(
        "SELECT id, ts, client_ip, device_name, protocol, listener_id, domain, qtype, rcode, answers, upstream, route, cache_hit, blocked, latency_ms, trace_json
         FROM query_logs {where_sql}
         ORDER BY id DESC
         LIMIT {limit}"
    );
    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return out;
    };
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    if let Ok(rows) = stmt.query_map(refs.as_slice(), |r| {
        let ts: String = r.get(1)?;
        let ts_ms = DateTime::parse_from_rfc3339(&ts)
            .map(|d| d.timestamp_millis())
            .unwrap_or(0);
        let ans_str: String = r.get(9)?;
        let trace_str: String = r.get::<_, String>(15).unwrap_or_default();
        let trace: Vec<TraceHop> = serde_json::from_str(&trace_str).unwrap_or_default();
        Ok((
            ts_ms,
            QueryRecord {
                id: ts_ms.max(0) as u64,
                timestamp: ts,
                client_ip: r.get(2)?,
                device_name: r.get(3)?,
                protocol: r.get(4)?,
                listener_id: r.get(5)?,
                domain: r.get(6)?,
                qtype: r.get(7)?,
                rcode: r.get(8)?,
                answers: ans_str
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect(),
                upstream: r.get(10)?,
                route: r.get(11)?,
                cache_hit: r.get::<_, i32>(12)? != 0,
                blocked: r.get::<_, i32>(13)? != 0,
                latency_ms: r.get(14)?,
                ede_codes: Vec::new(),
                trace,
            },
        ))
    }) {
        out.extend(rows.flatten());
    }
    out
}

#[async_trait]
impl QueryLogBackend for SqliteMonthlyLogStore {
    async fn append_batch(&self, records: &[CompactLogRow]) -> Result<usize> {
        if records.is_empty() {
            return Ok(0);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(LogWriteCmd::Append(records.to_vec(), reply_tx))
            .await
            .map_err(|_| RigelError::Runtime("monthly log writer closed".into()))?;
        reply_rx
            .await
            .map_err(|_| RigelError::Runtime("monthly log writer dropped reply".into()))?
    }

    async fn query_page(&self, filter: &LogQueryFilter) -> Result<LogQueryPage> {
        let base_dir = self.base_dir.clone();
        let legacy = self.legacy_file.clone();
        let profile = self.profile;
        let mut f = filter.clone();
        if f.cursor_ts_ms.is_none()
            && let Some(cid) = f.cursor_id
            && cid > 1_000_000_000_000
        {
            f.cursor_ts_ms = Some(cid as i64);
        }

        tokio::task::spawn_blocking(move || {
            let limit = f.limit.clamp(1, 500);
            let want = limit + 1;
            let since_ms = parse_rfc3339_ms(f.since.as_deref());
            let until_ms = parse_rfc3339_ms(f.until.as_deref());
            let since_key = since_ms.map(month_key_from_ms);
            let until_key = until_ms.map(month_key_from_ms);

            let mut collected: Vec<(i64, QueryRecord)> = Vec::new();
            for (mkey, path) in list_month_shards_desc(&base_dir) {
                if let Some(ref uk) = until_key
                    && mkey > *uk
                {
                    continue;
                }
                if let Some(ref sk) = since_key
                    && mkey < *sk
                {
                    break;
                }
                let need = want.saturating_sub(collected.len());
                if need == 0 {
                    break;
                }
                let part = query_single_shard(&path, profile, &f, since_ms, until_ms, need);
                collected.extend(part);
                if collected.len() >= want {
                    break;
                }
            }

            // Read-only fallback into legacy single-file `queries.db` when shards have fewer rows.
            if collected.len() < want
                && let Some(ref leg_path) = legacy
            {
                let need = want.saturating_sub(collected.len());
                collected.extend(query_legacy_file(leg_path, profile, &f, need));
            }

            let has_more = collected.len() > limit;
            if has_more {
                collected.truncate(limit);
            }
            let next_cursor_id = if has_more {
                collected.last().map(|(ts_ms, _)| (*ts_ms).max(0) as u64)
            } else {
                None
            };
            let items = collected.into_iter().map(|(_, r)| r).collect();
            Ok(LogQueryPage {
                source: "sqlite".into(),
                items,
                next_cursor_id,
                total_hint: None,
            })
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn enforce_retention(&self, retention_days: u32) -> Result<u64> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(LogWriteCmd::EnforceRetention(retention_days, reply_tx))
            .await
            .map_err(|_| RigelError::Runtime("monthly log writer closed".into()))?;
        reply_rx
            .await
            .map_err(|_| RigelError::Runtime("monthly log writer dropped reply".into()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn monthly_sharding_rev_domain_search_and_retention() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SqliteMonthlyLogStore::open(tmp.path(), None).unwrap();

        let oct_ms = DateTime::parse_from_rfc3339("2025-01-15T12:00:00Z")
            .unwrap()
            .timestamp_millis();
        let now_ms = Utc::now().timestamp_millis();

        store
            .append_batch(&[
                CompactLogRow {
                    ts_ms: oct_ms,
                    timestamp: "2025-01-15T12:00:00.000Z".into(),
                    client_ip: "192.0.2.10".into(),
                    device_name: Some("old-dev".into()),
                    protocol: "udp".into(),
                    listener_id: "dns_udp".into(),
                    domain: "old.example.com".into(),
                    qtype: "A".into(),
                    rcode: "NOERROR".into(),
                    answers: vec!["198.51.100.1".into()],
                    upstream: Some("up_cn".into()),
                    route: Some("cn".into()),
                    cache_hit: false,
                    blocked: false,
                    latency_ms: 12.3,
                    trace: Vec::new(),
                },
                CompactLogRow {
                    ts_ms: now_ms,
                    timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    client_ip: "2001:db8::1".into(),
                    device_name: Some("v6-client".into()),
                    protocol: "doh3".into(),
                    listener_id: "dns_doh3".into(),
                    domain: "api.bilibili.com".into(),
                    qtype: "AAAA".into(),
                    rcode: "NOERROR".into(),
                    answers: vec!["2001:db8::99".into()],
                    upstream: Some("up_cn".into()),
                    route: Some("cn".into()),
                    cache_hit: true,
                    blocked: false,
                    latency_ms: 0.4,
                    trace: Vec::new(),
                },
            ])
            .await
            .unwrap();

        // Suffix search via rev_domain B-Tree range scan
        let page = store
            .query_page(&LogQueryFilter {
                limit: 20,
                domain: Some("bilibili.com".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].domain, "api.bilibili.com");
        assert_eq!(page.items[0].client_ip, "2001:db8::1");
        assert_eq!(page.items[0].protocol, "doh3");

        // File-unlink retention removes 2025-01 shard instantly
        let removed = store.enforce_retention(90).await.unwrap();
        assert_eq!(removed, 1);
        assert!(!tmp.path().join("logs-2025-01.db").exists());
    }
}
