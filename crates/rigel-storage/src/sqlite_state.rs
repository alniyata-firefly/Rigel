//! Standalone SQLite `StateStore` (`state.db`):
//! - Dedicated single writer thread (eliminates WAL write-lock contention) + read-only queries
//! - `stats_hourly` rollup table (<1ms 24h / 7d / 30d trends & restart stats restore)
//! - `domain_route_chain` SCD Type 2 table with partial active index (`WHERE valid_to IS NULL`)
//! - Host RAM-adaptive PRAGMAs (`cache_size`, `mmap_size`) via `sysinfo`

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rigel_core::{Result, RigelError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use tokio::sync::{mpsc, oneshot};
use tracing::warn;

use crate::auth_store::{
    AuthRrRow, AuthTsigKeyRow, AuthZoneBundle, AuthZoneRevisionRow, AuthZoneRow, exec_delete_tsig_key,
    exec_delete_zone, exec_replace_zone_rrsets, exec_rollback_zone, exec_upsert_tsig_key,
    exec_upsert_zone, init_auth_schema, read_all_bundles, read_tsig_keys, read_zone_revisions,
};
use crate::{
    HourlyStatDelta, HourlyStatRow, LanClientRow, RouteChainRow, RouteMutation,
    SqliteMemoryProfile, StateStore, detect_sqlite_memory_profile, reverse_domain,
};

enum WriteCmd {
    UpsertHourly(Vec<HourlyStatDelta>, oneshot::Sender<Result<()>>),
    ApplyRoutes(Vec<RouteMutation>, oneshot::Sender<Result<()>>),
    PruneClosed(i64, oneshot::Sender<Result<u64>>),
    UpsertAuthZone(AuthZoneRow, oneshot::Sender<Result<AuthZoneRow>>),
    DeleteAuthZone(String, oneshot::Sender<Result<bool>>),
    ReplaceAuthRrsets {
        zone_id: String,
        records: Vec<AuthRrRow>,
        explicit_serial: Option<u32>,
        source: String,
        actor: String,
        reply: oneshot::Sender<Result<u32>>,
    },
    RollbackAuthZone {
        zone_id: String,
        target_serial: u32,
        actor: String,
        reply: oneshot::Sender<Result<u32>>,
    },
    UpsertTsigKey(AuthTsigKeyRow, oneshot::Sender<Result<AuthTsigKeyRow>>),
    DeleteTsigKey(String, oneshot::Sender<Result<bool>>),
    UpsertLanClients(Vec<LanClientRow>, oneshot::Sender<Result<()>>),
    Checkpoint(oneshot::Sender<()>),
}

pub struct SqliteStateStore {
    db_path: PathBuf,
    profile: SqliteMemoryProfile,
    tx: mpsc::Sender<WriteCmd>,
    _worker: Arc<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for SqliteStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStateStore")
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl SqliteStateStore {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| {
            RigelError::Runtime(format!("failed to create storage dir {}: {e}", dir.display()))
        })?;
        let db_path = dir.join("state.db");
        let profile = detect_sqlite_memory_profile();

        // Initialize schema synchronously so readers immediately see valid tables.
        {
            let conn = open_rw_conn(&db_path, profile)?;
            init_state_schema(&conn)?;
        }

        let (tx, mut rx) = mpsc::channel::<WriteCmd>(1024);
        let worker_path = db_path.clone();
        let handle = std::thread::Builder::new()
            .name("rigel-state-db".into())
            .spawn(move || {
                let Ok(mut conn) = open_rw_conn(&worker_path, profile) else {
                    warn!(path = %worker_path.display(), "failed to open state.db writer");
                    return;
                };
                let mut ops_since_ckpt = 0u64;
                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        WriteCmd::UpsertHourly(buckets, reply) => {
                            let res = exec_upsert_hourly(&mut conn, &buckets);
                            ops_since_ckpt += buckets.len() as u64;
                            let _ = reply.send(res);
                        }
                        WriteCmd::ApplyRoutes(ops, reply) => {
                            let res = exec_apply_routes(&mut conn, &ops);
                            ops_since_ckpt += ops.len() as u64;
                            let _ = reply.send(res);
                        }
                        WriteCmd::PruneClosed(older_than_ms, reply) => {
                            let res = exec_prune_closed(&conn, older_than_ms);
                            let _ = reply.send(res);
                        }
                        WriteCmd::UpsertAuthZone(zone, reply) => {
                            let res = exec_upsert_zone(&mut conn, &zone);
                            ops_since_ckpt += 1;
                            let _ = reply.send(res);
                        }
                        WriteCmd::DeleteAuthZone(id, reply) => {
                            let res = exec_delete_zone(&mut conn, &id);
                            ops_since_ckpt += 1;
                            let _ = reply.send(res);
                        }
                        WriteCmd::ReplaceAuthRrsets {
                            zone_id,
                            records,
                            explicit_serial,
                            source,
                            actor,
                            reply,
                        } => {
                            let res = exec_replace_zone_rrsets(
                                &mut conn,
                                &zone_id,
                                &records,
                                explicit_serial,
                                &source,
                                &actor,
                            );
                            ops_since_ckpt += records.len() as u64 + 1;
                            let _ = reply.send(res);
                        }
                        WriteCmd::RollbackAuthZone {
                            zone_id,
                            target_serial,
                            actor,
                            reply,
                        } => {
                            let res =
                                exec_rollback_zone(&mut conn, &zone_id, target_serial, &actor);
                            ops_since_ckpt += 1;
                            let _ = reply.send(res);
                        }
                        WriteCmd::UpsertTsigKey(key, reply) => {
                            let res = exec_upsert_tsig_key(&mut conn, &key);
                            ops_since_ckpt += 1;
                            let _ = reply.send(res);
                        }
                        WriteCmd::DeleteTsigKey(name, reply) => {
                            let res = exec_delete_tsig_key(&mut conn, &name);
                            ops_since_ckpt += 1;
                            let _ = reply.send(res);
                        }
                        WriteCmd::UpsertLanClients(clients, reply) => {
                            let res = exec_upsert_lan_clients(&mut conn, &clients);
                            ops_since_ckpt += clients.len() as u64;
                            let _ = reply.send(res);
                        }
                        WriteCmd::Checkpoint(reply) => {
                            let _ = conn.execute_batch(
                                "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;",
                            );
                            let _ = reply.send(());
                        }
                    }
                    if ops_since_ckpt >= 500 {
                        ops_since_ckpt = 0;
                        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
                    }
                }
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
            })
            .map_err(|e| RigelError::Runtime(format!("failed to spawn state.db thread: {e}")))?;

        Ok(Self {
            db_path,
            profile,
            tx,
            _worker: Arc::new(handle),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn memory_profile(&self) -> SqliteMemoryProfile {
        self.profile
    }

    pub async fn checkpoint(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(WriteCmd::Checkpoint(reply_tx)).await.is_ok() {
            let _ = reply_rx.await;
        }
    }

    /// Synchronous read helper used during resource startup (e.g. restoring active learned routes).
    pub fn load_active_routes_sync(&self, set_id: &str, now_ms: i64) -> Result<Vec<RouteChainRow>> {
        let conn = open_ro_conn(&self.db_path, self.profile)?;
        read_active_routes(&conn, set_id, now_ms)
    }

    /// Synchronous hourly summary read used at startup to restore counters instantly.
    pub fn query_hourly_series_sync(&self, since_ms: i64, until_ms: i64) -> Result<Vec<HourlyStatRow>> {
        let conn = open_ro_conn(&self.db_path, self.profile)?;
        read_hourly_series(&conn, since_ms, until_ms)
    }
}

fn open_rw_conn(path: &Path, profile: SqliteMemoryProfile) -> Result<Connection> {
    let conn = Connection::open(path)
        .map_err(|e| RigelError::Runtime(format!("open {} failed: {e}", path.display())))?;
    let _ = conn.busy_timeout(Duration::from_secs(5));
    let pragmas = format!(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA temp_store=MEMORY;
         PRAGMA auto_vacuum=INCREMENTAL;
         PRAGMA cache_size={};
         PRAGMA mmap_size={};",
        profile.cache_size_kib, profile.mmap_size_bytes
    );
    conn.execute_batch(&pragmas)
        .map_err(|e| RigelError::Runtime(format!("state.db pragma failed: {e}")))?;
    Ok(conn)
}

fn open_ro_conn(path: &Path, profile: SqliteMemoryProfile) -> Result<Connection> {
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

fn init_state_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS stats_hourly (
           bucket_hour_ms INTEGER PRIMARY KEY,
           total          INTEGER NOT NULL DEFAULT 0,
           cache_hits     INTEGER NOT NULL DEFAULT 0,
           blocked        INTEGER NOT NULL DEFAULT 0,
           errors         INTEGER NOT NULL DEFAULT 0,
           latency_sum_ms REAL    NOT NULL DEFAULT 0.0
         );
         CREATE TABLE IF NOT EXISTS domain_route_chain (
           id          INTEGER PRIMARY KEY,
           set_id      TEXT    NOT NULL,
           domain      TEXT    NOT NULL,
           rev_domain  TEXT    NOT NULL,
           route_state TEXT    NOT NULL,
           reason      TEXT    NOT NULL,
           valid_from  INTEGER NOT NULL,
           valid_to    INTEGER,
           expire_at   INTEGER NOT NULL,
           last_seen   INTEGER NOT NULL,
           hits        INTEGER NOT NULL DEFAULT 1
         );
         CREATE UNIQUE INDEX IF NOT EXISTS idx_route_active_uniq
           ON domain_route_chain(set_id, domain) WHERE valid_to IS NULL;
         CREATE INDEX IF NOT EXISTS idx_route_active_exp
           ON domain_route_chain(set_id, expire_at) WHERE valid_to IS NULL;
         CREATE INDEX IF NOT EXISTS idx_route_domain_hist
           ON domain_route_chain(rev_domain, valid_from DESC);
         CREATE TABLE IF NOT EXISTS lan_clients (
           ip             TEXT    PRIMARY KEY,
           hostname       TEXT    NOT NULL,
           mac            TEXT,
           source         TEXT    NOT NULL,
           last_seen_unix INTEGER NOT NULL
         );",
    )
    .map_err(|e| RigelError::Runtime(format!("init state.db schema failed: {e}")))?;
    init_auth_schema(conn)
}

fn exec_upsert_lan_clients(conn: &mut Connection, clients: &[LanClientRow]) -> Result<()> {
    if clients.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .map_err(|e| RigelError::Runtime(format!("lan_clients tx failed: {e}")))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO lan_clients (ip, hostname, mac, source, last_seen_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(ip) DO UPDATE SET
                   hostname = CASE
                     WHEN excluded.hostname != excluded.ip THEN excluded.hostname
                     ELSE lan_clients.hostname
                   END,
                   mac = COALESCE(excluded.mac, lan_clients.mac),
                   source = CASE
                     WHEN excluded.hostname != excluded.ip THEN excluded.source
                     ELSE lan_clients.source
                   END,
                   last_seen_unix = MAX(lan_clients.last_seen_unix, excluded.last_seen_unix)",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare lan_clients upsert failed: {e}")))?;
        for c in clients {
            stmt.execute(params![
                c.ip,
                c.hostname,
                c.mac,
                c.source,
                c.last_seen_unix as i64,
            ])
            .map_err(|e| RigelError::Runtime(format!("lan_clients upsert failed: {e}")))?;
        }
    }
    tx.commit()
        .map_err(|e| RigelError::Runtime(format!("lan_clients commit failed: {e}")))
}

fn read_lan_clients(conn: &Connection) -> Result<Vec<LanClientRow>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT ip, hostname, mac, source, last_seen_unix
             FROM lan_clients
             ORDER BY last_seen_unix DESC
             LIMIT 4096",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare lan_clients query failed: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(LanClientRow {
                ip: r.get(0)?,
                hostname: r.get(1)?,
                mac: r.get(2)?,
                source: r.get(3)?,
                last_seen_unix: r.get::<_, i64>(4)?.max(0) as u64,
            })
        })
        .map_err(|e| RigelError::Runtime(format!("query lan_clients failed: {e}")))?;
    Ok(rows.flatten().collect())
}

fn exec_upsert_hourly(conn: &mut Connection, buckets: &[HourlyStatDelta]) -> Result<()> {
    if buckets.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .map_err(|e| RigelError::Runtime(format!("state.db tx failed: {e}")))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO stats_hourly (bucket_hour_ms, total, cache_hits, blocked, errors, latency_sum_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(bucket_hour_ms) DO UPDATE SET
                   total = total + excluded.total,
                   cache_hits = cache_hits + excluded.cache_hits,
                   blocked = blocked + excluded.blocked,
                   errors = errors + excluded.errors,
                   latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare hourly upsert failed: {e}")))?;
        for b in buckets {
            stmt.execute(params![
                b.bucket_hour_ms,
                b.total as i64,
                b.cache_hits as i64,
                b.blocked as i64,
                b.errors as i64,
                b.latency_sum_ms,
            ])
            .map_err(|e| RigelError::Runtime(format!("hourly upsert failed: {e}")))?;
        }
    }
    tx.commit()
        .map_err(|e| RigelError::Runtime(format!("state.db commit failed: {e}")))
}

fn exec_apply_routes(conn: &mut Connection, ops: &[RouteMutation]) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .map_err(|e| RigelError::Runtime(format!("route chain tx failed: {e}")))?;
    {
        let mut sel_active = tx
            .prepare_cached(
                "SELECT id, route_state, reason, expire_at
                 FROM domain_route_chain
                 WHERE set_id = ?1 AND domain = ?2 AND valid_to IS NULL",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare route select failed: {e}")))?;
        let mut upd_active = tx
            .prepare_cached(
                "UPDATE domain_route_chain
                 SET expire_at = ?1, last_seen = ?2, hits = hits + ?3
                 WHERE id = ?4",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare route update failed: {e}")))?;
        let mut close_by_id = tx
            .prepare_cached("UPDATE domain_route_chain SET valid_to = ?1 WHERE id = ?2")
            .map_err(|e| RigelError::Runtime(format!("prepare route close failed: {e}")))?;
        let mut insert_new = tx
            .prepare_cached(
                "INSERT INTO domain_route_chain
                 (set_id, domain, rev_domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9)",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare route insert failed: {e}")))?;
        let mut close_dom = tx
            .prepare_cached(
                "UPDATE domain_route_chain
                 SET valid_to = ?1, route_state = ?2
                 WHERE set_id = ?3 AND domain = ?4 AND valid_to IS NULL",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare close domain failed: {e}")))?;
        let mut close_all = tx
            .prepare_cached(
                "UPDATE domain_route_chain
                 SET valid_to = ?1, route_state = ?2
                 WHERE set_id = ?3 AND valid_to IS NULL",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare close set failed: {e}")))?;

        for op in ops {
            match op {
                RouteMutation::Upsert {
                    set_id,
                    domain,
                    route_state,
                    reason,
                    now_ms,
                    expire_at_ms,
                    hits_delta,
                } => {
                    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                    if norm.is_empty() {
                        continue;
                    }
                    let existing: Option<(i64, String, String, i64)> = sel_active
                        .query_row(params![set_id, &norm], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .optional()
                        .map_err(|e| RigelError::Runtime(format!("query active route failed: {e}")))?;

                    match existing {
                        Some((id, old_state, old_reason, old_exp))
                            if old_state == *route_state
                                && old_reason == *reason
                                && old_exp > *now_ms =>
                        {
                            // Same active version: renew TTL and accumulate hits without creating a new row.
                            upd_active
                                .execute(params![
                                    expire_at_ms,
                                    now_ms,
                                    (*hits_delta).max(1) as i64,
                                    id
                                ])
                                .map_err(|e| {
                                    RigelError::Runtime(format!("renew active route failed: {e}"))
                                })?;
                        }
                        Some((id, _, _, _)) => {
                            // State/reason changed or previously expired: close old version and open new version.
                            close_by_id
                                .execute(params![now_ms, id])
                                .map_err(|e| {
                                    RigelError::Runtime(format!("close old route failed: {e}"))
                                })?;
                            let rev = reverse_domain(&norm);
                            insert_new
                                .execute(params![
                                    set_id,
                                    &norm,
                                    &rev,
                                    route_state,
                                    reason,
                                    now_ms,
                                    expire_at_ms,
                                    now_ms,
                                    (*hits_delta).max(1) as i64,
                                ])
                                .map_err(|e| {
                                    RigelError::Runtime(format!("insert new route version failed: {e}"))
                                })?;
                        }
                        None => {
                            let rev = reverse_domain(&norm);
                            insert_new
                                .execute(params![
                                    set_id,
                                    &norm,
                                    &rev,
                                    route_state,
                                    reason,
                                    now_ms,
                                    expire_at_ms,
                                    now_ms,
                                    (*hits_delta).max(1) as i64,
                                ])
                                .map_err(|e| {
                                    RigelError::Runtime(format!("insert active route failed: {e}"))
                                })?;
                        }
                    }
                }
                RouteMutation::Close {
                    set_id,
                    domain,
                    close_state,
                    now_ms,
                } => {
                    if let Some(d) = domain
                        .as_deref()
                        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                    {
                        close_dom
                            .execute(params![now_ms, close_state, set_id, d])
                            .map_err(|e| RigelError::Runtime(format!("close route domain failed: {e}")))?;
                    } else {
                        close_all
                            .execute(params![now_ms, close_state, set_id])
                            .map_err(|e| RigelError::Runtime(format!("close route set failed: {e}")))?;
                    }
                }
            }
        }
    }
    tx.commit()
        .map_err(|e| RigelError::Runtime(format!("route chain commit failed: {e}")))
}

fn exec_prune_closed(conn: &Connection, older_than_ms: i64) -> Result<u64> {
    let mut stmt = conn
        .prepare_cached(
            "DELETE FROM domain_route_chain
             WHERE valid_to IS NOT NULL AND valid_to < ?1",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare prune closed failed: {e}")))?;
    let n = stmt
        .execute(params![older_than_ms])
        .map_err(|e| RigelError::Runtime(format!("prune closed failed: {e}")))?;
    Ok(n as u64)
}

fn read_hourly_series(conn: &Connection, since_ms: i64, until_ms: i64) -> Result<Vec<HourlyStatRow>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT bucket_hour_ms, total, cache_hits, blocked, errors, latency_sum_ms
             FROM stats_hourly
             WHERE bucket_hour_ms >= ?1 AND bucket_hour_ms <= ?2
             ORDER BY bucket_hour_ms ASC",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare hourly query failed: {e}")))?;
    let rows = stmt
        .query_map(params![since_ms, until_ms], |r| {
            Ok(HourlyStatRow {
                bucket_hour_ms: r.get(0)?,
                total: r.get::<_, i64>(1)?.max(0) as u64,
                cache_hits: r.get::<_, i64>(2)?.max(0) as u64,
                blocked: r.get::<_, i64>(3)?.max(0) as u64,
                errors: r.get::<_, i64>(4)?.max(0) as u64,
                latency_sum_ms: r.get(5)?,
            })
        })
        .map_err(|e| RigelError::Runtime(format!("hourly query failed: {e}")))?;
    Ok(rows.flatten().collect())
}

fn read_active_routes(conn: &Connection, set_id: &str, now_ms: i64) -> Result<Vec<RouteChainRow>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT id, set_id, domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits
             FROM domain_route_chain
             WHERE set_id = ?1 AND valid_to IS NULL AND expire_at > ?2
             ORDER BY last_seen DESC",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare active routes failed: {e}")))?;
    let rows = stmt
        .query_map(params![set_id, now_ms], map_route_row)
        .map_err(|e| RigelError::Runtime(format!("query active routes failed: {e}")))?;
    Ok(rows.flatten().collect())
}

fn map_route_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RouteChainRow> {
    Ok(RouteChainRow {
        id: r.get(0)?,
        set_id: r.get(1)?,
        domain: r.get(2)?,
        route_state: r.get(3)?,
        reason: r.get(4)?,
        valid_from_ms: r.get(5)?,
        valid_to_ms: r.get(6)?,
        expire_at_ms: r.get(7)?,
        last_seen_ms: r.get(8)?,
        hits: r.get::<_, i64>(9)?.max(0) as u64,
    })
}

#[async_trait]
impl StateStore for SqliteStateStore {
    async fn upsert_hourly_stats(&self, buckets: &[HourlyStatDelta]) -> Result<()> {
        if buckets.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::UpsertHourly(buckets.to_vec(), reply_tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        reply_rx
            .await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn query_hourly_series(&self, since_ms: i64, until_ms: i64) -> Result<Vec<HourlyStatRow>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            read_hourly_series(&conn, since_ms, until_ms)
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn load_active_routes(&self, set_id: &str, now_ms: i64) -> Result<Vec<RouteChainRow>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        let set_id = set_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            read_active_routes(&conn, &set_id, now_ms)
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn apply_route_mutations(&self, ops: &[RouteMutation]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::ApplyRoutes(ops.to_vec(), reply_tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        reply_rx
            .await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn query_route_history(
        &self,
        set_id: Option<&str>,
        domain: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RouteChainRow>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        let set_id = set_id.map(ToOwned::to_owned);
        let domain = domain.map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        let lim = limit.clamp(1, 500) as i64;
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            let mut out = Vec::new();
            match (set_id.as_deref(), domain.as_deref().filter(|s| !s.is_empty())) {
                (Some(sid), Some(dom)) => {
                    let rev = reverse_domain(dom);
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT id, set_id, domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits
                             FROM domain_route_chain
                             WHERE set_id = ?1 AND (rev_domain = ?2 OR (rev_domain >= ?3 AND rev_domain < ?4))
                             ORDER BY valid_from DESC, id DESC
                             LIMIT ?5",
                        )
                        .map_err(|e| RigelError::Runtime(format!("prepare hist failed: {e}")))?;
                    let sub_start = format!("{rev}.");
                    let sub_end = format!("{rev}/");
                    if let Ok(rows) = stmt.query_map(params![sid, rev, sub_start, sub_end, lim], map_route_row) {
                        out.extend(rows.flatten());
                    }
                }
                (Some(sid), None) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT id, set_id, domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits
                             FROM domain_route_chain
                             WHERE set_id = ?1
                             ORDER BY valid_from DESC, id DESC
                             LIMIT ?2",
                        )
                        .map_err(|e| RigelError::Runtime(format!("prepare hist failed: {e}")))?;
                    if let Ok(rows) = stmt.query_map(params![sid, lim], map_route_row) {
                        out.extend(rows.flatten());
                    }
                }
                (None, Some(dom)) => {
                    let rev = reverse_domain(dom);
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT id, set_id, domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits
                             FROM domain_route_chain
                             WHERE rev_domain = ?1 OR (rev_domain >= ?2 AND rev_domain < ?3)
                             ORDER BY valid_from DESC, id DESC
                             LIMIT ?4",
                        )
                        .map_err(|e| RigelError::Runtime(format!("prepare hist failed: {e}")))?;
                    let sub_start = format!("{rev}.");
                    let sub_end = format!("{rev}/");
                    if let Ok(rows) = stmt.query_map(params![rev, sub_start, sub_end, lim], map_route_row) {
                        out.extend(rows.flatten());
                    }
                }
                (None, None) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT id, set_id, domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits
                             FROM domain_route_chain
                             ORDER BY valid_from DESC, id DESC
                             LIMIT ?1",
                        )
                        .map_err(|e| RigelError::Runtime(format!("prepare hist failed: {e}")))?;
                    if let Ok(rows) = stmt.query_map(params![lim], map_route_row) {
                        out.extend(rows.flatten());
                    }
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn list_expiring_routes(
        &self,
        set_id: &str,
        before_ms: i64,
        limit: usize,
    ) -> Result<Vec<RouteChainRow>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        let set_id = set_id.to_string();
        let lim = limit.clamp(1, 2000) as i64;
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT id, set_id, domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits
                     FROM domain_route_chain
                     WHERE set_id = ?1 AND valid_to IS NULL AND expire_at <= ?2
                     ORDER BY expire_at ASC
                     LIMIT ?3",
                )
                .map_err(|e| RigelError::Runtime(format!("prepare expiring failed: {e}")))?;
            let rows = stmt
                .query_map(params![set_id, before_ms, lim], map_route_row)
                .map_err(|e| RigelError::Runtime(format!("query expiring failed: {e}")))?;
            Ok(rows.flatten().collect())
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn prune_closed_routes(&self, older_than_ms: i64) -> Result<u64> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::PruneClosed(older_than_ms, reply_tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        reply_rx
            .await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn list_auth_bundles(&self) -> Result<Vec<AuthZoneBundle>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            read_all_bundles(&conn)
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn upsert_auth_zone(&self, zone: &AuthZoneRow) -> Result<AuthZoneRow> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::UpsertAuthZone(zone.clone(), tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        rx.await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn delete_auth_zone(&self, zone_id: &str) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::DeleteAuthZone(zone_id.to_string(), tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        rx.await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn replace_auth_rrsets(
        &self,
        zone_id: &str,
        records: &[AuthRrRow],
        explicit_serial: Option<u32>,
        source: &str,
        actor: &str,
    ) -> Result<u32> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::ReplaceAuthRrsets {
                zone_id: zone_id.to_string(),
                records: records.to_vec(),
                explicit_serial,
                source: source.to_string(),
                actor: actor.to_string(),
                reply: tx,
            })
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        rx.await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn list_auth_revisions(
        &self,
        zone_id: &str,
        limit: usize,
    ) -> Result<Vec<AuthZoneRevisionRow>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        let zid = zone_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            read_zone_revisions(&conn, &zid, limit)
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn rollback_auth_zone(
        &self,
        zone_id: &str,
        target_serial: u32,
        actor: &str,
    ) -> Result<u32> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::RollbackAuthZone {
                zone_id: zone_id.to_string(),
                target_serial,
                actor: actor.to_string(),
                reply: tx,
            })
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        rx.await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn list_tsig_keys(&self) -> Result<Vec<AuthTsigKeyRow>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            read_tsig_keys(&conn)
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn upsert_tsig_key(&self, key: &AuthTsigKeyRow) -> Result<AuthTsigKeyRow> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::UpsertTsigKey(key.clone(), tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        rx.await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn delete_tsig_key(&self, name: &str) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::DeleteTsigKey(name.to_string(), tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        rx.await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }

    async fn load_lan_clients(&self) -> Result<Vec<LanClientRow>> {
        let path = self.db_path.clone();
        let profile = self.profile;
        tokio::task::spawn_blocking(move || {
            let conn = open_ro_conn(&path, profile)?;
            read_lan_clients(&conn)
        })
        .await
        .map_err(|e| RigelError::Runtime(format!("join error: {e}")))?
    }

    async fn upsert_lan_clients(&self, clients: &[LanClientRow]) -> Result<()> {
        if clients.is_empty() {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::UpsertLanClients(clients.to_vec(), tx))
            .await
            .map_err(|_| RigelError::Runtime("state.db writer closed".into()))?;
        rx.await
            .map_err(|_| RigelError::Runtime("state.db writer dropped reply".into()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scd_type2_route_chain_tracks_versions_and_renews() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(tmp.path()).unwrap();

        // 1. Initial learn
        store
            .apply_route_mutations(&[RouteMutation::Upsert {
                set_id: "ds_learned_global".into(),
                domain: "api.example.org".into(),
                route_state: "active".into(),
                reason: "cn_non_cn_ip".into(),
                now_ms: 1_000,
                expire_at_ms: 10_000,
                hits_delta: 1,
            }])
            .await
            .unwrap();

        // 2. Same state + reason renews in place
        store
            .apply_route_mutations(&[RouteMutation::Upsert {
                set_id: "ds_learned_global".into(),
                domain: "api.example.org".into(),
                route_state: "active".into(),
                reason: "cn_non_cn_ip".into(),
                now_ms: 2_000,
                expire_at_ms: 20_000,
                hits_delta: 4,
            }])
            .await
            .unwrap();

        let active = store.load_active_routes("ds_learned_global", 2_500).await.unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].hits, 5);
        assert_eq!(active[0].expire_at_ms, 20_000);

        // 3. Reason changes -> closes old version & inserts new version
        store
            .apply_route_mutations(&[RouteMutation::Upsert {
                set_id: "ds_learned_global".into(),
                domain: "api.example.org".into(),
                route_state: "active".into(),
                reason: "poisoned_ip".into(),
                now_ms: 3_000,
                expire_at_ms: 30_000,
                hits_delta: 1,
            }])
            .await
            .unwrap();

        let hist = store
            .query_route_history(Some("ds_learned_global"), Some("example.org"), 20)
            .await
            .unwrap();
        assert_eq!(hist.len(), 2);
        assert!(hist[0].valid_to_ms.is_none());
        assert_eq!(hist[0].reason, "poisoned_ip");
        assert_eq!(hist[1].valid_to_ms, Some(3_000));
        assert_eq!(hist[1].reason, "cn_non_cn_ip");
    }

    #[tokio::test]
    async fn hourly_rollup_accumulates_and_queries() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SqliteStateStore::open(tmp.path()).unwrap();
        let h1 = 1_766_534_400_000i64;
        store
            .upsert_hourly_stats(&[HourlyStatDelta {
                bucket_hour_ms: h1,
                total: 10,
                cache_hits: 6,
                blocked: 1,
                errors: 0,
                latency_sum_ms: 42.5,
            }])
            .await
            .unwrap();
        store
            .upsert_hourly_stats(&[HourlyStatDelta {
                bucket_hour_ms: h1,
                total: 5,
                cache_hits: 4,
                blocked: 0,
                errors: 1,
                latency_sum_ms: 17.5,
            }])
            .await
            .unwrap();

        let rows = store.query_hourly_series(h1 - 1, h1 + 1).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].total, 15);
        assert_eq!(rows[0].cache_hits, 10);
        assert_eq!(rows[0].errors, 1);
        assert!((rows[0].latency_sum_ms - 60.0).abs() < 1e-6);
    }
}
