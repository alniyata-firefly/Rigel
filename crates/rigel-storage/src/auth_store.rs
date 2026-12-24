//! Authoritative DNS persistence tables inside `state.db` (`v0.3.0`):
//! - `auth_zones`: primary/secondary zone metadata, SOA parameters, ACLs & TSIG binding
//! - `auth_rrsets`: full RR records with GeoDNS `view` column (`default`, `ct`, `cu`, `cm`, ...)
//! - `auth_zone_revisions`: serialized serial snapshots for audit trail, 1-click rollback & IXFR diffs
//! - `auth_tsig_keys`: HMAC-SHA256/512 TSIG keys for RFC 2136 UPDATE and AXFR/IXFR/NOTIFY

use chrono::{Datelike, Utc};
use rigel_core::{Result, RigelError};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::reverse_domain;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZoneRow {
    pub id: String,
    /// Canonical lowercase origin without trailing dot (e.g. `"example.com"`).
    pub origin: String,
    /// `"primary"` | `"secondary"`
    #[serde(default = "default_primary")]
    pub kind: String,
    pub soa_mname: String,
    pub soa_rname: String,
    pub serial: u32,
    /// `"increment"` | `"epoch"` | `"yyyymmddnn"`
    #[serde(default = "default_serial_policy")]
    pub serial_policy: String,
    #[serde(default = "default_refresh")]
    pub refresh: u32,
    #[serde(default = "default_retry")]
    pub retry: u32,
    #[serde(default = "default_expire")]
    pub expire: u32,
    #[serde(default = "default_minimum")]
    pub minimum: u32,
    /// Primary servers for secondary zones (`["192.0.2.1:53", "[2001:db8::1]:53"]`).
    #[serde(default)]
    pub primary_addrs: Vec<String>,
    /// Allowed CIDRs for AXFR/IXFR outbound transfers.
    #[serde(default)]
    pub allow_transfer: Vec<String>,
    /// Secondary peers (`host:port`) to receive RFC 1996 NOTIFY on zone change.
    #[serde(default)]
    pub also_notify: Vec<String>,
    /// Allowed CIDRs for RFC 2136 DNS UPDATE.
    #[serde(default)]
    pub allow_update: Vec<String>,
    #[serde(default)]
    pub tsig_key_name: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthRrRow {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub zone_id: String,
    /// Relative or FQDN owner normalized to canonical lowercase FQDN without trailing dot
    /// (e.g. `"www.example.com"` or `"*.example.com"` or `"example.com"`).
    pub name: String,
    /// `"A"`, `"AAAA"`, `"CNAME"`, `"ALIAS"`, `"MX"`, `"TXT"`, `"SRV"`, `"CAA"`, `"NS"`, `"PTR"`, `"HTTPS"`, `"SVCB"`, `"TLSA"`, `"SSHFP"`, `"NAPTR"`.
    pub rtype: String,
    #[serde(default = "default_rr_ttl")]
    pub ttl: u32,
    pub rdata: String,
    /// View / GeoDNS line label (default `"default"`).
    #[serde(default = "default_view")]
    pub view: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZoneRevisionRow {
    pub id: i64,
    pub zone_id: String,
    pub serial: u32,
    pub source: String,
    pub actor: String,
    pub record_count: usize,
    pub snapshot_json: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthTsigKeyRow {
    pub name: String,
    /// `"hmac-sha256"` | `"hmac-sha512"`
    pub algorithm: String,
    pub secret_b64: String,
    /// `"all"` | `"transfer"` | `"update"`
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default)]
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZoneBundle {
    pub zone: AuthZoneRow,
    pub records: Vec<AuthRrRow>,
}

fn default_primary() -> String {
    "primary".into()
}
fn default_serial_policy() -> String {
    "yyyymmddnn".into()
}
fn default_refresh() -> u32 {
    3600
}
fn default_retry() -> u32 {
    600
}
fn default_expire() -> u32 {
    604800
}
fn default_minimum() -> u32 {
    300
}
fn default_rr_ttl() -> u32 {
    300
}
fn default_view() -> String {
    "default".into()
}
fn default_weight() -> u32 {
    1
}
fn default_scope() -> String {
    "all".into()
}
fn default_true() -> bool {
    true
}

pub fn next_soa_serial(current: u32, policy: &str) -> u32 {
    let now = Utc::now();
    match policy.trim().to_ascii_lowercase().as_str() {
        "epoch" => (now.timestamp().max(1) as u32).max(current.wrapping_add(1)),
        "increment" => current.wrapping_add(1).max(1),
        _ => {
            // yyyymmddnn
            let ymd = (now.year() as u32) * 10000 + now.month() * 100 + now.day();
            let base = ymd.saturating_mul(100);
            if current >= base {
                current.wrapping_add(1)
            } else {
                base + 1
            }
        }
    }
}

pub fn init_auth_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS auth_zones (
           id                  TEXT    PRIMARY KEY,
           origin              TEXT    NOT NULL UNIQUE,
           kind                TEXT    NOT NULL DEFAULT 'primary',
           soa_mname           TEXT    NOT NULL,
           soa_rname           TEXT    NOT NULL,
           serial              INTEGER NOT NULL DEFAULT 1,
           serial_policy       TEXT    NOT NULL DEFAULT 'yyyymmddnn',
           refresh             INTEGER NOT NULL DEFAULT 3600,
           retry               INTEGER NOT NULL DEFAULT 600,
           expire              INTEGER NOT NULL DEFAULT 604800,
           minimum             INTEGER NOT NULL DEFAULT 300,
           primary_addrs_json  TEXT    NOT NULL DEFAULT '[]',
           allow_transfer_json TEXT    NOT NULL DEFAULT '[]',
           also_notify_json    TEXT    NOT NULL DEFAULT '[]',
           allow_update_json   TEXT    NOT NULL DEFAULT '[]',
           tsig_key_name       TEXT,
           enabled             INTEGER NOT NULL DEFAULT 1,
           updated_at_ms       INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS auth_rrsets (
           id            INTEGER PRIMARY KEY,
           zone_id       TEXT    NOT NULL,
           name          TEXT    NOT NULL,
           rev_name      TEXT    NOT NULL,
           rtype         TEXT    NOT NULL,
           ttl           INTEGER NOT NULL DEFAULT 300,
           rdata         TEXT    NOT NULL,
           view          TEXT    NOT NULL DEFAULT 'default',
           weight        INTEGER NOT NULL DEFAULT 1,
           enabled       INTEGER NOT NULL DEFAULT 1,
           comment       TEXT    NOT NULL DEFAULT '',
           updated_at_ms INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_auth_rr_zone_name
           ON auth_rrsets(zone_id, rev_name, rtype, view);
         CREATE TABLE IF NOT EXISTS auth_zone_revisions (
           id            INTEGER PRIMARY KEY,
           zone_id       TEXT    NOT NULL,
           serial        INTEGER NOT NULL,
           source        TEXT    NOT NULL,
           actor         TEXT    NOT NULL,
           record_count  INTEGER NOT NULL DEFAULT 0,
           snapshot_json TEXT    NOT NULL,
           created_at_ms INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_auth_rev_zone_serial
           ON auth_zone_revisions(zone_id, serial DESC, id DESC);
         CREATE TABLE IF NOT EXISTS auth_tsig_keys (
           name          TEXT    PRIMARY KEY,
           algorithm     TEXT    NOT NULL DEFAULT 'hmac-sha256',
           secret_b64    TEXT    NOT NULL,
           scope         TEXT    NOT NULL DEFAULT 'all',
           created_at_ms INTEGER NOT NULL
         );",
    )
    .map_err(|e| RigelError::Runtime(format!("init auth schema failed: {e}")))
}

fn map_zone_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuthZoneRow> {
    let parse_vec = |s: String| serde_json::from_str::<Vec<String>>(&s).unwrap_or_default();
    Ok(AuthZoneRow {
        id: r.get(0)?,
        origin: r.get(1)?,
        kind: r.get(2)?,
        soa_mname: r.get(3)?,
        soa_rname: r.get(4)?,
        serial: r.get::<_, i64>(5)?.max(0) as u32,
        serial_policy: r.get(6)?,
        refresh: r.get::<_, i64>(7)?.max(1) as u32,
        retry: r.get::<_, i64>(8)?.max(1) as u32,
        expire: r.get::<_, i64>(9)?.max(1) as u32,
        minimum: r.get::<_, i64>(10)?.max(1) as u32,
        primary_addrs: parse_vec(r.get(11)?),
        allow_transfer: parse_vec(r.get(12)?),
        also_notify: parse_vec(r.get(13)?),
        allow_update: parse_vec(r.get(14)?),
        tsig_key_name: r.get(15)?,
        enabled: r.get::<_, i64>(16)? != 0,
        updated_at_ms: r.get(17)?,
    })
}

fn map_rr_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuthRrRow> {
    Ok(AuthRrRow {
        id: r.get(0)?,
        zone_id: r.get(1)?,
        name: r.get(2)?,
        rtype: r.get(3)?,
        ttl: r.get::<_, i64>(4)?.max(1) as u32,
        rdata: r.get(5)?,
        view: r.get(6)?,
        weight: r.get::<_, i64>(7)?.max(1) as u32,
        enabled: r.get::<_, i64>(8)? != 0,
        comment: r.get(9)?,
        updated_at_ms: r.get(10)?,
    })
}

pub fn read_all_zones(conn: &Connection) -> Result<Vec<AuthZoneRow>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT id, origin, kind, soa_mname, soa_rname, serial, serial_policy,
                    refresh, retry, expire, minimum, primary_addrs_json, allow_transfer_json,
                    also_notify_json, allow_update_json, tsig_key_name, enabled, updated_at_ms
             FROM auth_zones ORDER BY origin ASC",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare auth_zones failed: {e}")))?;
    let rows = stmt
        .query_map([], map_zone_row)
        .map_err(|e| RigelError::Runtime(format!("query auth_zones failed: {e}")))?;
    Ok(rows.flatten().collect())
}

pub fn read_zone_rrsets(conn: &Connection, zone_id: &str) -> Result<Vec<AuthRrRow>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT id, zone_id, name, rtype, ttl, rdata, view, weight, enabled, comment, updated_at_ms
             FROM auth_rrsets
             WHERE zone_id = ?1
             ORDER BY rev_name ASC, rtype ASC, view ASC, id ASC",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare auth_rrsets failed: {e}")))?;
    let rows = stmt
        .query_map(params![zone_id], map_rr_row)
        .map_err(|e| RigelError::Runtime(format!("query auth_rrsets failed: {e}")))?;
    Ok(rows.flatten().collect())
}

pub fn read_all_bundles(conn: &Connection) -> Result<Vec<AuthZoneBundle>> {
    let zones = read_all_zones(conn)?;
    let mut out = Vec::with_capacity(zones.len());
    for z in zones {
        let records = read_zone_rrsets(conn, &z.id)?;
        out.push(AuthZoneBundle { zone: z, records });
    }
    Ok(out)
}

pub fn read_zone_revisions(
    conn: &Connection,
    zone_id: &str,
    limit: usize,
) -> Result<Vec<AuthZoneRevisionRow>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT id, zone_id, serial, source, actor, record_count, snapshot_json, created_at_ms
             FROM auth_zone_revisions
             WHERE zone_id = ?1
             ORDER BY serial DESC, id DESC
             LIMIT ?2",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare revisions failed: {e}")))?;
    let rows = stmt
        .query_map(params![zone_id, limit.clamp(1, 200) as i64], |r| {
            Ok(AuthZoneRevisionRow {
                id: r.get(0)?,
                zone_id: r.get(1)?,
                serial: r.get::<_, i64>(2)?.max(0) as u32,
                source: r.get(3)?,
                actor: r.get(4)?,
                record_count: r.get::<_, i64>(5)?.max(0) as usize,
                snapshot_json: r.get(6)?,
                created_at_ms: r.get(7)?,
            })
        })
        .map_err(|e| RigelError::Runtime(format!("query revisions failed: {e}")))?;
    Ok(rows.flatten().collect())
}

pub fn read_tsig_keys(conn: &Connection) -> Result<Vec<AuthTsigKeyRow>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT name, algorithm, secret_b64, scope, created_at_ms
             FROM auth_tsig_keys ORDER BY name ASC",
        )
        .map_err(|e| RigelError::Runtime(format!("prepare tsig keys failed: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(AuthTsigKeyRow {
                name: r.get(0)?,
                algorithm: r.get(1)?,
                secret_b64: r.get(2)?,
                scope: r.get(3)?,
                created_at_ms: r.get(4)?,
            })
        })
        .map_err(|e| RigelError::Runtime(format!("query tsig keys failed: {e}")))?;
    Ok(rows.flatten().collect())
}

pub fn exec_upsert_zone(conn: &mut Connection, zone: &AuthZoneRow) -> Result<AuthZoneRow> {
    let origin = zone.origin.trim().trim_end_matches('.').to_ascii_lowercase();
    if origin.is_empty() {
        return Err(RigelError::Config("zone origin cannot be empty".into()));
    }
    let now_ms = Utc::now().timestamp_millis();
    let serial = if zone.serial == 0 {
        next_soa_serial(0, &zone.serial_policy)
    } else {
        zone.serial
    };
    let mut saved = zone.clone();
    saved.origin = origin;
    saved.serial = serial;
    saved.updated_at_ms = now_ms;

    conn.execute(
        "INSERT INTO auth_zones
         (id, origin, kind, soa_mname, soa_rname, serial, serial_policy, refresh, retry, expire, minimum,
          primary_addrs_json, allow_transfer_json, also_notify_json, allow_update_json, tsig_key_name, enabled, updated_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
         ON CONFLICT(id) DO UPDATE SET
           origin=excluded.origin,
           kind=excluded.kind,
           soa_mname=excluded.soa_mname,
           soa_rname=excluded.soa_rname,
           serial=excluded.serial,
           serial_policy=excluded.serial_policy,
           refresh=excluded.refresh,
           retry=excluded.retry,
           expire=excluded.expire,
           minimum=excluded.minimum,
           primary_addrs_json=excluded.primary_addrs_json,
           allow_transfer_json=excluded.allow_transfer_json,
           also_notify_json=excluded.also_notify_json,
           allow_update_json=excluded.allow_update_json,
           tsig_key_name=excluded.tsig_key_name,
           enabled=excluded.enabled,
           updated_at_ms=excluded.updated_at_ms",
        params![
            saved.id,
            saved.origin,
            saved.kind,
            saved.soa_mname,
            saved.soa_rname,
            saved.serial as i64,
            saved.serial_policy,
            saved.refresh as i64,
            saved.retry as i64,
            saved.expire as i64,
            saved.minimum as i64,
            serde_json::to_string(&saved.primary_addrs).unwrap_or_else(|_| "[]".into()),
            serde_json::to_string(&saved.allow_transfer).unwrap_or_else(|_| "[]".into()),
            serde_json::to_string(&saved.also_notify).unwrap_or_else(|_| "[]".into()),
            serde_json::to_string(&saved.allow_update).unwrap_or_else(|_| "[]".into()),
            saved.tsig_key_name,
            i64::from(saved.enabled),
            saved.updated_at_ms,
        ],
    )
    .map_err(|e| RigelError::Runtime(format!("upsert auth_zone failed: {e}")))?;

    Ok(saved)
}

pub fn exec_delete_zone(conn: &mut Connection, zone_id: &str) -> Result<bool> {
    let tx = conn
        .transaction()
        .map_err(|e| RigelError::Runtime(format!("delete zone tx failed: {e}")))?;
    let _ = tx.execute("DELETE FROM auth_rrsets WHERE zone_id = ?1", params![zone_id]);
    let _ = tx.execute("DELETE FROM auth_zone_revisions WHERE zone_id = ?1", params![zone_id]);
    let n = tx
        .execute("DELETE FROM auth_zones WHERE id = ?1", params![zone_id])
        .map_err(|e| RigelError::Runtime(format!("delete auth_zone failed: {e}")))?;
    tx.commit()
        .map_err(|e| RigelError::Runtime(format!("delete zone commit failed: {e}")))?;
    Ok(n > 0)
}

/// Atomically replace all records in `zone_id`, bump SOA serial (or apply explicit serial for AXFR),
/// and persist a revision snapshot (retaining the latest 50 revisions per zone).
pub fn exec_replace_zone_rrsets(
    conn: &mut Connection,
    zone_id: &str,
    records: &[AuthRrRow],
    explicit_serial: Option<u32>,
    source: &str,
    actor: &str,
) -> Result<u32> {
    let now_ms = Utc::now().timestamp_millis();
    let tx = conn
        .transaction()
        .map_err(|e| RigelError::Runtime(format!("replace rrsets tx failed: {e}")))?;

    let (cur_serial, policy): (i64, String) = tx
        .query_row(
            "SELECT serial, serial_policy FROM auth_zones WHERE id = ?1",
            params![zone_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| RigelError::Runtime(format!("load zone serial failed: {e}")))?
        .ok_or_else(|| RigelError::Config(format!("auth zone '{zone_id}' not found")))?;

    let new_serial = explicit_serial.unwrap_or_else(|| next_soa_serial(cur_serial as u32, &policy));

    tx.execute("DELETE FROM auth_rrsets WHERE zone_id = ?1", params![zone_id])
        .map_err(|e| RigelError::Runtime(format!("clear rrsets failed: {e}")))?;

    {
        let mut ins = tx
            .prepare_cached(
                "INSERT INTO auth_rrsets
                 (zone_id, name, rev_name, rtype, ttl, rdata, view, weight, enabled, comment, updated_at_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            )
            .map_err(|e| RigelError::Runtime(format!("prepare insert rr failed: {e}")))?;
        for rec in records {
            let norm = rec.name.trim().trim_end_matches('.').to_ascii_lowercase();
            let rev = reverse_domain(&norm);
            let rtype = rec.rtype.trim().to_ascii_uppercase();
            let view = if rec.view.trim().is_empty() {
                "default"
            } else {
                rec.view.trim()
            };
            ins.execute(params![
                zone_id,
                norm,
                rev,
                rtype,
                rec.ttl.max(1) as i64,
                rec.rdata.trim(),
                view,
                rec.weight.max(1) as i64,
                i64::from(rec.enabled),
                rec.comment.trim(),
                now_ms,
            ])
            .map_err(|e| RigelError::Runtime(format!("insert rr failed: {e}")))?;
        }
    }

    tx.execute(
        "UPDATE auth_zones SET serial = ?1, updated_at_ms = ?2 WHERE id = ?3",
        params![new_serial as i64, now_ms, zone_id],
    )
    .map_err(|e| RigelError::Runtime(format!("update zone serial failed: {e}")))?;

    let snap_json = serde_json::to_string(records).unwrap_or_else(|_| "[]".into());
    tx.execute(
        "INSERT INTO auth_zone_revisions (zone_id, serial, source, actor, record_count, snapshot_json, created_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            zone_id,
            new_serial as i64,
            source,
            actor,
            records.len() as i64,
            snap_json,
            now_ms,
        ],
    )
    .map_err(|e| RigelError::Runtime(format!("insert revision failed: {e}")))?;

    // Keep latest 50 revisions per zone so state.db stays compact.
    let _ = tx.execute(
        "DELETE FROM auth_zone_revisions
         WHERE zone_id = ?1 AND id NOT IN (
           SELECT id FROM auth_zone_revisions WHERE zone_id = ?1 ORDER BY id DESC LIMIT 50
         )",
        params![zone_id],
    );

    tx.commit()
        .map_err(|e| RigelError::Runtime(format!("replace rrsets commit failed: {e}")))?;
    Ok(new_serial)
}

pub fn exec_rollback_zone(
    conn: &mut Connection,
    zone_id: &str,
    target_serial: u32,
    actor: &str,
) -> Result<u32> {
    let snap: Option<String> = conn
        .query_row(
            "SELECT snapshot_json FROM auth_zone_revisions
             WHERE zone_id = ?1 AND serial = ?2 ORDER BY id DESC LIMIT 1",
            params![zone_id, target_serial as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| RigelError::Runtime(format!("load revision snapshot failed: {e}")))?;
    let Some(snap_json) = snap else {
        return Err(RigelError::Config(format!(
            "revision serial {target_serial} not found for zone '{zone_id}'"
        )));
    };
    let records: Vec<AuthRrRow> = serde_json::from_str(&snap_json)
        .map_err(|e| RigelError::Runtime(format!("corrupt revision snapshot: {e}")))?;
    exec_replace_zone_rrsets(conn, zone_id, &records, None, "rollback", actor)
}

pub fn exec_upsert_tsig_key(conn: &mut Connection, key: &AuthTsigKeyRow) -> Result<AuthTsigKeyRow> {
    let name = key.name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return Err(RigelError::Config("TSIG key name cannot be empty".into()));
    }
    let now_ms = Utc::now().timestamp_millis();
    let mut saved = key.clone();
    saved.name = name;
    saved.created_at_ms = if key.created_at_ms > 0 {
        key.created_at_ms
    } else {
        now_ms
    };
    conn.execute(
        "INSERT INTO auth_tsig_keys (name, algorithm, secret_b64, scope, created_at_ms)
         VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(name) DO UPDATE SET
           algorithm=excluded.algorithm,
           secret_b64=excluded.secret_b64,
           scope=excluded.scope",
        params![
            saved.name,
            saved.algorithm,
            saved.secret_b64,
            saved.scope,
            saved.created_at_ms,
        ],
    )
    .map_err(|e| RigelError::Runtime(format!("upsert tsig key failed: {e}")))?;
    Ok(saved)
}

pub fn exec_delete_tsig_key(conn: &mut Connection, name: &str) -> Result<bool> {
    let norm = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let n = conn
        .execute("DELETE FROM auth_tsig_keys WHERE name = ?1", params![norm])
        .map_err(|e| RigelError::Runtime(format!("delete tsig key failed: {e}")))?;
    Ok(n > 0)
}
