//! Authoritative DNS Zone engine (`v0.3.0`, modeled after BIND 9 & PowerDNS Authoritative):
//! - SQLite (`state.db`) primary persistence + immutable in-memory `ArcSwap<AuthZoneIndex>` (0 DB reads on hot path)
//! - RFC 1035 / 2181 / 4592 authoritative resolution:
//!   * `AA=1`, pure-authoritative `RA=0` guard
//!   * Apex SOA/NS, subdomain NS delegation + in-bailiwick Glue (`AA=0`)
//!   * Precomputed Empty Non-Terminals (ENT -> NOERROR/NODATA + SOA, never NXDOMAIN)
//!   * Standard RFC 4592 wildcard synthesis blocked by explicit nodes/ENTs
//!   * CNAME exclusivity validation (`check_zone`), in-zone CNAME chain chasing, apex `ALIAS`
//!   * GeoDNS view matching (`view_ip_sets`) with RFC 7871 ECS scope echo
//! - BIND RFC 1035 Zone file parser & exporter
//! - RFC 2136 `DNS UPDATE` (Opcode 5, TSIG + IP ACL)
//! - RFC 1996 `NOTIFY` (Opcode 4) & RFC 1995 `AXFR` / `IXFR` (Primary server + Secondary puller)

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use rigel_core::{QueryContext, Result, RigelError};
use rigel_proto::{
    ClientSubnet, DNSClass, IpPrefixTable, Message, MessageType, Name, OpCode, Query, RData,
    Record, RecordType, ResponseCode, SOA, TsigKeySpec, build_static_rdata, canonical_label_name,
    canonicalize_ip, decode_message, domain_matches_suffix, encode_message, extract_ecs,
    extract_tsig, make_response, mask_ip, normalize_domain, parse_fqdn, parse_record_type,
    set_ecs, sign_tsig, verify_tsig,
};
use rigel_storage::{
    AuthRrRow, AuthTsigKeyRow, AuthZoneBundle, AuthZoneRevisionRow, AuthZoneRow, StateStore,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::resources::rulesets::IpSetResource;

#[derive(Debug, Clone)]
struct CompiledRr {
    rtype: RecordType,
    rdata: RData,
    ttl: u32,
    view: String,
    raw_rtype: String,
    raw_rdata: String,
}

#[derive(Debug, Clone)]
struct CompiledZone {
    meta: AuthZoneRow,
    soa_rdata: RData,
    /// Exact non-wildcard records: owner (lowercase no trailing dot) -> list of RRs.
    exact: HashMap<String, Vec<CompiledRr>>,
    /// Wildcard records: parent suffix without `*.` (e.g. `"example.com"` for `"*.example.com"`) -> RRs.
    wildcards: HashMap<String, Vec<CompiledRr>>,
    /// Precomputed RFC 4592 Empty Non-Terminals (every ancestor between an existing node and origin).
    ents: HashSet<String>,
    /// Subdomain zone cuts (non-apex owners having NS records).
    delegations: HashSet<String>,
    allow_transfer_acl: IpPrefixTable,
    allow_update_acl: IpPrefixTable,
}

#[derive(Debug, Default)]
struct AuthZoneIndex {
    /// Zones sorted by descending origin length for O(Z) longest-suffix matching.
    zones: Vec<Arc<CompiledZone>>,
    by_id: HashMap<String, Arc<CompiledZone>>,
    by_origin: HashMap<String, Arc<CompiledZone>>,
    tsig_keys: HashMap<String, (TsigKeySpec, String)>, // canonical_name -> (spec, scope)
}

pub struct AuthZoneHub {
    state_store: Option<Arc<dyn StateStore>>,
    index: Arc<ArcSwap<AuthZoneIndex>>,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl std::fmt::Debug for AuthZoneHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthZoneHub")
            .field("zones", &self.index.load().zones.len())
            .finish()
    }
}

impl AuthZoneHub {
    pub fn new(state_store: Option<Arc<dyn StateStore>>) -> Self {
        Self {
            state_store,
            index: Arc::new(ArcSwap::from_pointee(AuthZoneIndex::default())),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        }
    }

    pub fn has_store(&self) -> bool {
        self.state_store.is_some()
    }

    pub fn matches_domain(&self, zone_id: &str, domain: &str) -> bool {
        let idx = self.index.load();
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }
        idx.zones.iter().any(|z| {
            z.meta.enabled
                && (zone_id.is_empty() || z.meta.id == zone_id || z.meta.origin == zone_id)
                && domain_matches_suffix(&norm, &z.meta.origin)
        })
    }

    pub fn summary_json(&self) -> serde_json::Value {
        let idx = self.index.load();
        let zones: Vec<serde_json::Value> = idx
            .zones
            .iter()
            .map(|z| {
                let rr_count: usize = z.exact.values().map(Vec::len).sum::<usize>()
                    + z.wildcards.values().map(Vec::len).sum::<usize>();
                serde_json::json!({
                    "id": z.meta.id,
                    "origin": z.meta.origin,
                    "kind": z.meta.kind,
                    "serial": z.meta.serial,
                    "enabled": z.meta.enabled,
                    "record_count": rr_count,
                })
            })
            .collect();
        serde_json::json!({
            "zone_count": zones.len(),
            "tsig_key_count": idx.tsig_keys.len(),
            "zones": zones,
        })
    }

    pub async fn reload_from_store(&self) -> Result<()> {
        let Some(ref store) = self.state_store else {
            return Ok(());
        };
        let bundles = store.list_auth_bundles().await?;
        let keys = store.list_tsig_keys().await?;
        let built = compile_index(&bundles, &keys);
        self.index.store(Arc::new(built));
        Ok(())
    }

    pub fn start_background(self: &Arc<Self>) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let mut last_check: HashMap<String, std::time::Instant> = HashMap::new();
            while me.running.load(Ordering::Acquire) {
                tokio::select! {
                    _ = me.stop_notify.notified() => break,
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                let sec_zones: Vec<(String, u32)> = me
                    .index
                    .load()
                    .zones
                    .iter()
                    .filter(|z| z.meta.enabled && z.meta.kind == "secondary" && !z.meta.primary_addrs.is_empty())
                    .map(|z| (z.meta.id.clone(), z.meta.refresh.clamp(30, 86400)))
                    .collect();
                let now = std::time::Instant::now();
                for (zid, refresh_secs) in sec_zones {
                    let due = last_check
                        .get(&zid)
                        .is_none_or(|t| now.duration_since(*t).as_secs() >= refresh_secs as u64);
                    if due {
                        last_check.insert(zid.clone(), now);
                        let _ = me.pull_secondary_zone(&zid).await;
                    }
                }
            }
        });
    }

    pub fn stop_background(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    // ------------------------------------------------------------------------
    // CRUD & Management Operations (called by rigel-api)
    // ------------------------------------------------------------------------

    pub async fn list_bundles(&self) -> Result<Vec<AuthZoneBundle>> {
        let store = self.require_store()?;
        store.list_auth_bundles().await
    }

    pub async fn upsert_zone(&self, zone: &AuthZoneRow) -> Result<AuthZoneRow> {
        let store = self.require_store()?;
        let saved = store.upsert_auth_zone(zone).await?;
        self.reload_from_store().await?;
        Ok(saved)
    }

    pub async fn delete_zone(&self, zone_id: &str) -> Result<bool> {
        let store = self.require_store()?;
        let ok = store.delete_auth_zone(zone_id).await?;
        self.reload_from_store().await?;
        Ok(ok)
    }

    pub async fn replace_records(
        &self,
        zone_id: &str,
        records: &[AuthRrRow],
        source: &str,
        actor: &str,
    ) -> Result<u32> {
        let store = self.require_store()?;
        let bundles = store.list_auth_bundles().await?;
        let zone = bundles
            .into_iter()
            .find(|b| b.zone.id == zone_id)
            .map(|b| b.zone)
            .ok_or_else(|| RigelError::Config(format!("auth zone '{zone_id}' not found")))?;
        let errs = check_zone(&zone, records);
        if !errs.is_empty() {
            return Err(RigelError::Config(format!(
                "zone validation failed: {}",
                errs.join("; ")
            )));
        }
        let serial = store
            .replace_auth_rrsets(zone_id, records, None, source, actor)
            .await?;
        self.reload_from_store().await?;
        self.spawn_notify_for_zone(zone_id);
        Ok(serial)
    }

    pub async fn list_revisions(&self, zone_id: &str, limit: usize) -> Result<Vec<AuthZoneRevisionRow>> {
        let store = self.require_store()?;
        store.list_auth_revisions(zone_id, limit).await
    }

    pub async fn rollback_zone(&self, zone_id: &str, serial: u32, actor: &str) -> Result<u32> {
        let store = self.require_store()?;
        let new_serial = store.rollback_auth_zone(zone_id, serial, actor).await?;
        self.reload_from_store().await?;
        self.spawn_notify_for_zone(zone_id);
        Ok(new_serial)
    }

    pub async fn list_tsig_keys(&self) -> Result<Vec<AuthTsigKeyRow>> {
        let store = self.require_store()?;
        store.list_tsig_keys().await
    }

    pub async fn upsert_tsig_key(&self, key: &AuthTsigKeyRow) -> Result<AuthTsigKeyRow> {
        // Validate base64 secret & algorithm before storing.
        let _ = TsigKeySpec::from_b64(&key.name, &key.algorithm, &key.secret_b64)
            .map_err(RigelError::Config)?;
        let store = self.require_store()?;
        let saved = store.upsert_tsig_key(key).await?;
        self.reload_from_store().await?;
        Ok(saved)
    }

    pub async fn delete_tsig_key(&self, name: &str) -> Result<bool> {
        let store = self.require_store()?;
        let ok = store.delete_tsig_key(name).await?;
        self.reload_from_store().await?;
        Ok(ok)
    }

    pub async fn import_bind_zone(
        &self,
        zone_id: &str,
        zone_text: &str,
        actor: &str,
    ) -> Result<(u32, usize)> {
        let store = self.require_store()?;
        let bundles = store.list_auth_bundles().await?;
        let mut zone = bundles
            .into_iter()
            .find(|b| b.zone.id == zone_id)
            .map(|b| b.zone)
            .ok_or_else(|| RigelError::Config(format!("auth zone '{zone_id}' not found")))?;
        let (parsed_soa, records) = parse_bind_zone_file(&zone.origin, zone_text)?;
        if let Some(soa) = parsed_soa {
            zone.soa_mname = soa.mname;
            zone.soa_rname = soa.rname;
            zone.refresh = soa.refresh;
            zone.retry = soa.retry;
            zone.expire = soa.expire;
            zone.minimum = soa.minimum;
            store.upsert_auth_zone(&zone).await?;
        }
        let errs = check_zone(&zone, &records);
        if !errs.is_empty() {
            return Err(RigelError::Config(format!(
                "imported zone failed check_zone: {}",
                errs.join("; ")
            )));
        }
        let serial = store
            .replace_auth_rrsets(zone_id, &records, None, "import", actor)
            .await?;
        self.reload_from_store().await?;
        self.spawn_notify_for_zone(zone_id);
        Ok((serial, records.len()))
    }

    pub async fn export_bind_zone(&self, zone_id: &str) -> Result<String> {
        let store = self.require_store()?;
        let bundles = store.list_auth_bundles().await?;
        let bundle = bundles
            .into_iter()
            .find(|b| b.zone.id == zone_id)
            .ok_or_else(|| RigelError::Config(format!("auth zone '{zone_id}' not found")))?;
        Ok(export_bind_zone_file(&bundle))
    }

    fn require_store(&self) -> Result<&Arc<dyn StateStore>> {
        self.state_store
            .as_ref()
            .ok_or_else(|| RigelError::Runtime("state.db storage is not initialized".into()))
    }

    // ------------------------------------------------------------------------
    // Hot-path RFC Authoritative Query Engine (0 DB I/O)
    // ------------------------------------------------------------------------

    pub fn answer_query(
        &self,
        ctx: &mut QueryContext,
        auth_zone_ids: &[String],
        authoritative_only: bool,
        view_ip_sets: &HashMap<String, String>,
        ip_sets: &HashMap<String, Arc<IpSetResource>>,
    ) -> bool {
        let Some(q) = ctx.first_query().cloned() else {
            return false;
        };
        let qname = ctx.qname_normalized().to_string();
        let qtype = q.query_type();
        let idx = self.index.load();

        let zone = idx.zones.iter().find(|z| {
            z.meta.enabled
                && (auth_zone_ids.is_empty() || auth_zone_ids.iter().any(|id| id == &z.meta.id))
                && domain_matches_suffix(&qname, &z.meta.origin)
        });

        let Some(zone) = zone else {
            if authoritative_only {
                let resp = make_response(&ctx.request, ResponseCode::Refused);
                ctx.set_response(resp);
                ctx.authoritative_flags = Some((false, false));
                return true;
            }
            return false;
        };

        let ra_flag = !authoritative_only;

        // GeoDNS / Split-Horizon view resolution + RFC 7871 ECS echo
        let client_ecs = extract_ecs(&ctx.request);
        let lookup_ip = canonicalize_ip(
            client_ecs
                .map(|c| c.addr())
                .unwrap_or_else(|| ctx.ingress.client_ip()),
        );
        let mut selected_view = "default".to_string();
        let mut matched_view_via_ecs = false;
        if !view_ip_sets.is_empty() {
            let mut pairs: Vec<(&String, &String)> = view_ip_sets.iter().collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            for (view_name, ip_set_id) in pairs {
                if let Some(set) = ip_sets.get(ip_set_id)
                    && set.contains(lookup_ip)
                {
                    selected_view = view_name.clone();
                    matched_view_via_ecs = client_ecs.is_some();
                    break;
                }
            }
        }

        let attach_ecs_echo = |resp: &mut Message| {
            if let Some(req_ecs) = client_ecs {
                let scope = if matched_view_via_ecs {
                    req_ecs.source_prefix()
                } else {
                    0
                };
                set_ecs(
                    resp,
                    Some(ClientSubnet::new(
                        mask_ip(req_ecs.addr(), req_ecs.source_prefix()),
                        req_ecs.source_prefix(),
                        scope,
                    )),
                );
            }
        };

        // 1. Subdomain Delegation check (RFC 1034 zone cut -> AA=0 Referral + Glue)
        if qname != zone.meta.origin
            && let Some(cut) = find_delegation_cut(&qname, &zone.meta.origin, &zone.delegations)
        {
            if let Some(ns_rrs) = select_rrs(zone.exact.get(&cut), RecordType::NS, &selected_view) {
                let mut resp = make_response(&ctx.request, ResponseCode::NoError);
                if let Ok(cut_fqdn) = parse_fqdn(&cut) {
                    let mut glue_targets = Vec::new();
                    for rr in ns_rrs {
                        if let RData::NS(ns) = &rr.rdata {
                            glue_targets.push(normalize_domain(&ns.0.to_ascii()));
                        }
                        resp.add_name_server(Record::from_rdata(
                            cut_fqdn.clone(),
                            rr.ttl,
                            rr.rdata.clone(),
                        ));
                    }
                    // Add in-bailiwick Glue A/AAAA records
                    for target in glue_targets {
                        if domain_matches_suffix(&target, &zone.meta.origin)
                            && let Ok(t_fqdn) = parse_fqdn(&target)
                            && let Some(all_t) = zone.exact.get(&target)
                        {
                            for rr in all_t
                                .iter()
                                .filter(|r| matches!(r.rtype, RecordType::A | RecordType::AAAA))
                            {
                                resp.add_additional(Record::from_rdata(
                                    t_fqdn.clone(),
                                    rr.ttl,
                                    rr.rdata.clone(),
                                ));
                            }
                        }
                    }
                }
                attach_ecs_echo(&mut resp);
                ctx.set_response(resp);
                ctx.authoritative_flags = Some((false, ra_flag));
                ctx.route_label = Some(format!("auth:{}", zone.meta.origin));
                return true;
            }
        }

        // 2. Apex SOA direct query
        if qname == zone.meta.origin && qtype == RecordType::SOA {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                zone.meta.minimum,
                zone.soa_rdata.clone(),
            ));
            attach_ecs_echo(&mut resp);
            ctx.set_response(resp);
            ctx.authoritative_flags = Some((true, ra_flag));
            ctx.route_label = Some(format!("auth:{}", zone.meta.origin));
            return true;
        }

        // 3. Exact owner lookup
        if let Some(node_rrs) = zone.exact.get(&qname) {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            if let Some(matched) = select_rrs(Some(node_rrs), qtype, &selected_view) {
                for rr in matched {
                    resp.add_answer(Record::from_rdata(q.name().clone(), rr.ttl, rr.rdata.clone()));
                }
            } else if matches!(qtype, RecordType::A | RecordType::AAAA)
                && let Some(alias_target) = select_alias_target(node_rrs, &selected_view)
            {
                // Apex/node ALIAS flattening within the authoritative zone
                if let Some(t_rrs) = select_rrs(zone.exact.get(&alias_target), qtype, &selected_view)
                {
                    for rr in t_rrs {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            rr.ttl,
                            rr.rdata.clone(),
                        ));
                    }
                }
            } else if qtype != RecordType::CNAME
                && let Some(cnames) = select_rrs(Some(node_rrs), RecordType::CNAME, &selected_view)
            {
                // Return CNAME and chase in-zone target chain (cycle-guarded)
                let first_cn = cnames[0];
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    first_cn.ttl,
                    first_cn.rdata.clone(),
                ));
                if let RData::CNAME(cn) = &first_cn.rdata {
                    chase_in_zone_cname(
                        zone,
                        &normalize_domain(&cn.0.to_ascii()),
                        qtype,
                        &selected_view,
                        &mut resp,
                    );
                }
            }

            if resp.answers().is_empty() {
                add_zone_soa_authority(zone, &mut resp);
            }
            attach_ecs_echo(&mut resp);
            ctx.set_response(resp);
            ctx.authoritative_flags = Some((true, ra_flag));
            ctx.route_label = Some(format!("auth:{}", zone.meta.origin));
            return true;
        }

        // 4. RFC 4592 Empty Non-Terminal (ENT) -> NOERROR/NODATA + SOA (NEVER NXDOMAIN!)
        if zone.ents.contains(&qname) {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            add_zone_soa_authority(zone, &mut resp);
            attach_ecs_echo(&mut resp);
            ctx.set_response(resp);
            ctx.authoritative_flags = Some((true, ra_flag));
            ctx.route_label = Some(format!("auth:{}", zone.meta.origin));
            return true;
        }

        // 5. RFC 4592 Wildcard synthesis (only if no closer existing node/ENT shadows it)
        if let Some(wc_rrs) = find_wildcard_rrs(zone, &qname) {
            let mut resp = make_response(&ctx.request, ResponseCode::NoError);
            if let Some(matched) = select_rrs(Some(wc_rrs), qtype, &selected_view) {
                for rr in matched {
                    resp.add_answer(Record::from_rdata(q.name().clone(), rr.ttl, rr.rdata.clone()));
                }
            } else if qtype != RecordType::CNAME
                && let Some(cnames) = select_rrs(Some(wc_rrs), RecordType::CNAME, &selected_view)
            {
                let first_cn = cnames[0];
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    first_cn.ttl,
                    first_cn.rdata.clone(),
                ));
                if let RData::CNAME(cn) = &first_cn.rdata {
                    chase_in_zone_cname(
                        zone,
                        &normalize_domain(&cn.0.to_ascii()),
                        qtype,
                        &selected_view,
                        &mut resp,
                    );
                }
            }
            if resp.answers().is_empty() {
                add_zone_soa_authority(zone, &mut resp);
            }
            attach_ecs_echo(&mut resp);
            ctx.set_response(resp);
            ctx.authoritative_flags = Some((true, ra_flag));
            ctx.route_label = Some(format!("auth:{}", zone.meta.origin));
            return true;
        }

        // 6. Authoritative NXDOMAIN + SOA
        let mut resp = make_response(&ctx.request, ResponseCode::NXDomain);
        add_zone_soa_authority(zone, &mut resp);
        attach_ecs_echo(&mut resp);
        ctx.set_response(resp);
        ctx.authoritative_flags = Some((true, ra_flag));
        ctx.route_label = Some(format!("auth:{}", zone.meta.origin));
        true
    }

    // ------------------------------------------------------------------------
    // Special Wire Handlers: RFC 2136 UPDATE, RFC 1996 NOTIFY, RFC 1995 AXFR/IXFR
    // ------------------------------------------------------------------------

    pub async fn handle_special_wire(
        self: &Arc<Self>,
        wire: &[u8],
        peer: IpAddr,
        is_tcp: bool,
    ) -> Option<Vec<Vec<u8>>> {
        if wire.len() < 12 {
            return None;
        }
        let opcode = (wire[2] >> 3) & 0x0F;
        match opcode {
            4 => return Some(vec![self.handle_notify_wire(wire, peer).await]),
            5 => return Some(vec![self.handle_update_wire(wire, peer).await]),
            0 if is_tcp => {
                // Check if QTYPE is AXFR (252) or IXFR (251)
                if let Some(qtype) = peek_first_qtype(wire)
                    && (qtype == 252 || qtype == 251)
                {
                    return Some(self.handle_xfr_wire(wire, peer, qtype).await);
                }
            }
            _ => {}
        }
        None
    }

    async fn handle_notify_wire(self: &Arc<Self>, wire: &[u8], peer: IpAddr) -> Vec<u8> {
        let txid = u16::from_be_bytes([wire[0], wire[1]]);
        let (tsig_verified, unsigned_wire) = self.try_verify_wire_tsig(wire, "transfer");
        let Ok(msg) = decode_message(&unsigned_wire) else {
            return build_simple_opcode_reply(txid, OpCode::Notify, ResponseCode::FormErr, None);
        };
        let Some(q) = msg.queries().first() else {
            return build_simple_opcode_reply(txid, OpCode::Notify, ResponseCode::FormErr, None);
        };
        let origin = normalize_domain(&q.name().to_ascii());
        let idx = self.index.load();
        let Some(zone) = idx.by_origin.get(&origin).cloned() else {
            return build_simple_opcode_reply(txid, OpCode::Notify, ResponseCode::NotAuth, Some(q));
        };
        if zone.meta.kind == "secondary" {
            let peer_allowed = zone.meta.primary_addrs.iter().any(|a| {
                a.parse::<SocketAddr>()
                    .map(|sa| canonicalize_ip(sa.ip()) == canonicalize_ip(peer))
                    .or_else(|_| a.parse::<IpAddr>().map(|ip| canonicalize_ip(ip) == canonicalize_ip(peer)))
                    .unwrap_or(false)
            });
            if peer_allowed || tsig_verified.is_some() {
                let me = self.clone();
                let zid = zone.meta.id.clone();
                tokio::spawn(async move {
                    let _ = me.pull_secondary_zone(&zid).await;
                });
            } else {
                return build_simple_opcode_reply(txid, OpCode::Notify, ResponseCode::Refused, Some(q));
            }
        }
        let mut reply = build_simple_opcode_reply(txid, OpCode::Notify, ResponseCode::NoError, Some(q));
        if let Some((key, req_mac)) = tsig_verified
            && let Ok((signed, _)) = sign_tsig(&reply, &key, Some(&req_mac), 300)
        {
            reply = signed;
        }
        reply
    }

    async fn handle_update_wire(self: &Arc<Self>, wire: &[u8], peer: IpAddr) -> Vec<u8> {
        let txid = u16::from_be_bytes([wire[0], wire[1]]);
        let (tsig_verified, unsigned_wire) = self.try_verify_wire_tsig(wire, "update");
        let Ok(msg) = decode_message(&unsigned_wire) else {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::FormErr, None);
        };
        let Some(z_q) = msg.queries().first() else {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::FormErr, None);
        };
        let origin = normalize_domain(&z_q.name().to_ascii());
        let idx = self.index.load();
        let Some(zone) = idx.by_origin.get(&origin).cloned() else {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::NotAuth, Some(z_q));
        };
        if zone.meta.kind != "primary" || !zone.meta.enabled {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::Refused, Some(z_q));
        }

        // Authorization check: requires matching TSIG (if zone binds one or TSIG is configured)
        // and/or `allow_update` CIDR ACL. Never allow unauthenticated open UPDATE.
        let ip_ok = !zone.meta.allow_update.is_empty()
            && zone.allow_update_acl.contains(canonicalize_ip(peer));
        let key_ok = match (&zone.meta.tsig_key_name, &tsig_verified) {
            (Some(want), Some((k, _))) if !want.trim().is_empty() => {
                canonical_label_name(want) == k.name
            }
            (None, Some(_)) => true,
            _ => false,
        };
        let authorized = if zone.meta.tsig_key_name.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            key_ok && (zone.meta.allow_update.is_empty() || ip_ok)
        } else {
            key_ok || ip_ok
        };
        if !authorized {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::Refused, Some(z_q));
        }

        // Load current RRSet list from store
        let Ok(store) = self.require_store() else {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::ServFail, Some(z_q));
        };
        let Ok(bundles) = store.list_auth_bundles().await else {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::ServFail, Some(z_q));
        };
        let Some(bundle) = bundles.into_iter().find(|b| b.zone.id == zone.meta.id) else {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::NotAuth, Some(z_q));
        };
        let mut records = bundle.records;

        // Evaluate RFC 2136 Prerequisites (Answer section in UPDATE message)
        for pre in msg.answers() {
            let pname = normalize_domain(&pre.name().to_ascii());
            let prtype = pre.record_type();
            let pclass = pre.dns_class();
            let exists_any = records.iter().any(|r| r.name == pname);
            let exists_type = records
                .iter()
                .any(|r| r.name == pname && r.rtype.eq_ignore_ascii_case(&prtype.to_string()));
            match (pclass, prtype) {
                (DNSClass::ANY, RecordType::ANY) if !exists_any => {
                    return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::NXDomain, Some(z_q));
                }
                (DNSClass::NONE, RecordType::ANY) if exists_any => {
                    return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::YXDomain, Some(z_q));
                }
                (DNSClass::ANY, _) if !exists_type => {
                    return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::NXRRSet, Some(z_q));
                }
                (DNSClass::NONE, _) if exists_type => {
                    return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::YXRRSet, Some(z_q));
                }
                _ => {}
            }
        }

        // Apply RFC 2136 Update section (Name Servers section in UPDATE message)
        for upd in msg.name_servers() {
            let uname = normalize_domain(&upd.name().to_ascii());
            if !domain_matches_suffix(&uname, &zone.meta.origin) {
                return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::NotZone, Some(z_q));
            }
            let urtype = upd.record_type();
            let urtype_str = urtype.to_string().to_ascii_uppercase();
            match upd.dns_class() {
                DNSClass::IN => {
                    // Add RR (skip SOA/ANY)
                    if urtype == RecordType::SOA || urtype == RecordType::ANY {
                        continue;
                    }
                    let rdata_str = format_rdata_value(upd.data());
                    if rdata_str.is_empty() {
                        continue;
                    }
                    let dup = records.iter().any(|r| {
                        r.name == uname
                            && r.rtype.eq_ignore_ascii_case(&urtype_str)
                            && r.rdata == rdata_str
                            && r.view == "default"
                    });
                    if !dup {
                        records.push(AuthRrRow {
                            id: 0,
                            zone_id: zone.meta.id.clone(),
                            name: uname,
                            rtype: urtype_str,
                            ttl: upd.ttl().max(1),
                            rdata: rdata_str,
                            view: "default".into(),
                            weight: 1,
                            enabled: true,
                            comment: "rfc2136".into(),
                            updated_at_ms: 0,
                        });
                    }
                }
                DNSClass::ANY => {
                    if urtype == RecordType::ANY {
                        // Delete all RRs for uname (except apex SOA/NS)
                        records.retain(|r| {
                            r.name != uname
                                || (uname == zone.meta.origin
                                    && matches!(r.rtype.as_str(), "NS" | "SOA"))
                        });
                    } else {
                        // Delete RRset (uname, urtype)
                        records.retain(|r| {
                            !(r.name == uname && r.rtype.eq_ignore_ascii_case(&urtype_str))
                        });
                    }
                }
                DNSClass::NONE => {
                    // Delete specific RR matching (uname, urtype, rdata)
                    let rdata_str = format_rdata_value(upd.data());
                    records.retain(|r| {
                        !(r.name == uname
                            && r.rtype.eq_ignore_ascii_case(&urtype_str)
                            && r.rdata == rdata_str)
                    });
                }
                _ => {}
            }
        }

        let errs = check_zone(&zone.meta, &records);
        if !errs.is_empty() {
            warn!(zone = %zone.meta.origin, errors = ?errs, "RFC 2136 update rejected by check_zone");
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::Refused, Some(z_q));
        }

        let actor = tsig_verified
            .as_ref()
            .map(|(k, _)| format!("tsig:{}", k.name))
            .unwrap_or_else(|| format!("ip:{peer}"));
        if store
            .replace_auth_rrsets(&zone.meta.id, &records, None, "rfc2136", &actor)
            .await
            .is_err()
        {
            return build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::ServFail, Some(z_q));
        }
        let _ = self.reload_from_store().await;
        self.spawn_notify_for_zone(&zone.meta.id);

        let mut reply = build_simple_opcode_reply(txid, OpCode::Update, ResponseCode::NoError, Some(z_q));
        if let Some((key, req_mac)) = tsig_verified
            && let Ok((signed, _)) = sign_tsig(&reply, &key, Some(&req_mac), 300)
        {
            reply = signed;
        }
        reply
    }

    async fn handle_xfr_wire(&self, wire: &[u8], peer: IpAddr, qtype: u16) -> Vec<Vec<u8>> {
        let txid = u16::from_be_bytes([wire[0], wire[1]]);
        let (tsig_verified, unsigned_wire) = self.try_verify_wire_tsig(wire, "transfer");
        let Ok(msg) = decode_message(&unsigned_wire) else {
            return vec![build_simple_opcode_reply(txid, OpCode::Query, ResponseCode::FormErr, None)];
        };
        let Some(q) = msg.queries().first() else {
            return vec![build_simple_opcode_reply(txid, OpCode::Query, ResponseCode::FormErr, None)];
        };
        let origin = normalize_domain(&q.name().to_ascii());
        let idx = self.index.load();
        let Some(zone) = idx.by_origin.get(&origin).cloned() else {
            return vec![build_simple_opcode_reply(txid, OpCode::Query, ResponseCode::NotAuth, Some(q))];
        };
        if !zone.meta.enabled {
            return vec![build_simple_opcode_reply(txid, OpCode::Query, ResponseCode::Refused, Some(q))];
        }

        let ip_ok = !zone.meta.allow_transfer.is_empty()
            && zone.allow_transfer_acl.contains(canonicalize_ip(peer));
        let key_ok = match (&zone.meta.tsig_key_name, &tsig_verified) {
            (Some(want), Some((k, _))) if !want.trim().is_empty() => {
                canonical_label_name(want) == k.name
            }
            (None, Some(_)) => true,
            _ => false,
        };
        let authorized = if zone.meta.tsig_key_name.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            key_ok && (zone.meta.allow_transfer.is_empty() || ip_ok)
        } else {
            key_ok || ip_ok
        };
        if !authorized {
            return vec![build_simple_opcode_reply(txid, OpCode::Query, ResponseCode::Refused, Some(q))];
        }

        let Ok(origin_fqdn) = parse_fqdn(&zone.meta.origin) else {
            return vec![build_simple_opcode_reply(txid, OpCode::Query, ResponseCode::ServFail, Some(q))];
        };
        let soa_rec = Record::from_rdata(origin_fqdn.clone(), zone.meta.minimum, zone.soa_rdata.clone());

        // IXFR short-circuit: if client's SOA serial in Authority matches current serial, reply single SOA.
        if qtype == 251
            && let Some(client_soa) = msg.name_servers().iter().find_map(|r| match r.data() {
                RData::SOA(s) => Some(s.serial()),
                _ => None,
            })
            && client_soa == zone.meta.serial
        {
            let mut resp = make_response(&msg, ResponseCode::NoError);
            resp.set_authoritative(true);
            resp.set_recursion_available(false);
            resp.add_answer(soa_rec);
            let mut out = encode_message(&resp).unwrap_or_default();
            if let Some((key, req_mac)) = tsig_verified
                && let Ok((signed, _)) = sign_tsig(&out, &key, Some(&req_mac), 300)
            {
                out = signed;
            }
            return vec![out];
        }

        // Build full AXFR transfer envelope: [SOA, ...all default-view records..., SOA]
        let mut all_recs: Vec<Record> = Vec::new();
        all_recs.push(soa_rec.clone());
        for (owner, rrs) in &zone.exact {
            if let Ok(fqdn) = parse_fqdn(owner) {
                for rr in rrs.iter().filter(|r| r.view == "default") {
                    all_recs.push(Record::from_rdata(fqdn.clone(), rr.ttl, rr.rdata.clone()));
                }
            }
        }
        for (parent, rrs) in &zone.wildcards {
            let wc_name = format!("*.{parent}");
            if let Ok(fqdn) = parse_fqdn(&wc_name) {
                for rr in rrs.iter().filter(|r| r.view == "default") {
                    all_recs.push(Record::from_rdata(fqdn.clone(), rr.ttl, rr.rdata.clone()));
                }
            }
        }
        all_recs.push(soa_rec);

        // Chunk into <=200 records per TCP message to stay well under 64 KiB DNS TCP frame limit.
        let mut frames = Vec::new();
        let mut prev_mac = tsig_verified.as_ref().map(|(_, m)| m.clone());
        for chunk in all_recs.chunks(200) {
            let mut resp = make_response(&msg, ResponseCode::NoError);
            resp.set_authoritative(true);
            resp.set_recursion_available(false);
            for rec in chunk {
                resp.add_answer(rec.clone());
            }
            let Ok(mut raw) = encode_message(&resp) else {
                continue;
            };
            if let Some((ref key, _)) = tsig_verified
                && let Ok((signed, mac)) = sign_tsig(&raw, key, prev_mac.as_deref(), 300)
            {
                raw = signed;
                prev_mac = Some(mac);
            }
            frames.push(raw);
        }
        frames
    }

    fn try_verify_wire_tsig(&self, wire: &[u8], required_scope: &str) -> (Option<(TsigKeySpec, Vec<u8>)>, Vec<u8>) {
        let Some(tsig) = extract_tsig(wire) else {
            return (None, wire.to_vec());
        };
        let idx = self.index.load();
        if let Some((spec, scope)) = idx.tsig_keys.get(&tsig.key_name)
            && (matches!(scope.as_str(), "all" | "both") || scope == required_scope)
            && let Ok((rec, unsigned)) = verify_tsig(wire, spec, None)
        {
            return (Some((spec.clone(), rec.mac)), unsigned);
        }
        (None, wire.to_vec())
    }

    // ------------------------------------------------------------------------
    // Primary NOTIFY Sender & Secondary AXFR Puller
    // ------------------------------------------------------------------------

    pub fn spawn_notify_for_zone(&self, zone_id: &str) {
        let idx = self.index.load();
        let Some(zone) = idx.by_id.get(zone_id).cloned() else {
            return;
        };
        if zone.meta.also_notify.is_empty() {
            return;
        }
        let tsig = zone
            .meta
            .tsig_key_name
            .as_deref()
            .and_then(|n| idx.tsig_keys.get(&canonical_label_name(n)))
            .map(|(k, _)| k.clone());
        tokio::spawn(async move {
            let _ = send_notify_packets(&zone, tsig.as_ref()).await;
        });
    }

    pub async fn notify_zone_now(&self, zone_id: &str) -> Result<usize> {
        let idx = self.index.load();
        let zone = idx
            .by_id
            .get(zone_id)
            .cloned()
            .ok_or_else(|| RigelError::Config(format!("auth zone '{zone_id}' not found")))?;
        let tsig = zone
            .meta
            .tsig_key_name
            .as_deref()
            .and_then(|n| idx.tsig_keys.get(&canonical_label_name(n)))
            .map(|(k, _)| k.clone());
        send_notify_packets(&zone, tsig.as_ref()).await
    }

    pub async fn pull_secondary_zone(&self, zone_id: &str) -> Result<(u32, usize)> {
        let idx = self.index.load();
        let zone = idx
            .by_id
            .get(zone_id)
            .cloned()
            .ok_or_else(|| RigelError::Config(format!("auth zone '{zone_id}' not found")))?;
        if zone.meta.primary_addrs.is_empty() {
            return Err(RigelError::Config(
                "secondary zone has no primary_addrs configured".into(),
            ));
        }
        let tsig = zone
            .meta
            .tsig_key_name
            .as_deref()
            .and_then(|n| idx.tsig_keys.get(&canonical_label_name(n)))
            .map(|(k, _)| k.clone());

        let mut last_err = "no primary reachable".to_string();
        for addr_raw in &zone.meta.primary_addrs {
            let addr_str = if addr_raw.contains(':') && !addr_raw.starts_with('[') && addr_raw.matches(':').count() > 1 {
                format!("[{addr_raw}]:53")
            } else if !addr_raw.contains(':') {
                format!("{addr_raw}:53")
            } else {
                addr_raw.clone()
            };
            match pull_axfr_tcp(&addr_str, &zone.meta.origin, tsig.as_ref()).await {
                Ok((new_soa, records)) => {
                    let store = self.require_store()?;
                    let mut updated_zone = zone.meta.clone();
                    updated_zone.soa_mname = new_soa.mname;
                    updated_zone.soa_rname = new_soa.rname;
                    updated_zone.refresh = new_soa.refresh;
                    updated_zone.retry = new_soa.retry;
                    updated_zone.expire = new_soa.expire;
                    updated_zone.minimum = new_soa.minimum;
                    store.upsert_auth_zone(&updated_zone).await?;
                    let serial = store
                        .replace_auth_rrsets(
                            &zone.meta.id,
                            &records,
                            Some(new_soa.serial),
                            "axfr",
                            &addr_str,
                        )
                        .await?;
                    self.reload_from_store().await?;
                    info!(
                        zone = %zone.meta.origin,
                        primary = %addr_str,
                        serial,
                        records = records.len(),
                        "secondary zone AXFR sync completed"
                    );
                    return Ok((serial, records.len()));
                }
                Err(e) => {
                    last_err = e;
                    debug!(zone = %zone.meta.origin, primary = %addr_str, error = %last_err, "AXFR attempt failed");
                }
            }
        }
        Err(RigelError::Network(format!(
            "secondary AXFR failed for '{}': {last_err}",
            zone.meta.origin
        )))
    }
}

// ============================================================================
// Index Compilation, Validation (`check_zone`), & Helpers
// ============================================================================

fn compile_index(bundles: &[AuthZoneBundle], keys: &[AuthTsigKeyRow]) -> AuthZoneIndex {
    let mut zones = Vec::with_capacity(bundles.len());
    let mut by_id = HashMap::new();
    let mut by_origin = HashMap::new();

    for b in bundles {
        if let Some(cz) = compile_zone(&b.zone, &b.records) {
            let arc = Arc::new(cz);
            by_id.insert(arc.meta.id.clone(), arc.clone());
            by_origin.insert(arc.meta.origin.clone(), arc.clone());
            zones.push(arc);
        }
    }
    zones.sort_by(|a, b| b.meta.origin.len().cmp(&a.meta.origin.len()));

    let mut tsig_keys = HashMap::new();
    for k in keys {
        if let Ok(spec) = TsigKeySpec::from_b64(&k.name, &k.algorithm, &k.secret_b64) {
            tsig_keys.insert(spec.name.clone(), (spec, k.scope.clone()));
        }
    }

    AuthZoneIndex {
        zones,
        by_id,
        by_origin,
        tsig_keys,
    }
}

fn compile_zone(meta: &AuthZoneRow, records: &[AuthRrRow]) -> Option<CompiledZone> {
    let mname = parse_fqdn(&meta.soa_mname)
        .unwrap_or_else(|_| Name::from_ascii(format!("ns1.{}.", meta.origin)).unwrap());
    let rname = parse_fqdn(&meta.soa_rname)
        .unwrap_or_else(|_| Name::from_ascii(format!("hostmaster.{}.", meta.origin)).unwrap());
    let soa_rdata = RData::SOA(SOA::new(
        mname,
        rname,
        meta.serial,
        meta.refresh as i32,
        meta.retry as i32,
        meta.expire as i32,
        meta.minimum,
    ));

    let mut exact: HashMap<String, Vec<CompiledRr>> = HashMap::new();
    let mut wildcards: HashMap<String, Vec<CompiledRr>> = HashMap::new();
    let mut ents: HashSet<String> = HashSet::new();
    let mut delegations: HashSet<String> = HashSet::new();

    for rec in records.iter().filter(|r| r.enabled) {
        let raw_rtype = rec.rtype.trim().to_ascii_uppercase();
        let owner = normalize_zone_owner(&rec.name, &meta.origin);
        if owner.is_empty() {
            continue;
        }
        let view = if rec.view.trim().is_empty() {
            "default".to_string()
        } else {
            rec.view.trim().to_string()
        };

        let compiled = if raw_rtype == "ALIAS" || raw_rtype == "ANAME" {
            // Store ALIAS target as pseudo-CNAME RData tagged with raw_rtype="ALIAS"
            let Ok(target) = parse_fqdn(&rec.rdata) else {
                continue;
            };
            CompiledRr {
                rtype: RecordType::Unknown(65281),
                rdata: RData::CNAME(rigel_proto::CNAME(target)),
                ttl: rec.ttl.max(1),
                view,
                raw_rtype: "ALIAS".into(),
                raw_rdata: normalize_domain(&rec.rdata),
            }
        } else {
            let Ok(rt) = parse_record_type(&raw_rtype) else {
                continue;
            };
            if rt == RecordType::SOA {
                continue;
            }
            let Ok(rdata) = build_static_rdata(rt, &rec.rdata) else {
                continue;
            };
            CompiledRr {
                rtype: rt,
                rdata,
                ttl: rec.ttl.max(1),
                view,
                raw_rtype,
                raw_rdata: rec.rdata.clone(),
            }
        };

        if let Some(parent) = owner.strip_prefix("*.") {
            wildcards.entry(parent.to_string()).or_default().push(compiled);
            record_ents(parent, &meta.origin, &mut ents);
        } else {
            if compiled.rtype == RecordType::NS && owner != meta.origin {
                delegations.insert(owner.clone());
            }
            exact.entry(owner.clone()).or_default().push(compiled);
            record_ents(&owner, &meta.origin, &mut ents);
        }
    }

    // Remove owners that actually hold records from ENTs
    for k in exact.keys() {
        ents.remove(k);
    }

    let allow_transfer_acl =
        IpPrefixTable::parse_strs(&meta.allow_transfer).unwrap_or_default();
    let allow_update_acl = IpPrefixTable::parse_strs(&meta.allow_update).unwrap_or_default();

    Some(CompiledZone {
        meta: meta.clone(),
        soa_rdata,
        exact,
        wildcards,
        ents,
        delegations,
        allow_transfer_acl,
        allow_update_acl,
    })
}

fn record_ents(owner: &str, origin: &str, ents: &mut HashSet<String>) {
    let mut cur = owner;
    while let Some((_, parent)) = cur.split_once('.') {
        if parent == origin || !domain_matches_suffix(parent, origin) {
            break;
        }
        ents.insert(parent.to_string());
        cur = parent;
    }
}

fn normalize_zone_owner(name: &str, origin: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "@" {
        return origin.to_string();
    }
    if let Some(stripped) = trimmed.strip_suffix('.') {
        return normalize_domain(stripped);
    }
    let norm = normalize_domain(trimmed);
    if norm == origin || domain_matches_suffix(&norm, origin) {
        norm
    } else {
        format!("{norm}.{origin}")
    }
}

/// BIND-style `check-zone` static validator (RFC 1034 / RFC 2181).
pub fn check_zone(zone: &AuthZoneRow, records: &[AuthRrRow]) -> Vec<String> {
    let mut errors = Vec::new();
    let origin = normalize_domain(&zone.origin);
    if origin.is_empty() {
        errors.push("zone origin is empty".into());
        return errors;
    }
    if parse_fqdn(&zone.soa_mname).is_err() {
        errors.push(format!("invalid SOA mname '{}'", zone.soa_mname));
    }
    if parse_fqdn(&zone.soa_rname).is_err() {
        errors.push(format!("invalid SOA rname '{}'", zone.soa_rname));
    }

    let mut types_by_owner_view: HashMap<(String, String), HashSet<String>> = HashMap::new();
    for (idx, rec) in records.iter().enumerate() {
        if !rec.enabled {
            continue;
        }
        let owner = normalize_zone_owner(&rec.name, &origin);
        let check_target = owner.strip_prefix("*.").unwrap_or(&owner);
        if !domain_matches_suffix(check_target, &origin) {
            errors.push(format!("record #{}: '{}' is out of zone '{origin}'", idx + 1, rec.name));
            continue;
        }
        let rtype = rec.rtype.trim().to_ascii_uppercase();
        if rtype == "CNAME" && owner == origin {
            errors.push(format!(
                "record #{}: CNAME is forbidden at zone apex '{origin}' (use ALIAS instead)",
                idx + 1
            ));
        }
        if rtype == "ALIAS" || rtype == "ANAME" {
            if parse_fqdn(&rec.rdata).is_err() {
                errors.push(format!("record #{}: invalid ALIAS target '{}'", idx + 1, rec.rdata));
            }
        } else if rtype != "SOA" {
            match parse_record_type(&rtype) {
                Ok(rt) => {
                    if let Err(e) = build_static_rdata(rt, &rec.rdata) {
                        errors.push(format!("record #{} ({owner} {rtype}): {e}", idx + 1));
                    }
                }
                Err(e) => errors.push(format!("record #{}: {e}", idx + 1)),
            }
        }
        let view = if rec.view.trim().is_empty() {
            "default".into()
        } else {
            rec.view.trim().to_string()
        };
        types_by_owner_view
            .entry((owner, view))
            .or_default()
            .insert(rtype);
    }

    for ((owner, view), types) in types_by_owner_view {
        if types.contains("CNAME") && types.len() > 1 {
            errors.push(format!(
                "owner '{owner}' (view '{view}') has CNAME coexisting with other record types (RFC 2181)"
            ));
        }
    }
    errors
}

fn select_rrs<'a>(
    list: Option<&'a Vec<CompiledRr>>,
    qtype: RecordType,
    view: &str,
) -> Option<Vec<&'a CompiledRr>> {
    let list = list?;
    if view != "default" {
        let v_hits: Vec<&CompiledRr> = list
            .iter()
            .filter(|r| r.rtype == qtype && r.view == view)
            .collect();
        if !v_hits.is_empty() {
            return Some(v_hits);
        }
    }
    let def_hits: Vec<&CompiledRr> = list
        .iter()
        .filter(|r| r.rtype == qtype && r.view == "default")
        .collect();
    if def_hits.is_empty() {
        None
    } else {
        Some(def_hits)
    }
}

fn select_alias_target(list: &[CompiledRr], view: &str) -> Option<String> {
    if view != "default"
        && let Some(r) = list.iter().find(|r| r.raw_rtype == "ALIAS" && r.view == view)
    {
        return Some(r.raw_rdata.clone());
    }
    list.iter()
        .find(|r| r.raw_rtype == "ALIAS" && r.view == "default")
        .map(|r| r.raw_rdata.clone())
}

fn find_delegation_cut(qname: &str, origin: &str, delegations: &HashSet<String>) -> Option<String> {
    if delegations.is_empty() {
        return None;
    }
    let mut cur = qname;
    let mut deepest = None;
    loop {
        if cur != origin && delegations.contains(cur) {
            deepest = Some(cur.to_string());
        }
        let Some((_, parent)) = cur.split_once('.') else {
            break;
        };
        if !domain_matches_suffix(parent, origin) {
            break;
        }
        cur = parent;
    }
    deepest
}

fn find_wildcard_rrs<'a>(zone: &'a CompiledZone, qname: &str) -> Option<&'a Vec<CompiledRr>> {
    if zone.wildcards.is_empty() || qname == zone.meta.origin {
        return None;
    }
    let mut cur = qname;
    while let Some((_, parent)) = cur.split_once('.') {
        if !domain_matches_suffix(parent, &zone.meta.origin) {
            break;
        }
        if let Some(rrs) = zone.wildcards.get(parent) {
            return Some(rrs);
        }
        // RFC 4592 §2.2.1: if an explicit node or ENT exists at `parent`, a higher wildcard cannot match!
        if parent != zone.meta.origin
            && (zone.exact.contains_key(parent) || zone.ents.contains(parent))
        {
            return None;
        }
        cur = parent;
    }
    None
}

fn chase_in_zone_cname(
    zone: &CompiledZone,
    initial_target: &str,
    qtype: RecordType,
    view: &str,
    resp: &mut Message,
) {
    let mut cur = initial_target.to_string();
    let mut visited = HashSet::new();
    for _ in 0..8 {
        if !domain_matches_suffix(&cur, &zone.meta.origin) || !visited.insert(cur.clone()) {
            break;
        }
        let Some(rrs) = zone.exact.get(&cur) else {
            break;
        };
        let Ok(cur_fqdn) = parse_fqdn(&cur) else {
            break;
        };
        if let Some(hits) = select_rrs(Some(rrs), qtype, view) {
            for rr in hits {
                resp.add_answer(Record::from_rdata(cur_fqdn.clone(), rr.ttl, rr.rdata.clone()));
            }
            break;
        }
        if let Some(next_cn) = select_rrs(Some(rrs), RecordType::CNAME, view) {
            resp.add_answer(Record::from_rdata(
                cur_fqdn,
                next_cn[0].ttl,
                next_cn[0].rdata.clone(),
            ));
            if let RData::CNAME(cn) = &next_cn[0].rdata {
                cur = normalize_domain(&cn.0.to_ascii());
                continue;
            }
        }
        break;
    }
}

fn add_zone_soa_authority(zone: &CompiledZone, resp: &mut Message) {
    if let Ok(origin_fqdn) = parse_fqdn(&zone.meta.origin) {
        resp.add_name_server(Record::from_rdata(
            origin_fqdn,
            zone.meta.minimum,
            zone.soa_rdata.clone(),
        ));
    }
}

// ============================================================================
// BIND RFC 1035 Zone File Parser & Exporter
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParsedSoa {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

pub fn parse_bind_zone_file(
    default_origin: &str,
    text: &str,
) -> Result<(Option<ParsedSoa>, Vec<AuthRrRow>)> {
    let mut origin = normalize_domain(default_origin);
    let mut default_ttl: u32 = 300;
    let mut last_owner = origin.clone();
    let mut parsed_soa: Option<ParsedSoa> = None;
    let mut records: Vec<AuthRrRow> = Vec::new();

    // Unfold parenthesized multi-line records and strip `;` comments outside quotes.
    let logical_lines = unfold_zone_lines(text);

    for line in logical_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("$ORIGIN") {
            let o = normalize_domain(rest.trim());
            if !o.is_empty() {
                origin = o;
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("$TTL") {
            if let Some(t) = parse_bind_ttl(rest.trim()) {
                default_ttl = t;
            }
            continue;
        }

        let starts_ws = line.starts_with(' ') || line.starts_with('\t');
        let tokens = tokenize_zone_line(trimmed);
        if tokens.len() < 2 {
            continue;
        }

        let mut i = 0usize;
        let owner = if starts_ws {
            last_owner.clone()
        } else {
            let tok = &tokens[i];
            i += 1;
            let resolved = if tok == "@" {
                origin.clone()
            } else if let Some(s) = tok.strip_suffix('.') {
                normalize_domain(s)
            } else {
                format!("{}.{origin}", normalize_domain(tok))
            };
            last_owner = resolved.clone();
            resolved
        };

        let mut ttl = default_ttl;
        while i < tokens.len() {
            let t = tokens[i].as_str();
            if t.eq_ignore_ascii_case("IN") {
                i += 1;
                continue;
            }
            if let Some(parsed_t) = parse_bind_ttl(t)
                && i + 1 < tokens.len()
                && parse_record_type(&tokens[i + 1]).is_ok()
            {
                ttl = parsed_t;
                i += 1;
                continue;
            }
            break;
        }
        if i + 1 >= tokens.len() {
            continue;
        }
        let rtype = tokens[i].to_ascii_uppercase();
        let rdata_tokens = &tokens[i + 1..];

        if rtype == "SOA" && rdata_tokens.len() >= 7 {
            let mname = resolve_zone_target(&rdata_tokens[0], &origin);
            let rname = resolve_zone_target(&rdata_tokens[1], &origin);
            let serial = rdata_tokens[2].parse::<u32>().unwrap_or(1);
            let refresh = parse_bind_ttl(&rdata_tokens[3]).unwrap_or(3600);
            let retry = parse_bind_ttl(&rdata_tokens[4]).unwrap_or(600);
            let expire = parse_bind_ttl(&rdata_tokens[5]).unwrap_or(604800);
            let minimum = parse_bind_ttl(&rdata_tokens[6]).unwrap_or(300);
            parsed_soa = Some(ParsedSoa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            });
            continue;
        }

        let rdata = match rtype.as_str() {
            "CNAME" | "NS" | "PTR" | "ALIAS" | "ANAME" => {
                resolve_zone_target(&rdata_tokens[0], &origin)
            }
            "MX" if rdata_tokens.len() >= 2 => {
                format!(
                    "{} {}",
                    rdata_tokens[0],
                    resolve_zone_target(&rdata_tokens[1], &origin)
                )
            }
            "SRV" if rdata_tokens.len() >= 4 => {
                format!(
                    "{} {} {} {}",
                    rdata_tokens[0],
                    rdata_tokens[1],
                    rdata_tokens[2],
                    resolve_zone_target(&rdata_tokens[3], &origin)
                )
            }
            "TXT" => rdata_tokens
                .iter()
                .map(|s| s.trim_matches('"'))
                .collect::<Vec<_>>()
                .join(""),
            _ => rdata_tokens.join(" "),
        };

        records.push(AuthRrRow {
            id: 0,
            zone_id: String::new(),
            name: owner,
            rtype,
            ttl: ttl.max(1),
            rdata,
            view: "default".into(),
            weight: 1,
            enabled: true,
            comment: String::new(),
            updated_at_ms: 0,
        });
    }

    Ok((parsed_soa, records))
}

pub fn export_bind_zone_file(bundle: &AuthZoneBundle) -> String {
    use std::fmt::Write;
    let z = &bundle.zone;
    let mut out = String::new();
    let _ = writeln!(out, "$ORIGIN {}.", z.origin);
    let _ = writeln!(out, "$TTL {}", z.minimum);
    let _ = writeln!(
        out,
        "@ IN SOA {}. {}. ( {} {} {} {} {} )",
        z.soa_mname.trim_end_matches('.'),
        z.soa_rname.trim_end_matches('.'),
        z.serial,
        z.refresh,
        z.retry,
        z.expire,
        z.minimum
    );
    for rec in &bundle.records {
        if !rec.enabled {
            continue;
        }
        let owner = if rec.name == z.origin {
            "@".to_string()
        } else if let Some(rel) = rec.name.strip_suffix(&format!(".{}", z.origin)) {
            rel.to_string()
        } else {
            format!("{}.", rec.name)
        };
        let rdata_fmt = match rec.rtype.as_str() {
            "TXT" => format!("\"{}\"", rec.rdata.replace('"', "\\\"")),
            "CNAME" | "NS" | "PTR" | "ALIAS" => {
                if rec.rdata.ends_with('.') {
                    rec.rdata.clone()
                } else {
                    format!("{}.", rec.rdata)
                }
            }
            _ => rec.rdata.clone(),
        };
        if rec.view != "default" {
            let _ = writeln!(
                out,
                "{owner}\t{}\tIN\t{}\t{rdata_fmt} ; view={}",
                rec.ttl, rec.rtype, rec.view
            );
        } else {
            let _ = writeln!(out, "{owner}\t{}\tIN\t{}\t{rdata_fmt}", rec.ttl, rec.rtype);
        }
    }
    out
}

fn unfold_zone_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut paren_depth = 0i32;

    for raw in text.lines() {
        let mut in_quotes = false;
        let mut stripped = String::new();
        for ch in raw.chars() {
            if ch == '"' {
                in_quotes = !in_quotes;
                stripped.push(ch);
            } else if ch == ';' && !in_quotes {
                break;
            } else if ch == '(' && !in_quotes {
                paren_depth += 1;
                stripped.push(' ');
            } else if ch == ')' && !in_quotes {
                paren_depth = (paren_depth - 1).max(0);
                stripped.push(' ');
            } else {
                stripped.push(ch);
            }
        }
        if paren_depth > 0 {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(stripped.trim_end());
        } else {
            if !buf.is_empty() {
                buf.push(' ');
                buf.push_str(stripped.trim());
                out.push(std::mem::take(&mut buf));
            } else {
                out.push(stripped);
            }
        }
    }
    if !buf.is_empty() {
        out.push(buf);
    }
    out
}

fn tokenize_zone_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_bind_ttl(raw: &str) -> Option<u32> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u32>() {
        return Some(n);
    }
    let (num_s, mult) = match s.chars().last()? {
        's' => (&s[..s.len() - 1], 1u32),
        'm' => (&s[..s.len() - 1], 60u32),
        'h' => (&s[..s.len() - 1], 3600u32),
        'd' => (&s[..s.len() - 1], 86400u32),
        'w' => (&s[..s.len() - 1], 604800u32),
        _ => return None,
    };
    num_s.parse::<u32>().ok().map(|n| n.saturating_mul(mult))
}

fn resolve_zone_target(tok: &str, origin: &str) -> String {
    let t = tok.trim();
    if t == "@" {
        return origin.to_string();
    }
    if let Some(s) = t.strip_suffix('.') {
        normalize_domain(s)
    } else {
        format!("{}.{origin}", normalize_domain(t))
    }
}

fn peek_first_qtype(wire: &[u8]) -> Option<u16> {
    if wire.len() < 16 {
        return None;
    }
    let qd = u16::from_be_bytes([wire[4], wire[5]]);
    if qd == 0 {
        return None;
    }
    let next = rigel_proto::skip_wire_name(wire, 12)?;
    if next + 2 > wire.len() {
        return None;
    }
    Some(u16::from_be_bytes([wire[next], wire[next + 1]]))
}

fn build_simple_opcode_reply(
    txid: u16,
    opcode: OpCode,
    rcode: ResponseCode,
    question: Option<&Query>,
) -> Vec<u8> {
    let mut msg = Message::new();
    msg.set_id(txid);
    msg.set_message_type(MessageType::Response);
    msg.set_op_code(opcode);
    msg.set_authoritative(opcode == OpCode::Notify);
    msg.set_recursion_available(false);
    msg.set_response_code(rcode);
    if let Some(q) = question {
        msg.add_query(q.clone());
    }
    encode_message(&msg).unwrap_or_default()
}

fn format_rdata_value(rdata: &RData) -> String {
    match rdata {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(aaaa) => aaaa.0.to_string(),
        RData::CNAME(cn) => normalize_domain(&cn.0.to_ascii()),
        RData::NS(ns) => normalize_domain(&ns.0.to_ascii()),
        RData::PTR(ptr) => normalize_domain(&ptr.0.to_ascii()),
        RData::MX(mx) => format!("{} {}", mx.preference(), normalize_domain(&mx.exchange().to_ascii())),
        RData::TXT(txt) => txt
            .txt_data()
            .iter()
            .map(|b| String::from_utf8_lossy(b))
            .collect::<Vec<_>>()
            .join(""),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority(),
            srv.weight(),
            srv.port(),
            normalize_domain(&srv.target().to_ascii())
        ),
        other => other.to_string(),
    }
}

async fn send_notify_packets(zone: &CompiledZone, tsig: Option<&TsigKeySpec>) -> Result<usize> {
    let origin_fqdn = parse_fqdn(&zone.meta.origin)?;
    let mut msg = Message::new();
    msg.set_id((std::process::id() as u16) ^ (zone.meta.serial as u16));
    msg.set_op_code(OpCode::Notify);
    msg.set_authoritative(true);
    msg.add_query(Query::query(origin_fqdn, RecordType::SOA));
    let mut wire = encode_message(&msg)?;
    if let Some(k) = tsig
        && let Ok((signed, _)) = sign_tsig(&wire, k, None, 300)
    {
        wire = signed;
    }

    let mut sent = 0usize;
    for peer_raw in &zone.meta.also_notify {
        let addr_str = if peer_raw.contains(':') && !peer_raw.starts_with('[') && peer_raw.matches(':').count() > 1 {
            format!("[{peer_raw}]:53")
        } else if !peer_raw.contains(':') {
            format!("{peer_raw}:53")
        } else {
            peer_raw.clone()
        };
        let Ok(target) = addr_str.parse::<SocketAddr>() else {
            continue;
        };
        let bind = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        if let Ok(sock) = UdpSocket::bind(bind).await
            && sock.send_to(&wire, target).await.is_ok()
        {
            sent += 1;
        }
    }
    Ok(sent)
}

async fn pull_axfr_tcp(
    primary_addr: &str,
    origin: &str,
    tsig: Option<&TsigKeySpec>,
) -> std::result::Result<(ParsedSoa, Vec<AuthRrRow>), String> {
    let origin_fqdn = parse_fqdn(origin).map_err(|e| e.to_string())?;
    let mut req = Message::new();
    req.set_id(0xA5F1);
    req.set_op_code(OpCode::Query);
    req.add_query(Query::query(origin_fqdn, RecordType::AXFR));
    let mut wire = encode_message(&req).map_err(|e| e.to_string())?;
    let mut prev_mac: Option<Vec<u8>> = None;
    if let Some(k) = tsig {
        let (signed, mac) = sign_tsig(&wire, k, None, 300)?;
        wire = signed;
        prev_mac = Some(mac);
    }

    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(primary_addr))
        .await
        .map_err(|_| "AXFR connect timeout".to_string())?
        .map_err(|e| format!("AXFR connect error: {e}"))?;
    let len_be = (wire.len() as u16).to_be_bytes();
    stream
        .write_all(&len_be)
        .await
        .map_err(|e| format!("AXFR write len error: {e}"))?;
    stream
        .write_all(&wire)
        .await
        .map_err(|e| format!("AXFR write body error: {e}"))?;

    let mut soa_count = 0usize;
    let mut first_soa: Option<ParsedSoa> = None;
    let mut records: Vec<AuthRrRow> = Vec::new();

    for _ in 0..5000 {
        let mut hdr = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hdr))
            .await
            .map_err(|_| "AXFR read timeout".to_string())?
            .map_err(|e| format!("AXFR read len error: {e}"))?;
        let frame_len = u16::from_be_bytes(hdr) as usize;
        if frame_len < 12 {
            return Err("AXFR short frame".into());
        }
        let mut frame = vec![0u8; frame_len];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut frame))
            .await
            .map_err(|_| "AXFR read body timeout".to_string())?
            .map_err(|e| format!("AXFR read body error: {e}"))?;

        let decode_buf = if let Some(k) = tsig {
            let (rec, stripped) = verify_tsig(&frame, k, prev_mac.as_deref())?;
            prev_mac = Some(rec.mac);
            stripped
        } else {
            frame
        };

        let msg = decode_message(&decode_buf).map_err(|e| e.to_string())?;
        if msg.response_code() != ResponseCode::NoError {
            return Err(format!("AXFR primary returned {}", msg.response_code()));
        }
        for ans in msg.answers() {
            if let RData::SOA(soa) = ans.data() {
                soa_count += 1;
                if first_soa.is_none() {
                    first_soa = Some(ParsedSoa {
                        mname: normalize_domain(&soa.mname().to_ascii()),
                        rname: normalize_domain(&soa.rname().to_ascii()),
                        serial: soa.serial(),
                        refresh: soa.refresh().max(60) as u32,
                        retry: soa.retry().max(30) as u32,
                        expire: soa.expire().max(300) as u32,
                        minimum: soa.minimum().max(1),
                    });
                }
                if soa_count >= 2 {
                    break;
                }
                continue;
            }
            let rtype_str = ans.record_type().to_string().to_ascii_uppercase();
            let rdata_str = format_rdata_value(ans.data());
            if rdata_str.is_empty() {
                continue;
            }
            records.push(AuthRrRow {
                id: 0,
                zone_id: String::new(),
                name: normalize_domain(&ans.name().to_ascii()),
                rtype: rtype_str,
                ttl: ans.ttl().max(1),
                rdata: rdata_str,
                view: "default".into(),
                weight: 1,
                enabled: true,
                comment: String::new(),
                updated_at_ms: 0,
            });
        }
        if soa_count >= 2 {
            break;
        }
    }

    let Some(soa) = first_soa else {
        return Err("AXFR stream did not contain SOA".into());
    };
    if soa_count < 2 {
        return Err("AXFR stream missing closing SOA".into());
    }
    Ok((soa, records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rigel_core::{IngressMeta, Protocol};
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn sample_zone() -> AuthZoneRow {
        AuthZoneRow {
            id: "z_example".into(),
            origin: "example.internal".into(),
            kind: "primary".into(),
            soa_mname: "ns1.example.internal".into(),
            soa_rname: "hostmaster.example.internal".into(),
            serial: 2026122401,
            serial_policy: "yyyymmddnn".into(),
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
            primary_addrs: vec![],
            allow_transfer: vec!["127.0.0.1/32".into()],
            also_notify: vec![],
            allow_update: vec!["127.0.0.1/32".into()],
            tsig_key_name: None,
            enabled: true,
            updated_at_ms: 0,
        }
    }

    #[test]
    fn rfc4592_ent_wildcard_delegation_cname_and_check_zone() {
        let z = sample_zone();
        let recs = vec![
            AuthRrRow {
                id: 1, zone_id: z.id.clone(), name: "a.b.example.internal".into(),
                rtype: "A".into(), ttl: 60, rdata: "192.0.2.10".into(),
                view: "default".into(), weight: 1, enabled: true, comment: "".into(), updated_at_ms: 0,
            },
            AuthRrRow {
                id: 2, zone_id: z.id.clone(), name: "*.example.internal".into(),
                rtype: "A".into(), ttl: 60, rdata: "192.0.2.99".into(),
                view: "default".into(), weight: 1, enabled: true, comment: "".into(), updated_at_ms: 0,
            },
            AuthRrRow {
                id: 3, zone_id: z.id.clone(), name: "sub.example.internal".into(),
                rtype: "NS".into(), ttl: 300, rdata: "ns1.sub.example.internal".into(),
                view: "default".into(), weight: 1, enabled: true, comment: "".into(), updated_at_ms: 0,
            },
            AuthRrRow {
                id: 4, zone_id: z.id.clone(), name: "ns1.sub.example.internal".into(),
                rtype: "A".into(), ttl: 300, rdata: "198.51.100.5".into(),
                view: "default".into(), weight: 1, enabled: true, comment: "".into(), updated_at_ms: 0,
            },
        ];
        assert!(check_zone(&z, &recs).is_empty());

        // Apex CNAME must be rejected by check_zone
        let bad_recs = vec![AuthRrRow {
            id: 5, zone_id: z.id.clone(), name: "@".into(),
            rtype: "CNAME".into(), ttl: 60, rdata: "other.example.com".into(),
            view: "default".into(), weight: 1, enabled: true, comment: "".into(), updated_at_ms: 0,
        }];
        assert!(!check_zone(&z, &bad_recs).is_empty());

        let hub = AuthZoneHub::new(None);
        let idx = compile_index(&[AuthZoneBundle { zone: z.clone(), records: recs }], &[]);
        hub.index.store(Arc::new(idx));

        let run_q = |qname: &str, qt: RecordType| {
            let mut req = Message::new();
            req.add_query(Query::query(Name::from_ascii(qname).unwrap(), qt));
            let ingress = IngressMeta::simple(
                "auth",
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 12345)),
                Protocol::Udp,
            );
            let mut ctx = QueryContext::new(ingress, req);
            assert!(hub.answer_query(&mut ctx, &[], true, &HashMap::new(), &HashMap::new()));
            ctx
        };

        // 1. ENT `b.example.internal` -> NOERROR + SOA, NOT NXDOMAIN, NOT wildcard!
        let ent_ctx = run_q("b.example.internal.", RecordType::A);
        let ent_resp = ent_ctx.response.unwrap();
        assert_eq!(ent_resp.response_code(), ResponseCode::NoError);
        assert!(ent_resp.answers().is_empty());
        assert_eq!(ent_resp.name_servers().len(), 1);
        assert_eq!(ent_ctx.authoritative_flags, Some((true, false)));

        // 2. Wildcard `foo.example.internal` -> 192.0.2.99 with AA=1, RA=0
        let wc_ctx = run_q("foo.example.internal.", RecordType::A);
        assert_eq!(wc_ctx.response.as_ref().unwrap().answers().len(), 1);
        assert_eq!(wc_ctx.authoritative_flags, Some((true, false)));

        // 3. Delegation `www.sub.example.internal` -> Referral AA=0 + NS + Glue A
        let del_ctx = run_q("www.sub.example.internal.", RecordType::A);
        let del_resp = del_ctx.response.unwrap();
        assert_eq!(del_resp.response_code(), ResponseCode::NoError);
        assert_eq!(del_resp.name_servers().len(), 1);
        assert_eq!(del_resp.additionals().len(), 1);
        assert_eq!(del_ctx.authoritative_flags, Some((false, false)));
    }

    #[test]
    fn bind_zone_roundtrip_import_and_export() {
        let text = r#"
$ORIGIN corp.lan.
$TTL 120
@ IN SOA ns1.corp.lan. admin.corp.lan. (
    2026122401 ; serial
    3600       ; refresh
    600        ; retry
    604800     ; expire
    300        ; minimum
)
@   IN NS  ns1
ns1 IN A   192.0.2.1
www IN A   192.0.2.10
    IN AAAA 2001:db8::10
api IN CNAME www
"#;
        let (soa, recs) = parse_bind_zone_file("corp.lan", text).unwrap();
        let soa = soa.expect("SOA parsed");
        assert_eq!(soa.serial, 2026122401);
        assert_eq!(recs.len(), 5);
        assert_eq!(recs[3].name, "www.corp.lan");
        assert_eq!(recs[3].rtype, "AAAA");
    }
}
