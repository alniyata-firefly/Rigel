//! Strict-TTL O(1) sharded LRU cache with:
//! - Zero-AST wire fast path
//! - Singleflight miss coalescing
//! - RFC 9520 temporary SERVFAIL/REFUSED caching
//! - Active hot-entry prefetch while STILL UNEXPIRED (NEVER Serve-Stale!)
//! - Zero-cold-start live `ShardedLru` handoff across hot reloads

use std::any::Any;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::{AHashMap, RandomState};
use bytes::Bytes;
use dashmap::DashMap;
use rigel_core::{CacheConfig, QueryContext, ReloadStash, Result, RigelError, escape_prom_label};
use rigel_proto::{
    ClientSubnet, Message, NegativeKind, ResponseCode, ResponseDisposition, WireCacheBlob,
    append_minimal_opt_wire, clamp_ttls, classify_response, decode_message, domain_matches_suffix,
    encode_message, extract_ecs, has_rrsig, index_wire_response, mask_ip, min_answer_ttl,
    negative_soa_ttl, patch_wire_cache_hit, request_do_bit, rewrite_all_ttls, set_ecs,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore, broadcast};
use tracing::{debug, info, warn};

const DUMP_MAGIC: &[u8; 5] = b"RGCA2";
const MAX_SINGLE_CACHE_ENTRY_BYTES: usize = 16 * 1024;
const NIL: usize = usize::MAX;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct CacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub cd_bit: bool,
    pub do_bit: bool,
    pub ecs_key: Option<String>,
}

impl CacheKey {
    pub fn from_ctx(ctx: &QueryContext) -> Option<Self> {
        let q = ctx.first_query()?;
        let qname = ctx.qname_normalized().to_string();
        let ecs_key = extract_ecs(&ctx.request).map(|c| {
            let masked = mask_ip(c.addr(), c.source_prefix());
            format!("{}/{}", masked, c.source_prefix())
        });
        Some(Self {
            qname,
            qtype: u16::from(q.query_type()),
            qclass: u16::from(q.query_class()),
            cd_bit: ctx.request.checking_disabled(),
            do_bit: request_do_bit(&ctx.request),
            ecs_key,
        })
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    blob: Arc<WireCacheBlob>,
    ecs_scope: Option<u8>,
    stored_at: Instant,
    expires_at: Instant,
    stale_until: Instant,
    original_ttl: u32,
    bytes: usize,
    hits: u64,
    prefetch_dispatched: bool,
    qname: String,
    qtype_str: String,
    rcode_str: String,
    answer_summary: Arc<str>,
}

#[derive(Debug, Serialize)]
pub struct CacheEntryView {
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub remaining_ttl_secs: u32,
    pub original_ttl_secs: u32,
    pub bytes: usize,
    pub hits: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedEntry {
    qname: String,
    qtype: u16,
    qclass: u16,
    cd_bit: bool,
    do_bit: bool,
    ecs_key: Option<String>,
    ecs_scope: Option<u8>,
    wire: Vec<u8>,
    expires_at_unix: u64,
    original_ttl: u32,
    qtype_str: String,
    rcode_str: String,
    #[serde(default)]
    answer_summary: String,
}

#[derive(Debug)]
struct LruNode {
    key: CacheKey,
    entry: CacheEntry,
    prev: usize,
    next: usize,
}

#[derive(Debug, Default)]
struct LruStore {
    nodes: Vec<Option<LruNode>>,
    free: Vec<usize>,
    index: AHashMap<CacheKey, usize>,
    head: usize,
    tail: usize,
    used_bytes: usize,
}

pub struct CacheLookupHit {
    pub blob: Arc<WireCacheBlob>,
    pub ecs_scope: Option<u8>,
    pub elapsed_secs: u32,
    pub remaining_ttl: u32,
    pub answer_summary: Arc<str>,
    /// True when the entry is served past primary TTL within `stale_ttl_secs` (RFC 8767).
    pub is_stale: bool,
    /// True when the entry is eligible for singleflight background refresh.
    pub should_prefetch: bool,
}

impl LruStore {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            index: AHashMap::new(),
            head: NIL,
            tail: NIL,
            used_bytes: 0,
        }
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let n = self.nodes[idx].as_ref().unwrap();
            (n.prev, n.next)
        };
        if prev != NIL {
            self.nodes[prev].as_mut().unwrap().next = next;
        } else {
            self.head = next;
        }
        if next != NIL {
            self.nodes[next].as_mut().unwrap().prev = prev;
        } else {
            self.tail = prev;
        }
        let n = self.nodes[idx].as_mut().unwrap();
        n.prev = NIL;
        n.next = NIL;
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let n = self.nodes[idx].as_mut().unwrap();
            n.prev = NIL;
            n.next = old_head;
        }
        if old_head != NIL {
            self.nodes[old_head].as_mut().unwrap().prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    fn remove_idx(&mut self, idx: usize) -> Option<CacheEntry> {
        self.detach(idx);
        let node = self.nodes[idx].take()?;
        self.index.remove(&node.key);
        self.used_bytes = self.used_bytes.saturating_sub(node.entry.bytes);
        self.free.push(idx);
        Some(node.entry)
    }

    fn get(
        &mut self,
        key: &CacheKey,
        now: Instant,
        prefetch_enabled: bool,
        prefetch_min_hits: u64,
        stale_ttl_secs: u32,
    ) -> Option<CacheLookupHit> {
        let &idx = self.index.get(key)?;
        let (expired_primary, expired_stale) = match self.nodes[idx].as_ref() {
            Some(n) => (
                now >= n.entry.expires_at,
                stale_ttl_secs == 0 || now >= n.entry.stale_until,
            ),
            None => return None,
        };
        if expired_primary && expired_stale {
            self.remove_idx(idx);
            return None;
        }
        if self.head != idx {
            self.detach(idx);
            self.push_front(idx);
        }
        let node = self.nodes[idx].as_mut()?;
        node.entry.hits = node.entry.hits.saturating_add(1);

        if expired_primary {
            // Serve-Stale (RFC 8767): return short 30s TTL while dispatching singleflight refresh.
            let should_prefetch = !node.entry.prefetch_dispatched;
            if should_prefetch {
                node.entry.prefetch_dispatched = true;
            }
            return Some(CacheLookupHit {
                blob: node.entry.blob.clone(),
                ecs_scope: node.entry.ecs_scope,
                elapsed_secs: node.entry.original_ttl,
                remaining_ttl: 30,
                answer_summary: node.entry.answer_summary.clone(),
                is_stale: true,
                should_prefetch,
            });
        }

        let elapsed = now.saturating_duration_since(node.entry.stored_at).as_secs() as u32;
        let remaining = node.entry.original_ttl.saturating_sub(elapsed).max(1);

        let mut should_prefetch = false;
        if prefetch_enabled
            && !node.entry.prefetch_dispatched
            && node.entry.hits >= prefetch_min_hits
            && node.entry.original_ttl >= 10
            && remaining.saturating_mul(10) <= node.entry.original_ttl
        {
            node.entry.prefetch_dispatched = true;
            should_prefetch = true;
        }

        Some(CacheLookupHit {
            blob: node.entry.blob.clone(),
            ecs_scope: node.entry.ecs_scope,
            elapsed_secs: elapsed,
            remaining_ttl: remaining,
            answer_summary: node.entry.answer_summary.clone(),
            is_stale: false,
            should_prefetch,
        })
    }

    fn insert(
        &mut self,
        key: CacheKey,
        entry: CacheEntry,
        max_bytes: usize,
        max_entries: usize,
        now: Instant,
    ) {
        if let Some(&existing_idx) = self.index.get(&key) {
            self.remove_idx(existing_idx);
        }
        let bytes = entry.bytes;
        let idx = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(LruNode {
                key: key.clone(),
                entry,
                prev: NIL,
                next: NIL,
            });
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(LruNode {
                key: key.clone(),
                entry,
                prev: NIL,
                next: NIL,
            }));
            slot
        };
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        self.index.insert(key, idx);
        self.push_front(idx);

        for _ in 0..4 {
            let tail = self.tail;
            if tail == NIL {
                break;
            }
            let is_expired = self.nodes[tail]
                .as_ref()
                .is_some_and(|n| now >= n.entry.stale_until);
            if is_expired {
                self.remove_idx(tail);
            } else {
                break;
            }
        }

        while (self.used_bytes > max_bytes || self.index.len() > max_entries) && self.tail != NIL {
            let victim = self.tail;
            if victim == idx && self.index.len() == 1 {
                break;
            }
            self.remove_idx(victim);
        }
    }

    fn flush_all(&mut self) -> usize {
        let n = self.index.len();
        self.nodes.clear();
        self.free.clear();
        self.index.clear();
        self.head = NIL;
        self.tail = NIL;
        self.used_bytes = 0;
        n
    }

    fn flush_domain(&mut self, domain: &str) -> usize {
        let trimmed = domain.trim();
        if trimmed.is_empty() {
            return 0;
        }
        if trimmed == "." {
            return self.flush_all();
        }
        let norm = rigel_proto::normalize_domain(trimmed);
        if norm.is_empty() {
            return 0;
        }
        let victims: Vec<usize> = self
            .index
            .iter()
            .filter(|(k, _)| domain_matches_suffix(&k.qname, &norm))
            .map(|(_, &idx)| idx)
            .collect();
        let count = victims.len();
        for idx in victims {
            self.remove_idx(idx);
        }
        count
    }
}

#[derive(Debug)]
pub struct ShardedLru {
    shards: Vec<Mutex<LruStore>>,
    shard_mask: usize,
    hasher: RandomState,
    max_bytes: usize,
    max_entries: usize,
    per_shard_max_bytes: usize,
    per_shard_max_entries: usize,
}

impl ShardedLru {
    fn new(max_bytes: usize, max_entries: usize) -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let max_shards_for_cap = (max_entries / 4).max(1).next_power_of_two().min(64);
        let shard_count = cores
            .next_power_of_two()
            .clamp(16, 64)
            .min(max_shards_for_cap)
            .max(1);
        let mut shards = Vec::with_capacity(shard_count);
        for _ in 0..shard_count {
            shards.push(Mutex::new(LruStore::new()));
        }
        Self {
            shards,
            shard_mask: shard_count - 1,
            hasher: RandomState::new(),
            max_bytes,
            max_entries,
            per_shard_max_bytes: (max_bytes / shard_count).max(4096),
            per_shard_max_entries: (max_entries / shard_count).max(1),
        }
    }

    #[inline]
    fn shard_idx(&self, key: &CacheKey) -> usize {
        (self.hasher.hash_one(key) as usize) & self.shard_mask
    }

    fn get(
        &self,
        key: &CacheKey,
        now: Instant,
        prefetch_enabled: bool,
        prefetch_min_hits: u64,
        stale_ttl_secs: u32,
    ) -> Option<CacheLookupHit> {
        self.shards[self.shard_idx(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key, now, prefetch_enabled, prefetch_min_hits, stale_ttl_secs)
    }

    fn insert(&self, key: CacheKey, entry: CacheEntry, now: Instant) {
        let idx = self.shard_idx(&key);
        self.shards[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                key,
                entry,
                self.per_shard_max_bytes,
                self.per_shard_max_entries,
                now,
            );
    }

    fn totals(&self) -> (usize, usize) {
        let mut entries = 0usize;
        let mut bytes = 0usize;
        for s in &self.shards {
            let g = s.lock().unwrap_or_else(|e| e.into_inner());
            entries += g.index.len();
            bytes += g.used_bytes;
        }
        (entries, bytes)
    }

    fn flush_all(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).flush_all())
            .sum()
    }

    fn flush_domain(&self, domain: &str) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).flush_domain(domain))
            .sum()
    }
}

#[derive(Debug, Clone)]
pub struct SharedOutcome {
    pub wire: Vec<u8>,
    pub ecs_scope: Option<u8>,
}

pub struct SingleflightGuard {
    map: Arc<DashMap<CacheKey, broadcast::Sender<Option<SharedOutcome>>>>,
    key: Option<CacheKey>,
}

impl SingleflightGuard {
    pub fn finish(mut self, outcome: Option<SharedOutcome>) {
        if let Some(k) = self.key.take()
            && let Some((_, tx)) = self.map.remove(&k)
        {
            let _ = tx.send(outcome);
        }
    }
}

impl Drop for SingleflightGuard {
    fn drop(&mut self) {
        if let Some(k) = self.key.take()
            && let Some((_, tx)) = self.map.remove(&k)
        {
            let _ = tx.send(None);
        }
    }
}

pub enum SingleflightAcquire {
    Leader(SingleflightGuard),
    Follower(broadcast::Receiver<Option<SharedOutcome>>),
}

#[derive(Debug)]
pub struct CacheResource {
    pub id: String,
    pub max_bytes: usize,
    pub max_entries: usize,
    pub nodata_fallback_ttl_secs: u32,
    pub failure_ttl_secs: u32,
    pub min_ttl_secs: u32,
    pub max_ttl_secs: u32,
    pub prefetch_enabled: bool,
    pub prefetch_min_hits: u64,
    pub stale_ttl_secs: u32,
    dump_file: Option<String>,
    dump_interval_secs: u64,
    store: Arc<ShardedLru>,
    reused_from_stash: bool,
    taken_over_on_reload: Arc<AtomicBool>,
    dump_load_ok: Arc<AtomicBool>,
    inflight: Arc<DashMap<CacheKey, broadcast::Sender<Option<SharedOutcome>>>>,
    prefetch_sem: Arc<Semaphore>,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
    prefetches: AtomicU64,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl CacheResource {
    pub fn build(cfg: &CacheConfig, stash: &ReloadStash) -> Self {
        let max_bytes = (cfg.max_memory_mb.clamp(1, 16_384) as usize) * 1024 * 1024;
        let max_entries = cfg.max_entries.clamp(100, 10_000_000);
        let min_ttl = cfg.min_ttl_secs.clamp(1, 3600);
        let max_ttl = cfg.max_ttl_secs.max(min_ttl).min(604_800);

        let (store, reused_from_stash) = if let Some(prev) = stash
            .cache_stores
            .get(&cfg.id)
            .and_then(|a| a.clone().downcast::<ShardedLru>().ok())
            && prev.max_bytes == max_bytes
            && prev.max_entries == max_entries
        {
            (prev, true)
        } else {
            (Arc::new(ShardedLru::new(max_bytes, max_entries)), false)
        };

        Self {
            id: cfg.id.clone(),
            max_bytes,
            max_entries,
            nodata_fallback_ttl_secs: cfg.nodata_fallback_ttl_secs.clamp(0, 3600),
            failure_ttl_secs: cfg.failure_ttl_secs.min(300),
            min_ttl_secs: min_ttl,
            max_ttl_secs: max_ttl,
            prefetch_enabled: cfg.prefetch_enabled,
            prefetch_min_hits: cfg.prefetch_min_hits.max(1),
            stale_ttl_secs: cfg.stale_ttl_secs.min(604_800),
            dump_file: cfg.dump_file.clone(),
            dump_interval_secs: cfg.dump_interval_secs,
            store,
            reused_from_stash,
            taken_over_on_reload: Arc::new(AtomicBool::new(false)),
            dump_load_ok: Arc::new(AtomicBool::new(true)),
            inflight: Arc::new(DashMap::new()),
            prefetch_sem: Arc::new(Semaphore::new(32)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            prefetches: AtomicU64::new(0),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        }
    }

    pub fn export_live_store(&self) -> Arc<dyn Any + Send + Sync> {
        self.taken_over_on_reload.store(true, Ordering::Release);
        self.store.clone()
    }

    pub fn try_acquire_prefetch_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let permit = self.prefetch_sem.clone().try_acquire_owned().ok()?;
        self.prefetches.fetch_add(1, Ordering::Relaxed);
        Some(permit)
    }

    pub fn lookup(&self, key: &CacheKey, now: Instant) -> Option<CacheLookupHit> {
        self.store.get(
            key,
            now,
            self.prefetch_enabled,
            self.prefetch_min_hits,
            self.stale_ttl_secs,
        )
    }

    pub fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_coalesced(&self) {
        self.coalesced.fetch_add(1, Ordering::Relaxed);
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn acquire_singleflight(&self, key: CacheKey) -> SingleflightAcquire {
        match self.inflight.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                SingleflightAcquire::Follower(occ.get().subscribe())
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                let (tx, _) = broadcast::channel(4);
                vac.insert(tx);
                SingleflightAcquire::Leader(SingleflightGuard {
                    map: self.inflight.clone(),
                    key: Some(key),
                })
            }
        }
    }

    pub fn apply_hit_to_ctx(&self, ctx: &mut QueryContext, hit: &CacheLookupHit) -> bool {
        let client_ecs = extract_ecs(&ctx.request);
        let client_has_edns = ctx.request.extensions().is_some();
        let do_bit = request_do_bit(&ctx.request);
        let rcode_u16 = u16::from(hit.blob.rcode);

        if !hit.is_stale
            && ctx.allow_wire_fastpath
            && client_ecs.is_none()
            && !do_bit
            && rcode_u16 <= 15
            && let Some(q) = ctx.first_query()
        {
            let max_udp = ctx
                .request
                .extensions()
                .as_ref()
                .map(|e| (e.max_payload() as usize).clamp(512, 1232))
                .unwrap_or(512);
            let qname_wire = encode_qname_wire_ascii(&q.name().to_ascii());
            let mut patched = patch_wire_cache_hit(
                &hit.blob,
                ctx.request.id(),
                ctx.request.recursion_desired(),
                ctx.request.checking_disabled(),
                qname_wire.as_deref(),
                hit.elapsed_secs,
            );
            if client_has_edns {
                append_minimal_opt_wire(&mut patched, false, 0, false);
            }
            if patched.len() <= max_udp {
                ctx.wire_response = Some(patched);
                ctx.wire_rcode = Some(hit.blob.rcode);
                ctx.wire_answer_summary = Some(hit.answer_summary.clone());
                ctx.cache_hit = true;
                return true;
            }
        }

        let Ok(mut msg) = decode_message(&hit.blob.wire) else {
            return false;
        };
        msg.set_id(ctx.request.id());
        msg.set_checking_disabled(ctx.request.checking_disabled());
        msg.take_queries();
        for q in ctx.request.queries() {
            msg.add_query(q.clone());
        }
        rewrite_all_ttls(&mut msg, |t| t.min(hit.remaining_ttl).max(1));

        if let (Some(req_ecs), Some(scope)) = (client_ecs, hit.ecs_scope) {
            let echoed = ClientSubnet::new(
                mask_ip(req_ecs.addr(), req_ecs.source_prefix()),
                req_ecs.source_prefix(),
                scope.min(req_ecs.source_prefix()),
            );
            set_ecs(&mut msg, Some(echoed));
        }

        ctx.set_response(msg);
        ctx.wire_answer_summary = Some(hit.answer_summary.clone());
        ctx.cache_hit = true;
        true
    }

    pub fn store_from_ctx(
        &self,
        key: &CacheKey,
        ctx: &mut QueryContext,
        failed: bool,
    ) -> Option<SharedOutcome> {
        if ctx.bypass_cache || ctx.skip_parent_cache || ctx.client_scoped || ctx.drop_response {
            return None;
        }
        if failed && self.failure_ttl_secs > 0 {
            let mut fail_msg = rigel_proto::make_response(&ctx.request, ResponseCode::ServFail);
            *fail_msg.extensions_mut() = None;
            if let Ok(wire) = encode_message(&fail_msg)
                && wire.len() <= MAX_SINGLE_CACHE_ENTRY_BYTES
                && let Some(blob) = index_wire_response(
                    Bytes::from(wire.clone()),
                    ResponseCode::ServFail,
                    false,
                    None,
                )
            {
                let ttl = self.failure_ttl_secs.min(300);
                let now = Instant::now();
                let qtype_str = ctx
                    .first_qtype()
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "UNKNOWN".into());
                let bytes = blob.wire.len() + key.qname.len() + 128;
                self.store.insert(
                    key.clone(),
                    CacheEntry {
                        blob: Arc::new(blob),
                        ecs_scope: None,
                        stored_at: now,
                        expires_at: now + Duration::from_secs(ttl as u64),
                        stale_until: now + Duration::from_secs(ttl as u64),
                        original_ttl: ttl,
                        bytes,
                        hits: 0,
                        prefetch_dispatched: false,
                        qname: key.qname.clone(),
                        qtype_str,
                        rcode_str: "SERVFAIL".into(),
                        answer_summary: Arc::from(""),
                    },
                    now,
                );
                return Some(SharedOutcome {
                    wire,
                    ecs_scope: None,
                });
            }
            return None;
        }

        let q = ctx.first_query().cloned();
        let qtype = ctx.first_qtype();
        let resp = ctx.ensure_decoded_response()?;
        clamp_ttls(resp, Some(self.min_ttl_secs), Some(self.max_ttl_secs));
        let ecs_scope = extract_ecs(resp).map(|cs| cs.scope_prefix());

        let mut clean = resp.clone();
        *clean.extensions_mut() = None;
        if matches!(
            qtype,
            Some(
                rigel_proto::RecordType::A
                    | rigel_proto::RecordType::AAAA
                    | rigel_proto::RecordType::CNAME
                    | rigel_proto::RecordType::TXT
                    | rigel_proto::RecordType::PTR
                    | rigel_proto::RecordType::HTTPS
                    | rigel_proto::RecordType::SVCB
            )
        ) {
            clean.take_additionals();
        }

        let wire = encode_message(&clean).ok()?;
        let shared = SharedOutcome {
            wire: wire.clone(),
            ecs_scope,
        };

        if wire.len() <= MAX_SINGLE_CACHE_ENTRY_BYTES
            && let Some(ttl) = self.compute_cache_ttl(q.as_ref(), &clean)
            && let Some(blob) = index_wire_response(
                Bytes::from(wire),
                clean.response_code(),
                has_rrsig(&clean),
                ecs_scope,
            )
        {
            let now = Instant::now();
            let qtype_str = qtype
                .map(|t| t.to_string())
                .unwrap_or_else(|| "UNKNOWN".into());
            let rcode_str = rigel_proto::response_code_mnemonic(clean.response_code());
            let summary = Arc::from(summarize_answers(&clean).as_str());
            let bytes = blob.wire.len() + key.qname.len() + 128;
            self.store.insert(
                key.clone(),
                CacheEntry {
                    blob: Arc::new(blob),
                    ecs_scope,
                    stored_at: now,
                    expires_at: now + Duration::from_secs(ttl as u64),
                    stale_until: now
                        + Duration::from_secs(ttl as u64 + self.stale_ttl_secs as u64),
                    original_ttl: ttl,
                    bytes,
                    hits: 0,
                    prefetch_dispatched: false,
                    qname: key.qname.clone(),
                    qtype_str,
                    rcode_str,
                    answer_summary: summary,
                },
                now,
            );
        }
        Some(shared)
    }

    fn compute_cache_ttl(&self, q: Option<&rigel_proto::Query>, resp: &Message) -> Option<u32> {
        let q = q?;
        let disp = classify_response(resp, Some(q));
        let raw_ttl = match disp {
            ResponseDisposition::CompletePositive => min_answer_ttl(resp).unwrap_or(60),
            ResponseDisposition::DefinitiveNegative(NegativeKind::NxDomain)
            | ResponseDisposition::DefinitiveNegative(NegativeKind::NoData) => {
                negative_soa_ttl(resp, q).unwrap_or(self.nodata_fallback_ttl_secs)
            }
            ResponseDisposition::IncompleteAlias => return None,
            ResponseDisposition::Other => {
                if self.failure_ttl_secs > 0
                    && matches!(
                        resp.response_code(),
                        ResponseCode::ServFail | ResponseCode::Refused
                    )
                {
                    return Some(self.failure_ttl_secs.min(300));
                }
                return None;
            }
        };
        if raw_ttl == 0 {
            return None;
        }
        Some(raw_ttl.clamp(self.min_ttl_secs, self.max_ttl_secs))
    }

    pub async fn start(&self) -> Result<()> {
        let Some(path) = self.dump_file.clone().filter(|s| !s.trim().is_empty()) else {
            return Ok(());
        };
        if !self.reused_from_stash {
            let id = self.id.clone();
            let store = self.store.clone();
            let p = path.clone();
            let ok = tokio::task::spawn_blocking(move || Self::load_dump_sync(&id, &store, &p))
                .await
                .unwrap_or(false);
            self.dump_load_ok.store(ok, Ordering::Release);
        } else {
            self.dump_load_ok.store(true, Ordering::Release);
        }

        self.running.store(true, Ordering::Release);
        let store = self.store.clone();
        let running = self.running.clone();
        let stop = self.stop_notify.clone();
        let dump_ok = self.dump_load_ok.clone();
        let taken_over = self.taken_over_on_reload.clone();
        let interval = Duration::from_secs(self.dump_interval_secs.clamp(30, 86400));
        let id = self.id.clone();

        tokio::spawn(async move {
            while running.load(Ordering::Acquire) {
                tokio::select! {
                    _ = stop.notified() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
                if !running.load(Ordering::Acquire)
                    || taken_over.load(Ordering::Acquire)
                    || !dump_ok.load(Ordering::Acquire)
                {
                    break;
                }
                let st = store.clone();
                let p = path.clone();
                if let Err(e) =
                    tokio::task::spawn_blocking(move || Self::dump_snapshot_sync(&st, &p))
                        .await
                        .unwrap_or_else(|e| Err(RigelError::Runtime(e.to_string())))
                {
                    debug!(cache = %id, error = %e, "periodic cache dump failed");
                }
            }
        });
        Ok(())
    }

    pub async fn stop(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
        if !self.taken_over_on_reload.load(Ordering::Acquire)
            && self.dump_load_ok.load(Ordering::Acquire)
            && let Some(path) = self.dump_file.clone().filter(|s| !s.trim().is_empty())
        {
            let st = self.store.clone();
            let _ = tokio::task::spawn_blocking(move || Self::dump_snapshot_sync(&st, &path)).await;
        }
    }

    pub fn stats_json(&self) -> serde_json::Value {
        let (entries, used_bytes) = self.store.totals();
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total = hits + misses;
        serde_json::json!({
            "id": self.id,
            "entries": entries,
            "max_entries": self.max_entries,
            "used_bytes": used_bytes,
            "max_bytes": self.max_bytes,
            "hits": hits,
            "misses": misses,
            "coalesced": self.coalesced.load(Ordering::Relaxed),
            "prefetches": self.prefetches.load(Ordering::Relaxed),
            "prefetch_enabled": self.prefetch_enabled,
            "hit_rate": if total > 0 { hits as f64 / total as f64 } else { 0.0 },
        })
    }

    pub fn list_entries(&self, limit: usize, filter: Option<&str>) -> Vec<CacheEntryView> {
        let now = Instant::now();
        let needle = filter.map(|s| s.trim().to_ascii_lowercase());
        let mut out = Vec::new();
        for s in &self.store.shards {
            let g = s.lock().unwrap_or_else(|e| e.into_inner());
            for node in g.nodes.iter().flatten() {
                let e = &node.entry;
                if now >= e.expires_at {
                    continue;
                }
                if let Some(n) = needle.as_deref().filter(|s| !s.is_empty())
                    && !e.qname.contains(n)
                {
                    continue;
                }
                let elapsed = now.saturating_duration_since(e.stored_at).as_secs() as u32;
                out.push(CacheEntryView {
                    qname: e.qname.clone(),
                    qtype: e.qtype_str.clone(),
                    rcode: e.rcode_str.clone(),
                    remaining_ttl_secs: e.original_ttl.saturating_sub(elapsed).max(1),
                    original_ttl_secs: e.original_ttl,
                    bytes: e.bytes,
                    hits: e.hits,
                });
            }
        }
        out.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.qname.cmp(&b.qname)));
        out.truncate(limit.clamp(1, 500));
        out
    }

    pub fn flush_all(&self) -> usize {
        self.store.flush_all()
    }

    pub fn flush_domain(&self, domain: &str) -> usize {
        self.store.flush_domain(domain)
    }

    pub fn collect_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let (entries, used_bytes) = self.store.totals();
        let id = escape_prom_label(&self.id);
        let _ = writeln!(out, "rigel_cache_entries{{cache=\"{id}\"}} {entries}");
        let _ = writeln!(out, "rigel_cache_used_bytes{{cache=\"{id}\"}} {used_bytes}");
        let _ = writeln!(
            out,
            "rigel_cache_hits_total{{cache=\"{id}\"}} {}",
            self.hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "rigel_cache_misses_total{{cache=\"{id}\"}} {}",
            self.misses.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "rigel_cache_prefetches_total{{cache=\"{id}\"}} {}",
            self.prefetches.load(Ordering::Relaxed)
        );
    }

    fn dump_snapshot_sync(store: &ShardedLru, path: &str) -> Result<()> {
        let now = Instant::now();
        let now_unix = unix_now();
        let mut persisted = Vec::new();
        for s in &store.shards {
            let g = s.lock().unwrap_or_else(|e| e.into_inner());
            for node in g.nodes.iter().flatten() {
                let k = &node.key;
                let e = &node.entry;
                if now >= e.expires_at {
                    continue;
                }
                let rem = e.expires_at.saturating_duration_since(now).as_secs();
                persisted.push(PersistedEntry {
                    qname: k.qname.clone(),
                    qtype: k.qtype,
                    qclass: k.qclass,
                    cd_bit: k.cd_bit,
                    do_bit: k.do_bit,
                    ecs_key: k.ecs_key.clone(),
                    ecs_scope: e.ecs_scope,
                    wire: e.blob.wire.to_vec(),
                    expires_at_unix: now_unix.saturating_add(rem),
                    original_ttl: e.original_ttl,
                    qtype_str: e.qtype_str.clone(),
                    rcode_str: e.rcode_str.clone(),
                    answer_summary: e.answer_summary.to_string(),
                });
            }
        }
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_vec(&persisted)
            .map_err(|e| RigelError::Runtime(format!("cache dump serialize failed: {e}")))?;
        let mut payload = Vec::with_capacity(DUMP_MAGIC.len() + body.len());
        payload.extend_from_slice(DUMP_MAGIC);
        payload.extend_from_slice(&body);
        let tmp = format!("{path}.tmp.{}.{}", std::process::id(), unix_now());
        std::fs::write(&tmp, &payload)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    fn load_dump_sync(id: &str, store: &ShardedLru, path: &str) -> bool {
        let raw = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(e) => {
                warn!(cache = %id, path, error = %e, "failed to read cache dump");
                return false;
            }
        };
        if !raw.starts_with(DUMP_MAGIC) {
            return false;
        }
        let Ok(items) = serde_json::from_slice::<Vec<PersistedEntry>>(&raw[DUMP_MAGIC.len()..])
        else {
            return false;
        };
        let now_unix = unix_now();
        let now = Instant::now();
        let mut loaded = 0usize;
        for item in items {
            if item.expires_at_unix <= now_unix || item.wire.len() > MAX_SINGLE_CACHE_ENTRY_BYTES {
                continue;
            }
            let Ok(msg) = decode_message(&item.wire) else {
                continue;
            };
            let Some(blob) = index_wire_response(
                Bytes::from(item.wire),
                msg.response_code(),
                has_rrsig(&msg),
                item.ecs_scope,
            ) else {
                continue;
            };
            let rem = item.expires_at_unix.saturating_sub(now_unix);
            let bytes = blob.wire.len() + item.qname.len() + 128;
            let key = CacheKey {
                qname: item.qname.clone(),
                qtype: item.qtype,
                qclass: item.qclass,
                cd_bit: item.cd_bit,
                do_bit: item.do_bit,
                ecs_key: item.ecs_key,
            };
            store.insert(
                key,
                CacheEntry {
                    blob: Arc::new(blob),
                    ecs_scope: item.ecs_scope,
                    stored_at: now,
                    expires_at: now + Duration::from_secs(rem),
                    stale_until: now + Duration::from_secs(rem),
                    original_ttl: rem.min(u32::MAX as u64) as u32,
                    bytes,
                    hits: 0,
                    prefetch_dispatched: false,
                    qname: item.qname,
                    qtype_str: item.qtype_str,
                    rcode_str: item.rcode_str,
                    answer_summary: Arc::from(item.answer_summary.as_str()),
                },
                now,
            );
            loaded += 1;
        }
        info!(cache = %id, loaded, "loaded valid unexpired cache entries from dump");
        true
    }
}

fn encode_qname_wire_ascii(ascii: &str) -> Option<Vec<u8>> {
    let trimmed = ascii.trim_end_matches('.');
    if trimmed.is_empty() {
        return Some(vec![0]);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Some(out)
}

fn summarize_answers(msg: &Message) -> String {
    msg.answers()
        .iter()
        .take(4)
        .map(|r| r.data().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_stale_honors_grace_window_and_strict_zero_default() {
        let key = CacheKey {
            qname: "example.com".into(),
            qtype: 1,
            qclass: 1,
            cd_bit: false,
            do_bit: false,
            ecs_key: None,
        };
        let blob = Arc::new(
            index_wire_response(Bytes::from_static(&[0u8; 12]), ResponseCode::NoError, false, None)
                .unwrap(),
        );
        let t0 = Instant::now();
        let entry = CacheEntry {
            blob,
            ecs_scope: None,
            stored_at: t0,
            expires_at: t0 + Duration::from_secs(10),
            stale_until: t0 + Duration::from_secs(130),
            original_ttl: 10,
            bytes: 128,
            hits: 0,
            prefetch_dispatched: false,
            qname: "example.com".into(),
            qtype_str: "A".into(),
            rcode_str: "NOERROR".into(),
            answer_summary: Arc::from("198.51.100.1"),
        };

        let store = ShardedLru::new(1024 * 1024, 1024);
        store.insert(key.clone(), entry.clone(), t0);

        // Strict TTL (stale_ttl_secs = 0): expired at t0 + 15s returns None and evicts.
        assert!(store.get(&key, t0 + Duration::from_secs(15), false, 3, 0).is_none());

        // Serve-Stale enabled (stale_ttl_secs = 120): returns stale with 30s TTL and triggers prefetch once.
        store.insert(key.clone(), entry, t0);
        let hit1 = store
            .get(&key, t0 + Duration::from_secs(15), false, 3, 120)
            .expect("stale hit expected");
        assert!(hit1.is_stale);
        assert_eq!(hit1.remaining_ttl, 30);
        assert!(hit1.should_prefetch);

        // Second stale hit while refresh already dispatched does not re-trigger prefetch.
        let hit2 = store
            .get(&key, t0 + Duration::from_secs(16), false, 3, 120)
            .expect("second stale hit expected");
        assert!(hit2.is_stale);
        assert!(!hit2.should_prefetch);

        // Beyond stale_until -> evicted.
        assert!(store.get(&key, t0 + Duration::from_secs(200), false, 3, 120).is_none());
    }
}
