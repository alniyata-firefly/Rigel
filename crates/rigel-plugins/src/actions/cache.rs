use std::any::Any;
use std::hash::Hash;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ahash::{AHashMap, RandomState};
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use rigel_core::{
    ActionPlugin, BuiltPlugin, CatalogField, ExecStep, NextStep, PluginCategory, PluginFactory,
    PluginInitCtx, PluginMeta, PluginRegistry, PluginSpec, QueryContext, Result, RigelError,
    escape_prom_label,
};
use rigel_proto::{
    ClientSubnet, Message, NegativeKind, ResponseCode, ResponseDisposition, WireCacheBlob,
    append_minimal_opt_wire, clamp_ttls, classify_response, decode_message, domain_matches_suffix,
    encode_message, extract_ecs, has_rrsig, index_wire_response, mask_ip, min_answer_ttl,
    negative_soa_ttl, patch_wire_cache_hit, request_do_bit, rewrite_all_ttls, set_ecs,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast};
use tracing::{debug, info, warn};

const DUMP_MAGIC: &[u8; 5] = b"RGCA2";
const MAX_SINGLE_CACHE_ENTRY_BYTES: usize = 16 * 1024;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Deserialize)]
struct CacheArgs {
    /// Strict byte-level memory budget (MB).
    #[serde(default = "default_max_memory_mb")]
    max_memory_mb: u64,
    #[serde(default = "default_max_entries")]
    max_entries: usize,
    #[serde(default = "default_nodata_ttl")]
    nodata_fallback_ttl_secs: u32,
    /// RFC 9520 temporary SERVFAIL/REFUSED caching (0..=300, 0 disables).
    #[serde(default)]
    failure_ttl_secs: u32,
    #[serde(default = "default_min_ttl")]
    min_ttl_secs: u32,
    #[serde(default = "default_max_ttl")]
    max_ttl_secs: u32,
    /// Optional local dump path (off by default; zero serve-stale ever!).
    #[serde(default)]
    dump_file: Option<String>,
    #[serde(default = "default_dump_interval")]
    dump_interval_secs: u64,
}

fn default_max_memory_mb() -> u64 {
    64
}
fn default_max_entries() -> usize {
    100_000
}
fn default_nodata_ttl() -> u32 {
    30
}
fn default_min_ttl() -> u32 {
    1
}
fn default_max_ttl() -> u32 {
    86400
}
fn default_dump_interval() -> u64 {
    300
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    qname: String,
    qtype: u16,
    qclass: u16,
    cd_bit: bool,
    do_bit: bool,
    ecs_key: Option<String>,
}

impl CacheKey {
    fn from_ctx(ctx: &QueryContext) -> Option<Self> {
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
    original_ttl: u32,
    bytes: usize,
    hits: u64,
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

const NIL: usize = usize::MAX;

#[derive(Debug)]
struct LruNode {
    key: CacheKey,
    entry: CacheEntry,
    prev: usize,
    next: usize,
}

/// True O(1) intrusive slab-backed doubly-linked LRU store.
#[derive(Debug, Default)]
struct LruStore {
    nodes: Vec<Option<LruNode>>,
    free: Vec<usize>,
    index: AHashMap<CacheKey, usize>,
    head: usize,
    tail: usize,
    used_bytes: usize,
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
    ) -> Option<(Arc<WireCacheBlob>, Option<u8>, u32, u32, Arc<str>)> {
        let &idx = self.index.get(key)?;
        let expired = self.nodes[idx]
            .as_ref()
            .is_some_and(|n| now >= n.entry.expires_at);
        if expired {
            self.remove_idx(idx);
            return None;
        }
        if self.head != idx {
            self.detach(idx);
            self.push_front(idx);
        }
        let node = self.nodes[idx].as_mut()?;
        node.entry.hits = node.entry.hits.saturating_add(1);
        let elapsed = now.saturating_duration_since(node.entry.stored_at).as_secs() as u32;
        let remaining = node.entry.original_ttl.saturating_sub(elapsed).max(1);
        Some((
            node.entry.blob.clone(),
            node.entry.ecs_scope,
            elapsed,
            remaining,
            node.entry.answer_summary.clone(),
        ))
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

        // Opportunistic expired tail cleanup (O(1) per checked tail node).
        for _ in 0..4 {
            let tail = self.tail;
            if tail == NIL {
                break;
            }
            let is_expired = self.nodes[tail]
                .as_ref()
                .is_some_and(|n| now >= n.entry.expires_at);
            if is_expired {
                self.remove_idx(tail);
            } else {
                break;
            }
        }

        // Strict O(1) LRU eviction from tail when byte or entry budget is exceeded.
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
pub(crate) struct ShardedLru {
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
        let shard_count = cores.next_power_of_two().clamp(16, 64);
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
            per_shard_max_bytes: (max_bytes / shard_count).max(64 * 1024),
            per_shard_max_entries: (max_entries / shard_count).max(64),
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
    ) -> Option<(Arc<WireCacheBlob>, Option<u8>, u32, u32, Arc<str>)> {
        self.shards[self.shard_idx(key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key, now)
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
struct SharedOutcome {
    wire: Vec<u8>,
    ecs_scope: Option<u8>,
}

/// Ensures singleflight `inflight` key is ALWAYS cleaned up even if the leader
/// future is cancelled or timed out mid-flight.
struct InflightGuard {
    map: Arc<DashMap<CacheKey, broadcast::Sender<Option<SharedOutcome>>>>,
    key: Option<CacheKey>,
}

impl InflightGuard {
    fn finish(mut self, outcome: Option<SharedOutcome>) {
        if let Some(k) = self.key.take()
            && let Some((_, tx)) = self.map.remove(&k)
        {
            let _ = tx.send(outcome);
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Some(k) = self.key.take()
            && let Some((_, tx)) = self.map.remove(&k)
        {
            let _ = tx.send(None);
        }
    }
}

#[derive(Debug)]
pub struct CacheAction {
    tag: String,
    max_bytes: usize,
    max_entries: usize,
    nodata_fallback_ttl_secs: u32,
    failure_ttl_secs: u32,
    min_ttl_secs: u32,
    max_ttl_secs: u32,
    dump_file: Option<String>,
    dump_interval_secs: u64,
    store: Arc<ShardedLru>,
    reused_from_stash: bool,
    taken_over_on_reload: Arc<AtomicBool>,
    dump_load_ok: Arc<AtomicBool>,
    inflight: Arc<DashMap<CacheKey, broadcast::Sender<Option<SharedOutcome>>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
    running: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
}

impl CacheAction {
    /// Export the live `Arc<ShardedLru>` for zero-cold-start hot reload handoff.
    pub fn export_live_store(&self) -> Arc<dyn Any + Send + Sync> {
        self.taken_over_on_reload.store(true, Ordering::Release);
        self.store.clone()
    }

    pub fn stats(&self) -> serde_json::Value {
        let (entries, used_bytes) = self.store.totals();
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total = hits + misses;
        serde_json::json!({
            "tag": self.tag,
            "entries": entries,
            "max_entries": self.max_entries,
            "used_bytes": used_bytes,
            "max_bytes": self.max_bytes,
            "hits": hits,
            "misses": misses,
            "coalesced": self.coalesced.load(Ordering::Relaxed),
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

    fn compute_cache_ttl(&self, ctx: &QueryContext, resp: &Message) -> Option<u32> {
        let q = ctx.first_query()?;
        let disp = classify_response(resp, Some(q));
        let raw_ttl = match disp {
            // Use Answer-section minimum TTL so short-TTL glue doesn't prematurely expire positive answers.
            ResponseDisposition::CompletePositive => min_answer_ttl(resp).unwrap_or(60),
            ResponseDisposition::DefinitiveNegative(NegativeKind::NxDomain) => {
                negative_soa_ttl(resp, q).unwrap_or(self.nodata_fallback_ttl_secs)
            }
            ResponseDisposition::DefinitiveNegative(NegativeKind::NoData) => {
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

    fn load_dump_sync(tag: &str, store: &ShardedLru, path: &str) -> bool {
        let raw = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(e) => {
                warn!(cache = %tag, path, error = %e, "failed to read cache dump");
                return false;
            }
        };
        if !raw.starts_with(DUMP_MAGIC) {
            warn!(cache = %tag, path, "ignoring cache dump with invalid magic header");
            return false;
        }
        let Ok(items) = serde_json::from_slice::<Vec<PersistedEntry>>(&raw[DUMP_MAGIC.len()..])
        else {
            warn!(cache = %tag, path, "ignoring corrupted cache dump");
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
                    original_ttl: rem.min(u32::MAX as u64) as u32,
                    bytes,
                    hits: 0,
                    qname: item.qname,
                    qtype_str: item.qtype_str,
                    rcode_str: item.rcode_str,
                    answer_summary: Arc::from(item.answer_summary.as_str()),
                },
                now,
            );
            loaded += 1;
        }
        info!(cache = %tag, loaded, "loaded valid unexpired cache entries from dump");
        true
    }

    fn apply_hit_to_ctx(
        &self,
        ctx: &mut QueryContext,
        blob: &WireCacheBlob,
        ecs_scope: Option<u8>,
        elapsed_secs: u32,
        remaining_ttl: u32,
        answer_summary: Arc<str>,
    ) -> bool {
        let client_ecs = extract_ecs(&ctx.request);
        let client_has_edns = ctx.request.extensions().is_some();
        let do_bit = request_do_bit(&ctx.request);
        let rcode_u16 = u16::from(blob.rcode);

        // Zero-AST wire fast path: patch TXID, RD/CD, 0x20 QNAME, and TTLs directly in place.
        if ctx.allow_wire_fastpath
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
                blob,
                ctx.request.id(),
                ctx.request.recursion_desired(),
                ctx.request.checking_disabled(),
                qname_wire.as_deref(),
                elapsed_secs,
            );
            if client_has_edns {
                append_minimal_opt_wire(&mut patched, false, 0, false);
            }
            if patched.len() <= max_udp {
                ctx.wire_response = Some(patched);
                ctx.wire_rcode = Some(blob.rcode);
                ctx.wire_answer_summary = Some(answer_summary);
                ctx.cache_hit = true;
                return true;
            }
        }

        // Full AST path (handles ECS echo, DO=1, extended RCODE > 15, or UDP truncation).
        let Ok(mut msg) = decode_message(&blob.wire) else {
            return false;
        };
        msg.set_id(ctx.request.id());
        msg.set_checking_disabled(ctx.request.checking_disabled());
        msg.take_queries();
        for q in ctx.request.queries() {
            msg.add_query(q.clone());
        }
        rewrite_all_ttls(&mut msg, |t| t.min(remaining_ttl).max(1));

        // Echo ECS scope ONLY to clients that sent ECS (RFC 7871 §7.2.1).
        if let (Some(req_ecs), Some(scope)) = (client_ecs, ecs_scope) {
            let echoed = ClientSubnet::new(
                mask_ip(req_ecs.addr(), req_ecs.source_prefix()),
                req_ecs.source_prefix(),
                scope.min(req_ecs.source_prefix()),
            );
            set_ecs(&mut msg, Some(echoed));
        }

        ctx.set_response(msg);
        ctx.wire_answer_summary = Some(answer_summary);
        ctx.cache_hit = true;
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
    let items: Vec<String> = msg
        .answers()
        .iter()
        .take(4)
        .map(|r| r.data().to_string())
        .collect();
    items.join(", ")
}

#[async_trait]
impl ActionPlugin for CacheAction {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn plugin_type(&self) -> &str {
        "cache"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn wraps_next(&self) -> bool {
        true
    }

    fn invalidate_cache(&self, domains: Option<&[String]>) -> usize {
        match domains {
            None => self.flush_all(),
            Some(list) => list.iter().map(|d| self.flush_domain(d)).sum(),
        }
    }

    async fn start(&self) -> Result<()> {
        let Some(path) = self.dump_file.clone().filter(|s| !s.trim().is_empty()) else {
            return Ok(());
        };
        if !self.reused_from_stash {
            let tag = self.tag.clone();
            let store = self.store.clone();
            let p = path.clone();
            let ok = tokio::task::spawn_blocking(move || Self::load_dump_sync(&tag, &store, &p))
                .await
                .unwrap_or(false);
            self.dump_load_ok.store(ok, Ordering::Release);
        } else {
            self.dump_load_ok.store(true, Ordering::Release);
        }

        self.running.store(true, Ordering::Release);
        let store = self.store.clone();
        let running = self.running.clone();
        let stop_notify = self.stop_notify.clone();
        let dump_ok = self.dump_load_ok.clone();
        let taken_over = self.taken_over_on_reload.clone();
        let interval = Duration::from_secs(self.dump_interval_secs.clamp(30, 86400));
        let tag = self.tag.clone();

        tokio::spawn(async move {
            while running.load(Ordering::Acquire) {
                tokio::select! {
                    _ = stop_notify.notified() => break,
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
                    debug!(cache = %tag, error = %e, "periodic cache dump failed");
                }
            }
        });
        Ok(())
    }

    async fn stop(&self) {
        self.running.store(false, Ordering::Release);
        self.stop_notify.notify_waiters();
        // Only persist on real shutdown when this cache owns the dump (not taken over by hot reload
        // and not after a corrupt load).
        if !self.taken_over_on_reload.load(Ordering::Acquire)
            && self.dump_load_ok.load(Ordering::Acquire)
            && let Some(path) = self.dump_file.clone().filter(|s| !s.trim().is_empty())
        {
            let st = self.store.clone();
            let _ = tokio::task::spawn_blocking(move || Self::dump_snapshot_sync(&st, &path)).await;
        }
    }

    async fn execute(&self, ctx: &mut QueryContext, next: Option<NextStep>) -> Result<ExecStep> {
        let Some(next_step) = next else {
            return Ok(ExecStep::Next);
        };
        if ctx.bypass_cache || ctx.client_scoped {
            return next_step.run(ctx).await;
        }
        let Some(key) = CacheKey::from_ctx(ctx) else {
            return next_step.run(ctx).await;
        };

        // 1. Strict TTL cache lookup (NEVER serves expired entries!).
        let now = Instant::now();
        if let Some((blob, ecs_scope, elapsed_secs, remaining_ttl, summary)) =
            self.store.get(&key, now)
            && self.apply_hit_to_ctx(
                ctx,
                &blob,
                ecs_scope,
                elapsed_secs,
                remaining_ttl,
                summary,
            )
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(ExecStep::Stop);
        }

        // 2. Singleflight coalescing for concurrent identical cache misses.
        let mut rx_opt = None;
        let is_leader = match self.inflight.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                rx_opt = Some(occ.get().subscribe());
                false
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                let (tx, _) = broadcast::channel(4);
                vac.insert(tx);
                true
            }
        };

        if !is_leader
            && let Some(mut rx) = rx_opt
        {
            if let Ok(Ok(Some(shared))) =
                tokio::time::timeout(Duration::from_secs(4), rx.recv()).await
                && let Ok(mut msg) = decode_message(&shared.wire)
            {
                msg.set_id(ctx.request.id());
                msg.set_checking_disabled(ctx.request.checking_disabled());
                msg.take_queries();
                for q in ctx.request.queries() {
                    msg.add_query(q.clone());
                }
                if let (Some(req_ecs), Some(scope)) = (extract_ecs(&ctx.request), shared.ecs_scope) {
                    let echoed = ClientSubnet::new(
                        mask_ip(req_ecs.addr(), req_ecs.source_prefix()),
                        req_ecs.source_prefix(),
                        scope.min(req_ecs.source_prefix()),
                    );
                    set_ecs(&mut msg, Some(echoed));
                }
                self.coalesced.fetch_add(1, Ordering::Relaxed);
                self.hits.fetch_add(1, Ordering::Relaxed);
                ctx.set_response(msg);
                ctx.cache_hit = true;
                return Ok(ExecStep::Stop);
            }
            // Leader failed or timed out: execute directly.
            return next_step.run(ctx).await;
        }

        let guard = InflightGuard {
            map: self.inflight.clone(),
            key: Some(key.clone()),
        };

        self.misses.fetch_add(1, Ordering::Relaxed);
        let outcome = next_step.run(ctx).await;

        let mut broadcast_outcome = None;

        // RFC 9520: cache upstream transport failures as temporary SERVFAIL if `failure_ttl_secs > 0`.
        if outcome.is_err() && self.failure_ttl_secs > 0 && !ctx.bypass_cache && !ctx.client_scoped {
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
                        original_ttl: ttl,
                        bytes,
                        hits: 0,
                        qname: key.qname.clone(),
                        qtype_str,
                        rcode_str: "SERVFAIL".into(),
                        answer_summary: Arc::from(""),
                    },
                    now,
                );
                broadcast_outcome = Some(SharedOutcome {
                    wire,
                    ecs_scope: None,
                });
            }
        } else if outcome.is_ok()
            && !ctx.bypass_cache
            && !ctx.client_scoped
            && let Some(resp) = ctx.response.as_mut()
        {
            // Clamp TTLs on BOTH the returned first-miss response and stored cache entry (RRSIG-safe).
            clamp_ttls(resp, Some(self.min_ttl_secs), Some(self.max_ttl_secs));

            let ecs_scope = extract_ecs(resp).map(|cs| cs.scope_prefix());
            // Strip EDNS/OPT pseudo-RR before storing in cache (Hickory GHSA-926f-jw6j-vrhh).
            // Strip unsolicited Additional RRs on leaf query types (BIND 9 CVE-2025-40778).
            let mut clean = resp.clone();
            *clean.extensions_mut() = None;
            if matches!(
                ctx.first_qtype(),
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

            if let Ok(wire) = encode_message(&clean) {
                // Always share with singleflight followers even if not inserted into cache (TTL=0).
                broadcast_outcome = Some(SharedOutcome {
                    wire: wire.clone(),
                    ecs_scope,
                });

                if wire.len() <= MAX_SINGLE_CACHE_ENTRY_BYTES
                    && let Some(ttl) = self.compute_cache_ttl(ctx, &clean)
                    && let Some(blob) = index_wire_response(
                        Bytes::from(wire),
                        clean.response_code(),
                        has_rrsig(&clean),
                        ecs_scope,
                    )
                {
                    let now = Instant::now();
                    let qtype_str = ctx
                        .first_qtype()
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "UNKNOWN".into());
                    let rcode_str = clean.response_code().to_string();
                    let summary = Arc::from(summarize_answers(&clean).as_str());
                    let bytes = blob.wire.len() + key.qname.len() + 128;
                    self.store.insert(
                        key.clone(),
                        CacheEntry {
                            blob: Arc::new(blob),
                            ecs_scope,
                            stored_at: now,
                            expires_at: now + Duration::from_secs(ttl as u64),
                            original_ttl: ttl,
                            bytes,
                            hits: 0,
                            qname: key.qname.clone(),
                            qtype_str,
                            rcode_str,
                            answer_summary: summary,
                        },
                        now,
                    );
                }
            }
        }

        guard.finish(broadcast_outcome);
        outcome
    }

    fn collect_metrics(&self, out: &mut String) {
        use std::fmt::Write;
        let (entries, used_bytes) = self.store.totals();
        let tag_esc = escape_prom_label(&self.tag);
        let _ = writeln!(out, "rigel_cache_entries{{cache=\"{tag_esc}\"}} {entries}");
        let _ = writeln!(
            out,
            "rigel_cache_used_bytes{{cache=\"{tag_esc}\"}} {used_bytes}"
        );
        let _ = writeln!(
            out,
            "rigel_cache_hits_total{{cache=\"{tag_esc}\"}} {}",
            self.hits.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "rigel_cache_misses_total{{cache=\"{tag_esc}\"}} {}",
            self.misses.load(Ordering::Relaxed)
        );
    }

    fn status_json(&self) -> Option<serde_json::Value> {
        Some(self.stats())
    }
}

struct CacheFactory;
impl PluginFactory for CacheFactory {
    fn meta(&self) -> PluginMeta {
        PluginMeta {
            id: "cache".into(),
            name_zh: "内存缓存 (cache)".into(),
            category: PluginCategory::Action,
            group_zh: "缓存与性能优选".into(),
            description_zh: "严格按 TTL 过期的 O(1) 分片内存 LRU 缓存（禁用过期续命，支持线速热路径、按 MB 内存预算、单飞合并、热重载无缝继承与 RFC 9520 失败缓存）。".into(),
            default_args: serde_json::json!({
                "max_memory_mb": 64,
                "max_entries": 100000,
                "nodata_fallback_ttl_secs": 30,
                "failure_ttl_secs": 5,
                "min_ttl_secs": 1,
                "max_ttl_secs": 86400
            }),
            fields: vec![
                CatalogField {
                    key: "max_memory_mb".into(),
                    label: "内存预算 (MB)".into(),
                    kind: "number".into(),
                    required: true,
                    options: vec![],
                    placeholder: Some("512".into()),
                },
                CatalogField {
                    key: "nodata_fallback_ttl_secs".into(),
                    label: "NODATA 兜底 TTL (秒)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("30".into()),
                },
                CatalogField {
                    key: "failure_ttl_secs".into(),
                    label: "失败短缓存 (秒)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("5".into()),
                },
                CatalogField {
                    key: "min_ttl_secs".into(),
                    label: "最小 TTL (秒)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("1".into()),
                },
                CatalogField {
                    key: "max_ttl_secs".into(),
                    label: "最大 TTL (秒)".into(),
                    kind: "number".into(),
                    required: false,
                    options: vec![],
                    placeholder: Some("86400".into()),
                },
            ],
            supports_inline_rule: false,
        }
    }

    fn build(&self, spec: &PluginSpec, ctx: &PluginInitCtx<'_>) -> Result<BuiltPlugin> {
        let args: CacheArgs = serde_json::from_value(spec.args.clone())
            .map_err(|e| RigelError::Config(format!("cache '{}': {e}", spec.tag)))?;
        let max_bytes = (args.max_memory_mb.clamp(4, 4096) as usize) * 1024 * 1024;
        let max_entries = args.max_entries.clamp(1000, 5_000_000);
        let min_ttl = args.min_ttl_secs.clamp(1, 3600);
        let max_ttl = args.max_ttl_secs.max(min_ttl).min(604_800);

        let (store, reused_from_stash) = if let Some(prev) = ctx
            .reload_stash
            .cache_stores
            .get(&spec.tag)
            .and_then(|a| a.clone().downcast::<ShardedLru>().ok())
            && prev.max_bytes == max_bytes
            && prev.max_entries == max_entries
        {
            (prev, true)
        } else {
            (Arc::new(ShardedLru::new(max_bytes, max_entries)), false)
        };

        Ok(BuiltPlugin::Action(Arc::new(CacheAction {
            tag: spec.tag.clone(),
            max_bytes,
            max_entries,
            nodata_fallback_ttl_secs: args.nodata_fallback_ttl_secs.clamp(0, 3600),
            failure_ttl_secs: args.failure_ttl_secs.min(300),
            min_ttl_secs: min_ttl,
            max_ttl_secs: max_ttl,
            dump_file: args.dump_file,
            dump_interval_secs: args.dump_interval_secs,
            store,
            reused_from_stash,
            taken_over_on_reload: Arc::new(AtomicBool::new(false)),
            dump_load_ok: Arc::new(AtomicBool::new(true)),
            inflight: Arc::new(DashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            running: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
        })))
    }
}

pub fn register(registry: &mut PluginRegistry) {
    registry.register(Arc::new(CacheFactory));
}
