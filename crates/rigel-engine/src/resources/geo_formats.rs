//! Native binary & text rule-set parsers for Rigel 0.2.0:
//! - v2ray `geosite.dat` / `geoip.dat` (zero-dep Protobuf wire decoder)
//! - MaxMind `.mmdb` (Country / ASN via `maxminddb` crate)
//! - Sing-box rule-set JSON & zlib-compressed binary `.srs`
//! - Mihomo binary `.mrs` (zstd-compressed succinct domain trie & IP ranges)
//! - Clash YAML rule-provider (`payload:`)
//! - `china-operator-ip` / plain CIDR & domain text lists

use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rigel_core::{Result, RigelError};
use ruzstd::decoding::StreamingDecoder;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const MRS_MAGIC: [u8; 4] = *b"MRS\x01";
const MAX_MRS_INFLATED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MRS_WORDS: usize = 1 << 18;
const MAX_MRS_LABELS: usize = 16 * 1024 * 1024;
const MAX_MRS_KEYS: usize = 2_000_000;

// ============================================================================
// Minimal zero-dep Protobuf wire reader (RFC / proto3 binary wire format)
// ============================================================================

struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Option<u64> {
        let mut out = 0u64;
        let mut shift = 0u32;
        while self.pos < self.buf.len() && shift < 64 {
            let b = self.buf[self.pos];
            self.pos += 1;
            out |= ((b & 0x7f) as u64) << shift;
            if (b & 0x80) == 0 {
                return Some(out);
            }
            shift += 7;
        }
        None
    }

    fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.read_varint()? as usize;
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn skip_field(&mut self, wire_type: u64) -> Option<()> {
        match wire_type {
            0 => {
                self.read_varint()?;
            }
            1 => {
                self.pos = self.pos.checked_add(8)?;
                if self.pos > self.buf.len() {
                    return None;
                }
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                self.pos = self.pos.checked_add(4)?;
                if self.pos > self.buf.len() {
                    return None;
                }
            }
            _ => return None,
        }
        Some(())
    }
}

/// Parse v2ray `geosite.dat` (GeoSiteList) and extract domain rules matching `selector`
/// (case-insensitive country/category tag, e.g. `"cn"` or `"geolocation-!cn"`).
/// If `selector` is `None`, extracts all entries.
pub fn parse_v2ray_geosite(data: &[u8], selector: Option<&str>) -> Result<Vec<String>> {
    let want = selector
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mut reader = ProtoReader::new(data);
    let mut out = Vec::new();

    while !reader.is_eof() {
        let Some(tag) = reader.read_varint() else {
            return Err(RigelError::Config("corrupt geosite.dat varint".into()));
        };
        let field = tag >> 3;
        let wt = tag & 7;
        if field == 1 && wt == 2 {
            let Some(entry_bytes) = reader.read_bytes() else {
                return Err(RigelError::Config("corrupt geosite.dat entry".into()));
            };
            parse_geosite_entry(entry_bytes, want.as_deref(), &mut out);
        } else if reader.skip_field(wt).is_none() {
            return Err(RigelError::Config("corrupt geosite.dat wire field".into()));
        }
    }
    Ok(out)
}

fn parse_geosite_entry(buf: &[u8], want_tag: Option<&str>, out: &mut Vec<String>) {
    let mut r = ProtoReader::new(buf);
    let mut code: Option<String> = None;
    let mut domain_blobs: Vec<&[u8]> = Vec::new();

    while !r.is_eof() {
        let Some(tag) = r.read_varint() else { break };
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => {
                if let Some(b) = r.read_bytes()
                    && let Ok(s) = std::str::from_utf8(b)
                {
                    code = Some(s.trim().to_ascii_lowercase());
                }
            }
            (2, 2) => {
                if let Some(b) = r.read_bytes() {
                    domain_blobs.push(b);
                }
            }
            _ => {
                if r.skip_field(wt).is_none() {
                    break;
                }
            }
        }
    }

    if let Some(want) = want_tag
        && code.as_deref() != Some(want)
    {
        return;
    }

    for blob in domain_blobs {
        let mut dr = ProtoReader::new(blob);
        let mut dtype = 0u64;
        let mut val: Option<&str> = None;
        while !dr.is_eof() {
            let Some(tag) = dr.read_varint() else { break };
            let field = tag >> 3;
            let wt = tag & 7;
            match (field, wt) {
                (1, 0) => {
                    if let Some(v) = dr.read_varint() {
                        dtype = v;
                    }
                }
                (2, 2) => {
                    if let Some(b) = dr.read_bytes() {
                        val = std::str::from_utf8(b).ok();
                    }
                }
                _ => {
                    if dr.skip_field(wt).is_none() {
                        break;
                    }
                }
            }
        }
        if let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) {
            // v2ray Domain.Type: 0=Plain(keyword), 1=Regex, 2=RootDomain(suffix), 3=Full(exact)
            match dtype {
                0 => out.push(format!("keyword:{v}")),
                1 => out.push(format!("regex:{v}")),
                2 => out.push(format!("suffix:{v}")),
                3 => out.push(format!("full:{v}")),
                _ => out.push(format!("suffix:{v}")),
            }
        }
    }
}

/// Parse v2ray `geoip.dat` (GeoIPList) and extract IPv4/IPv6 CIDRs matching `selector`
/// (case-insensitive country code, e.g. `"cn"`).
pub fn parse_v2ray_geoip(data: &[u8], selector: Option<&str>) -> Result<Vec<IpNet>> {
    let want = selector
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mut reader = ProtoReader::new(data);
    let mut out = Vec::new();

    while !reader.is_eof() {
        let Some(tag) = reader.read_varint() else {
            return Err(RigelError::Config("corrupt geoip.dat varint".into()));
        };
        let field = tag >> 3;
        let wt = tag & 7;
        if field == 1 && wt == 2 {
            let Some(entry_bytes) = reader.read_bytes() else {
                return Err(RigelError::Config("corrupt geoip.dat entry".into()));
            };
            parse_geoip_entry(entry_bytes, want.as_deref(), &mut out);
        } else if reader.skip_field(wt).is_none() {
            return Err(RigelError::Config("corrupt geoip.dat wire field".into()));
        }
    }
    Ok(out)
}

fn parse_geoip_entry(buf: &[u8], want_tag: Option<&str>, out: &mut Vec<IpNet>) {
    let mut r = ProtoReader::new(buf);
    let mut code: Option<String> = None;
    let mut cidrs: Vec<&[u8]> = Vec::new();

    while !r.is_eof() {
        let Some(tag) = r.read_varint() else { break };
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => {
                if let Some(b) = r.read_bytes()
                    && let Ok(s) = std::str::from_utf8(b)
                {
                    code = Some(s.trim().to_ascii_lowercase());
                }
            }
            (2, 2) => {
                if let Some(b) = r.read_bytes() {
                    cidrs.push(b);
                }
            }
            _ => {
                if r.skip_field(wt).is_none() {
                    break;
                }
            }
        }
    }

    if let Some(want) = want_tag
        && code.as_deref() != Some(want)
    {
        return;
    }

    for blob in cidrs {
        let mut cr = ProtoReader::new(blob);
        let mut ip_bytes: Option<&[u8]> = None;
        let mut prefix = 0u8;
        while !cr.is_eof() {
            let Some(tag) = cr.read_varint() else { break };
            let field = tag >> 3;
            let wt = tag & 7;
            match (field, wt) {
                (1, 2) => ip_bytes = cr.read_bytes(),
                (2, 0) => {
                    if let Some(p) = cr.read_varint() {
                        prefix = p.min(128) as u8;
                    }
                }
                _ => {
                    if cr.skip_field(wt).is_none() {
                        break;
                    }
                }
            }
        }
        if let Some(bytes) = ip_bytes {
            if bytes.len() == 4 {
                let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                if let Ok(net) = Ipv4Net::new(ip, prefix.min(32)) {
                    out.push(IpNet::V4(net));
                }
            } else if bytes.len() == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                let ip = Ipv6Addr::from(arr);
                if let Ok(net) = Ipv6Net::new(ip, prefix.min(128)) {
                    out.push(IpNet::V6(net));
                }
            }
        }
    }
}

/// Parse Sing-box JSON rule-set (`version` + `rules[]` with `domain`, `domain_suffix`,
/// `domain_keyword`, `domain_regex`, `ip_cidr`).
pub fn parse_singbox_ruleset_json(text: &str) -> Result<(Vec<String>, Vec<IpNet>)> {
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| RigelError::Config(format!("invalid sing-box rule-set JSON: {e}")))?;
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    let rules = val
        .get("rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    for rule in rules {
        extract_str_field(&rule, "domain", "full:", &mut domains);
        extract_str_field(&rule, "domain_suffix", "suffix:", &mut domains);
        extract_str_field(&rule, "domain_keyword", "keyword:", &mut domains);
        extract_str_field(&rule, "domain_regex", "regex:", &mut domains);
        if let Some(arr) = rule.get("ip_cidr").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Ok(net) = s.trim().parse::<IpNet>() {
                        ips.push(net);
                    } else if let Ok(ip) = s.trim().parse::<IpAddr>() {
                        ips.push(IpNet::from(ip));
                    }
                }
            }
        }
    }
    Ok((domains, ips))
}

fn extract_str_field(
    obj: &serde_json::Value,
    key: &str,
    prefix: &str,
    out: &mut Vec<String>,
) {
    match obj.get(key) {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => {
            out.push(format!("{prefix}{}", s.trim()));
        }
        Some(serde_json::Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    out.push(format!("{prefix}{s}"));
                }
            }
        }
        _ => {}
    }
}

/// Wrapper around `maxminddb::Reader<Vec<u8>>` for O(log N) Country / ASN lookups.
pub struct MmdbLookup {
    reader: maxminddb::Reader<Vec<u8>>,
    country_selector: Option<String>,
}

impl std::fmt::Debug for MmdbLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmdbLookup")
            .field("selector", &self.country_selector)
            .finish()
    }
}

impl MmdbLookup {
    pub fn from_bytes(bytes: Vec<u8>, selector: Option<String>) -> Result<Self> {
        let reader = maxminddb::Reader::from_source(bytes)
            .map_err(|e| RigelError::Config(format!("invalid MMDB database: {e}")))?;
        Ok(Self {
            reader,
            country_selector: selector
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty()),
        })
    }

    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let rec: maxminddb::geoip2::Asn<'_> = self.reader.lookup(ip).ok()?;
        rec.autonomous_system_number
    }

    pub fn matches_country(&self, ip: IpAddr) -> bool {
        let Some(want) = self.country_selector.as_deref() else {
            return false;
        };
        let Ok(rec) = self.reader.lookup::<maxminddb::geoip2::Country<'_>>(ip) else {
            return false;
        };
        rec.country
            .and_then(|c| c.iso_code)
            .is_some_and(|code| code.eq_ignore_ascii_case(want))
    }
}

/// Parse plain CIDR text list (compatible with `china-operator-ip` feeds).
pub fn parse_cidr_text(text: &str) -> Vec<IpNet> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or("");
        if let Ok(net) = token.parse::<IpNet>() {
            out.push(net);
        } else if let Ok(ip) = token.parse::<IpAddr>() {
            out.push(IpNet::from(ip));
        }
    }
    out
}

/// Detect whether raw bytes look like a Zstd-framed mihomo `.mrs` binary rule-set.
pub fn is_mrs_bytes(bytes: &[u8]) -> bool {
    if !bytes.starts_with(&ZSTD_MAGIC) {
        return false;
    }
    let Ok(decoder) = StreamingDecoder::new_with_max_window_size(bytes, MAX_MRS_INFLATED_BYTES) else {
        return false;
    };
    let mut head = Vec::with_capacity(4);
    decoder.take(4).read_to_end(&mut head).is_ok() && head == MRS_MAGIC
}

/// Parse Clash / Mihomo YAML rule provider (`payload: [...]`).
/// Supports classical (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`,
/// `IP-CIDR`, `IP-CIDR6`) as well as domain/ipcidr shorthand (`+.example.com`, `.example.com`, CIDR).
pub fn parse_clash_yaml(text: &str) -> Result<(Vec<String>, Vec<IpNet>)> {
    let val: serde_yaml_ng::Value = serde_yaml_ng::from_str(text)
        .map_err(|e| RigelError::Config(format!("invalid Clash YAML rule-set: {e}")))?;
    let mut domains = Vec::new();
    let mut ips = Vec::new();

    let list = val
        .get("payload")
        .and_then(|v| v.as_sequence())
        .or_else(|| val.as_sequence())
        .cloned()
        .unwrap_or_default();

    for item in list {
        let Some(raw) = item.as_str() else { continue };
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Classical format: TYPE,VALUE[,no-resolve]
        if let Some((kind, rest)) = line.split_once(',') {
            let value = rest.split(',').next().unwrap_or("").trim();
            if value.is_empty() {
                continue;
            }
            match kind.trim().to_ascii_uppercase().as_str() {
                "DOMAIN" => domains.push(format!("full:{value}")),
                "DOMAIN-SUFFIX" => domains.push(format!("suffix:{}", value.trim_start_matches('.'))),
                "DOMAIN-KEYWORD" => domains.push(format!("keyword:{value}")),
                "DOMAIN-REGEX" => domains.push(format!("regex:{value}")),
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Ok(net) = value.parse::<IpNet>() {
                        ips.push(net);
                    } else if let Ok(ip) = value.parse::<IpAddr>() {
                        ips.push(IpNet::from(ip));
                    }
                }
                _ => {}
            }
            continue;
        }
        // Shorthand IP or domain format
        if let Ok(net) = line.parse::<IpNet>() {
            ips.push(net);
        } else if let Ok(ip) = line.parse::<IpAddr>() {
            ips.push(IpNet::from(ip));
        } else if let Some(sfx) = line.strip_prefix("+.") {
            if !sfx.is_empty() {
                domains.push(format!("suffix:{sfx}"));
            }
        } else if let Some(sfx) = line.strip_prefix('.') {
            if !sfx.is_empty() {
                domains.push(format!("suffix:{sfx}"));
            }
        } else if !line.contains('*') {
            domains.push(format!("full:{line}"));
        }
    }

    Ok((domains, ips))
}

/// Parse mihomo `.mrs` binary rule-set (Zstd-compressed `MRS\x01`, behavior 0 = domain, 1 = ipcidr).
pub fn parse_mihomo_mrs(bytes: &[u8]) -> Result<(Vec<String>, Vec<IpNet>)> {
    let decoder = StreamingDecoder::new_with_max_window_size(bytes, MAX_MRS_INFLATED_BYTES)
        .map_err(|e| RigelError::Config(format!("invalid .mrs zstd stream: {e}")))?;
    let mut inflated = Vec::new();
    decoder
        .take(MAX_MRS_INFLATED_BYTES + 1)
        .read_to_end(&mut inflated)
        .map_err(|e| RigelError::Config(format!("failed to inflate .mrs stream: {e}")))?;
    if inflated.len() as u64 > MAX_MRS_INFLATED_BYTES {
        return Err(RigelError::Config(
            ".mrs decompressed payload exceeds 64 MiB safety limit".into(),
        ));
    }

    fn mrs_take<'a>(buf: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8]> {
        let end = p
            .checked_add(n)
            .ok_or_else(|| RigelError::Config("truncated .mrs payload".into()))?;
        if end > buf.len() {
            return Err(RigelError::Config("truncated .mrs payload".into()));
        }
        let s = &buf[*p..end];
        *p = end;
        Ok(s)
    }
    fn mrs_read_be_len(buf: &[u8], p: &mut usize) -> Result<usize> {
        let raw = mrs_take(buf, p, 8)?;
        let val = i64::from_be_bytes(raw.try_into().unwrap());
        usize::try_from(val).map_err(|_| RigelError::Config("negative .mrs length".into()))
    }

    let mut pos = 0usize;
    if mrs_take(&inflated, &mut pos, 4)? != MRS_MAGIC {
        return Err(RigelError::Config("invalid .mrs magic header".into()));
    }
    let behavior = mrs_take(&inflated, &mut pos, 1)?[0];
    let _count = mrs_take(&inflated, &mut pos, 8)?;
    let extra_len = mrs_read_be_len(&inflated, &mut pos)?;
    let _extra = mrs_take(&inflated, &mut pos, extra_len)?;
    let version = mrs_take(&inflated, &mut pos, 1)?[0];
    if version != 1 {
        return Err(RigelError::Config(format!(
            "unsupported .mrs payload version {version}"
        )));
    }

    match behavior {
        0 => {
            let leaves_len = mrs_read_be_len(&inflated, &mut pos)?;
            if leaves_len == 0 || leaves_len > MAX_MRS_WORDS {
                return Err(RigelError::Config("invalid .mrs leaves bitmap size".into()));
            }
            let leaves_raw = mrs_take(&inflated, &mut pos, leaves_len * 8)?;
            let leaves: Vec<u64> = leaves_raw
                .chunks_exact(8)
                .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
                .collect();

            let bm_len = mrs_read_be_len(&inflated, &mut pos)?;
            if bm_len == 0 || bm_len > MAX_MRS_WORDS {
                return Err(RigelError::Config("invalid .mrs label bitmap size".into()));
            }
            let bm_raw = mrs_take(&inflated, &mut pos, bm_len * 8)?;
            let bitmap: Vec<u64> = bm_raw
                .chunks_exact(8)
                .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
                .collect();

            let labels_len = mrs_read_be_len(&inflated, &mut pos)?;
            if labels_len == 0 || labels_len > MAX_MRS_LABELS {
                return Err(RigelError::Config("invalid .mrs labels length".into()));
            }
            let labels = mrs_take(&inflated, &mut pos, labels_len)?;
            let keys = decode_louds_succinct_keys(&leaves, &bitmap, labels)?;
            let domains = convert_mrs_domain_keys(&keys);
            Ok((domains, Vec::new()))
        }
        1 => {
            let range_count = mrs_read_be_len(&inflated, &mut pos)?;
            if range_count > (inflated.len().saturating_sub(pos)) / 32 {
                return Err(RigelError::Config("invalid .mrs ip range count".into()));
            }
            let mut ips = Vec::new();
            for _ in 0..range_count {
                let from = unmap_ipv6_bytes(mrs_take(&inflated, &mut pos, 16)?);
                let to = unmap_ipv6_bytes(mrs_take(&inflated, &mut pos, 16)?);
                decompose_ip_range(from, to, &mut ips);
            }
            Ok((Vec::new(), ips))
        }
        other => Err(RigelError::Config(format!(
            "unsupported .mrs behavior byte {other}"
        ))),
    }
}

fn bit_is_set(words: &[u64], idx: usize) -> bool {
    words
        .get(idx / 64)
        .is_some_and(|w| (w & (1u64 << (idx % 64))) != 0)
}

/// Walk a LOUDS-encoded succinct trie `(leaves, label_bitmap, labels)` used by mihomo `.mrs`
/// domain sets and extract all byte keys.
fn decode_louds_succinct_keys(
    leaves: &[u64],
    label_bitmap: &[u64],
    labels: &[u8],
) -> Result<Vec<Vec<u8>>> {
    let n = labels.len();
    // Precompute child start index for each node via `select0` on `label_bitmap`.
    // In mihomo's succinct set: each node i has a run of 1-bits followed by a single 0-bit in
    // `label_bitmap`, marking its outgoing edges in `labels`.
    let mut node_starts: Vec<usize> = Vec::with_capacity(n + 2);
    node_starts.push(0);
    let total_bits = label_bitmap.len().saturating_mul(64);
    let mut cur_label = 0usize;
    let mut bit_idx = 0usize;
    while bit_idx < total_bits && cur_label <= n {
        if bit_is_set(label_bitmap, bit_idx) {
            cur_label += 1;
        } else {
            node_starts.push(cur_label);
            if cur_label == n {
                break;
            }
        }
        bit_idx += 1;
    }

    let mut out = Vec::new();
    let mut stack: Vec<(usize, Vec<u8>)> = vec![(0, Vec::new())];
    while let Some((node_id, prefix)) = stack.pop() {
        if out.len() >= MAX_MRS_KEYS {
            break;
        }
        if bit_is_set(leaves, node_id) && !prefix.is_empty() {
            out.push(prefix.clone());
        }
        let Some(&start) = node_starts.get(node_id) else {
            continue;
        };
        let end = node_starts
            .get(node_id + 1)
            .copied()
            .unwrap_or(n)
            .min(n);
        for edge_idx in (start..end).rev() {
            let child_node = edge_idx + 1;
            if prefix.len() < 512 {
                let mut next = prefix.clone();
                next.push(labels[edge_idx]);
                stack.push((child_node, next));
            }
        }
    }
    Ok(out)
}

fn convert_mrs_domain_keys(keys: &[Vec<u8>]) -> Vec<String> {
    let mut exact = BTreeSet::new();
    let mut sub_only = BTreeSet::new();
    let mut extra_regex = Vec::new();

    for raw in keys {
        if raw.is_empty() || !raw.is_ascii() {
            continue;
        }
        let decoded: String = raw
            .iter()
            .rev()
            .map(|b| char::from(b.to_ascii_lowercase()))
            .collect();
        let (is_sub, name) = match decoded.strip_prefix("+.") {
            Some(rest) => (true, rest),
            None => (false, decoded.as_str()),
        };
        if name.is_empty() || name.starts_with('.') || name.ends_with('.') || name.contains("..") {
            continue;
        }
        if name.contains('*') {
            let pat = name
                .split('.')
                .map(|lbl| if lbl == "*" { "[^.]+" } else { lbl })
                .collect::<Vec<_>>()
                .join("\\.");
            let lead = if is_sub { ".+\\." } else { "" };
            extra_regex.push(format!("regex:^{lead}{pat}$"));
        } else if is_sub {
            sub_only.insert(name.to_string());
        } else {
            exact.insert(name.to_string());
        }
    }

    let mut out = Vec::with_capacity(exact.len() + sub_only.len() + extra_regex.len());
    for name in &exact {
        if sub_only.remove(name) {
            out.push(format!("suffix:{name}"));
        } else {
            out.push(format!("full:{name}"));
        }
    }
    for name in sub_only {
        let escaped = name.replace('.', "\\.");
        out.push(format!("regex:^.+\\.{escaped}$"));
    }
    out.extend(extra_regex);
    out
}

fn unmap_ipv6_bytes(bytes: &[u8]) -> IpAddr {
    let arr: [u8; 16] = bytes.try_into().unwrap_or([0; 16]);
    let v6 = Ipv6Addr::from(arr);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

fn decompose_ip_range(from: IpAddr, to: IpAddr, out: &mut Vec<IpNet>) {
    match (from, to) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut cur = u32::from(a);
            let end = u32::from(b);
            if cur > end {
                return;
            }
            while cur <= end {
                let tz = cur.trailing_zeros().min(32);
                let mut prefix = 32 - tz;
                while prefix < 32 {
                    let span = 1u64 << (32 - prefix);
                    if (cur as u64) + span - 1 <= end as u64 {
                        break;
                    }
                    prefix += 1;
                }
                if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(cur), prefix as u8) {
                    out.push(IpNet::V4(net));
                }
                let span = 1u64 << (32 - prefix);
                if (cur as u64) + span > u32::MAX as u64 {
                    break;
                }
                cur = ((cur as u64) + span) as u32;
            }
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut cur = u128::from(a);
            let end = u128::from(b);
            if cur > end {
                return;
            }
            while cur <= end {
                let tz = cur.trailing_zeros().min(128);
                let mut prefix = 128 - tz;
                while prefix < 128 {
                    let host_bits = 128 - prefix;
                    let mask = if host_bits == 128 {
                        u128::MAX
                    } else {
                        (1u128 << host_bits) - 1
                    };
                    if cur.saturating_add(mask) <= end && (cur & mask) == 0 {
                        break;
                    }
                    prefix += 1;
                }
                if let Ok(net) = Ipv6Net::new(Ipv6Addr::from(cur), prefix as u8) {
                    out.push(IpNet::V6(net));
                }
                let host_bits = 128 - prefix;
                if host_bits == 128 {
                    break;
                }
                let step = 1u128 << host_bits;
                match cur.checked_add(step) {
                    Some(next) => cur = next,
                    None => break,
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_len_delim(field: u64, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint((field << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    #[test]
    fn parses_v2ray_geosite_and_geoip_protobuf_wire() {
        // Build a synthetic geosite.dat entry for "cn": suffix:baidu.com + full:qq.com
        let mut d1 = Vec::new();
        encode_varint((1 << 3) | 0, &mut d1);
        encode_varint(2, &mut d1); // RootDomain
        encode_len_delim(2, b"baidu.com", &mut d1);

        let mut d2 = Vec::new();
        encode_varint((1 << 3) | 0, &mut d2);
        encode_varint(3, &mut d2); // Full
        encode_len_delim(2, b"qq.com", &mut d2);

        let mut site = Vec::new();
        encode_len_delim(1, b"CN", &mut site);
        encode_len_delim(2, &d1, &mut site);
        encode_len_delim(2, &d2, &mut site);

        let mut list = Vec::new();
        encode_len_delim(1, &site, &mut list);

        let rules = parse_v2ray_geosite(&list, Some("cn")).unwrap();
        assert_eq!(rules, vec!["suffix:baidu.com", "full:qq.com"]);
        assert!(parse_v2ray_geosite(&list, Some("us")).unwrap().is_empty());

        // Build synthetic geoip.dat entry for "cn": 223.5.5.0/24 + 2400:3200::/32
        let mut c1 = Vec::new();
        encode_len_delim(1, &[223, 5, 5, 0], &mut c1);
        encode_varint((2 << 3) | 0, &mut c1);
        encode_varint(24, &mut c1);

        let mut ip_entry = Vec::new();
        encode_len_delim(1, b"CN", &mut ip_entry);
        encode_len_delim(2, &c1, &mut ip_entry);

        let mut geoip = Vec::new();
        encode_len_delim(1, &ip_entry, &mut geoip);

        let nets = parse_v2ray_geoip(&geoip, Some("cn")).unwrap();
        assert_eq!(nets, vec!["223.5.5.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn parses_clash_yaml_and_ip_range_decomposition() {
        let yaml = r#"
payload:
  - 'DOMAIN,exact.example.com'
  - 'DOMAIN-SUFFIX,bilibili.com'
  - 'DOMAIN-KEYWORD,qqmusic'
  - '+.taobao.com'
  - 'IP-CIDR,223.5.5.0/24,no-resolve'
  - 'IP-CIDR6,2400:3200::/32,no-resolve'
"#;
        let (doms, ips) = parse_clash_yaml(yaml).unwrap();
        assert_eq!(
            doms,
            vec![
                "full:exact.example.com",
                "suffix:bilibili.com",
                "keyword:qqmusic",
                "suffix:taobao.com",
            ]
        );
        assert_eq!(ips.len(), 2);

        let mut decomposed = Vec::new();
        decompose_ip_range(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255)),
            &mut decomposed,
        );
        assert_eq!(decomposed, vec!["192.0.2.0/24".parse::<IpNet>().unwrap()]);
    }
}
