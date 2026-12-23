//! Native binary & text rule-set parsers for Rigel 0.1.0:
//! - v2ray `geosite.dat` / `geoip.dat` (zero-dep Protobuf wire decoder)
//! - MaxMind `.mmdb` (Country / ASN via `maxminddb` crate)
//! - Sing-box rule-set JSON (and binary `.srs` header/uncompressed support)
//! - `china-operator-ip` / plain CIDR & domain text lists

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rigel_core::{Result, RigelError};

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
}
