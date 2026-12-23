//! Merged-interval O(log N) IPv4/IPv6 CIDR prefix table with automatic
//! IPv4-mapped IPv6 (`::ffff:0:0/96`) canonicalization.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4.
#[inline]
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

/// Canonicalize an `IpNet`, converting `::ffff:a.b.c.d/96..=128` into an IPv4 CIDR.
pub fn canonicalize_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(n4) => IpNet::V4(n4.trunc()),
        IpNet::V6(n6) => {
            let trunc = n6.trunc();
            let prefix = trunc.prefix_len();
            if prefix >= 96
                && let Some(v4) = trunc.addr().to_ipv4_mapped()
                && let Ok(n4) = ipnet::Ipv4Net::new(v4, prefix - 96)
            {
                return IpNet::V4(n4.trunc());
            }
            IpNet::V6(trunc)
        }
    }
}

/// Compressed, sorted, non-overlapping IPv4 + IPv6 interval lookup table.
/// Lookup is O(log N) binary search over contiguous arrays (zero pointer chasing).
#[derive(Debug, Clone, Default)]
pub struct IpPrefixTable {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    raw_count: usize,
}

impl IpPrefixTable {
    pub fn from_nets(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let mut raw_v4 = Vec::new();
        let mut raw_v6 = Vec::new();
        let mut raw_count = 0usize;

        for net in nets {
            raw_count += 1;
            match canonicalize_net(net) {
                IpNet::V4(n4) => {
                    let start = u32::from(n4.network());
                    let end = u32::from(n4.broadcast());
                    raw_v4.push((start, end));
                }
                IpNet::V6(n6) => {
                    let start = u128::from(n6.network());
                    let end = u128::from(n6.broadcast());
                    raw_v6.push((start, end));
                }
            }
        }

        Self {
            v4: merge_intervals_u32(raw_v4),
            v6: merge_intervals_u128(raw_v6),
            raw_count,
        }
    }

    pub fn parse_strs(items: &[String]) -> Result<Self, String> {
        let mut nets = Vec::with_capacity(items.len());
        for raw in items {
            let s = raw.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            // Strip optional IPv6 zone identifier (%eth0) before parsing.
            let clean = s.split('%').next().unwrap_or(s);
            if let Ok(net) = clean.parse::<IpNet>() {
                nets.push(net);
            } else if let Ok(ip) = clean.parse::<IpAddr>() {
                nets.push(IpNet::from(ip));
            } else {
                return Err(format!("invalid IP/CIDR '{s}'"));
            }
        }
        Ok(Self::from_nets(nets))
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.raw_count
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => contains_u32(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => contains_u128(&self.v6, u128::from(v6)),
        }
    }
}

fn merge_intervals_u32(mut items: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if items.is_empty() {
        return items;
    }
    items.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(items.len());
    for (s, e) in items {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

fn merge_intervals_u128(mut items: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if items.is_empty() {
        return items;
    }
    items.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(items.len());
    for (s, e) in items {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

#[inline]
fn contains_u32(intervals: &[(u32, u32)], val: u32) -> bool {
    let idx = intervals.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= intervals[idx - 1].1
}

#[inline]
fn contains_u128(intervals: &[(u128, u128)], val: u128) -> bool {
    let idx = intervals.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= intervals[idx - 1].1
}

/// Mask an IP address to a CIDR prefix, clearing all host bits (RFC 7871 / rate-limiter).
#[inline]
pub fn mask_ip(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let bits = prefix_len.min(32);
            if bits == 0 {
                return IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            }
            let mask = u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let bits = prefix_len.min(128);
            if bits == 0 {
                return IpAddr::V6(Ipv6Addr::UNSPECIFIED);
            }
            let mask = u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Longest-prefix-match O(log N) IPv4/IPv6 table mapping CIDRs to arbitrary values
/// (e.g., BGP ASN or country code). Nested prefixes are flattened into non-overlapping
/// sorted intervals at build time so lookup is a single binary search.
#[derive(Debug, Clone)]
pub struct IpPrefixValueTable<V> {
    v4: Vec<(u32, u32, V)>,
    v6: Vec<(u128, u128, V)>,
    raw_count: usize,
}

impl<V> Default for IpPrefixValueTable<V> {
    fn default() -> Self {
        Self {
            v4: Vec::new(),
            v6: Vec::new(),
            raw_count: 0,
        }
    }
}

impl<V: Clone + PartialEq> IpPrefixValueTable<V> {
    pub fn from_entries(entries: impl IntoIterator<Item = (IpNet, V)>) -> Self {
        let mut raw_v4: Vec<(u32, u32, u8, V)> = Vec::new();
        let mut raw_v6: Vec<(u128, u128, u8, V)> = Vec::new();
        let mut raw_count = 0usize;

        for (net, val) in entries {
            raw_count += 1;
            match canonicalize_net(net) {
                IpNet::V4(n4) => raw_v4.push((
                    u32::from(n4.network()),
                    u32::from(n4.broadcast()),
                    n4.prefix_len(),
                    val,
                )),
                IpNet::V6(n6) => raw_v6.push((
                    u128::from(n6.network()),
                    u128::from(n6.broadcast()),
                    n6.prefix_len(),
                    val,
                )),
            }
        }

        Self {
            v4: flatten_lpm_u32(raw_v4),
            v6: flatten_lpm_u128(raw_v6),
            raw_count,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.raw_count
    }

    #[inline]
    pub fn lookup(&self, ip: IpAddr) -> Option<&V> {
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => {
                let x = u32::from(v4);
                let idx = self.v4.partition_point(|(s, _, _)| *s <= x);
                if idx > 0 && x <= self.v4[idx - 1].1 {
                    Some(&self.v4[idx - 1].2)
                } else {
                    None
                }
            }
            IpAddr::V6(v6) => {
                let x = u128::from(v6);
                let idx = self.v6.partition_point(|(s, _, _)| *s <= x);
                if idx > 0 && x <= self.v6[idx - 1].1 {
                    Some(&self.v6[idx - 1].2)
                } else {
                    None
                }
            }
        }
    }
}

/// Flatten nested CIDR intervals (guaranteed laminar: either disjoint or nested)
/// into non-overlapping sorted ranges with longest-prefix-match winners.
fn flatten_lpm_u32<V: Clone + PartialEq>(mut items: Vec<(u32, u32, u8, V)>) -> Vec<(u32, u32, V)> {
    if items.is_empty() {
        return Vec::new();
    }
    // Sort by start ASC, then broader prefix (smaller prefix_len) first so parents precede children.
    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    let mut out: Vec<(u32, u32, V)> = Vec::with_capacity(items.len());
    let mut stack: Vec<(u32, u32, u8, V)> = Vec::new();
    let mut cursor: u64 = 0;

    let push_seg = |out: &mut Vec<(u32, u32, V)>, s: u32, e: u32, v: &V| {
        if s > e {
            return;
        }
        if let Some(last) = out.last_mut()
            && last.2 == *v
            && last.1.saturating_add(1) == s
        {
            last.1 = e;
            return;
        }
        out.push((s, e, v.clone()));
    };

    for (s, e, plen, val) in items {
        let s64 = s as u64;
        while let Some(top) = stack.last() {
            if (top.1 as u64) < s64 {
                if cursor <= top.1 as u64 {
                    push_seg(&mut out, cursor as u32, top.1, &top.3);
                    cursor = top.1 as u64 + 1;
                }
                stack.pop();
            } else {
                break;
            }
        }
        if let Some(top) = stack.last() {
            if cursor < s64 {
                push_seg(&mut out, cursor as u32, (s64 - 1) as u32, &top.3);
            }
            // Same exact prefix: later entry wins by replacing top.
            if top.0 == s && top.1 == e && top.2 == plen {
                stack.pop();
            }
        }
        cursor = cursor.max(s64);
        stack.push((s, e, plen, val));
    }
    while let Some(top) = stack.pop() {
        if cursor <= top.1 as u64 {
            push_seg(&mut out, cursor as u32, top.1, &top.3);
            cursor = top.1 as u64 + 1;
        }
    }
    out
}

fn flatten_lpm_u128<V: Clone + PartialEq>(
    mut items: Vec<(u128, u128, u8, V)>,
) -> Vec<(u128, u128, V)> {
    if items.is_empty() {
        return Vec::new();
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    let mut out: Vec<(u128, u128, V)> = Vec::with_capacity(items.len());
    let mut stack: Vec<(u128, u128, u8, V)> = Vec::new();
    let mut cursor: Option<u128> = None;

    let push_seg = |out: &mut Vec<(u128, u128, V)>, s: u128, e: u128, v: &V| {
        if s > e {
            return;
        }
        if let Some(last) = out.last_mut()
            && last.2 == *v
            && last.1.checked_add(1) == Some(s)
        {
            last.1 = e;
            return;
        }
        out.push((s, e, v.clone()));
    };

    for (s, e, plen, val) in items {
        while let Some(top) = stack.last() {
            if top.1 < s {
                if let Some(cur) = cursor
                    && cur <= top.1
                {
                    push_seg(&mut out, cur, top.1, &top.3);
                    cursor = top.1.checked_add(1);
                }
                stack.pop();
            } else {
                break;
            }
        }
        if let Some(top) = stack.last() {
            if let Some(cur) = cursor
                && cur < s
            {
                push_seg(&mut out, cur, s - 1, &top.3);
            }
            if top.0 == s && top.1 == e && top.2 == plen {
                stack.pop();
            }
        }
        cursor = Some(cursor.map_or(s, |c| c.max(s)));
        stack.push((s, e, plen, val));
    }
    while let Some(top) = stack.pop() {
        if let Some(cur) = cursor
            && cur <= top.1
        {
            push_seg(&mut out, cur, top.1, &top.3);
            cursor = top.1.checked_add(1);
        }
    }
    out
}
