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
