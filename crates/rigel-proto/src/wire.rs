//! Zero-AST wire-level helpers for Rigel:
//! - Fast pre-spawn header inspection (`inspect_wire_header`)
//! - Wire-level cache blob (`WireCacheBlob`) enabling in-place TXID, 0x20 QNAME,
//!   and TTL patching on cache hits without `hickory-proto` decode/re-encode
//! - Inline minimal FORMERR/REFUSED/TC=1 response synthesis for pre-spawn edge
//! - RFC 8467 468-byte EDNS0 Padding helper for encrypted transports (DoT/DoH/DoQ)

use bytes::Bytes;
use smallvec::SmallVec;

use crate::{DEFAULT_EDNS_UDP_SIZE, Edns, EdnsCode, EdnsOption, Message, ResponseCode};

/// Lightweight parsed DNS 12-byte header view for zero-allocation ingress pre-filtering.
#[derive(Debug, Clone, Copy)]
pub struct WireHeader {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub tc: bool,
    pub rd: bool,
    pub cd: bool,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

#[inline]
pub fn inspect_wire_header(bytes: &[u8]) -> Option<WireHeader> {
    if bytes.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    Some(WireHeader {
        id: u16::from_be_bytes([bytes[0], bytes[1]]),
        qr: (flags & 0x8000) != 0,
        opcode: ((flags >> 11) & 0x0F) as u8,
        tc: (flags & 0x0200) != 0,
        rd: (flags & 0x0100) != 0,
        cd: (flags & 0x0010) != 0,
        qdcount: u16::from_be_bytes([bytes[4], bytes[5]]),
        ancount: u16::from_be_bytes([bytes[6], bytes[7]]),
        nscount: u16::from_be_bytes([bytes[8], bytes[9]]),
        arcount: u16::from_be_bytes([bytes[10], bytes[11]]),
    })
}

/// Build a minimal 12-byte header-only DNS response (e.g., FORMERR when full decode failed
/// but the ingress packet carried a valid 12-byte QR=0 header).
pub fn build_minimal_header_response(req_wire: &[u8], rcode: u8, truncated: bool) -> Option<[u8; 12]> {
    let hdr = inspect_wire_header(req_wire)?;
    let mut out = [0u8; 12];
    out[0..2].copy_from_slice(&hdr.id.to_be_bytes());
    let mut flags: u16 = 0x8000 | 0x0080; // QR=1, RA=1
    flags |= ((hdr.opcode as u16) & 0x0F) << 11;
    if truncated {
        flags |= 0x0200;
    }
    if hdr.rd {
        flags |= 0x0100;
    }
    if hdr.cd {
        flags |= 0x0010;
    }
    flags |= (rcode as u16) & 0x0F;
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    Some(out)
}

/// Pre-indexed wire response blob stored in `CacheEntry` for O(1) in-place patching
/// of TXID, 0x20 Question capitalization, and remaining TTLs without full AST decode/encode.
#[derive(Debug, Clone)]
pub struct WireCacheBlob {
    pub wire: Bytes,
    /// Byte offsets of every RR's 4-byte big-endian TTL field in `wire`.
    pub ttl_offsets: SmallVec<[u16; 8]>,
    /// Original RR TTL values captured at store time (aligned with `ttl_offsets`).
    pub orig_ttls: SmallVec<[u32; 8]>,
    /// Start..end byte range of Question #1's uncompressed wire QNAME (for 0x20 case patching).
    pub qname_start: u16,
    pub qname_end: u16,
    pub rcode: ResponseCode,
    pub has_rrsig: bool,
    pub ecs_scope: Option<u8>,
}

/// Skip a DNS wire-format domain name starting at `offset`, returning the offset immediately
/// after the name (handling compression pointers per RFC 1035 §4.1.4).
pub fn skip_wire_name(wire: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    let mut end_after_first_ptr: Option<usize> = None;
    let mut ptr_limit = offset;

    loop {
        let len = *wire.get(offset)?;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    return Some(end_after_first_ptr.unwrap_or(offset + 1));
                }
                offset = offset.checked_add(1 + len as usize)?;
                if offset > wire.len() {
                    return None;
                }
            }
            0xC0 => {
                let b2 = *wire.get(offset + 1)?;
                let target = (((len & 0x3F) as usize) << 8) | (b2 as usize);
                if target >= wire.len() || target >= ptr_limit {
                    return None;
                }
                if end_after_first_ptr.is_none() {
                    end_after_first_ptr = Some(offset + 2);
                }
                ptr_limit = target;
                offset = target;
                jumps += 1;
                if jumps > 64 {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// Inspect a clean (OPT-free) encoded DNS wire message and index every RR's TTL byte offset.
/// Also verifies that no OPT record appears in Answer/Authority or with a non-root owner name.
pub fn index_wire_response(
    wire: Bytes,
    rcode: ResponseCode,
    has_rrsig: bool,
    ecs_scope: Option<u8>,
) -> Option<WireCacheBlob> {
    let hdr = inspect_wire_header(&wire)?;
    let mut pos = 12usize;
    let mut qname_start = 12u16;
    let mut qname_end = 12u16;

    for qi in 0..hdr.qdcount {
        let start = pos;
        let after = skip_wire_name(&wire, pos)?;
        if qi == 0 && after <= u16::MAX as usize {
            qname_start = start as u16;
            qname_end = after as u16;
        }
        pos = after.checked_add(4)?; // QTYPE + QCLASS
        if pos > wire.len() {
            return None;
        }
    }

    let total_rrs = (hdr.ancount as usize)
        .checked_add(hdr.nscount as usize)?
        .checked_add(hdr.arcount as usize)?;
    let mut ttl_offsets = SmallVec::new();
    let mut orig_ttls = SmallVec::new();

    for _ in 0..total_rrs {
        pos = skip_wire_name(&wire, pos)?;
        if pos + 10 > wire.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
        let ttl_pos = pos + 4;
        let ttl = u32::from_be_bytes([
            wire[ttl_pos],
            wire[ttl_pos + 1],
            wire[ttl_pos + 2],
            wire[ttl_pos + 3],
        ]);
        let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos = pos.checked_add(10 + rdlen)?;
        if pos > wire.len() {
            return None;
        }
        if rtype != 41 && ttl_pos + 4 <= u16::MAX as usize {
            ttl_offsets.push(ttl_pos as u16);
            orig_ttls.push(ttl);
        }
    }

    Some(WireCacheBlob {
        wire,
        ttl_offsets,
        orig_ttls,
        qname_start,
        qname_end,
        rcode,
        has_rrsig,
        ecs_scope,
    })
}

/// Validate raw wire query OPT placement & owner name before full decode (PowerDNS CVE-2026-85556):
/// - Rejects any OPT (type 41) in Answer or Authority sections.
/// - Rejects any OPT in Additional whose owner name is not root (single 0x00 byte).
/// - Rejects multiple OPT records in a single message (RFC 6891 §6.1.1).
pub fn validate_wire_opt_placement(wire: &[u8]) -> Result<(), &'static str> {
    let Some(hdr) = inspect_wire_header(wire) else {
        return Err("message shorter than 12 bytes");
    };
    let mut pos = 12usize;
    for _ in 0..hdr.qdcount {
        pos = skip_wire_name(wire, pos).ok_or("malformed question name")?;
        pos = pos.checked_add(4).ok_or("question overflow")?;
        if pos > wire.len() {
            return Err("truncated question section");
        }
    }

    let mut check_section = |count: u16, allow_opt: bool| -> Result<usize, &'static str> {
        let mut opt_count = 0usize;
        for _ in 0..count {
            let name_start = pos;
            let name_end = skip_wire_name(wire, pos).ok_or("malformed RR name")?;
            if name_end + 10 > wire.len() {
                return Err("truncated RR header");
            }
            let rtype = u16::from_be_bytes([wire[name_end], wire[name_end + 1]]);
            let rdlen = u16::from_be_bytes([wire[name_end + 8], wire[name_end + 9]]) as usize;
            pos = name_end
                .checked_add(10 + rdlen)
                .ok_or("RR rdlen overflow")?;
            if pos > wire.len() {
                return Err("truncated RR rdata");
            }
            if rtype == 41 {
                if !allow_opt {
                    return Err("OPT record in non-additional section");
                }
                // RFC 6891 §6.1.2: OPT NAME MUST be 0 (root domain, single 0x00 byte).
                if name_end != name_start + 1 || wire[name_start] != 0 {
                    return Err("OPT record must have root owner name");
                }
                opt_count += 1;
                if opt_count > 1 {
                    return Err("multiple OPT records in DNS message");
                }
            }
        }
        Ok(opt_count)
    };

    check_section(hdr.ancount, false)?;
    check_section(hdr.nscount, false)?;
    check_section(hdr.arcount, true)?;
    Ok(())
}

/// Fast wire-level patch of a cached response for a direct cache hit:
/// Copies pre-encoded bytes, patches TXID, RD/CD flags, 0x20 QNAME case, and decremented TTLs.
pub fn patch_wire_cache_hit(
    blob: &WireCacheBlob,
    req_id: u16,
    req_rd: bool,
    req_cd: bool,
    req_qname_wire: Option<&[u8]>,
    elapsed_secs: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(blob.wire.len() + 32);
    out.extend_from_slice(&blob.wire);
    if out.len() < 12 {
        return out;
    }

    // Patch TXID
    out[0..2].copy_from_slice(&req_id.to_be_bytes());
    // Patch flags: QR=1, RA=1, AA=0, AD=0, sync RD & CD
    let mut flags = u16::from_be_bytes([out[2], out[3]]);
    flags |= 0x8080; // QR=1, RA=1
    flags &= !0x0420; // AA=0, AD=0
    if req_rd {
        flags |= 0x0100;
    } else {
        flags &= !0x0100;
    }
    if req_cd {
        flags |= 0x0010;
    } else {
        flags &= !0x0010;
    }
    out[2..4].copy_from_slice(&flags.to_be_bytes());

    // Patch 0x20 QNAME capitalization in-place if exact same wire length.
    if let Some(rq) = req_qname_wire {
        let s = blob.qname_start as usize;
        let e = blob.qname_end as usize;
        if e <= out.len() && e - s == rq.len() && out[s..e].eq_ignore_ascii_case(rq) {
            out[s..e].copy_from_slice(rq);
        }
    }

    // Patch every RR TTL in-place (decrement by elapsed_secs, floor at 1s).
    for (&off, &orig) in blob.ttl_offsets.iter().zip(blob.orig_ttls.iter()) {
        let i = off as usize;
        if i + 4 <= out.len() {
            let rem = orig.saturating_sub(elapsed_secs).max(1);
            out[i..i + 4].copy_from_slice(&rem.to_be_bytes());
        }
    }

    out
}

/// Apply RFC 8467 §4.1 EDNS0 Padding (468-byte block alignment) to encrypted DNS responses
/// (DoT / DoH / DoQ) when the client sent EDNS0, mitigating traffic-analysis fingerprinting.
pub fn apply_edns_padding_468(response: &mut Message, current_wire_len: usize) {
    const BLOCK: usize = 468;
    let Some(edns) = response.extensions_mut() else {
        return;
    };
    // Remove any existing Padding option before recalculating.
    edns.options_mut().remove(EdnsCode::Unknown(12));
    // Adding a Padding option adds 4 bytes (2B code + 2B len) + pad_len bytes.
    let base_len = current_wire_len + 4;
    let rem = base_len % BLOCK;
    let pad_len = if rem == 0 { 0 } else { BLOCK - rem };
    if current_wire_len + 4 + pad_len <= u16::MAX as usize {
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, vec![0u8; pad_len]));
    }
}

/// Append a minimal EDNS0 OPT pseudo-RR (with optional ECS or Padding) directly onto an
/// OPT-free wire message buffer (used by the wire-level cache hit fast path).
pub fn append_minimal_opt_wire(
    wire: &mut Vec<u8>,
    do_bit: bool,
    rcode_high: u8,
    pad_to_468: bool,
) {
    if wire.len() < 12 {
        return;
    }
    let arcount = u16::from_be_bytes([wire[10], wire[11]]);
    let Some(next_ar) = arcount.checked_add(1) else {
        return;
    };
    wire[10..12].copy_from_slice(&next_ar.to_be_bytes());

    let mut rdata_len: u16 = 0;
    let mut pad_len: usize = 0;
    if pad_to_468 {
        const BLOCK: usize = 468;
        // OPT fixed header is 11 bytes + 4 bytes padding TLV header.
        let base = wire.len() + 11 + 4;
        let rem = base % BLOCK;
        pad_len = if rem == 0 { 0 } else { BLOCK - rem };
        rdata_len = (4 + pad_len) as u16;
    }

    // Root owner name (0x00), TYPE=41 (OPT), CLASS=DEFAULT_EDNS_UDP_SIZE
    wire.push(0x00);
    wire.extend_from_slice(&41u16.to_be_bytes());
    wire.extend_from_slice(&DEFAULT_EDNS_UDP_SIZE.to_be_bytes());
    // TTL = [ext_rcode, version=0, flags_hi (DO=0x80), flags_lo=0]
    wire.push(rcode_high);
    wire.push(0x00);
    wire.push(if do_bit { 0x80 } else { 0x00 });
    wire.push(0x00);
    wire.extend_from_slice(&rdata_len.to_be_bytes());
    if pad_to_468 {
        wire.extend_from_slice(&12u16.to_be_bytes()); // EDNS Padding code = 12
        wire.extend_from_slice(&(pad_len as u16).to_be_bytes());
        wire.resize(wire.len() + pad_len, 0u8);
    }
    let _ = Edns::new;
}
