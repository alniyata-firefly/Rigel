//! DNS wire codec, RFC compliance barrier, and upstream response sanitizer for Rigel.
//!
//! Enforces:
//! - RFC 6891 (OPT placement/owner validation, stripping for non-EDNS, clean EDNS rebuild)
//! - RFC 2181 §5.2/§9 (uniform RRset TTLs, atomic RRset truncation)
//! - RFC 2308 §3 (cross-zone negative SOA TTL + synthetic SOA for local blocks/suppressions)
//! - RFC 4035 / 6840 (CD/DO/AD/AA flag hygiene, RRSIG TTL protection)
//! - RFC 5452 / 7871 / PowerDNS CVE-2025-30192 / Unbound CVE-2025-5994 (strict response & ECS match)
//! - RFC 8914 (multi-EDE support)
//! - RFC 9460 (SVCB/HTTPS hint/target extraction & mandatory parameter cleanup)
//! - RFC 9619 / BIND 9 9.21.29 / PowerDNS Recursor (ingress guards & upstream response scrubbing)

pub mod ip_table;
pub mod tsig;
pub mod wire;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
pub use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
pub use hickory_proto::rr::rdata::svcb::{SvcParamKey, SvcParamValue, SVCB};
pub use hickory_proto::rr::rdata::{A, AAAA, CAA, CNAME, HTTPS, MX, NS, PTR, SOA, SRV, TXT};
pub use hickory_proto::rr::{DNSClass, LowerName, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder};

pub use ip_table::{IpPrefixTable, IpPrefixValueTable, canonicalize_ip, canonicalize_net, mask_ip};
pub use tsig::{
    ALG_HMAC_SHA256, ALG_HMAC_SHA512, TSIG_CLASS_ANY, TSIG_TYPE, TsigAlgorithm, TsigKeySpec,
    TsigRecord, canonical_label_name, extract_tsig, sign_tsig, verify_tsig,
};
pub use wire::{
    WireCacheBlob, WireHeader, append_minimal_opt_wire, apply_edns_padding_468,
    build_minimal_header_response, index_wire_response, inspect_wire_header,
    patch_wire_cache_hit, skip_wire_name, validate_wire_opt_placement,
};

/// DNS Flag Day 2020 / IPv6 minimum MTU safe UDP payload size (bytes).
pub const DEFAULT_EDNS_UDP_SIZE: u16 = 1232;
pub const LEGACY_UDP_SIZE: u16 = 512;
pub const MAX_CNAME_HOPS: usize = 16;
pub const MAX_INCOMING_QUERY_BYTES: usize = 4096;
pub const MAX_UPSTREAM_GLUE_RECORDS: usize = 100;
pub const MAX_ALIAS_TARGETS: usize = 64;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("DNS decode error: {0}")]
    Decode(String),
    #[error("DNS encode error: {0}")]
    Encode(String),
    #[error("invalid DNS name: {0}")]
    InvalidName(String),
    #[error("malformed upstream response: {0}")]
    MalformedResponse(String),
}

/// RFC 8914 Extended DNS Error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum EdeCode {
    Other = 0,
    UnsupportedDnskeyAlgorithm = 1,
    UnsupportedDsDigestType = 2,
    StaleAnswer = 3,
    ForgedAnswer = 4,
    DnssecIndeterminate = 5,
    DnssecBogus = 6,
    SignatureExpired = 7,
    SignatureNotYetValid = 8,
    DnskeyMissing = 9,
    RrsigsMissing = 10,
    NoZoneKeyBitSet = 11,
    NsecMissing = 12,
    CachedError = 13,
    NotReady = 14,
    Blocked = 15,
    Censored = 16,
    Filtered = 17,
    Prohibited = 18,
    StaleNxDomainAnswer = 19,
    NotAuthoritative = 20,
    NotSupported = 21,
    NoReachableAuthority = 22,
    NetworkError = 23,
    InvalidData = 24,
    InvalidQueryType = 30,
}

impl EdeCode {
    pub fn from_u16(code: u16) -> Option<Self> {
        Some(match code {
            0 => Self::Other,
            1 => Self::UnsupportedDnskeyAlgorithm,
            2 => Self::UnsupportedDsDigestType,
            3 => Self::StaleAnswer,
            4 => Self::ForgedAnswer,
            5 => Self::DnssecIndeterminate,
            6 => Self::DnssecBogus,
            7 => Self::SignatureExpired,
            8 => Self::SignatureNotYetValid,
            9 => Self::DnskeyMissing,
            10 => Self::RrsigsMissing,
            11 => Self::NoZoneKeyBitSet,
            12 => Self::NsecMissing,
            13 => Self::CachedError,
            14 => Self::NotReady,
            15 => Self::Blocked,
            16 => Self::Censored,
            17 => Self::Filtered,
            18 => Self::Prohibited,
            19 => Self::StaleNxDomainAnswer,
            20 => Self::NotAuthoritative,
            21 => Self::NotSupported,
            22 => Self::NoReachableAuthority,
            23 => Self::NetworkError,
            24 => Self::InvalidData,
            30 => Self::InvalidQueryType,
            _ => return None,
        })
    }

    pub fn parse_name(s: &str) -> Option<u16> {
        if let Ok(n) = s.trim().parse::<u16>() {
            return Some(n);
        }
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "other" => 0,
            "forged" | "forged_answer" => 4,
            "dnssec_bogus" | "bogus" => 6,
            "cached_error" => 13,
            "not_ready" => 14,
            "blocked" => 15,
            "censored" => 16,
            "filtered" => 17,
            "prohibited" => 18,
            "not_supported" => 21,
            "no_reachable_authority" => 22,
            "network_error" => 23,
            "invalid_data" => 24,
            "invalid_query_type" => 30,
            _ => return None,
        })
    }
}

/// Semantic IP address classification for Rebinding & Bogon protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpClass {
    Public,
    Private,
    Loopback,
    LinkLocal,
    Unspecified,
    Cgnat,
    Multicast,
    Nat64,
    Documentation,
    Bogon,
}

impl IpClass {
    pub fn parse_name(raw: &str) -> Option<Self> {
        Some(match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Self::Public,
            "private" => Self::Private,
            "loopback" => Self::Loopback,
            "link_local" => Self::LinkLocal,
            "unspecified" => Self::Unspecified,
            "cgnat" => Self::Cgnat,
            "multicast" => Self::Multicast,
            "nat64" => Self::Nat64,
            "documentation" => Self::Documentation,
            "bogon" => Self::Bogon,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum NegativeKind {
    NxDomain,
    NoData,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ResponseDisposition {
    CompletePositive,
    DefinitiveNegative(NegativeKind),
    IncompleteAlias,
    Other,
}

impl ResponseDisposition {
    #[inline]
    pub fn is_complete_positive(self) -> bool {
        matches!(self, Self::CompletePositive)
    }

    #[inline]
    pub fn negative_kind(self) -> Option<NegativeKind> {
        match self {
            Self::DefinitiveNegative(k) => Some(k),
            _ => None,
        }
    }
}

pub fn decode_message(bytes: &[u8]) -> Result<Message, ProtoError> {
    Message::from_bytes(bytes).map_err(|e| ProtoError::Decode(e.to_string()))
}

/// Hardened ingress query decoder guarding against:
/// - Undersized / oversized ingress payloads
/// - Crafted section-count amplification packets
/// - Misplaced / non-root / duplicate OPT records (PowerDNS CVE-2026-85556)
pub fn decode_query(bytes: &[u8]) -> Result<Message, ProtoError> {
    if bytes.len() < 12 {
        return Err(ProtoError::Decode(
            "DNS query shorter than 12-byte header".into(),
        ));
    }
    if bytes.len() > MAX_INCOMING_QUERY_BYTES {
        return Err(ProtoError::Decode(format!(
            "DNS query exceeds max ingress size ({} > {})",
            bytes.len(),
            MAX_INCOMING_QUERY_BYTES
        )));
    }
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]);
    let nscount = u16::from_be_bytes([bytes[8], bytes[9]]);
    let arcount = u16::from_be_bytes([bytes[10], bytes[11]]);
    if qdcount > 16 || ancount > 64 || nscount > 64 || arcount > 64 {
        return Err(ProtoError::Decode(format!(
            "suspicious DNS query section counts (qd={qdcount}, an={ancount}, ns={nscount}, ar={arcount})"
        )));
    }
    validate_wire_opt_placement(bytes).map_err(|e| ProtoError::Decode(e.to_string()))?;
    decode_message(bytes)
}

/// Validate inbound query RFC 9619 / RFC 8906 / RFC 7871 / BIND 9 compliance.
/// Returns `Some((ResponseCode, Option<EdeCode>))` when the query MUST be rejected before pipeline.
pub fn validate_ingress_query(request: &Message) -> Option<(ResponseCode, Option<u16>)> {
    if request.op_code() != OpCode::Query {
        return Some((ResponseCode::NotImp, None));
    }
    // RFC 6891 §6.1.3: EDNS version > 0 MUST return BADVERS.
    if request.extensions().as_ref().is_some_and(|e| e.version() > 0) {
        return Some((ResponseCode::BADVERS, None));
    }
    // RFC 9619: QDCOUNT != 1 or non-empty Answer/Authority or TC=1 on query -> FORMERR.
    if request.queries().len() != 1
        || !request.answers().is_empty()
        || !request.name_servers().is_empty()
        || request.truncated()
    {
        return Some((ResponseCode::FormErr, None));
    }
    // RFC 7871 §6: Inbound client ECS must have scope_prefix == 0 and valid prefix/host bits.
    if let Some(ecs) = extract_ecs(request)
        && !is_valid_ecs(&ecs, true)
    {
        return Some((ResponseCode::FormErr, None));
    }
    if let Some(q) = request.queries().first() {
        let qt = q.query_type();
        // Reject meta-QTYPEs & zone transfer requests on standard resolver edge.
        if matches!(
            qt,
            RecordType::OPT
                | RecordType::AXFR
                | RecordType::IXFR
                | RecordType::Unknown(249) // TKEY
                | RecordType::Unknown(250) // TSIG
                | RecordType::Unknown(253) // MAILB
                | RecordType::Unknown(254) // MAILA
        ) {
            return Some((ResponseCode::FormErr, Some(EdeCode::InvalidQueryType as u16)));
        }
        // BIND 9 9.21.29 (02327357ec): Reject standalone RRSIG queries with FORMERR.
        if qt == RecordType::RRSIG {
            return Some((ResponseCode::FormErr, Some(EdeCode::InvalidQueryType as u16)));
        }
    }
    None
}

/// Mask a `ClientSubnet` so all host bits beyond `source_prefix` are zeroed (RFC 7871 §6).
pub fn mask_client_subnet(cs: ClientSubnet) -> ClientSubnet {
    let max_bits = match cs.addr() {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let src = cs.source_prefix().min(max_bits);
    let scope = cs.scope_prefix().min(max_bits);
    ClientSubnet::new(mask_ip(cs.addr(), src), src, scope)
}

/// Validate ECS prefix lengths, scope constraints, and host-bit hygiene.
pub fn is_valid_ecs(cs: &ClientSubnet, inbound_from_client: bool) -> bool {
    let max_bits = match cs.addr() {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    if cs.source_prefix() > max_bits || cs.scope_prefix() > max_bits {
        return false;
    }
    if inbound_from_client && cs.scope_prefix() != 0 {
        return false;
    }
    // Verify host bits beyond source_prefix are zeroed.
    mask_ip(cs.addr(), cs.source_prefix()) == canonicalize_ip(cs.addr())
}

/// Strict upstream response matching (Hickory CVE-2026-123578, PowerDNS CVE-2025-30192,
/// Unbound CVE-2025-5994 Rebirthday mitigation, RFC 5452 / RFC 7871).
pub fn is_matching_response(sent: &Message, resp: &Message) -> bool {
    if resp.id() != sent.id()
        || resp.message_type() != MessageType::Response
        || resp.op_code() != sent.op_code()
    {
        return false;
    }
    // Hickory CVE-2026-123578: never skip question validation when resp.queries() is empty!
    if resp.queries().len() != sent.queries().len() {
        return false;
    }
    for (sq, rq) in sent.queries().iter().zip(resp.queries().iter()) {
        if rq.query_type() != sq.query_type()
            || rq.query_class() != sq.query_class()
            || LowerName::from(rq.name()) != LowerName::from(sq.name())
        {
            return false;
        }
    }
    match (extract_ecs(sent), extract_ecs(resp)) {
        (Some(sent_ecs), Some(resp_ecs)) => {
            if !is_valid_ecs(&resp_ecs, false)
                || sent_ecs.source_prefix() != resp_ecs.source_prefix()
                || !ecs_prefix_matches(sent_ecs.addr(), resp_ecs.addr(), sent_ecs.source_prefix())
            {
                return false;
            }
        }
        // Reject unsolicited ECS when we never sent ECS (RFC 7871 §7.2.2).
        (None, Some(_)) => return false,
        // Note: (Some(_), None) is permitted only when upstream doesn't support ECS;
        // callers must treat non-ECS replies to ECS queries carefully for cache isolation.
        _ => {}
    }
    true
}

/// Returns true when we sent ECS over UDP and upstream replied WITHOUT ECS (Unbound CVE-2025-5994).
#[inline]
pub fn is_ecs_stripped_reply(sent: &Message, resp: &Message) -> bool {
    extract_ecs(sent).is_some() && extract_ecs(resp).is_none()
}

fn ecs_prefix_matches(a: IpAddr, b: IpAddr, prefix_len: u8) -> bool {
    match (canonicalize_ip(a), canonicalize_ip(b)) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => {
            let bits = prefix_len.min(32);
            if bits == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0);
            (u32::from(va) & mask) == (u32::from(vb) & mask)
        }
        (IpAddr::V6(va), IpAddr::V6(vb)) => {
            let bits = prefix_len.min(128);
            if bits == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0);
            (u128::from(va) & mask) == (u128::from(vb) & mask)
        }
        _ => false,
    }
}

/// Sanitize an upstream response before any rule, selector, or cache consumes it:
/// - Rejects duplicate singleton records (`SOA`/`CNAME`/`DNAME`) per owner (BIND 9 CVE-2026-75029)
/// - Scrubs non-redirection Answer RRs when `rcode != NoError` (PowerDNS 151d45c57)
/// - Enforces reachable CNAME chain from QNAME, rejecting loops / >16 hops (BIND 9 b621f1d88e)
///   and stripping out-of-chain Answer RRs (PowerDNS 5708aa5b7)
/// - Scrubs unsolicited non-referral Authority NS records (Unbound CVE-2025-11411)
/// - Caps Additional section glue records (Unbound 043767ca)
pub fn sanitize_upstream_response(
    resp: &mut Message,
    question: Option<&Query>,
) -> Result<(), ProtoError> {
    // 1. Reject duplicate singleton SOA / CNAME / DNAME records per owner (BIND 9 CVE-2026-75029).
    let mut singletons: HashSet<(LowerName, DNSClass, RecordType)> = HashSet::new();
    for rec in resp
        .answers()
        .iter()
        .chain(resp.name_servers().iter())
        .chain(resp.additionals().iter())
    {
        let rt = rec.record_type();
        if matches!(rt, RecordType::CNAME | RecordType::SOA | RecordType::Unknown(39)) {
            let key = (LowerName::from(rec.name()), rec.dns_class(), rt);
            if !singletons.insert(key) {
                return Err(ProtoError::MalformedResponse(format!(
                    "duplicate singleton {rt} record for {}",
                    rec.name()
                )));
            }
        }
    }

    let rcode = resp.response_code();
    let Some(q) = question.or_else(|| resp.queries().first()).cloned() else {
        return Ok(());
    };
    let qname = LowerName::from(q.name());
    let qtype = q.query_type();
    let qclass = q.query_class();

    // 2. Build reachable CNAME chain starting from QNAME (PowerDNS 5708aa5b7).
    let mut cname_map: HashMap<LowerName, LowerName> = HashMap::new();
    for rec in resp.answers() {
        if rec.dns_class() == qclass
            && let RData::CNAME(c) = rec.data()
        {
            cname_map.insert(LowerName::from(rec.name()), LowerName::from(&c.0));
        }
    }

    let mut allowed_owners: HashSet<LowerName> = HashSet::new();
    allowed_owners.insert(qname.clone());
    let mut cur = qname.clone();
    for hop in 0..=MAX_CNAME_HOPS {
        let Some(next_target) = cname_map.get(&cur).cloned() else {
            break;
        };
        if hop == MAX_CNAME_HOPS {
            return Err(ProtoError::MalformedResponse(
                "CNAME chain exceeds maximum hop limit".into(),
            ));
        }
        if !allowed_owners.insert(next_target.clone()) {
            return Err(ProtoError::MalformedResponse(
                "cyclic CNAME chain detected".into(),
            ));
        }
        cur = next_target;
    }

    // 3. Scrub Answer section:
    // - On rcode != NoError: only keep reachable CNAME/DNAME/RRSIG (PowerDNS 151d45c57).
    // - On NoError: only keep records whose owner is in `allowed_owners`.
    let kept_answers: Vec<Record> = resp
        .answers()
        .iter()
        .filter(|rec| {
            let owner = LowerName::from(rec.name());
            if !allowed_owners.contains(&owner) {
                return false;
            }
            if rcode != ResponseCode::NoError {
                return matches!(
                    rec.record_type(),
                    RecordType::CNAME | RecordType::RRSIG | RecordType::Unknown(39)
                );
            }
            true
        })
        .cloned()
        .collect();
    if kept_answers.len() != resp.answers().len() {
        resp.take_answers();
        for r in kept_answers {
            resp.add_answer(r);
        }
    }

    // 4. Scrub unsolicited Authority NS on non-referral replies (Unbound CVE-2025-11411):
    // Keep Authority SOA/NSEC/NSEC3/RRSIG, and only keep NS if query was NS or genuine referral
    // (empty answers + NoError + no SOA).
    let has_soa_auth = has_soa(resp, qclass);
    let is_genuine_referral =
        rcode == ResponseCode::NoError && resp.answers().is_empty() && !has_soa_auth;
    if qtype != RecordType::NS && !is_genuine_referral {
        let kept_auth: Vec<Record> = resp
            .name_servers()
            .iter()
            .filter(|r| r.record_type() != RecordType::NS)
            .cloned()
            .collect();
        if kept_auth.len() != resp.name_servers().len() {
            resp.take_name_servers();
            for r in kept_auth {
                resp.add_name_server(r);
            }
        }
    }

    // 5. Cap excessive Additional glue records (Unbound 043767ca).
    if resp.additionals().len() > MAX_UPSTREAM_GLUE_RECORDS {
        let kept: Vec<Record> = resp
            .additionals()
            .iter()
            .take(MAX_UPSTREAM_GLUE_RECORDS)
            .cloned()
            .collect();
        resp.take_additionals();
        for r in kept {
            resp.add_additional(r);
        }
    }

    Ok(())
}

pub fn encode_message(msg: &Message) -> Result<Vec<u8>, ProtoError> {
    let mut buf = Vec::with_capacity(512);
    let mut encoder = BinEncoder::new(&mut buf);
    msg.emit(&mut encoder)
        .map_err(|e| ProtoError::Encode(e.to_string()))?;
    Ok(buf)
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Zero-allocation DNS suffix check on already-normalized lowercase domains.
/// Empty suffix NEVER matches everything (`H03` safety fix).
#[inline]
pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    if suffix.is_empty() || domain.is_empty() {
        return false;
    }
    if domain == suffix {
        return true;
    }
    domain.len() > suffix.len()
        && domain.ends_with(suffix)
        && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
}

pub fn parse_fqdn(raw: &str) -> Result<Name, ProtoError> {
    let norm = raw.trim().trim_end_matches('.');
    let fqdn = if norm.is_empty() {
        ".".to_string()
    } else {
        format!("{norm}.")
    };
    Name::from_ascii(&fqdn).map_err(|e| ProtoError::InvalidName(e.to_string()))
}

pub fn make_response(request: &Message, rcode: ResponseCode) -> Message {
    let mut resp = Message::new();
    resp.set_id(request.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(request.op_code());
    resp.set_recursion_desired(request.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_checking_disabled(request.checking_disabled());
    resp.set_authentic_data(false);
    resp.set_authoritative(false);
    resp.set_response_code(rcode);
    for q in request.queries() {
        resp.add_query(q.clone());
    }
    resp
}

/// Attach a synthetic RFC 2308 §3 Authority SOA record to locally generated
/// NXDOMAIN or NODATA responses so downstream stub resolvers can negative-cache cleanly.
pub fn attach_synthetic_soa(response: &mut Message, ttl: u32) {
    if response
        .name_servers()
        .iter()
        .any(|r| r.record_type() == RecordType::SOA)
    {
        return;
    }
    let owner = response
        .queries()
        .first()
        .map(|q| q.name().clone())
        .unwrap_or_else(Name::root);
    let mname = parse_fqdn("rigel.invalid").unwrap_or_else(|_| Name::root());
    let rname = parse_fqdn("hostmaster.rigel.invalid").unwrap_or_else(|_| Name::root());
    let ttl = ttl.clamp(1, 3600);
    let soa = SOA::new(mname, rname, 1, 3600, 600, 86400, ttl);
    response.add_name_server(Record::from_rdata(owner, ttl, RData::SOA(soa)));
}

/// Apply strict RFC server-level finalization before sending any response:
/// - Syncs ID, QR=1, OpCode, RD, RA=1, CD; clears AA=0 & AD=0 (unless validated)
/// - Strips unsolicited DNSSEC records when client did not set DO=1 (RFC 4035 §3.2.1)
/// - Rebuilds clean EDNS0 OPT with zero Z bits and only authorized options (EDE + client ECS)
/// - Degrades extended RCODE (>15) to SERVFAIL with NO OPT for non-EDNS clients (Hickory #1203)
pub fn finalize_response(request: &Message, response: &mut Message) {
    response.set_id(request.id());
    response.set_message_type(MessageType::Response);
    response.set_op_code(request.op_code());
    response.set_recursion_desired(request.recursion_desired());
    response.set_recursion_available(true);
    response.set_checking_disabled(request.checking_disabled());
    // Proxy/forwarding resolver does not perform local cryptographic DNSSEC validation:
    // clear AA and AD to comply with RFC 6840 §5.7-5.9.
    response.set_authoritative(false);
    response.set_authentic_data(false);

    // Preserve exact caller 0x20 Question capitalization.
    if !request.queries().is_empty() {
        response.take_queries();
        for q in request.queries() {
            response.add_query(q.clone());
        }
    }

    let req_do = request_do_bit(request);
    let requested_qtype = request.queries().first().map(Query::query_type);
    if !req_do {
        let strip_dnssec = |r: &Record| -> bool {
            let rt = r.record_type();
            if requested_qtype == Some(rt) {
                return true;
            }
            !matches!(rt, RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3)
        };
        if response.answers().iter().any(|r| !strip_dnssec(r)) {
            let kept: Vec<Record> = response.answers().iter().filter(|r| strip_dnssec(r)).cloned().collect();
            response.take_answers();
            for r in kept {
                response.add_answer(r);
            }
        }
        if response.name_servers().iter().any(|r| !strip_dnssec(r)) {
            let kept: Vec<Record> = response.name_servers().iter().filter(|r| strip_dnssec(r)).cloned().collect();
            response.take_name_servers();
            for r in kept {
                response.add_name_server(r);
            }
        }
    }

    let rcode = response.response_code();
    let req_client_ecs = extract_ecs(request);

    if request.extensions().is_some() {
        // Rebuild clean OPT (RFC 6891): zero unknown hop-by-hop options and zero Z bits.
        let preserved_edes = extract_raw_ede_options(response);
        let preserved_ecs = if req_client_ecs.is_some() {
            extract_ecs(response)
        } else {
            None
        };

        let mut clean_edns = Edns::new();
        clean_edns.set_version(0);
        clean_edns.set_max_payload(DEFAULT_EDNS_UDP_SIZE);
        clean_edns.flags_mut().dnssec_ok = req_do;
        clean_edns.flags_mut().z = 0;

        if let Some(cs) = preserved_ecs {
            clean_edns.options_mut().insert(EdnsOption::Subnet(cs));
        } else if let Some(req_cs) = req_client_ecs
            && req_cs.source_prefix() == 0
        {
            // RFC 7871 §7.1.2: echo scope=0 for client privacy /0 requests.
            clean_edns
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(req_cs.addr(), 0, 0)));
        }

        for payload in preserved_edes {
            clean_edns
                .options_mut()
                .insert(EdnsOption::Unknown(15, payload));
        }

        // Keep extended 12-bit RCODE consistent with OPT high 8 bits (`F08`).
        response.set_edns(clean_edns);
        response.set_response_code(rcode);
    } else {
        // RFC 6891 §6.1.1 + Hickory #1203: NEVER send OPT to a non-EDNS client.
        // If RCODE requires extended bits (>15), degrade to SERVFAIL so it doesn't become NOERROR!
        *response.extensions_mut() = None;
        if rcode.high() != 0 {
            response.set_response_code(ResponseCode::ServFail);
        }
    }
}

/// Requester-advertised UDP payload limit clamped to DNS Flag Day 2020 1232B (`B03`).
pub fn client_udp_payload_limit(request: &Message) -> usize {
    request
        .extensions()
        .as_ref()
        .map(|e| e.max_payload().clamp(LEGACY_UDP_SIZE, DEFAULT_EDNS_UDP_SIZE) as usize)
        .unwrap_or(LEGACY_UDP_SIZE as usize)
}

/// Encode a UDP response honoring the requester's payload size (`B03` / `H07`):
/// 1. If it already fits -> return immediately.
/// 2. Strip optional EDE/Padding from OPT (without setting TC=1).
/// 3. Strip optional Additional RRs (preserving OPT, without setting TC=1 per RFC 2181 §9).
/// 4. If still oversized -> set TC=1, drop Authority section, then drop Answer RRsets atomically
///    (never splitting an RRset!) using binary search / single-pass sizing so wire.len() <= limit.
pub fn encode_udp_response(request: &Message, response: &Message) -> Result<Vec<u8>, ProtoError> {
    let limit = client_udp_payload_limit(request);
    let wire = encode_message(response)?;
    if wire.len() <= limit {
        return Ok(wire);
    }

    let mut trimmed = response.clone();
    // Step 1: drop optional EDE & Padding options without setting TC=1.
    if let Some(edns) = trimmed.extensions_mut() {
        edns.options_mut().remove(EdnsCode::Unknown(15));
        edns.options_mut().remove(EdnsCode::Unknown(12));
    }
    let wire = encode_message(&trimmed)?;
    if wire.len() <= limit {
        return Ok(wire);
    }

    // Step 2: drop optional Additional records (OPT is separate in hickory-proto and preserved!)
    // without setting TC=1.
    if !trimmed.additionals().is_empty() {
        trimmed.take_additionals();
        let wire = encode_message(&trimmed)?;
        if wire.len() <= limit {
            return Ok(wire);
        }
    }

    // Step 3: true truncation required -> set TC=1 and drop Authority section first.
    trimmed.set_truncated(true);
    if !trimmed.name_servers().is_empty() {
        trimmed.take_name_servers();
        let wire = encode_message(&trimmed)?;
        if wire.len() <= limit {
            return Ok(wire);
        }
    }

    // Step 4: drop whole Answer RRsets atomically (preserving RRset atomicity per RFC 2181 §5.2
    // and avoiding O(N^2) per-record re-encoding per BIND 9 CVE-2024-1737).
    let answers = trimmed.take_answers();
    if !answers.is_empty() {
        let mut rrset_bounds: Vec<usize> = Vec::new();
        for (i, r) in answers.iter().enumerate() {
            let new_group = if i == 0 {
                true
            } else {
                let prev = &answers[i - 1];
                prev.record_type() != r.record_type()
                    || prev.dns_class() != r.dns_class()
                    || LowerName::from(prev.name()) != LowerName::from(r.name())
            };
            if new_group {
                rrset_bounds.push(i);
            }
        }
        // Binary search largest prefix of whole RRsets that fits <= limit.
        let mut lo = 0usize;
        let mut hi = rrset_bounds.len();
        let mut best_wire: Option<Vec<u8>> = None;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let take_n = if mid == rrset_bounds.len() {
                answers.len()
            } else {
                rrset_bounds[mid]
            };
            let mut candidate = trimmed.clone();
            for r in &answers[..take_n] {
                candidate.add_answer(r.clone());
            }
            let w = encode_message(&candidate)?;
            if w.len() <= limit {
                best_wire = Some(w);
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        if let Some(w) = best_wire {
            return Ok(w);
        }
    }

    // Minimal TC=1 header + Question (+ OPT if it fits).
    let w = encode_message(&trimmed)?;
    if w.len() <= limit {
        return Ok(w);
    }
    // Strip all EDNS options (keep bare 11B OPT) if still slightly over.
    if let Some(edns) = trimmed.extensions_mut() {
        edns.options_mut().as_mut().clear();
    }
    encode_message(&trimmed)
}

/// Attach an RFC 8914 Extended DNS Error option to a response (supports multiple EDEs, `C06`).
pub fn set_ede(response: &mut Message, code: u16, extra_text: Option<&str>) {
    let mut payload = Vec::with_capacity(2 + extra_text.map_or(0, str::len));
    payload.extend_from_slice(&code.to_be_bytes());
    if let Some(text) = extra_text
        && !text.is_empty()
    {
        let truncated_text = &text[..text.len().min(128)];
        payload.extend_from_slice(truncated_text.as_bytes());
    }
    let edns = response.extensions_mut().get_or_insert_with(Edns::new);
    edns.options_mut()
        .insert(EdnsOption::Unknown(15, payload));
}

fn extract_raw_ede_options(msg: &Message) -> Vec<Vec<u8>> {
    let Some(edns) = msg.extensions() else {
        return Vec::new();
    };
    edns.options()
        .as_ref()
        .iter()
        .filter_map(|(code, opt)| {
            if *code == EdnsCode::Unknown(15)
                && let EdnsOption::Unknown(15, data) = opt
                && data.len() >= 2
            {
                return Some(data.clone());
            }
            None
        })
        .collect()
}

/// Extract all RFC 8914 EDE numeric codes present in a message (`C06`).
pub fn get_ede_codes(msg: &Message) -> Vec<u16> {
    extract_raw_ede_options(msg)
        .into_iter()
        .filter_map(|data| {
            (data.len() >= 2).then(|| u16::from_be_bytes([data[0], data[1]]))
        })
        .collect()
}

#[inline]
pub fn request_do_bit(msg: &Message) -> bool {
    msg.extensions()
        .as_ref()
        .is_some_and(|e| e.flags().dnssec_ok)
}

#[inline]
pub fn has_rrsig(msg: &Message) -> bool {
    msg.answers()
        .iter()
        .chain(msg.name_servers())
        .any(|r| r.record_type() == RecordType::RRSIG)
}

/// RFC 7871 §7.1.2: source_prefix == 0 explicitly requests no ECS leakage.
pub fn ecs_privacy_zero(msg: &Message) -> bool {
    msg.extensions()
        .as_ref()
        .and_then(|e| e.option(EdnsCode::Subnet))
        .is_some_and(|opt| matches!(opt, EdnsOption::Subnet(cs) if cs.source_prefix() == 0))
}

pub fn extract_ecs(msg: &Message) -> Option<ClientSubnet> {
    msg.extensions()
        .as_ref()
        .and_then(|e| e.option(EdnsCode::Subnet))
        .and_then(|opt| match opt {
            EdnsOption::Subnet(cs) => Some(*cs),
            _ => None,
        })
}

/// Set or remove EDNS Client Subnet while preserving existing OPT `max_payload` (`C05`)
/// and zeroing host bits (`C05` / RFC 7871 §6).
pub fn set_ecs(msg: &mut Message, subnet: Option<ClientSubnet>) {
    if let Some(cs) = subnet {
        let masked = mask_client_subnet(cs);
        let existed = msg.extensions().is_some();
        let edns = msg.extensions_mut().get_or_insert_with(Edns::new);
        if !existed {
            edns.set_max_payload(DEFAULT_EDNS_UDP_SIZE);
        }
        edns.options_mut().insert(EdnsOption::Subnet(masked));
    } else if let Some(edns) = msg.extensions_mut() {
        edns.options_mut().remove(EdnsCode::Subnet);
    }
}

pub fn record_ip(record: &Record) -> Option<IpAddr> {
    match record.data() {
        RData::A(v4) => Some(IpAddr::V4(v4.0)),
        RData::AAAA(v6) => Some(canonicalize_ip(IpAddr::V6(v6.0))),
        _ => None,
    }
}

pub fn extract_answer_ips(msg: &Message) -> Vec<IpAddr> {
    msg.answers().iter().filter_map(record_ip).collect()
}

/// Extract ALL IP addresses carried in Answer, Additional glue, and RFC 9460 SVCB/HTTPS
/// `ipv4hint`/`ipv6hint` parameters (preventing DNS Rebinding bypasses, `B05`).
pub fn extract_all_ips(msg: &Message) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for rec in msg.answers().iter().chain(msg.additionals().iter()) {
        if let Some(ip) = record_ip(rec) {
            ips.push(ip);
            continue;
        }
        let svcb_opt = match rec.data() {
            RData::HTTPS(HTTPS(s)) | RData::SVCB(s) => Some(s),
            _ => None,
        };
        if let Some(svcb) = svcb_opt {
            for (key, val) in svcb.svc_params() {
                match (key, val) {
                    (SvcParamKey::Ipv4Hint, SvcParamValue::Ipv4Hint(hints)) => {
                        for a in &hints.0 {
                            ips.push(IpAddr::V4(a.0));
                        }
                    }
                    (SvcParamKey::Ipv6Hint, SvcParamValue::Ipv6Hint(hints)) => {
                        for aaaa in &hints.0 {
                            ips.push(canonicalize_ip(IpAddr::V6(aaaa.0)));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    ips
}

/// Extract CNAME, DNAME, and non-root SVCB/HTTPS TargetName aliases (`B06` / `F08`).
pub fn extract_cname_targets(msg: &Message) -> Vec<String> {
    let mut out = Vec::new();
    for r in msg.answers() {
        if out.len() >= MAX_ALIAS_TARGETS {
            break;
        }
        match r.data() {
            RData::CNAME(c) => {
                let norm = normalize_domain(&c.0.to_ascii());
                if !norm.is_empty() {
                    out.push(norm);
                }
            }
            RData::HTTPS(HTTPS(svcb)) | RData::SVCB(svcb) => {
                let target = normalize_domain(&svcb.target_name().to_ascii());
                if !target.is_empty() {
                    out.push(target);
                }
            }
            RData::Unknown { code, rdata } if u16::from(*code) == 39 => {
                // DNAME (Type 39) wire target parsing fallback.
                if let Ok(name) = Name::from_bytes(rdata.anything()) {
                    let norm = normalize_domain(&name.to_ascii());
                    if !norm.is_empty() {
                        out.push(norm);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let o = ip.octets();
    if ip.is_unspecified() {
        IpClass::Unspecified
    } else if ip.is_loopback() {
        IpClass::Loopback
    } else if ip.is_private() {
        IpClass::Private
    } else if ip.is_link_local() {
        IpClass::LinkLocal
    } else if ip.is_multicast() {
        IpClass::Multicast
    } else if o[0] == 100 && (64..=127).contains(&o[1]) {
        IpClass::Cgnat
    } else if ip.is_documentation() {
        IpClass::Documentation
    } else if o[0] == 0
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
    {
        IpClass::Bogon
    } else {
        IpClass::Public
    }
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    let seg = ip.segments();
    if ip.is_unspecified() {
        IpClass::Unspecified
    } else if ip.is_loopback() {
        IpClass::Loopback
    } else if ip.is_multicast() {
        IpClass::Multicast
    } else if (seg[0] & 0xfe00) == 0xfc00 {
        IpClass::Private
    } else if (seg[0] & 0xffc0) == 0xfe80 {
        IpClass::LinkLocal
    } else if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        // RFC 6052 well-known NAT64 prefix: also inspect embedded IPv4 for Rebinding protection (`B05`).
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        match classify_v4(embedded) {
            IpClass::Public => IpClass::Nat64,
            non_public => non_public,
        }
    } else if seg[0] == 0x2002 {
        // RFC 3056 6to4: extract embedded IPv4 at segments[1..3] (`B05`).
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        );
        match classify_v4(embedded) {
            IpClass::Public => IpClass::Bogon,
            non_public => non_public,
        }
    } else if seg[0] == 0x2001 && seg[1] == 0x0000 {
        // RFC 4380 Teredo tunneling (`B05`).
        IpClass::Bogon
    } else if (seg[0] == 0x2001 && seg[1] == 0x0db8) || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0)
    {
        // RFC 3849 & RFC 9637 Documentation prefixes (`B05`).
        IpClass::Documentation
    } else if seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0xffff
    {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return classify_v4(v4);
        }
        IpClass::Bogon
    } else if (seg[0] & 0xe000) != 0x2000 {
        IpClass::Bogon
    } else {
        IpClass::Public
    }
}

/// Minimum TTL across Answer records ONLY (Hickory 6d10a2a0 / `H01`: never let short glue/NS
/// TTLs in Authority/Additional prematurely expire positive Answer cache entries).
pub fn min_answer_ttl(msg: &Message) -> Option<u32> {
    msg.answers()
        .iter()
        .filter(|r| r.record_type() != RecordType::OPT)
        .map(Record::ttl)
        .min()
}

pub fn min_record_ttl(msg: &Message) -> Option<u32> {
    msg.answers()
        .iter()
        .chain(msg.name_servers())
        .chain(msg.additionals())
        .filter(|r| r.record_type() != RecordType::OPT)
        .map(Record::ttl)
        .min()
}

pub fn rewrite_all_ttls(msg: &mut Message, mut f: impl FnMut(u32) -> u32) {
    for r in msg.answers_mut() {
        let next = f(r.ttl());
        r.set_ttl(next);
    }
    for r in msg.name_servers_mut() {
        let next = f(r.ttl());
        r.set_ttl(next);
    }
    for r in msg.additionals_mut() {
        if r.record_type() != RecordType::OPT {
            let next = f(r.ttl());
            r.set_ttl(next);
        }
    }
}

/// Clamp record TTLs while obeying RFC 4035 §5.3.3 (`C06`):
/// When DNSSEC RRSIG records are present, NEVER raise TTLs above their original value
/// (only lower via `max_ttl`).
pub fn clamp_ttls(msg: &mut Message, min_ttl: Option<u32>, max_ttl: Option<u32>) {
    let signed = has_rrsig(msg);
    let effective_min = if signed { None } else { min_ttl };
    rewrite_all_ttls(msg, |ttl| {
        let mut out = ttl;
        if let Some(min) = effective_min {
            out = out.max(min);
        }
        if let Some(max) = max_ttl {
            out = out.min(max);
        }
        out
    });
}

/// Query-aware response classification (handles CNAME chains, same-owner CNAME+Answer conflict,
/// RRSIG-only non-positive check, Referral detection, and negative SOA).
pub fn classify_response(response: &Message, question: Option<&Query>) -> ResponseDisposition {
    if response.truncated() {
        return ResponseDisposition::Other;
    }
    if let Some(q) = question
        && let Some(rq) = response.queries().first()
        && (rq.query_type() != q.query_type()
            || rq.query_class() != q.query_class()
            || LowerName::from(rq.name()) != LowerName::from(q.name()))
    {
        return ResponseDisposition::Other;
    }

    match response.response_code() {
        ResponseCode::NXDomain => {
            return ResponseDisposition::DefinitiveNegative(NegativeKind::NxDomain);
        }
        ResponseCode::NoError => {}
        _ => return ResponseDisposition::Other,
    }

    let Some(q) = question else {
        let has_non_rrsig = response
            .answers()
            .iter()
            .any(|r| r.record_type() != RecordType::RRSIG);
        return if has_non_rrsig {
            ResponseDisposition::CompletePositive
        } else {
            ResponseDisposition::DefinitiveNegative(NegativeKind::NoData)
        };
    };

    let qtype = q.query_type();
    let qclass = q.query_class();
    let qname_lower = LowerName::from(q.name());

    // PowerDNS 5f26a9e5d: an Answer section containing ONLY RRSIG is NOT a positive answer.
    if qtype == RecordType::ANY {
        return if response.answers().iter().any(|r| {
            LowerName::from(r.name()) == qname_lower
                && r.dns_class() == qclass
                && r.record_type() != RecordType::RRSIG
        }) {
            ResponseDisposition::CompletePositive
        } else if has_soa(response, qclass)
            || (response.answers().is_empty() && !has_ns(response, qclass))
        {
            ResponseDisposition::DefinitiveNegative(NegativeKind::NoData)
        } else {
            ResponseDisposition::Other
        };
    }

    if qtype == RecordType::CNAME {
        return if response.answers().iter().any(|r| {
            LowerName::from(r.name()) == qname_lower
                && r.dns_class() == qclass
                && r.record_type() == RecordType::CNAME
        }) {
            ResponseDisposition::CompletePositive
        } else if has_soa(response, qclass)
            || (response.answers().is_empty() && !has_ns(response, qclass))
        {
            ResponseDisposition::DefinitiveNegative(NegativeKind::NoData)
        } else {
            ResponseDisposition::Other
        };
    }

    let mut current = qname_lower;
    let mut saw_alias = false;
    let mut visited = HashSet::new();

    for hop in 0..=MAX_CNAME_HOPS {
        if !visited.insert(current.clone()) {
            return ResponseDisposition::Other;
        }
        let mut next_alias: Option<LowerName> = None;
        let mut found_target = false;
        let mut conflicting = false;

        for r in response.answers() {
            if LowerName::from(r.name()) != current || r.dns_class() != qclass {
                continue;
            }
            if r.record_type() == qtype {
                found_target = true;
            }
            if let RData::CNAME(c) = r.data() {
                let target = LowerName::from(&c.0);
                if let Some(existing) = &next_alias {
                    conflicting |= *existing != target;
                } else {
                    next_alias = Some(target);
                }
            }
        }
        // PowerDNS Recursor 5.1/5.2 (`E05`): CNAME + target RR at the same owner is illegal.
        if conflicting || (found_target && next_alias.is_some()) {
            return ResponseDisposition::Other;
        }
        if found_target {
            return ResponseDisposition::CompletePositive;
        }
        let Some(target) = next_alias else {
            break;
        };
        if hop == MAX_CNAME_HOPS {
            return ResponseDisposition::Other;
        }
        saw_alias = true;
        current = target;
    }

    // Hickory #2608 / `B12`: Referral (empty answers + NS in Authority + no SOA) is NOT NODATA!
    if has_soa(response, qclass) {
        ResponseDisposition::DefinitiveNegative(NegativeKind::NoData)
    } else if response.answers().is_empty() {
        if has_ns(response, qclass) {
            ResponseDisposition::Other
        } else {
            ResponseDisposition::DefinitiveNegative(NegativeKind::NoData)
        }
    } else if saw_alias {
        ResponseDisposition::IncompleteAlias
    } else {
        ResponseDisposition::Other
    }
}

fn has_soa(msg: &Message, qclass: DNSClass) -> bool {
    msg.name_servers()
        .iter()
        .any(|r| r.dns_class() == qclass && r.record_type() == RecordType::SOA)
}

fn has_ns(msg: &Message, qclass: DNSClass) -> bool {
    msg.name_servers()
        .iter()
        .any(|r| r.dns_class() == qclass && r.record_type() == RecordType::NS)
}

/// Extract negative SOA TTL following CNAME terminal owner (`B12` / RFC 2308),
/// bounded by `min(cname_ttl, soa_rr_ttl, soa_minimum, 300)`.
pub fn negative_soa_ttl(response: &Message, question: &Query) -> Option<u32> {
    let mut terminal = normalize_domain(&question.name().to_ascii());
    let mut min_cname_ttl = u32::MAX;
    let mut visited = HashSet::new();
    visited.insert(terminal.clone());

    for _ in 0..MAX_CNAME_HOPS {
        let next = response.answers().iter().find_map(|r| {
            if r.dns_class() == question.query_class()
                && normalize_domain(&r.name().to_ascii()) == terminal
                && let RData::CNAME(c) = r.data()
            {
                return Some((normalize_domain(&c.0.to_ascii()), r.ttl()));
            }
            None
        });
        let Some((target, ttl)) = next else {
            break;
        };
        min_cname_ttl = min_cname_ttl.min(ttl);
        if !visited.insert(target.clone()) {
            break;
        }
        terminal = target;
    }

    let qname_orig = normalize_domain(&question.name().to_ascii());
    response
        .name_servers()
        .iter()
        .filter(|r| r.dns_class() == question.query_class())
        .filter(|r| {
            let zone = normalize_domain(&r.name().to_ascii());
            zone.is_empty()
                || terminal == zone
                || domain_matches_suffix(&terminal, &zone)
                || qname_orig == zone
                || domain_matches_suffix(&qname_orig, &zone)
        })
        .filter_map(|r| match r.data() {
            RData::SOA(soa) => Some(r.ttl().min(soa.minimum()).min(min_cname_ttl).min(300)),
            _ => None,
        })
        .min()
}

/// Merge A/AAAA addresses from sibling upstream responses into `base`.
/// Enforces same canonical owner match (`B13`), skips DNSSEC-signed bases,
/// skips TTL=0 extras, and aligns the entire RRset TTL per RFC 2181 §5.2.
pub fn merge_positive_addresses(
    base: &mut Message,
    extras: &[Message],
    qtype: RecordType,
    max_ips: usize,
) {
    if !matches!(qtype, RecordType::A | RecordType::AAAA) || has_rrsig(base) {
        return;
    }
    let Some(canonical_owner) = base
        .answers()
        .iter()
        .find(|r| r.record_type() == qtype)
        .map(|r| r.name().clone())
    else {
        return;
    };
    let canonical_lower = LowerName::from(&canonical_owner);
    let mut seen: HashSet<IpAddr> = base
        .answers()
        .iter()
        .filter(|r| r.record_type() == qtype)
        .filter_map(record_ip)
        .collect();
    let mut min_ttl = base
        .answers()
        .iter()
        .filter(|r| r.record_type() == qtype)
        .map(Record::ttl)
        .min()
        .unwrap_or(60);

    for extra in extras {
        for rec in extra.answers() {
            if rec.record_type() != qtype || rec.ttl() == 0 {
                continue;
            }
            // Only merge records sharing the same canonical owner (`B13`).
            if LowerName::from(rec.name()) != canonical_lower {
                continue;
            }
            let Some(ip) = record_ip(rec) else {
                continue;
            };
            if seen.len() >= max_ips {
                break;
            }
            if seen.insert(ip) {
                min_ttl = min_ttl.min(rec.ttl());
                let cloned =
                    Record::from_rdata(canonical_owner.clone(), rec.ttl(), rec.data().clone());
                base.add_answer(cloned);
            }
        }
    }

    for rec in base.answers_mut() {
        if rec.record_type() == qtype {
            rec.set_ttl(min_ttl);
        }
    }
}

pub fn parse_svc_param_key(name: &str) -> Option<SvcParamKey> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "mandatory" => SvcParamKey::Mandatory,
        "alpn" => SvcParamKey::Alpn,
        "no_default_alpn" | "no-default-alpn" => SvcParamKey::NoDefaultAlpn,
        "port" => SvcParamKey::Port,
        "ipv4hint" => SvcParamKey::Ipv4Hint,
        "ech" | "echconfig" => SvcParamKey::EchConfigList,
        "ipv6hint" => SvcParamKey::Ipv6Hint,
        other => {
            if let Ok(code) = other.parse::<u16>() {
                SvcParamKey::Unknown(code)
            } else {
                return None;
            }
        }
    })
}

pub fn svcb_has_param(msg: &Message, key: SvcParamKey) -> bool {
    msg.answers().iter().any(|rec| match rec.data() {
        RData::HTTPS(HTTPS(svcb)) | RData::SVCB(svcb) => {
            svcb.svc_params().iter().any(|(k, _)| *k == key)
        }
        _ => false,
    })
}

/// Strip specified SVCB/HTTPS parameters while also pruning stripped keys from
/// `SvcParamKey::Mandatory` (RFC 9460 §8, `C02`) and clearing `AD=0`.
pub fn strip_svcb_params(msg: &mut Message, keys: &[SvcParamKey]) -> usize {
    if keys.is_empty() || has_rrsig(msg) {
        return 0;
    }
    let mut removed = 0usize;
    for rec in msg.answers_mut() {
        let filter_svcb = |svcb: &SVCB, removed: &mut usize| -> SVCB {
            let mut filtered: Vec<(SvcParamKey, SvcParamValue)> = Vec::new();
            for (k, v) in svcb.svc_params() {
                if keys.contains(k) {
                    *removed += 1;
                    continue;
                }
                if *k == SvcParamKey::Mandatory
                    && let SvcParamValue::Mandatory(m) = v
                {
                    let remaining: Vec<SvcParamKey> = m
                        .0
                        .iter()
                        .copied()
                        .filter(|mk| !keys.contains(mk))
                        .collect();
                    if !remaining.is_empty() {
                        filtered.push((
                            SvcParamKey::Mandatory,
                            SvcParamValue::Mandatory(
                                hickory_proto::rr::rdata::svcb::Mandatory(remaining),
                            ),
                        ));
                    }
                    continue;
                }
                filtered.push((*k, v.clone()));
            }
            SVCB::new(svcb.svc_priority(), svcb.target_name().clone(), filtered)
        };
        let replacement = match rec.data() {
            RData::HTTPS(HTTPS(svcb)) => Some(RData::HTTPS(HTTPS(filter_svcb(svcb, &mut removed)))),
            RData::SVCB(svcb) => Some(RData::SVCB(filter_svcb(svcb, &mut removed))),
            _ => None,
        };
        if let Some(rdata) = replacement {
            rec.set_data(rdata);
        }
    }
    if removed > 0 {
        msg.set_authentic_data(false);
    }
    removed
}

/// Parse a DNS record type name or numeric code (`A`, `AAAA`, `HTTPS`, `65`, etc.).
pub fn parse_record_type(raw: &str) -> Result<RecordType, ProtoError> {
    let t = raw.trim();
    if let Ok(n) = t.parse::<u16>() {
        return Ok(RecordType::from(n));
    }
    t.to_ascii_uppercase()
        .parse::<RecordType>()
        .map_err(|_| ProtoError::InvalidName(format!("unknown record type '{t}'")))
}

/// Canonical uppercase DNS RCODE mnemonic (`NOERROR`, `NXDOMAIN`, `REFUSED`, `SERVFAIL`, etc.).
pub fn response_code_mnemonic(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        ResponseCode::YXDomain => "YXDOMAIN".into(),
        ResponseCode::YXRRSet => "YXRRSET".into(),
        ResponseCode::NXRRSet => "NXRRSET".into(),
        ResponseCode::NotAuth => "NOTAUTH".into(),
        ResponseCode::NotZone => "NOTZONE".into(),
        ResponseCode::BADVERS => "BADVERS".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}

/// Parse a DNS response code name or numeric code (`NOERROR`, `NXDOMAIN`, `REFUSED`, etc.).
pub fn parse_response_code(raw: &str) -> Result<ResponseCode, ProtoError> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<u16>() {
        if n > 4095 {
            return Err(ProtoError::InvalidName(format!("rcode '{n}' out of range")));
        }
        return Ok(ResponseCode::from(((n >> 4) & 0xff) as u8, (n & 0x0f) as u8));
    }
    Ok(match s.to_ascii_uppercase().as_str() {
        "NOERROR" => ResponseCode::NoError,
        "FORMERR" => ResponseCode::FormErr,
        "SERVFAIL" => ResponseCode::ServFail,
        "NXDOMAIN" => ResponseCode::NXDomain,
        "NOTIMP" => ResponseCode::NotImp,
        "REFUSED" => ResponseCode::Refused,
        "YXDOMAIN" => ResponseCode::YXDomain,
        "BADVERS" => ResponseCode::BADVERS,
        other => return Err(ProtoError::InvalidName(format!("unknown rcode '{other}'"))),
    })
}

/// Construct structured `RData` from a record type and human-readable value string.
/// Supports `A`, `AAAA`, `CNAME`, `PTR`, `TXT`, `MX` (`pref host`), `SRV` (`prio weight port target`),
/// `CAA` (`flags tag value`), and `HTTPS`/`SVCB` (`prio target [alpn=h2,h3] [ipv4hint=...] [ipv6hint=...]`).
pub fn build_static_rdata(rtype: RecordType, value: &str) -> Result<RData, ProtoError> {
    let val = value.trim();
    match rtype {
        RecordType::A => {
            let ip: Ipv4Addr = val
                .parse()
                .map_err(|_| ProtoError::InvalidName(format!("invalid A IP '{val}'")))?;
            Ok(RData::A(A(ip)))
        }
        RecordType::AAAA => {
            let ip: Ipv6Addr = val
                .parse()
                .map_err(|_| ProtoError::InvalidName(format!("invalid AAAA IP '{val}'")))?;
            Ok(RData::AAAA(AAAA(ip)))
        }
        RecordType::NS => Ok(RData::NS(NS(parse_fqdn(val)?))),
        RecordType::CNAME => Ok(RData::CNAME(CNAME(parse_fqdn(val)?))),
        RecordType::PTR => Ok(RData::PTR(PTR(parse_fqdn(val)?))),
        RecordType::TXT => {
            let trimmed = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(val);
            Ok(RData::TXT(TXT::new(vec![trimmed.to_string()])))
        }
        RecordType::MX => {
            let mut parts = val.split_whitespace();
            let pref: u16 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ProtoError::InvalidName(format!("invalid MX preference in '{val}'")))?;
            let host = parts
                .next()
                .ok_or_else(|| ProtoError::InvalidName(format!("missing MX exchange in '{val}'")))?;
            Ok(RData::MX(MX::new(pref, parse_fqdn(host)?)))
        }
        RecordType::SRV => {
            let parts: Vec<&str> = val.split_whitespace().collect();
            if parts.len() != 4 {
                return Err(ProtoError::InvalidName(format!(
                    "SRV expects 'priority weight port target', got '{val}'"
                )));
            }
            let prio: u16 = parts[0]
                .parse()
                .map_err(|_| ProtoError::InvalidName(format!("invalid SRV priority '{}'", parts[0])))?;
            let weight: u16 = parts[1]
                .parse()
                .map_err(|_| ProtoError::InvalidName(format!("invalid SRV weight '{}'", parts[1])))?;
            let port: u16 = parts[2]
                .parse()
                .map_err(|_| ProtoError::InvalidName(format!("invalid SRV port '{}'", parts[2])))?;
            let target = parse_fqdn(parts[3])?;
            Ok(RData::SRV(SRV::new(prio, weight, port, target)))
        }
        RecordType::CAA => {
            let mut parts = val.splitn(3, char::is_whitespace);
            let flags: u8 = parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| ProtoError::InvalidName(format!("invalid CAA flags in '{val}'")))?;
            let tag_s = parts
                .next()
                .ok_or_else(|| ProtoError::InvalidName(format!("missing CAA tag in '{val}'")))?;
            let rest = parts
                .next()
                .map(|s| s.trim().trim_matches('"'))
                .ok_or_else(|| ProtoError::InvalidName(format!("missing CAA value in '{val}'")))?;
            let critical = (flags & 0x80) != 0;
            let caa = match tag_s.to_ascii_lowercase().as_str() {
                "issue" => {
                    let name = if rest.is_empty() || rest == ";" {
                        None
                    } else {
                        Some(parse_fqdn(rest)?)
                    };
                    CAA::new_issue(critical, name, Vec::new())
                }
                "issuewild" => {
                    let name = if rest.is_empty() || rest == ";" {
                        None
                    } else {
                        Some(parse_fqdn(rest)?)
                    };
                    CAA::new_issuewild(critical, name, Vec::new())
                }
                "iodef" => {
                    let url = rest
                        .parse()
                        .map_err(|_| ProtoError::InvalidName(format!("invalid CAA iodef '{rest}'")))?;
                    CAA::new_iodef(critical, url)
                }
                _ => {
                    return Err(ProtoError::InvalidName(format!(
                        "unsupported CAA tag '{tag_s}'"
                    )));
                }
            };
            Ok(RData::CAA(caa))
        }
        RecordType::HTTPS | RecordType::SVCB => {
            let parts: Vec<&str> = val.split_whitespace().collect();
            if parts.len() < 2 {
                return Err(ProtoError::InvalidName(format!(
                    "HTTPS/SVCB expects 'priority target [params...]', got '{val}'"
                )));
            }
            let prio: u16 = parts[0]
                .parse()
                .map_err(|_| ProtoError::InvalidName(format!("invalid SVCB priority '{}'", parts[0])))?;
            let target = if parts[1] == "." {
                Name::root()
            } else {
                parse_fqdn(parts[1])?
            };
            let mut params: Vec<(SvcParamKey, SvcParamValue)> = Vec::new();
            for tok in &parts[2..] {
                let Some((k_s, v_s)) = tok.split_once('=') else {
                    if tok.eq_ignore_ascii_case("no-default-alpn") {
                        params.push((SvcParamKey::NoDefaultAlpn, SvcParamValue::NoDefaultAlpn));
                    }
                    continue;
                };
                let v_clean = v_s.trim_matches('"');
                match k_s.to_ascii_lowercase().as_str() {
                    "alpn" => {
                        let list = v_clean
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        params.push((
                            SvcParamKey::Alpn,
                            SvcParamValue::Alpn(hickory_proto::rr::rdata::svcb::Alpn(list)),
                        ));
                    }
                    "port" => {
                        if let Ok(p) = v_clean.parse::<u16>() {
                            params.push((SvcParamKey::Port, SvcParamValue::Port(p)));
                        }
                    }
                    "ipv4hint" => {
                        let ips: Vec<A> = v_clean
                            .split(',')
                            .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok().map(A))
                            .collect();
                        if !ips.is_empty() {
                            params.push((
                                SvcParamKey::Ipv4Hint,
                                SvcParamValue::Ipv4Hint(hickory_proto::rr::rdata::svcb::IpHint(ips)),
                            ));
                        }
                    }
                    "ipv6hint" => {
                        let ips: Vec<AAAA> = v_clean
                            .split(',')
                            .filter_map(|s| s.trim().parse::<Ipv6Addr>().ok().map(AAAA))
                            .collect();
                        if !ips.is_empty() {
                            params.push((
                                SvcParamKey::Ipv6Hint,
                                SvcParamValue::Ipv6Hint(hickory_proto::rr::rdata::svcb::IpHint(ips)),
                            ));
                        }
                    }
                    _ => {}
                }
            }
            let svcb = SVCB::new(prio, target, params);
            if rtype == RecordType::HTTPS {
                Ok(RData::HTTPS(HTTPS(svcb)))
            } else {
                Ok(RData::SVCB(svcb))
            }
        }
        other => Err(ProtoError::InvalidName(format!(
            "static RR synthesis not supported for record type '{other}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query(name: &str, qtype: RecordType, with_edns: bool, do_bit: bool) -> Message {
        let mut req = Message::new();
        req.set_id(0x1234);
        req.set_recursion_desired(true);
        req.add_query(Query::query(parse_fqdn(name).unwrap(), qtype));
        if with_edns {
            let mut edns = Edns::new();
            edns.set_max_payload(DEFAULT_EDNS_UDP_SIZE);
            edns.flags_mut().dnssec_ok = do_bit;
            req.set_edns(edns);
        }
        req
    }

    #[test]
    fn finalize_strips_opt_for_non_edns_degrades_extended_rcode_and_clears_ad() {
        let plain = sample_query("example.com", RecordType::A, false, false);
        let mut resp = make_response(&plain, ResponseCode::BADVERS);
        let mut edns = Edns::new();
        edns.flags_mut().dnssec_ok = true;
        resp.set_edns(edns);
        resp.set_authentic_data(true);
        resp.set_authoritative(true);
        finalize_response(&plain, &mut resp);
        assert!(resp.extensions().is_none());
        assert_eq!(resp.response_code(), ResponseCode::ServFail);
        assert!(!resp.authentic_data());
        assert!(!resp.authoritative());

        // EDNS client preserves BADVERS 12-bit extended RCODE across wire roundtrip.
        let edns_req = sample_query("example.com", RecordType::A, true, false);
        let mut badvers_resp = make_response(&edns_req, ResponseCode::BADVERS);
        finalize_response(&edns_req, &mut badvers_resp);
        let wire = encode_message(&badvers_resp).unwrap();
        let dec = decode_message(&wire).unwrap();
        // Wire RCODE 16 is shared by BADVERS (EDNS) and BADSIG (TSIG); verify exact 12-bit wire value.
        assert_eq!(u16::from(dec.response_code()), u16::from(ResponseCode::BADVERS));
    }

    #[test]
    fn sanitize_scrubs_non_noerror_answers_unreachable_cnames_and_rejects_dup_singletons() {
        let req = sample_query("www.example.com", RecordType::A, true, false);
        let q = req.queries().first().unwrap();

        // NXDOMAIN carrying spoofed A record must have A scrubbed.
        let mut nx = make_response(&req, ResponseCode::NXDomain);
        nx.add_answer(Record::from_rdata(
            parse_fqdn("www.example.com").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
        ));
        sanitize_upstream_response(&mut nx, Some(q)).unwrap();
        assert!(nx.answers().is_empty());

        // Unreachable CNAME/A owner scrubbed; reachable chain kept.
        let mut dirty = make_response(&req, ResponseCode::NoError);
        dirty.add_answer(Record::from_rdata(
            parse_fqdn("www.example.com").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        dirty.add_answer(Record::from_rdata(
            parse_fqdn("unrelated.evil.com").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(6, 6, 6, 6))),
        ));
        sanitize_upstream_response(&mut dirty, Some(q)).unwrap();
        assert_eq!(dirty.answers().len(), 1);

        // Duplicate singleton CNAME rejected (BIND 9 CVE-2026-75029).
        let mut dup = make_response(&req, ResponseCode::NoError);
        dup.add_answer(Record::from_rdata(
            parse_fqdn("www.example.com").unwrap(),
            60,
            RData::CNAME(CNAME(parse_fqdn("a.example.com").unwrap())),
        ));
        dup.add_answer(Record::from_rdata(
            parse_fqdn("www.example.com").unwrap(),
            60,
            RData::CNAME(CNAME(parse_fqdn("b.example.com").unwrap())),
        ));
        assert!(sanitize_upstream_response(&mut dup, Some(q)).is_err());
    }

    #[test]
    fn is_matching_response_rejects_empty_questions_and_unsolicited_ecs() {
        let sent = sample_query("bank.example", RecordType::A, false, false);
        let mut empty_q = make_response(&sent, ResponseCode::NoError);
        empty_q.take_queries();
        assert!(!is_matching_response(&sent, &empty_q));

        let mut unsolicited_ecs = make_response(&sent, ResponseCode::NoError);
        set_ecs(
            &mut unsolicited_ecs,
            Some(ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 0)), 24, 24)),
        );
        assert!(!is_matching_response(&sent, &unsolicited_ecs));
    }

    #[test]
    fn wire_cache_blob_patches_txid_case_and_ttl_in_place() {
        let req = sample_query("example.com", RecordType::A, false, false);
        let mut resp = make_response(&req, ResponseCode::NoError);
        resp.add_answer(Record::from_rdata(
            parse_fqdn("example.com").unwrap(),
            120,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        let raw = bytes::Bytes::from(encode_message(&resp).unwrap());
        let blob = index_wire_response(raw, ResponseCode::NoError, false, None).unwrap();
        let mixed_qname = b"\x07ExAmPlE\x03CoM\x00";
        let patched = patch_wire_cache_hit(&blob, 0xABCD, true, true, Some(mixed_qname), 30);
        let dec = decode_message(&patched).unwrap();
        assert_eq!(dec.id(), 0xABCD);
        assert!(dec.checking_disabled());
        assert_eq!(dec.queries()[0].name().to_ascii(), "ExAmPlE.CoM.");
        assert_eq!(dec.answers()[0].ttl(), 90);
    }

    #[test]
    fn ip_prefix_table_handles_v4_v6_and_mapped_v4() {
        let table = IpPrefixTable::parse_strs(&[
            "10.0.0.0/8".into(),
            "::ffff:192.168.1.0/120".into(),
            "2001:db8::/32".into(),
        ])
        .unwrap();
        assert!(table.contains("10.250.0.1".parse().unwrap()));
        assert!(table.contains("::ffff:10.250.0.1".parse().unwrap()));
        assert!(table.contains("192.168.1.42".parse().unwrap()));
        assert!(table.contains("2001:db8::1".parse().unwrap()));
        assert!(!table.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn udp_truncation_preserves_rrset_atomicity_and_opt() {
        let req = sample_query("big.example", RecordType::TXT, true, false);
        let mut resp = make_response(&req, ResponseCode::NoError);
        let big = "a".repeat(200);
        for _ in 0..8 {
            resp.add_answer(Record::from_rdata(
                parse_fqdn("big.example").unwrap(),
                60,
                RData::TXT(TXT::new(vec![big.clone()])),
            ));
        }
        finalize_response(&req, &mut resp);
        let wire = encode_udp_response(&req, &resp).unwrap();
        assert!(wire.len() <= DEFAULT_EDNS_UDP_SIZE as usize);
        let dec = decode_message(&wire).unwrap();
        assert!(dec.truncated());
        assert!(dec.extensions().is_some());
        // Single TXT RRset doesn't fit as a whole -> must be dropped atomically (0 partial RRs).
        assert!(dec.answers().is_empty());
    }

    #[test]
    fn domain_matches_suffix_rejects_empty_suffix() {
        assert!(!domain_matches_suffix("example.com", ""));
        assert!(domain_matches_suffix("a.example.com", "example.com"));
        assert!(!domain_matches_suffix("notexample.com", "example.com"));
    }

    #[test]
    fn classify_ip_covers_rebinding_tunnels_and_doc_ranges() {
        assert_eq!(classify_ip("0.0.0.0".parse().unwrap()), IpClass::Unspecified);
        assert_eq!(classify_ip("2002:0a00:0001::1".parse().unwrap()), IpClass::Private);
        assert_eq!(classify_ip("2001::1".parse().unwrap()), IpClass::Bogon);
        assert_eq!(classify_ip("3fff::1".parse().unwrap()), IpClass::Documentation);
        assert_eq!(classify_ip("64:ff9b::10.250.0.1".parse().unwrap()), IpClass::Private);
        assert_eq!(classify_ip("64:ff9b::1.1.1.1".parse().unwrap()), IpClass::Nat64);
    }

    #[test]
    fn ip_prefix_value_table_supports_nested_lpm_v4_and_v6() {
        let table = IpPrefixValueTable::from_entries([
            ("1.0.0.0/8".parse().unwrap(), 100u32),
            ("1.1.1.0/24".parse().unwrap(), 13335u32),
            ("1.1.1.1/32".parse().unwrap(), 99999u32),
            ("2001:db8::/32".parse().unwrap(), 64500u32),
            ("2001:db8:1::/48".parse().unwrap(), 64501u32),
        ]);
        assert_eq!(table.lookup("1.1.1.1".parse().unwrap()), Some(&99999));
        assert_eq!(table.lookup("1.1.1.2".parse().unwrap()), Some(&13335));
        assert_eq!(table.lookup("1.2.3.4".parse().unwrap()), Some(&100));
        assert_eq!(table.lookup("8.8.8.8".parse().unwrap()), None);
        assert_eq!(table.lookup("2001:db8:1::5".parse().unwrap()), Some(&64501));
        assert_eq!(table.lookup("2001:db8:2::5".parse().unwrap()), Some(&64500));
        assert_eq!(table.lookup("::ffff:1.1.1.2".parse().unwrap()), Some(&13335));
    }

    #[test]
    fn static_rdata_synthesizes_srv_mx_caa_https() {
        assert!(matches!(
            build_static_rdata(RecordType::MX, "10 mail.example.com").unwrap(),
            RData::MX(_)
        ));
        assert!(matches!(
            build_static_rdata(RecordType::SRV, "10 5 443 svc.example.com").unwrap(),
            RData::SRV(_)
        ));
        assert!(matches!(
            build_static_rdata(RecordType::CAA, "0 issue letsencrypt.org").unwrap(),
            RData::CAA(_)
        ));
        assert!(matches!(
            build_static_rdata(
                RecordType::HTTPS,
                "1 . alpn=h2,h3 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"
            )
            .unwrap(),
            RData::HTTPS(_)
        ));
    }
}
