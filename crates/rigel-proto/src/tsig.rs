//! RFC 8945 TSIG (Transaction SIGnature) wire verification & signing using `ring::hmac`:
//! - Supports `hmac-sha256.` and `hmac-sha512.`
//! - Constant-time HMAC verification with configurable fudge window (default 300s)
//! - Cleanly strips TSIG from wire, computes canonical digest (optionally chained with request MAC
//!   for responses), and appends a wire-valid TSIG RR (type 250, class ANY, TTL 0).

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ring::hmac;

pub const TSIG_TYPE: u16 = 250;
pub const TSIG_CLASS_ANY: u16 = 255;
pub const ALG_HMAC_SHA256: &str = "hmac-sha256.";
pub const ALG_HMAC_SHA512: &str = "hmac-sha512.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsigAlgorithm {
    HmacSha256,
    HmacSha512,
}

impl TsigAlgorithm {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().trim_end_matches('.').to_ascii_lowercase().as_str() {
            "hmac-sha256" => Some(Self::HmacSha256),
            "hmac-sha512" => Some(Self::HmacSha512),
            _ => None,
        }
    }

    pub fn canonical_fqdn(self) -> &'static str {
        match self {
            Self::HmacSha256 => ALG_HMAC_SHA256,
            Self::HmacSha512 => ALG_HMAC_SHA512,
        }
    }

    fn ring_alg(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha256 => hmac::HMAC_SHA256,
            Self::HmacSha512 => hmac::HMAC_SHA512,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TsigRecord {
    pub key_name: String,
    pub algorithm: TsigAlgorithm,
    pub time_signed: u64,
    pub fudge: u16,
    pub mac: Vec<u8>,
    pub orig_id: u16,
    pub error: u16,
    pub other: Vec<u8>,
    /// Byte offset where the TSIG RR begins in the wire message.
    pub rr_offset: usize,
}

#[derive(Debug, Clone)]
pub struct TsigKeySpec {
    pub name: String,
    pub algorithm: TsigAlgorithm,
    pub secret: Vec<u8>,
}

impl TsigKeySpec {
    pub fn from_b64(name: &str, alg: &str, secret_b64: &str) -> Result<Self, String> {
        let algorithm = TsigAlgorithm::parse(alg)
            .ok_or_else(|| format!("unsupported TSIG algorithm '{alg}'"))?;
        let secret = B64
            .decode(secret_b64.trim())
            .map_err(|e| format!("invalid base64 TSIG secret: {e}"))?;
        if secret.is_empty() {
            return Err("TSIG secret cannot be empty".into());
        }
        Ok(Self {
            name: canonical_label_name(name),
            algorithm,
            secret,
        })
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn canonical_label_name(name: &str) -> String {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        ".".into()
    } else {
        format!("{trimmed}.")
    }
}

fn encode_canonical_name(name: &str, out: &mut Vec<u8>) {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if !trimmed.is_empty() {
        for lbl in trimmed.split('.') {
            let b = lbl.as_bytes();
            out.push(b.len().min(63) as u8);
            out.extend_from_slice(&b[..b.len().min(63)]);
        }
    }
    out.push(0);
}

fn decode_wire_name(wire: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut next_after = offset;
    let mut guard = 0usize;
    while offset < wire.len() && guard < 128 {
        guard += 1;
        let len = wire[offset];
        if len == 0 {
            if !jumped {
                next_after = offset + 1;
            }
            let joined = if labels.is_empty() {
                ".".into()
            } else {
                format!("{}.", labels.join("."))
            };
            return Some((joined, next_after));
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= wire.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (wire[offset + 1] as usize);
            if !jumped {
                next_after = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        if len > 63 || offset + 1 + (len as usize) > wire.len() {
            return None;
        }
        let s = std::str::from_utf8(&wire[offset + 1..offset + 1 + (len as usize)])
            .ok()?
            .to_ascii_lowercase();
        labels.push(s);
        offset += 1 + (len as usize);
    }
    None
}

fn skip_rr(wire: &[u8], offset: usize) -> Option<(usize, String, u16, u16, usize, usize)> {
    let (name, pos) = decode_wire_name(wire, offset)?;
    if pos + 10 > wire.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
    let rclass = u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]);
    let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
    let rdata_start = pos + 10;
    let rdata_end = rdata_start.checked_add(rdlen)?;
    if rdata_end > wire.len() {
        return None;
    }
    Some((rdata_end, name, rtype, rclass, rdata_start, rdata_end))
}

/// Extract trailing TSIG record (if present as the last Additional RR) from raw DNS wire bytes.
pub fn extract_tsig(wire: &[u8]) -> Option<TsigRecord> {
    if wire.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let an = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let ns = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let ar = u16::from_be_bytes([wire[10], wire[11]]) as usize;
    if ar == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, next) = decode_wire_name(wire, pos)?;
        pos = next.checked_add(4)?;
        if pos > wire.len() {
            return None;
        }
    }
    for _ in 0..(an + ns) {
        let (next, _, _, _, _, _) = skip_rr(wire, pos)?;
        pos = next;
    }
    for idx in 0..ar {
        let rr_offset = pos;
        let (next, name, rtype, rclass, rdata_start, rdata_end) = skip_rr(wire, pos)?;
        pos = next;
        if idx + 1 == ar && rtype == TSIG_TYPE && rclass == TSIG_CLASS_ANY {
            // Parse TSIG RDATA: alg_name + time(48b) + fudge(16b) + mac_len(16b) + mac + orig_id(16b) + err(16b) + other_len(16b) + other
            let (alg_name, mut p) = decode_wire_name(wire, rdata_start)?;
            let algorithm = TsigAlgorithm::parse(&alg_name)?;
            if p + 10 > rdata_end {
                return None;
            }
            let time_signed = ((wire[p] as u64) << 40)
                | ((wire[p + 1] as u64) << 32)
                | ((wire[p + 2] as u64) << 24)
                | ((wire[p + 3] as u64) << 16)
                | ((wire[p + 4] as u64) << 8)
                | (wire[p + 5] as u64);
            let fudge = u16::from_be_bytes([wire[p + 6], wire[p + 7]]);
            let mac_len = u16::from_be_bytes([wire[p + 8], wire[p + 9]]) as usize;
            p += 10;
            if p + mac_len + 6 > rdata_end {
                return None;
            }
            let mac = wire[p..p + mac_len].to_vec();
            p += mac_len;
            let orig_id = u16::from_be_bytes([wire[p], wire[p + 1]]);
            let error = u16::from_be_bytes([wire[p + 2], wire[p + 3]]);
            let other_len = u16::from_be_bytes([wire[p + 4], wire[p + 5]]) as usize;
            p += 6;
            if p + other_len > rdata_end {
                return None;
            }
            let other = wire[p..p + other_len].to_vec();
            return Some(TsigRecord {
                key_name: name,
                algorithm,
                time_signed,
                fudge,
                mac,
                orig_id,
                error,
                other,
                rr_offset,
            });
        }
    }
    None
}

fn build_tsig_digest_input(
    unsigned_wire: &[u8],
    request_mac: Option<&[u8]>,
    key_name: &str,
    algorithm: TsigAlgorithm,
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
) -> Vec<u8> {
    let mut input = Vec::with_capacity(unsigned_wire.len() + 128);
    if let Some(req_mac) = request_mac {
        input.extend_from_slice(&(req_mac.len() as u16).to_be_bytes());
        input.extend_from_slice(req_mac);
    }
    input.extend_from_slice(unsigned_wire);
    // TSIG Variables (RFC 8945 Section 4.3.3)
    encode_canonical_name(key_name, &mut input);
    input.extend_from_slice(&TSIG_CLASS_ANY.to_be_bytes());
    input.extend_from_slice(&0u32.to_be_bytes()); // TTL = 0
    encode_canonical_name(algorithm.canonical_fqdn(), &mut input);
    input.extend_from_slice(&time_signed.to_be_bytes()[2..8]); // 48-bit big-endian
    input.extend_from_slice(&fudge.to_be_bytes());
    input.extend_from_slice(&error.to_be_bytes());
    input.extend_from_slice(&(other.len() as u16).to_be_bytes());
    input.extend_from_slice(other);
    input
}

/// Verify an incoming DNS wire message signed with TSIG.
/// Returns the verified `TsigRecord` and the stripped unsigned wire bytes on success.
pub fn verify_tsig(
    wire: &[u8],
    key: &TsigKeySpec,
    request_mac: Option<&[u8]>,
) -> Result<(TsigRecord, Vec<u8>), String> {
    let tsig = extract_tsig(wire).ok_or_else(|| "missing TSIG record".to_string())?;
    if tsig.key_name != key.name {
        return Err(format!(
            "TSIG key name mismatch: got '{}', expected '{}'",
            tsig.key_name, key.name
        ));
    }
    if tsig.algorithm != key.algorithm {
        return Err("TSIG algorithm mismatch".into());
    }
    let now = unix_now();
    let diff = now.abs_diff(tsig.time_signed);
    if diff > tsig.fudge as u64 {
        return Err(format!(
            "TSIG time outside fudge window (diff={diff}s, fudge={}s)",
            tsig.fudge
        ));
    }

    // Reconstruct unsigned message with decremented ARCOUNT and original ID.
    let mut unsigned = wire[..tsig.rr_offset].to_vec();
    let ar = u16::from_be_bytes([unsigned[10], unsigned[11]]).saturating_sub(1);
    unsigned[0..2].copy_from_slice(&tsig.orig_id.to_be_bytes());
    unsigned[10..12].copy_from_slice(&ar.to_be_bytes());

    let digest_input = build_tsig_digest_input(
        &unsigned,
        request_mac,
        &tsig.key_name,
        tsig.algorithm,
        tsig.time_signed,
        tsig.fudge,
        tsig.error,
        &tsig.other,
    );
    let hkey = hmac::Key::new(key.algorithm.ring_alg(), &key.secret);
    hmac::verify(&hkey, &digest_input, &tsig.mac)
        .map_err(|_| "TSIG HMAC verification failed".to_string())?;

    Ok((tsig, unsigned))
}

/// Sign an outgoing DNS wire message with TSIG, returning `(signed_wire, mac)`.
pub fn sign_tsig(
    unsigned_wire: &[u8],
    key: &TsigKeySpec,
    request_mac: Option<&[u8]>,
    fudge: u16,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if unsigned_wire.len() < 12 {
        return Err("unsigned wire message too short".into());
    }
    let orig_id = u16::from_be_bytes([unsigned_wire[0], unsigned_wire[1]]);
    let time_signed = unix_now();
    let digest_input = build_tsig_digest_input(
        unsigned_wire,
        request_mac,
        &key.name,
        key.algorithm,
        time_signed,
        fudge,
        0,
        &[],
    );
    let hkey = hmac::Key::new(key.algorithm.ring_alg(), &key.secret);
    let mac = hmac::sign(&hkey, &digest_input).as_ref().to_vec();

    // Build TSIG RDATA
    let mut rdata = Vec::with_capacity(64 + mac.len());
    encode_canonical_name(key.algorithm.canonical_fqdn(), &mut rdata);
    rdata.extend_from_slice(&time_signed.to_be_bytes()[2..8]);
    rdata.extend_from_slice(&fudge.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&mac);
    rdata.extend_from_slice(&orig_id.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes()); // error = NOERROR
    rdata.extend_from_slice(&0u16.to_be_bytes()); // other_len = 0

    let mut signed = unsigned_wire.to_vec();
    let new_ar = u16::from_be_bytes([signed[10], signed[11]]).saturating_add(1);
    signed[10..12].copy_from_slice(&new_ar.to_be_bytes());
    encode_canonical_name(&key.name, &mut signed);
    signed.extend_from_slice(&TSIG_TYPE.to_be_bytes());
    signed.extend_from_slice(&TSIG_CLASS_ANY.to_be_bytes());
    signed.extend_from_slice(&0u32.to_be_bytes());
    signed.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    signed.extend_from_slice(&rdata);

    Ok((signed, mac))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsig_sign_and_verify_roundtrip_sha256_and_sha512() {
        // Minimal DNS query for example.com A
        let mut msg = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        encode_canonical_name("example.com.", &mut msg);
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        for (alg, secret) in [
            ("hmac-sha256", "dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="),
            ("hmac-sha512", "YW5vdGhlci1zdHJvbmctc2VjcmV0LWtleS05ODc2NTQzMjE="),
        ] {
            let key = TsigKeySpec::from_b64("rigel-sync-key.", alg, secret).unwrap();
            let (signed, req_mac) = sign_tsig(&msg, &key, None, 300).unwrap();
            let (parsed, stripped) = verify_tsig(&signed, &key, None).unwrap();
            assert_eq!(parsed.key_name, "rigel-sync-key.");
            assert_eq!(stripped, msg);

            // Chained response verification
            let mut resp = msg.clone();
            resp[2] = 0x81;
            let (signed_resp, _) = sign_tsig(&resp, &key, Some(&req_mac), 300).unwrap();
            let (_, stripped_resp) = verify_tsig(&signed_resp, &key, Some(&req_mac)).unwrap();
            assert_eq!(stripped_resp, resp);

            // Tampered byte must fail MAC verification
            let mut bad = signed.clone();
            bad[12] ^= 0x01;
            assert!(verify_tsig(&bad, &key, None).is_err());
        }
    }
}
