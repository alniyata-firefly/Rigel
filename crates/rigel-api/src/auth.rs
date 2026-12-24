//! Password hashing (PBKDF2-HMAC-SHA256), HttpOnly session management,
//! login brute-force throttling, and SHA-256 API token verification.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use base64::Engine;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SESSION_COOKIE_NAME: &str = "rigel_session";
const PBKDF2_ITERATIONS: u32 = 100_000;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;
const MAX_SESSIONS: usize = 512;
const THROTTLE_WINDOW_SECS: u64 = 300;
const MAX_LOGIN_FAILURES: u32 = 10;

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.as_slice().ct_eq(db.as_slice()))
}

pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

pub fn generate_random_hex(num_bytes: usize) -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; num_bytes];
    rng.fill(&mut buf)
        .map_err(|_| "system CSPRNG unavailable".to_string())?;
    Ok(hex::encode(buf))
}

pub fn hash_password_pbkdf2(password: &str) -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    rng.fill(&mut salt)
        .map_err(|_| "system CSPRNG unavailable".to_string())?;
    let mut out = [0u8; HASH_LEN];
    let iters = NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero iterations");
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        &mut out,
    );
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(format!(
        "pbkdf2_sha256${PBKDF2_ITERATIONS}${}${}",
        b64.encode(salt),
        b64.encode(out)
    ))
}

pub fn verify_password_pbkdf2(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters_raw) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(iters) = NonZeroU32::new(iters_raw.clamp(10_000, 1_000_000)) else {
        return false;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(salt) = b64.decode(parts[2]) else {
        return false;
    };
    let Ok(expected) = b64.decode(parts[3]) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(axum::http::header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some(rest) = trimmed.strip_prefix(SESSION_COOKIE_NAME)
                && let Some(token) = rest.trim_start().strip_prefix('=')
            {
                let t = token.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

pub fn format_session_cookie(token: &str, max_age_secs: u64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{sec}"
    )
}

pub fn format_clear_session_cookie() -> String {
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

#[derive(Debug, Clone)]
struct SessionRecord {
    username: String,
    expires_at_unix: u64,
}

#[derive(Debug, Clone)]
struct ThrottleEntry {
    window_start_unix: u64,
    failures: u32,
}

#[derive(Default)]
pub struct AuthManager {
    sessions: Mutex<HashMap<String, SessionRecord>>,
    throttles: Mutex<HashMap<String, ThrottleEntry>>,
}

impl AuthManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_session(&self, username: &str, ttl_secs: u64) -> Result<String, String> {
        let token = generate_random_hex(32)?;
        let now = unix_now();
        let expires = now.saturating_add(ttl_secs.clamp(300, 30 * 86400));
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at_unix > now);
        if guard.len() >= MAX_SESSIONS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.expires_at_unix)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            token.clone(),
            SessionRecord {
                username: username.to_string(),
                expires_at_unix: expires,
            },
        );
        Ok(token)
    }

    pub fn validate_session(&self, token: &str) -> Option<String> {
        let now = unix_now();
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard.get(token)?;
        if rec.expires_at_unix <= now {
            guard.remove(token);
            return None;
        }
        Some(rec.username.clone())
    }

    pub fn remove_session(&self, token: &str) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.remove(token);
        }
    }

    pub fn invalidate_all_except(&self, keep_token: Option<&str>) {
        if let Ok(mut guard) = self.sessions.lock() {
            match keep_token {
                Some(keep) => guard.retain(|k, _| k == keep),
                None => guard.clear(),
            }
        }
    }

    pub fn is_throttled(&self, client_key: &str) -> bool {
        let now = unix_now();
        let Ok(mut guard) = self.throttles.lock() else {
            return false;
        };
        guard.retain(|_, v| now.saturating_sub(v.window_start_unix) < THROTTLE_WINDOW_SECS);
        guard
            .get(client_key)
            .is_some_and(|e| e.failures >= MAX_LOGIN_FAILURES)
    }

    pub fn record_login_failure(&self, client_key: &str) {
        let now = unix_now();
        let Ok(mut guard) = self.throttles.lock() else {
            return;
        };
        let entry = guard
            .entry(client_key.to_string())
            .or_insert(ThrottleEntry {
                window_start_unix: now,
                failures: 0,
            });
        if now.saturating_sub(entry.window_start_unix) >= THROTTLE_WINDOW_SECS {
            entry.window_start_unix = now;
            entry.failures = 1;
        } else {
            entry.failures = entry.failures.saturating_add(1);
        }
    }

    pub fn clear_login_failures(&self, client_key: &str) {
        if let Ok(mut guard) = self.throttles.lock() {
            guard.remove(client_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_hash_and_verify_roundtrip() {
        let hash = hash_password_pbkdf2("S3curePass!").unwrap();
        assert!(hash.starts_with("pbkdf2_sha256$100000$"));
        assert!(verify_password_pbkdf2("S3curePass!", &hash));
        assert!(!verify_password_pbkdf2("wrong", &hash));
    }

    #[test]
    fn session_cookie_extracts_cleanly() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            "foo=bar; rigel_session=abc123def; theme=dark".parse().unwrap(),
        );
        assert_eq!(
            extract_session_cookie(&headers).as_deref(),
            Some("abc123def")
        );
    }

    #[test]
    fn login_throttle_triggers_after_limit() {
        let mgr = AuthManager::new();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(!mgr.is_throttled("127.0.0.1"));
            mgr.record_login_failure("127.0.0.1");
        }
        assert!(mgr.is_throttled("127.0.0.1"));
        mgr.clear_login_failures("127.0.0.1");
        assert!(!mgr.is_throttled("127.0.0.1"));
    }
}
