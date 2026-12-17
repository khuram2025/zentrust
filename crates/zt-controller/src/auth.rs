//! Passwords (Argon2id), TOTP (RFC 6238) and session tokens.

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, PasswordHash, Version};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle_eq::ct_eq;

/// Shortest password accepted unless an owner lowers it
/// (`Settings::min_password_length`).
pub const MIN_PASSWORD_LEN: usize = 12;
/// The lowest minimum an owner may set.
pub const MIN_PASSWORD_FLOOR: usize = 8;
/// TOTP period.
pub const TOTP_STEP: i64 = 30;

fn argon2() -> Argon2<'static> {
    // OWASP 2025 minimum for Argon2id: 19 MiB, 2 passes, 1 lane.
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19 * 1024, 2, 1, None).expect("valid argon2 params"),
    )
}

/// Hashes a password for storage.
pub fn hash_password(pw: &str) -> String {
    argon2()
        .hash_password(pw.as_bytes())
        .expect("argon2 hashing")
        .to_string()
}

/// Checks a password against a stored hash. With no hash, does the same
/// work against a dummy so that unknown users take as long as known ones.
pub fn verify_password(hash: Option<&str>, pw: &str) -> bool {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let dummy = DUMMY.get_or_init(|| hash_password("zentrust-dummy-password"));
    let (h, real) = match hash {
        Some(h) => (h, true),
        None => (dummy.as_str(), false),
    };
    let Ok(parsed) = PasswordHash::new(h) else {
        return false;
    };
    argon2().verify_password(pw.as_bytes(), &parsed).is_ok() && real
}

/// Why a new password is refused, if it is. `min` is the configured
/// minimum length (never below [`MIN_PASSWORD_FLOOR`]).
pub fn password_problem(pw: &str, username: &str, min: usize) -> Option<String> {
    let min = min.max(MIN_PASSWORD_FLOOR);
    if pw.chars().count() < min {
        return Some(format!("passwords need at least {min} characters"));
    }
    if pw.len() > 1024 {
        return Some("password too long".into());
    }
    if pw.to_lowercase().contains(&username.to_lowercase()) {
        return Some("the password must not contain the username".into());
    }
    None
}

/// RFC 4648 base32 without padding, as authenticator apps expect.
pub fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The six-digit code for a time step.
pub fn totp_code(secret: &[u8], step: i64) -> u32 {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("any key length");
    mac.update(&(step as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = usize::from(h[h.len() - 1] & 0x0f);
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 1_000_000
}

/// Checks a code against the current step and one step either side, and
/// refuses steps at or before `last_step` so a code works only once.
/// Returns the step that matched.
pub fn verify_totp(secret: &[u8], code: &str, now: i64, last_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let cur = now / TOTP_STEP;
    let mut hit = None;
    for step in [cur - 1, cur, cur + 1] {
        // check all three so timing does not reveal which matched
        if ct_eq(&totp_code(secret, step).to_be_bytes(), &want.to_be_bytes()) && step > last_step {
            hit = Some(step);
        }
    }
    hit
}

/// otpauth URI for authenticator apps.
pub fn totp_uri(issuer: &str, username: &str, secret: &[u8]) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30",
        enc(issuer),
        enc(username),
        base32(secret),
        enc(issuer)
    )
}

/// SHA-256, for storing high-entropy secrets (session tokens, setup keys).
pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

mod subtle_eq {
    /// Constant-time equality for equal-length slices.
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

pub use subtle_eq::ct_eq as constant_time_eq;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vectors() {
        // RFC 6238 appendix B, truncated to six digits
        let secret = b"12345678901234567890";
        for (t, code) in [
            (59, 287082),
            (1111111109, 81804),
            (1111111111, 50471),
            (1234567890, 5924),
            (2000000000, 279037),
        ] {
            assert_eq!(totp_code(secret, t / 30), code, "t={t}");
        }
    }

    #[test]
    fn totp_window_and_replay() {
        let s = b"12345678901234567890";
        let now = 1111111111;
        let step = now / 30;
        let code = format!("{:06}", totp_code(s, step));
        assert_eq!(verify_totp(s, &code, now, 0), Some(step));
        assert_eq!(verify_totp(s, &code, now, step), None, "replay refused");
        assert_eq!(
            verify_totp(s, &code, now + 30, 0),
            Some(step),
            "one step late is fine"
        );
        assert_eq!(
            verify_totp(s, &code, now + 90, 0),
            None,
            "three steps late is not"
        );
        assert_eq!(verify_totp(s, "12345", now, 0), None);
        assert_eq!(verify_totp(s, "abcdef", now, 0), None);
    }

    #[test]
    fn base32_rfc4648() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn passwords() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(Some(&h), "correct horse battery"));
        assert!(!verify_password(Some(&h), "wrong"));
        assert!(!verify_password(None, "zentrust-dummy-password"));
        assert!(password_problem("short", "a", 12).is_some());
        assert!(password_problem("alice-password-1", "alice", 12).is_some());
        assert!(password_problem("a long enough pass", "bob", 12).is_none());
        // an owner may lower the minimum, but never below 8
        assert!(password_problem("Eight@12", "bob", 12).is_some());
        assert!(password_problem("Eight@12", "bob", 8).is_none());
        assert!(password_problem("Seven@1", "bob", 1).is_some());
    }
}
