//! Network lock: devices accept a peer only if an administrator's lock key
//! signed it, so a compromised controller cannot add devices on its own
//! (threat T23). Modelled on Tailscale's Tailnet Lock.
//!
//! - **Lock state**: a version and the set of trusted lock keys (Ed25519,
//!   held by administrators, never by the controller). No keys means the
//!   lock is off.
//! - **Updates**: each new state is signed by a key of the previous state.
//!   The first (genesis) is signed by one of its own keys. The controller
//!   only stores and distributes the chain; devices check every link.
//! - **Trust on first use**: a device takes the genesis from the first map
//!   that carries one, then only accepts updates signed by keys it already
//!   trusts. It never goes back to an older version, and the lock is only
//!   lifted by a signed update.
//! - **Device signatures** cover a device's WireGuard and discovery keys.
//!   With the lock on, devices drop peers without a valid signature.

use crate::Key32;
use crate::control::{sign_ctx, verify_ctx};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

const UPDATE_CTX: &[u8] = b"zentrust network lock update v1\0";
const DEVICE_CTX: &[u8] = b"zentrust network lock device v1\0";
/// At most this many lock keys.
pub const MAX_KEYS: usize = 16;

/// The trusted lock keys at a version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockState {
    /// Starts at 1 and increases by one with every update.
    pub version: u64,
    /// Trusted lock keys. Empty: the lock is off.
    pub keys: Vec<Key32>,
}

impl LockState {
    /// Whether devices must be signed.
    pub fn enabled(&self) -> bool {
        !self.keys.is_empty()
    }

    fn bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(10 + 32 * self.keys.len());
        v.extend_from_slice(&self.version.to_be_bytes());
        v.extend_from_slice(&(self.keys.len() as u16).to_be_bytes());
        for k in &self.keys {
            v.extend_from_slice(&k.0);
        }
        v
    }
}

/// A signed lock state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockUpdate {
    /// The new state.
    pub state: LockState,
    /// The lock key that signed it.
    pub signer: Key32,
    /// Ed25519 signature, base64.
    pub sig: String,
}

/// Why a chain or signature was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LockError {
    /// The update does not follow the state it claims to follow.
    #[error("lock update {0} does not follow version {1}")]
    OutOfOrder(u64, u64),
    /// Not signed by a trusted key, or the signature is wrong.
    #[error("lock update {0} is not signed by a trusted lock key")]
    BadSignature(u64),
    /// Too many keys, or a duplicate.
    #[error("lock update {0} has an invalid key list")]
    BadKeys(u64),
    /// The chain is empty or starts wrongly.
    #[error("lock chain must start with a version 1 genesis")]
    NoGenesis,
}

fn b64sig(s: &str) -> Option<[u8; 64]> {
    STANDARD.decode(s).ok()?.try_into().ok()
}

impl LockUpdate {
    /// Signs `state` with `key`.
    pub fn sign(state: LockState, key: &SigningKey) -> Self {
        let sig = sign_ctx(key, UPDATE_CTX, &state.bytes());
        Self {
            signer: crate::control::public_key(key),
            sig: STANDARD.encode(sig),
            state,
        }
    }

    fn signed_by_one_of(&self, trusted: &[Key32]) -> bool {
        trusted.contains(&self.signer)
            && b64sig(&self.sig)
                .is_some_and(|s| verify_ctx(&self.signer, UPDATE_CTX, &self.state.bytes(), &s))
    }

    fn check_keys(&self) -> Result<(), LockError> {
        let mut k = self.state.keys.clone();
        k.sort_by_key(|k| k.0);
        k.dedup();
        if k.len() != self.state.keys.len() || k.len() > MAX_KEYS {
            return Err(LockError::BadKeys(self.state.version));
        }
        Ok(())
    }
}

/// Applies `chain` on top of `current` (what this device trusts now, or
/// `None` before it has seen a lock). Updates the device already has are
/// skipped. Returns the newest state the chain proves.
pub fn apply(
    current: Option<&LockState>,
    chain: &[LockUpdate],
) -> Result<Option<LockState>, LockError> {
    let mut state = current.cloned();
    for u in chain {
        u.check_keys()?;
        match &state {
            None => {
                if u.state.version != 1 {
                    return Err(LockError::NoGenesis);
                }
                if !u.signed_by_one_of(&u.state.keys) {
                    return Err(LockError::BadSignature(1));
                }
            }
            Some(s) if u.state.version <= s.version => continue,
            Some(s) => {
                if u.state.version != s.version + 1 {
                    return Err(LockError::OutOfOrder(u.state.version, s.version));
                }
                if !u.signed_by_one_of(&s.keys) {
                    return Err(LockError::BadSignature(u.state.version));
                }
            }
        }
        state = Some(u.state.clone());
    }
    Ok(state)
}

/// A lock key's signature on a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSignature {
    /// The lock key that signed.
    pub signer: Key32,
    /// Ed25519 signature, base64.
    pub sig: String,
}

fn device_bytes(wg: &Key32, disco: &Key32) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(&wg.0);
    b[32..].copy_from_slice(&disco.0);
    b
}

/// Signs a device's WireGuard and discovery keys.
pub fn sign_device(key: &SigningKey, wg: &Key32, disco: &Key32) -> DeviceSignature {
    DeviceSignature {
        signer: crate::control::public_key(key),
        sig: STANDARD.encode(sign_ctx(key, DEVICE_CTX, &device_bytes(wg, disco))),
    }
}

/// Whether `sig` is a valid signature on these keys by a key of `state`.
pub fn device_allowed(
    state: &LockState,
    wg: &Key32,
    disco: &Key32,
    sig: Option<&DeviceSignature>,
) -> bool {
    if !state.enabled() {
        return true;
    }
    sig.is_some_and(|s| {
        state.keys.contains(&s.signer)
            && b64sig(&s.sig)
                .is_some_and(|b| verify_ctx(&s.signer, DEVICE_CTX, &device_bytes(wg, disco), &b))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn pk(n: u8) -> Key32 {
        crate::control::public_key(&key(n))
    }

    #[test]
    fn chain_rules() {
        let g = LockUpdate::sign(
            LockState {
                version: 1,
                keys: vec![pk(1), pk(2)],
            },
            &key(1),
        );
        let s1 = apply(None, std::slice::from_ref(&g)).unwrap().unwrap();
        assert!(s1.enabled());
        // key 2 rotates key 1 out
        let u2 = LockUpdate::sign(
            LockState {
                version: 2,
                keys: vec![pk(2), pk(3)],
            },
            &key(2),
        );
        let s2 = apply(Some(&s1), &[g.clone(), u2.clone()]).unwrap().unwrap();
        assert_eq!(s2.keys, vec![pk(2), pk(3)]);
        // key 1 is no longer trusted
        let u3 = LockUpdate::sign(
            LockState {
                version: 3,
                keys: vec![],
            },
            &key(1),
        );
        assert_eq!(apply(Some(&s2), &[u3]), Err(LockError::BadSignature(3)));
        // the controller cannot start over with its own genesis
        let evil = LockUpdate::sign(
            LockState {
                version: 1,
                keys: vec![pk(9)],
            },
            &key(9),
        );
        assert_eq!(
            apply(Some(&s2), std::slice::from_ref(&evil)).unwrap(),
            Some(s2.clone())
        );
        // nor skip versions or replay old ones to go back
        let skip = LockUpdate::sign(
            LockState {
                version: 4,
                keys: vec![pk(2)],
            },
            &key(2),
        );
        assert_eq!(apply(Some(&s2), &[skip]), Err(LockError::OutOfOrder(4, 2)));
        assert_eq!(
            apply(Some(&s2), std::slice::from_ref(&g)).unwrap(),
            Some(s2.clone())
        );
        // a forged genesis is refused on first use
        let mut forged = g.clone();
        forged.state.keys.push(pk(9));
        assert_eq!(apply(None, &[forged]), Err(LockError::BadSignature(1)));
        // the genesis must be signed by one of its own keys
        let foreign = LockUpdate::sign(
            LockState {
                version: 1,
                keys: vec![pk(1)],
            },
            &key(9),
        );
        assert_eq!(apply(None, &[foreign]), Err(LockError::BadSignature(1)));
        // duplicates are refused
        let dup = LockUpdate::sign(
            LockState {
                version: 1,
                keys: vec![pk(1), pk(1)],
            },
            &key(1),
        );
        assert_eq!(apply(None, &[dup]), Err(LockError::BadKeys(1)));
        // lifting the lock takes a signed update
        let off = LockUpdate::sign(
            LockState {
                version: 3,
                keys: vec![],
            },
            &key(3),
        );
        assert!(!apply(Some(&s2), &[off]).unwrap().unwrap().enabled());
    }

    #[test]
    fn device_signatures() {
        let s = LockState {
            version: 1,
            keys: vec![pk(1)],
        };
        let (wg, disco) = (Key32([5; 32]), Key32([6; 32]));
        let sig = sign_device(&key(1), &wg, &disco);
        assert!(device_allowed(&s, &wg, &disco, Some(&sig)));
        assert!(!device_allowed(&s, &wg, &disco, None));
        assert!(!device_allowed(&s, &wg, &Key32([7; 32]), Some(&sig)));
        assert!(!device_allowed(
            &s,
            &wg,
            &disco,
            Some(&sign_device(&key(2), &wg, &disco))
        ));
        let off = LockState {
            version: 2,
            keys: vec![],
        };
        assert!(device_allowed(&off, &wg, &disco, None));
    }
}
