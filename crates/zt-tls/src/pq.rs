//! Hybrid post-quantum key exchange for TLS 1.3: X25519MLKEM768
//! (draft-ietf-tls-ecdhe-mlkem, code point 0x11EC), the group browsers and
//! the major TLS libraries use.
//!
//! rustls' ring provider has no ML-KEM, so this module adds the group using
//! RustCrypto's pure-Rust `ml-kem` for ML-KEM-768 and ring for X25519. The
//! wire layout matches rustls' own aws-lc-rs implementation:
//! - client share: ML-KEM-768 encapsulation key (1184) || X25519 public (32)
//! - server share: ML-KEM-768 ciphertext (1088) || X25519 public (32)
//! - shared secret: ML-KEM shared key (32) || X25519 shared secret (32)
//!
//! The connection stays secure if either component holds: X25519 against
//! today's attackers, ML-KEM against a future quantum computer decrypting
//! recorded traffic (threat model T11).

use ml_kem::array::Array;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport, Seed};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const X_LEN: usize = 32;

/// The X25519MLKEM768 group.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid;

#[derive(Debug)]
struct Hybrid;

fn bad_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(b)
}

fn x25519_keypair() -> Result<(EphemeralPrivateKey, Vec<u8>), Error> {
    let k = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    let p = k
        .compute_public_key()
        .map_err(|_| Error::General("x25519".into()))?;
    Ok((k, p.as_ref().to_vec()))
}

fn x25519_agree(k: EphemeralPrivateKey, peer: &[u8]) -> Result<Vec<u8>, Error> {
    // ring refuses an all-zero result (a small-order peer key)
    agree_ephemeral(k, &UnparsedPublicKey::new(&X25519, peer), |s| s.to_vec())
        .map_err(|_| bad_share())
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let seed: Seed = Array::from(random::<64>()?);
        let dk = DecapsulationKey::from_seed(seed);
        let (x, x_pub) = x25519_keypair()?;
        let mut share = dk.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(&x_pub);
        Ok(Box::new(Active { dk, x, share }))
    }

    /// Server side: encapsulate to the client's key and agree on X25519.
    fn start_and_complete(&self, client: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client.len() != EK_LEN + X_LEN {
            return Err(bad_share());
        }
        let (ek, x_peer) = client.split_at(EK_LEN);
        let ek = Array::try_from(ek).map_err(|_| bad_share())?;
        let ek = EncapsulationKey::new(&ek).map_err(|_| bad_share())?;
        let m = Array::from(random::<32>()?);
        let (ct, k) = ek.encapsulate_deterministic(&m);
        let (x, x_pub) = x25519_keypair()?;
        let x_secret = x25519_agree(x, x_peer)?;
        let mut pub_key = ct.to_vec();
        pub_key.extend_from_slice(&x_pub);
        let mut secret = k.to_vec();
        secret.extend_from_slice(&x_secret);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    dk: DecapsulationKey,
    x: EphemeralPrivateKey,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    /// Client side: decapsulate the server's ciphertext and agree on X25519.
    fn complete(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        if server.len() != CT_LEN + X_LEN {
            return Err(bad_share());
        }
        let (ct, x_peer) = server.split_at(CT_LEN);
        let ct: Ciphertext = Array::try_from(ct).map_err(|_| bad_share())?;
        let k = self.dk.decapsulate(&ct);
        let x_secret = x25519_agree(self.x, x_peer)?;
        let mut secret = k.to_vec();
        secret.extend_from_slice(&x_secret);
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), EK_LEN + X_LEN);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), CT_LEN + X_LEN);
        let c = client.complete(&server.pub_key).unwrap();
        assert_eq!(c.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(c.secret_bytes().len(), 64);
    }

    #[test]
    fn malformed_shares_are_refused() {
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 10]).is_err());
        // a zero X25519 key is small-order
        let client = X25519MLKEM768.start().unwrap();
        let mut share = client.pub_key().to_vec();
        share[EK_LEN..].fill(0);
        assert!(X25519MLKEM768.start_and_complete(&share).is_err());
        let client = X25519MLKEM768.start().unwrap();
        assert!(client.complete(&[1u8; CT_LEN]).is_err());
    }

    #[test]
    fn tampered_ciphertext_gives_a_different_secret() {
        let client = X25519MLKEM768.start().unwrap();
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let mut ct = server.pub_key.clone();
        ct[5] ^= 1;
        let c = client.complete(&ct).unwrap();
        assert_ne!(c.secret_bytes(), server.secret.secret_bytes());
    }
}
