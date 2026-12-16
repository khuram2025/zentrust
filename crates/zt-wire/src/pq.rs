//! Post-quantum pre-shared keys for WireGuard.
//!
//! WireGuard's handshake is X25519, which a large quantum computer could
//! break, decrypting recorded traffic later. WireGuard's answer is its
//! optional pre-shared key, mixed into every handshake. ZenTrust fills that
//! slot with a key the two peers agree through ML-KEM-768 (FIPS 203):
//!
//! 1. The peer with the lower WireGuard key sends a fresh encapsulation key
//!    in a sealed discovery message (`PqInit`), directly or via the relay.
//! 2. The other peer encapsulates to it, answers with the ciphertext
//!    (`PqReply`) and derives the key; the initiator decapsulates and
//!    derives the same key.
//! 3. Both set it as the WireGuard pre-shared key for the next handshake.
//!    The exchange repeats every few minutes with fresh keys, so a
//!    pre-shared key is never reused for long (forward secrecy).
//!
//! Until the first exchange completes, the tunnel holds a random key the
//! peer does not know, so no session is ever set up with X25519 alone.
//! The key is `BLAKE2s("zentrust pq psk v1" | id | ML-KEM secret | the two
//! WireGuard keys, lower first)`.

use crate::Key32;
use crate::disco::DiscoMsg;
use blake2::{Blake2s256, Digest};
use ml_kem::array::Array;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport, Seed};
use rand::RngCore;

/// ML-KEM-768 encapsulation key length.
pub const EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length.
pub const CT_LEN: usize = 1088;

const DOMAIN: &[u8] = b"zentrust pq psk v1";

/// Whether this side starts the exchanges with `peer`.
pub fn initiates(me: &Key32, peer: &Key32) -> bool {
    me.0 < peer.0
}

fn derive(id: &[u8; 8], secret: &[u8], me: &Key32, peer: &Key32) -> [u8; 32] {
    let (lo, hi) = if me.0 <= peer.0 {
        (me, peer)
    } else {
        (peer, me)
    };
    let mut h = Blake2s256::new();
    h.update(DOMAIN);
    h.update(id);
    h.update(secret);
    h.update(lo.0);
    h.update(hi.0);
    h.finalize().into()
}

/// A random key, for tunnels that have not agreed one yet.
pub fn placeholder() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

/// The initiator's half of an exchange in flight.
pub struct Initiator {
    /// Exchange id.
    pub id: [u8; 8],
    dk: DecapsulationKey,
}

impl Initiator {
    /// Starts an exchange: a fresh key pair and the message to send.
    pub fn start() -> (Self, DiscoMsg) {
        let mut seed = [0u8; 64];
        let mut id = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        rand::rngs::OsRng.fill_bytes(&mut id);
        let dk = DecapsulationKey::from_seed(Seed::from(seed));
        let ek: [u8; EK_LEN] = dk
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 key length");
        let msg = DiscoMsg::PqInit {
            id,
            ek: Box::new(ek),
        };
        (Self { id, dk }, msg)
    }

    /// The message again, for a retransmission.
    pub fn message(&self) -> DiscoMsg {
        let ek: [u8; EK_LEN] = self
            .dk
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 key length");
        DiscoMsg::PqInit {
            id: self.id,
            ek: Box::new(ek),
        }
    }

    /// Completes the exchange with the peer's ciphertext. ML-KEM rejects a
    /// bad ciphertext implicitly: the result is then a key the peer does
    /// not have, and the WireGuard handshake fails.
    pub fn finish(&self, ct: &[u8; CT_LEN], me: &Key32, peer: &Key32) -> [u8; 32] {
        let ct: Ciphertext = Array::from(*ct);
        let ss = self.dk.decapsulate(&ct);
        derive(&self.id, &ss, me, peer)
    }
}

/// The responder's half: encapsulates to `ek` and returns the reply and
/// the key. `None` if the encapsulation key is invalid.
pub fn respond(
    id: [u8; 8],
    ek: &[u8; EK_LEN],
    me: &Key32,
    peer: &Key32,
) -> Option<(DiscoMsg, [u8; 32])> {
    let ek = EncapsulationKey::new(&Array::from(*ek)).ok()?;
    let mut m = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut m);
    let (ct, ss) = ek.encapsulate_deterministic(&Array::from(m));
    let ct: [u8; CT_LEN] = ct.as_slice().try_into().ok()?;
    Some((
        DiscoMsg::PqReply {
            id,
            ct: Box::new(ct),
        },
        derive(&id, &ss, me, peer),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_peers_derive_the_same_key() {
        let (a, b) = (Key32([1; 32]), Key32([2; 32]));
        assert!(initiates(&a, &b) && !initiates(&b, &a));
        let (init, msg) = Initiator::start();
        let DiscoMsg::PqInit { id, ek } = msg else {
            panic!()
        };
        let (reply, kb) = respond(id, &ek, &b, &a).unwrap();
        let DiscoMsg::PqReply { id: rid, ct } = reply else {
            panic!()
        };
        assert_eq!(rid, init.id);
        let ka = init.finish(&ct, &a, &b);
        assert_eq!(ka, kb);
        // fresh every time
        let (init2, _) = Initiator::start();
        assert_ne!(init2.id, init.id);
        // a tampered ciphertext gives a different key
        let mut bad = *ct;
        bad[0] ^= 1;
        assert_ne!(init.finish(&bad, &a, &b), kb);
        // the same exchange between other peers gives another key
        assert_ne!(init.finish(&ct, &a, &Key32([3; 32])), kb);
        assert_eq!(init.message(), init.message());
    }
}
