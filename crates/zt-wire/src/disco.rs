//! Sealed peer-to-peer discovery messages ("disco").
//!
//! Nodes send pings to every candidate address of a peer and switch traffic
//! to an address only after an authenticated pong comes back from it. Each
//! message is sealed with XChaCha20-Poly1305 under a key derived from an
//! X25519 exchange between the two nodes' discovery keys, which the
//! controller distributes in the network map. A forged or replayed pong is
//! useless because a pong only counts if it echoes a fresh transaction id
//! that was sent to that exact address (see `zt-node`'s path manager).
//!
//! Layout: `FRAME_MAGIC | DISCO | sender_pub[32] | nonce[24] | ciphertext`.

use crate::{FRAME_MAGIC, Key32, frame_kind};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const DOMAIN: &[u8] = b"zentrust disco v1";
const HDR: usize = FRAME_MAGIC.len() + 1 + 32 + 24;

/// A discovery message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMsg {
    /// "Are you reachable here?" with a fresh random transaction id.
    Ping {
        /// Transaction id the pong must echo.
        tx: [u8; 12],
    },
    /// Reply to a ping, sent back to the address the ping came from.
    Pong {
        /// Echo of the ping's transaction id.
        tx: [u8; 12],
        /// The address the ping arrived from, as the responder saw it.
        observed: SocketAddr,
    },
    /// Post-quantum pre-shared key exchange, first half: a fresh ML-KEM-768
    /// encapsulation key (see [`crate::pq`]).
    PqInit {
        /// Exchange id the reply must echo.
        id: [u8; 8],
        /// Encapsulation key.
        ek: Box<[u8; crate::pq::EK_LEN]>,
    },
    /// Second half: the ML-KEM ciphertext for that key.
    PqReply {
        /// The exchange id from the init.
        id: [u8; 8],
        /// Ciphertext.
        ct: Box<[u8; crate::pq::CT_LEN]>,
    },
}

impl DiscoMsg {
    fn encode(&self) -> Vec<u8> {
        match self {
            DiscoMsg::Ping { tx } => {
                let mut v = vec![1u8];
                v.extend_from_slice(tx);
                v
            }
            DiscoMsg::Pong { tx, observed } => {
                let mut v = vec![2u8];
                v.extend_from_slice(tx);
                match observed.ip() {
                    IpAddr::V4(ip) => {
                        v.push(4);
                        v.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        v.push(6);
                        v.extend_from_slice(&ip.octets());
                    }
                }
                v.extend_from_slice(&observed.port().to_be_bytes());
                v
            }
            DiscoMsg::PqInit { id, ek } => {
                let mut v = vec![3u8];
                v.extend_from_slice(id);
                v.extend_from_slice(&ek[..]);
                v
            }
            DiscoMsg::PqReply { id, ct } => {
                let mut v = vec![4u8];
                v.extend_from_slice(id);
                v.extend_from_slice(&ct[..]);
                v
            }
        }
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let (&kind, rest) = b.split_first()?;
        if kind == 3 || kind == 4 {
            let id: [u8; 8] = rest.get(..8)?.try_into().ok()?;
            let body = &rest[8..];
            return match kind {
                3 => Some(DiscoMsg::PqInit {
                    id,
                    ek: Box::new(body.try_into().ok()?),
                }),
                _ => Some(DiscoMsg::PqReply {
                    id,
                    ct: Box::new(body.try_into().ok()?),
                }),
            };
        }
        let tx: [u8; 12] = rest.get(..12)?.try_into().ok()?;
        let rest = &rest[12..];
        match kind {
            1 if rest.is_empty() => Some(DiscoMsg::Ping { tx }),
            2 => {
                let (&fam, rest) = rest.split_first()?;
                let (ip, rest): (IpAddr, &[u8]) = match fam {
                    4 => {
                        let o: [u8; 4] = rest.get(..4)?.try_into().ok()?;
                        (Ipv4Addr::from(o).into(), &rest[4..])
                    }
                    6 => {
                        let o: [u8; 16] = rest.get(..16)?.try_into().ok()?;
                        (Ipv6Addr::from(o).into(), &rest[16..])
                    }
                    _ => return None,
                };
                if rest.len() != 2 {
                    return None;
                }
                let port = u16::from_be_bytes([rest[0], rest[1]]);
                Some(DiscoMsg::Pong {
                    tx,
                    observed: SocketAddr::new(ip, port),
                })
            }
            _ => None,
        }
    }
}

/// A node's discovery key pair. Separate from its WireGuard key so that a
/// discovery bug can never touch WireGuard key material.
pub struct DiscoKey {
    secret: StaticSecret,
    public: Key32,
}

impl DiscoKey {
    /// Generates a fresh key from the OS random source.
    pub fn generate() -> Self {
        let mut b = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut b);
        Self::from_secret_bytes(b)
    }

    /// Builds a key pair from secret bytes.
    pub fn from_secret_bytes(b: [u8; 32]) -> Self {
        let secret = StaticSecret::from(b);
        let public = Key32(PublicKey::from(&secret).to_bytes());
        Self { secret, public }
    }

    /// The public half, which peers receive in the network map.
    pub fn public(&self) -> Key32 {
        self.public
    }

    fn aead(&self, peer: &Key32) -> Option<XChaCha20Poly1305> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(peer.0));
        if !shared.was_contributory() {
            return None; // low-order peer key
        }
        let (lo, hi) = if self.public.0 <= peer.0 {
            (self.public.0, peer.0)
        } else {
            (peer.0, self.public.0)
        };
        let mut h = Blake2s256::new();
        h.update(DOMAIN);
        h.update(shared.as_bytes());
        h.update(lo);
        h.update(hi);
        let key = h.finalize();
        Some(XChaCha20Poly1305::new(&key))
    }

    /// Seals `msg` for `peer`. Returns `None` only for an invalid peer key.
    pub fn seal(&self, peer: &Key32, msg: &DiscoMsg) -> Option<Vec<u8>> {
        let aead = self.aead(peer)?;
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = aead
            .encrypt(&XNonce::from(nonce), msg.encode().as_slice())
            .ok()?;
        let mut out = Vec::with_capacity(HDR + ct.len());
        out.extend_from_slice(&FRAME_MAGIC);
        out.push(frame_kind::DISCO);
        out.extend_from_slice(&self.public.0);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Some(out)
    }

    /// Returns the claimed sender of a sealed frame without authenticating it.
    /// Use it only to look the sender up, then call [`DiscoKey::open`].
    pub fn sender(buf: &[u8]) -> Option<Key32> {
        if buf.len() < HDR || buf[0..4] != FRAME_MAGIC || buf[4] != frame_kind::DISCO {
            return None;
        }
        Some(Key32(buf[5..37].try_into().ok()?))
    }

    /// Authenticates and opens a frame from `expected_sender`.
    pub fn open(&self, expected_sender: &Key32, buf: &[u8]) -> Option<DiscoMsg> {
        if DiscoKey::sender(buf)? != *expected_sender {
            return None;
        }
        let aead = self.aead(expected_sender)?;
        let pt = aead
            .decrypt(&XNonce::try_from(&buf[37..HDR]).ok()?, &buf[HDR..])
            .ok()?;
        DiscoMsg::decode(&pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opened frames come from anyone holding a peer's key, so decoding
    /// must refuse, never panic on, every truncation, extension and bit
    /// flip of real messages and random bytes.
    #[test]
    fn decode_survives_malformed_messages() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let (_, init) = crate::pq::Initiator::start();
        let valid = [
            DiscoMsg::Ping { tx: [1; 12] },
            DiscoMsg::Pong {
                tx: [2; 12],
                observed: "203.0.113.5:41641".parse().unwrap(),
            },
            DiscoMsg::Pong {
                tx: [3; 12],
                observed: "[2001:db8::1]:9".parse().unwrap(),
            },
            init,
        ];
        for m in &valid {
            let b = m.encode();
            assert_eq!(DiscoMsg::decode(&b).as_ref(), Some(m));
            for n in 0..b.len() {
                assert!(DiscoMsg::decode(&b[..n]).is_none(), "truncated to {n}");
            }
            let mut longer = b.clone();
            longer.push(0);
            assert!(DiscoMsg::decode(&longer).is_none(), "trailing byte");
            for _ in 0..2000 {
                let mut x = b.clone();
                let i = (next() as usize) % x.len();
                x[i] ^= 1 << (next() % 8);
                let _ = DiscoMsg::decode(&x);
            }
        }
        for _ in 0..20_000 {
            let len = (next() % 64) as usize;
            let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if let Some(k) = b.first_mut() {
                *k %= 6;
            }
            let _ = DiscoMsg::decode(&b);
        }
    }

    #[test]
    fn seal_open_round_trip() {
        let a = DiscoKey::generate();
        let b = DiscoKey::generate();
        for msg in [
            DiscoMsg::PqInit {
                id: [1; 8],
                ek: Box::new([9; crate::pq::EK_LEN]),
            },
            DiscoMsg::PqReply {
                id: [2; 8],
                ct: Box::new([8; crate::pq::CT_LEN]),
            },
            DiscoMsg::Ping { tx: [5; 12] },
            DiscoMsg::Pong {
                tx: [6; 12],
                observed: "198.51.100.4:41641".parse().unwrap(),
            },
            DiscoMsg::Pong {
                tx: [7; 12],
                observed: "[2001:db8::9]:1".parse().unwrap(),
            },
        ] {
            let sealed = a.seal(&b.public(), &msg).unwrap();
            assert!(sealed.len() < 1400);
            assert_eq!(
                crate::classify(&sealed),
                crate::Datagram::Frame(frame_kind::DISCO)
            );
            assert_eq!(DiscoKey::sender(&sealed), Some(a.public()));
            assert_eq!(b.open(&a.public(), &sealed), Some(msg));
        }
    }

    #[test]
    fn rejects_tampering_wrong_key_and_low_order_points() {
        let a = DiscoKey::generate();
        let b = DiscoKey::generate();
        let c = DiscoKey::generate();
        let mut sealed = a
            .seal(&b.public(), &DiscoMsg::Ping { tx: [1; 12] })
            .unwrap();
        assert_eq!(
            c.open(&a.public(), &sealed),
            None,
            "third party cannot open"
        );
        assert_eq!(b.open(&c.public(), &sealed), None, "sender must match");
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert_eq!(b.open(&a.public(), &sealed), None, "tampered ciphertext");
        // The all-zero point is low order: no shared secret, no message.
        assert!(
            a.seal(&Key32([0; 32]), &DiscoMsg::Ping { tx: [0; 12] })
                .is_none()
        );
    }
}
