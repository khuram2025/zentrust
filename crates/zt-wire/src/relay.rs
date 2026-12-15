//! Relay frames. The relay only ever sees WireGuard ciphertext and the two
//! node keys it routes between.

use crate::{FRAME_MAGIC, Key32, frame_kind};

const HDR: usize = FRAME_MAGIC.len() + 1;

fn frame(kind: u8, key: &Key32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HDR + 32 + payload.len());
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(kind);
    out.extend_from_slice(&key.0);
    out.extend_from_slice(payload);
    out
}

fn split(buf: &[u8], kind: u8) -> Option<(Key32, &[u8])> {
    if buf.len() < HDR + 32 || buf[0..4] != FRAME_MAGIC || buf[4] != kind {
        return None;
    }
    let key = Key32(buf[HDR..HDR + 32].try_into().ok()?);
    Some((key, &buf[HDR + 32..]))
}

/// Node to relay: register `node` at the source address of this datagram.
pub fn encode_register(node: &Key32) -> Vec<u8> {
    frame(frame_kind::RELAY_REGISTER, node, &[])
}

/// Parses a register frame.
pub fn decode_register(buf: &[u8]) -> Option<Key32> {
    match split(buf, frame_kind::RELAY_REGISTER)? {
        (k, []) => Some(k),
        _ => None,
    }
}

/// Node to relay: forward `payload` to `dst`.
pub fn encode_forward(dst: &Key32, payload: &[u8]) -> Vec<u8> {
    frame(frame_kind::RELAY_FORWARD, dst, payload)
}

/// Parses a forward frame into destination and payload.
pub fn decode_forward(buf: &[u8]) -> Option<(Key32, &[u8])> {
    split(buf, frame_kind::RELAY_FORWARD)
}

/// Relay to node: `payload` came from `src`.
pub fn encode_deliver(src: &Key32, payload: &[u8]) -> Vec<u8> {
    frame(frame_kind::RELAY_DELIVER, src, payload)
}

/// Parses a deliver frame into source and payload.
pub fn decode_deliver(buf: &[u8]) -> Option<(Key32, &[u8])> {
    split(buf, frame_kind::RELAY_DELIVER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_kind_checks() {
        let k = Key32([3; 32]);
        assert_eq!(decode_register(&encode_register(&k)), Some(k));
        let f = encode_forward(&k, b"ciphertext");
        assert_eq!(decode_forward(&f), Some((k, &b"ciphertext"[..])));
        assert_eq!(decode_deliver(&f), None);
        let d = encode_deliver(&k, b"x");
        assert_eq!(decode_deliver(&d), Some((k, &b"x"[..])));
        assert_eq!(decode_forward(&d[..10]), None);
    }
}
