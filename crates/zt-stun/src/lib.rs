//! Minimal STUN codec: only what ZenTrust needs for public address discovery.
//!
//! Implements the Binding request and the Binding success response carrying an
//! `XOR-MAPPED-ADDRESS` attribute (RFC 8489 sections 5, 6 and 14.2). Unknown
//! attributes in a response are skipped. Nothing here allocates on the request
//! path, and every parse function rejects malformed input instead of panicking.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The fixed STUN magic cookie.
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
/// STUN header length in bytes.
pub const HEADER_LEN: usize = 20;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const FAMILY_V4: u8 = 0x01;
const FAMILY_V6: u8 = 0x02;

/// A 96-bit STUN transaction id.
pub type TxId = [u8; 12];

/// Returns true when `buf` looks like a STUN message (first two bits zero and
/// the magic cookie in place). Used to demultiplex the shared UDP socket.
pub fn is_stun(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN && buf[0] & 0xC0 == 0 && buf[4..8] == MAGIC_COOKIE.to_be_bytes()
}

/// Encodes a Binding request with no attributes.
pub fn encode_binding_request(tx: &TxId) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // length 0
    out[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(tx);
    out
}

fn header(buf: &[u8]) -> Option<(u16, usize, TxId)> {
    if !is_stun(buf) {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if !len.is_multiple_of(4) || buf.len() != HEADER_LEN + len {
        return None;
    }
    let mut tx = [0u8; 12];
    tx.copy_from_slice(&buf[8..20]);
    Some((msg_type, len, tx))
}

/// Parses a Binding request and returns its transaction id.
pub fn decode_binding_request(buf: &[u8]) -> Option<TxId> {
    match header(buf)? {
        (BINDING_REQUEST, _, tx) => Some(tx),
        _ => None,
    }
}

/// Encodes a Binding success response that reports `mapped` as the
/// requester's reflexive transport address.
pub fn encode_binding_response(tx: &TxId, mapped: SocketAddr) -> Vec<u8> {
    let (family, addr_len) = match mapped {
        SocketAddr::V4(_) => (FAMILY_V4, 4),
        SocketAddr::V6(_) => (FAMILY_V6, 16),
    };
    let attr_len = 4 + addr_len;
    let mut out = Vec::with_capacity(HEADER_LEN + 4 + attr_len);
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&((4 + attr_len) as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(tx);
    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(attr_len as u16).to_be_bytes());
    out.push(0);
    out.push(family);
    let xport = mapped.port() ^ (MAGIC_COOKIE >> 16) as u16;
    out.extend_from_slice(&xport.to_be_bytes());
    let mask = xor_mask(tx);
    match mapped.ip() {
        IpAddr::V4(ip) => {
            for (i, b) in ip.octets().iter().enumerate() {
                out.push(b ^ mask[i]);
            }
        }
        IpAddr::V6(ip) => {
            for (i, b) in ip.octets().iter().enumerate() {
                out.push(b ^ mask[i]);
            }
        }
    }
    out
}

fn xor_mask(tx: &TxId) -> [u8; 16] {
    let mut mask = [0u8; 16];
    mask[0..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    mask[4..16].copy_from_slice(tx);
    mask
}

/// Parses a Binding success response, returning its transaction id and the
/// `XOR-MAPPED-ADDRESS` it carries.
pub fn decode_binding_response(buf: &[u8]) -> Option<(TxId, SocketAddr)> {
    let (msg_type, len, tx) = header(buf)?;
    if msg_type != BINDING_SUCCESS {
        return None;
    }
    let mut attrs = &buf[HEADER_LEN..HEADER_LEN + len];
    while attrs.len() >= 4 {
        let attr_type = u16::from_be_bytes([attrs[0], attrs[1]]);
        let attr_len = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        let padded = attr_len.div_ceil(4) * 4;
        if attrs.len() < 4 + padded {
            return None;
        }
        let value = &attrs[4..4 + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS {
            return decode_xor_mapped(value, &tx).map(|a| (tx, a));
        }
        attrs = &attrs[4 + padded..];
    }
    None
}

fn decode_xor_mapped(value: &[u8], tx: &TxId) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let port = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
    let mask = xor_mask(tx);
    match (value[1], value.len()) {
        (FAMILY_V4, 8) => {
            let mut o = [0u8; 4];
            for i in 0..4 {
                o[i] = value[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(Ipv4Addr::from(o).into(), port))
        }
        (FAMILY_V6, 20) => {
            let mut o = [0u8; 16];
            for i in 0..16 {
                o[i] = value[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(Ipv6Addr::from(o).into(), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX: TxId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    #[test]
    fn request_round_trip() {
        let req = encode_binding_request(&TX);
        assert!(is_stun(&req));
        assert_eq!(decode_binding_request(&req), Some(TX));
        assert_eq!(decode_binding_response(&req), None);
    }

    #[test]
    fn response_round_trip_v4_and_v6() {
        for addr in ["203.0.113.7:51820", "[2001:db8::1]:443"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let resp = encode_binding_response(&TX, addr);
            assert!(is_stun(&resp));
            assert_eq!(decode_binding_response(&resp), Some((TX, addr)));
            assert_eq!(decode_binding_request(&resp), None);
        }
    }

    #[test]
    fn rfc5769_ipv4_response_vector() {
        // RFC 5769 section 2.2 sample IPv4 response, trimmed to the
        // XOR-MAPPED-ADDRESS attribute (192.0.2.1:32853).
        let tx: TxId = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let mut msg = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
        msg.extend_from_slice(&tx);
        msg.extend_from_slice(&[
            0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
        ]);
        let (got_tx, addr) = decode_binding_response(&msg).unwrap();
        assert_eq!(got_tx, tx);
        assert_eq!(addr, "192.0.2.1:32853".parse().unwrap());
    }

    #[test]
    fn rejects_malformed() {
        assert!(!is_stun(&[0u8; 19]));
        let mut req = encode_binding_request(&TX);
        req[3] = 4; // claims a 4-byte body that is not there
        assert_eq!(decode_binding_request(&req), None);
        let mut resp = encode_binding_response(&TX, "1.2.3.4:5".parse().unwrap());
        resp.truncate(resp.len() - 1);
        assert_eq!(decode_binding_response(&resp), None);
        // WireGuard handshake initiation type byte is never STUN.
        let mut wg = [0u8; 148];
        wg[0] = 1;
        assert!(!is_stun(&wg));
    }
}
