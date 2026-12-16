//! On-wire formats shared by ZenTrust nodes and the edge service.
//!
//! A node uses **one UDP socket** for everything: WireGuard, STUN, sealed
//! discovery pings and relay frames. Sharing the socket is what makes NAT
//! traversal work, because the NAT mapping that STUN and the pings open is the
//! same one WireGuard then uses. [`classify`] tells the four apart by their
//! first bytes; see `docs/spec/protocol.md` for the byte layouts.

pub mod control;
pub mod disco;
pub mod key;
pub mod lock;
pub mod pq;
pub mod relay;
pub mod update;

pub use key::Key32;

/// Leading bytes of every ZenTrust frame: `"ZTR"` plus format version 1.
pub const FRAME_MAGIC: [u8; 4] = *b"ZTR\x01";

/// Frame kinds that follow [`FRAME_MAGIC`].
pub mod frame_kind {
    /// Sealed peer-to-peer discovery message (ping or pong).
    pub const DISCO: u8 = 0x01;
    /// Node to relay: bind my node key to the address this came from.
    pub const RELAY_REGISTER: u8 = 0x02;
    /// Node to relay: forward the payload to the named node.
    pub const RELAY_FORWARD: u8 = 0x03;
    /// Relay to node: payload from the named node.
    pub const RELAY_DELIVER: u8 = 0x04;
}

/// What a datagram received on the shared socket is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datagram {
    /// A WireGuard message (types 1 to 4 with three zero reserved bytes).
    WireGuard,
    /// A STUN message.
    Stun,
    /// A ZenTrust frame of the given kind.
    Frame(u8),
    /// Anything else. Dropped without a reply.
    Unknown,
}

/// Classifies a datagram by its leading bytes without parsing it.
pub fn classify(buf: &[u8]) -> Datagram {
    if buf.len() >= 4 && (1..=4).contains(&buf[0]) && buf[1..4] == [0, 0, 0] {
        Datagram::WireGuard
    } else if zt_stun::is_stun(buf) {
        Datagram::Stun
    } else if buf.len() >= 5 && buf[0..4] == FRAME_MAGIC {
        Datagram::Frame(buf[4])
    } else {
        Datagram::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_each_kind() {
        let mut wg = vec![0u8; 148];
        wg[0] = 1;
        assert_eq!(classify(&wg), Datagram::WireGuard);
        wg[0] = 4;
        assert_eq!(classify(&wg), Datagram::WireGuard);
        wg[2] = 1;
        assert_eq!(classify(&wg), Datagram::Unknown);

        assert_eq!(
            classify(&zt_stun::encode_binding_request(&[7; 12])),
            Datagram::Stun
        );
        assert_eq!(
            classify(&relay::encode_forward(&Key32([9; 32]), b"")),
            Datagram::Frame(frame_kind::RELAY_FORWARD)
        );
        assert_eq!(classify(b"ZTR"), Datagram::Unknown);
        assert_eq!(classify(&[]), Datagram::Unknown);
    }
}
