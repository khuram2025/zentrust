//! Signalling messages between a node and the coordination service.
//!
//! Phase 0 transport: newline-delimited JSON over TCP. Phase 1 replaces this
//! with the controller's mutually authenticated TLS stream and a signed
//! network map; the message shapes are kept close to what that needs.

use crate::Key32;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};

/// What a node publishes about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Human-readable device name.
    pub name: String,
    /// WireGuard public key. Also the node's id on the relay.
    pub wg_key: Key32,
    /// Discovery public key.
    pub disco_key: Key32,
    /// Overlay address.
    pub overlay_ip: Ipv4Addr,
    /// Addresses where the node may be reachable: local interface
    /// addresses plus the reflexive address STUN reported.
    pub candidates: Vec<SocketAddr>,
}

/// Node to coordinator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// First message on a connection.
    Hello {
        /// The node's description.
        node: NodeInfo,
    },
    /// The node's candidate addresses changed (for example a new public IP).
    Candidates {
        /// The new full candidate list.
        candidates: Vec<SocketAddr>,
    },
}

/// Coordinator to node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    /// The complete set of peers this node may talk to.
    Peers {
        /// Peer descriptions, excluding the receiving node.
        peers: Vec<NodeInfo>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_shape_is_stable() {
        let node = NodeInfo {
            name: "a".into(),
            wg_key: Key32([1; 32]),
            disco_key: Key32([2; 32]),
            overlay_ip: "100.64.0.1".parse().unwrap(),
            candidates: vec!["10.0.1.2:41641".parse().unwrap()],
        };
        let s = serde_json::to_string(&ClientMsg::Hello { node: node.clone() }).unwrap();
        assert!(s.starts_with(r#"{"type":"hello","node":{"name":"a","wg_key":"AQEB"#));
        let back: ClientMsg = serde_json::from_str(&s).unwrap();
        assert_eq!(back, ClientMsg::Hello { node });
        assert!(
            serde_json::from_str::<ClientMsg>(r#"{"type":"hello","node":{"wg_key":"short"}}"#)
                .is_err()
        );
    }
}
