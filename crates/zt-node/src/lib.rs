//! ZenTrust node library.
//!
//! - [`control`]: enrolment and the control channel to the controller.
//! - [`node`]: the runtime that owns the shared UDP socket, the WireGuard
//!   sessions, discovery, STUN, the relay client and the packet filter.
//! - [`path`]: sans-IO path selection per peer (direct or relay).
//! - [`keys`]: device key storage, optionally sealed to a TPM.

pub mod control;
pub mod keys;
pub mod node;
pub mod path;

pub use node::{MeshState, NodeConfig, NodeHandle, PeerStatus, Status, Update};
