//! Port mapping for the node's UDP port (`zt_portmap`), with its sockets
//! kept off the tunnel (see `bypass`).

use tokio::sync::watch;
pub use zt_portmap::{Mapping, PortMapping, candidate, default_gateway};

fn outside_the_tunnel() {
    zt_portmap::keep_off_tunnel(crate::bypass::exclude);
}

/// Keeps a mapping for the UDP port `internal_port` while `tx` has
/// receivers, and publishes it (or `None`) there.
pub fn spawn(
    mode: PortMapping,
    internal_port: u16,
    tx: watch::Sender<Option<Mapping>>,
) -> Option<tokio::task::JoinHandle<()>> {
    outside_the_tunnel();
    zt_portmap::spawn(mode, zt_portmap::Transport::Udp, internal_port, tx)
}

/// What the router offers, for `zt-node netcheck`.
pub async fn probe() -> Vec<(&'static str, Result<String, String>)> {
    outside_the_tunnel();
    zt_portmap::probe().await
}
