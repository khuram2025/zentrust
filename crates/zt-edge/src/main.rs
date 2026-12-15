//! `zt-edge`: STUN and relay. Runs beside the controller or alone in a DMZ.

use anyhow::{Context, Result};
use clap::Parser;
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tracing::info;
use zt_wire::Key32;

#[derive(Parser, Debug)]
#[command(version, about = "ZenTrust edge: STUN and relay")]
struct Args {
    /// UDP address for STUN and relay.
    #[arg(long, default_value = "0.0.0.0:3478")]
    udp: SocketAddr,
    /// The controller's map key (base64), as `zt-controller` prints it.
    /// Relay registrations must carry a token signed with it.
    #[arg(long, env = "ZT_MAP_KEY")]
    map_key: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let udp = UdpSocket::bind(args.udp)
        .await
        .with_context(|| format!("binding UDP {}", args.udp))?;
    let map_key = Key32::from_base64(&args.map_key).context("--map-key is not a base64 key")?;
    info!(udp = %args.udp, "edge listening");
    tokio::select! {
        r = zt_edge::serve_udp(udp, map_key) => r,
        _ = zt_edge::shutdown_signal() => { info!("shutting down"); Ok(()) }
    }
}
