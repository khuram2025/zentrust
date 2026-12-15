//! `zt-edge`: STUN, relay and Phase 0 signalling in one process.

use anyhow::{Context, Result};
use clap::Parser;
use std::net::SocketAddr;
use tokio::net::{TcpListener, UdpSocket};
use tracing::info;

#[derive(Parser, Debug)]
#[command(version, about = "ZenTrust edge: STUN + relay + signalling (Phase 0)")]
struct Args {
    /// UDP address for STUN and relay.
    #[arg(long, default_value = "0.0.0.0:3478")]
    udp: SocketAddr,
    /// TCP address for signalling.
    #[arg(long, default_value = "0.0.0.0:7000")]
    tcp: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let udp = UdpSocket::bind(args.udp)
        .await
        .with_context(|| format!("binding UDP {}", args.udp))?;
    let tcp = TcpListener::bind(args.tcp)
        .await
        .with_context(|| format!("binding TCP {}", args.tcp))?;
    info!(udp = %args.udp, tcp = %args.tcp, "edge listening");
    tokio::select! {
        r = zt_edge::serve(udp, tcp) => r,
        _ = tokio::signal::ctrl_c() => { info!("shutting down"); Ok(()) }
    }
}
