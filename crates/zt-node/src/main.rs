//! `zt-node`: joins the mesh and exposes it as a TUN interface.

use anyhow::{Context, Result};
use clap::Parser;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{info, warn};
use zt_node::keys::DeviceKeys;
use zt_node::node::{self, NodeConfig, OVERLAY_MTU};

#[derive(Parser, Debug)]
#[command(version, about = "ZenTrust node (Phase 0 spike)")]
struct Args {
    /// Device name shown to peers.
    #[arg(long)]
    name: String,
    /// Overlay IPv4 address (100.64.0.0/10).
    #[arg(long)]
    ip: Ipv4Addr,
    /// Edge host: STUN and relay on UDP, signalling on TCP.
    #[arg(long)]
    edge: std::net::IpAddr,
    /// Edge UDP port.
    #[arg(long, default_value_t = 3478)]
    edge_udp_port: u16,
    /// Edge TCP signalling port.
    #[arg(long, default_value_t = 7000)]
    edge_tcp_port: u16,
    /// Local UDP port (0 picks one).
    #[arg(long, default_value_t = 41641)]
    port: u16,
    /// Key file. Created with mode 0600 if missing.
    #[arg(long)]
    key_file: PathBuf,
    /// Status JSON written every second.
    #[arg(long)]
    status_file: Option<PathBuf>,
    /// TUN interface name.
    #[arg(long, default_value = "zt0")]
    tun_name: String,
    /// Do not advertise local interface addresses.
    #[arg(long)]
    no_local_candidates: bool,
    /// Never use a direct path (diagnostics).
    #[arg(long)]
    relay_only: bool,
    /// Seal the key file to this TPM 2.0 (TCTI string, for example
    /// `device:/dev/tpmrm0`). Requires a build with `--features tpm`.
    #[arg(long)]
    tpm: Option<String>,
}

#[cfg(feature = "tpm")]
fn load_keys(args: &Args) -> Result<DeviceKeys> {
    match &args.tpm {
        Some(tcti) => {
            let mut tpm = zt_keystore::tpm::TpmSealer::open(tcti)?;
            info!(%tcti, "device keys sealed to TPM");
            DeviceKeys::load_or_create_with(&args.key_file, Some(&mut tpm))
        }
        None => DeviceKeys::load_or_create(&args.key_file),
    }
}

#[cfg(not(feature = "tpm"))]
fn load_keys(args: &Args) -> Result<DeviceKeys> {
    if args.tpm.is_some() {
        anyhow::bail!("this build has no TPM support; rebuild with --features tpm");
    }
    DeviceKeys::load_or_create(&args.key_file)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let keys = load_keys(&args)?;

    let dev = tun_rs::DeviceBuilder::new()
        .name(&args.tun_name)
        .ipv4(args.ip, 10, None)
        .mtu(OVERLAY_MTU)
        .build_async()
        .context("creating TUN device (needs root or CAP_NET_ADMIN)")?;
    let dev = Arc::new(dev);
    info!(name = %args.tun_name, ip = %args.ip, "TUN device up");

    let cfg = NodeConfig {
        name: args.name,
        overlay_ip: args.ip,
        listen: SocketAddr::from(([0, 0, 0, 0], args.port)),
        edge_udp: SocketAddr::new(args.edge, args.edge_udp_port),
        edge_tcp: SocketAddr::new(args.edge, args.edge_tcp_port),
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: !args.no_local_candidates,
        relay_only: args.relay_only,
        status_file: args.status_file,
    };
    let mut handle = node::spawn(cfg).await?;

    let reader = dev.clone();
    let from_os = handle.from_os.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match reader.recv(&mut buf).await {
                Ok(n) => {
                    if from_os.send(buf[..n].to_vec()).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    warn!(error = %e, "TUN read failed");
                    return;
                }
            }
        }
    });
    let writer = dev.clone();
    tokio::spawn(async move {
        while let Some(pkt) = handle.to_os.recv().await {
            if let Err(e) = writer.send(&pkt).await {
                warn!(error = %e, "TUN write failed");
            }
        }
    });

    tokio::signal::ctrl_c().await?;
    info!("shutting down");
    Ok(())
}
