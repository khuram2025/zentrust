//! `zt-node`: enrols a device and joins the mesh as a TUN interface.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};
use zt_node::control::{self, Enrolment, Stopped};
use zt_node::keys::DeviceKeys;
use zt_node::node::{self, NodeConfig, OVERLAY_MTU};
use zt_node::os;
use zt_wire::control::EnrolMethod;

#[cfg(windows)]
const DEFAULT_STATE: &str = r"C:\ProgramData\ZenTrust";
#[cfg(target_os = "macos")]
const DEFAULT_STATE: &str = "/Library/Application Support/ZenTrust";
#[cfg(not(any(windows, target_os = "macos")))]
const DEFAULT_STATE: &str = "/var/lib/zentrust-node";

/// macOS only has `utunN` interfaces; an empty name takes the next free one.
#[cfg(target_os = "macos")]
const DEFAULT_TUN: &str = "";
#[cfg(not(target_os = "macos"))]
const DEFAULT_TUN: &str = "zt0";

#[derive(Parser, Debug)]
#[command(version, about = "ZenTrust node")]
struct Args {
    /// Keys, enrolment and cached map.
    #[arg(long, global = true, default_value = DEFAULT_STATE)]
    state_dir: PathBuf,
    /// Seal the key file to this TPM 2.0 (TCTI string, for example
    /// `device:/dev/tpmrm0`). Requires a build with `--features tpm`.
    #[arg(long, global = true)]
    tpm: Option<String>,
    /// Local control socket (Unix) or named pipe (Windows).
    #[arg(long, global = true, default_value = zt_node::ipc::default_path())]
    control_socket: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Enrol this device with a controller.
    Enrol {
        /// Device API URL, for example https://zentrust.example.com:8443.
        #[arg(long)]
        controller: String,
        /// The controller's key pin, as its console shows it (sha256/...).
        #[arg(long)]
        pin: String,
        /// Enrol a server with a setup key.
        #[arg(long, conflicts_with = "user")]
        setup_key: Option<String>,
        /// Enrol as this user (prompts for password and code). Without
        /// --setup-key or --user, the device shows a code to enter in the
        /// console, where you can sign in with SSO or a passkey.
        #[arg(long)]
        user: Option<String>,
        /// Device name. Defaults to the host name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Join the mesh.
    Up {
        /// Local UDP port (0 picks one).
        #[arg(long, default_value_t = 41641)]
        port: u16,
        /// TUN interface name (macOS: utunN, or empty for the next free one).
        #[arg(long, default_value = DEFAULT_TUN)]
        tun_name: String,
        /// Status JSON written every second. Defaults to status.json in the
        /// state directory.
        #[arg(long)]
        status_file: Option<PathBuf>,
        /// Do not advertise local interface addresses.
        #[arg(long)]
        no_local_candidates: bool,
        /// Never use a direct path (diagnostics).
        #[arg(long)]
        relay_only: bool,
        /// Offer to route this network for other devices (repeat for
        /// several). An administrator must approve each route. Linux only.
        #[arg(long = "advertise-route")]
        advertise_routes: Vec<zt_policy::Ipv4Net>,
        /// Do not configure split DNS for the mesh domain.
        #[arg(long)]
        no_dns: bool,
        /// Do not download client updates the administrator offers.
        #[arg(long)]
        no_auto_update: bool,
    },
    /// Print the status the running node last wrote.
    Status,
    /// Install the staged client update after checking its signature,
    /// version and file again (run as root by zentrust-update.service).
    ApplyUpdate,
}

#[cfg(feature = "tpm")]
fn load_keys(path: &Path, tpm: Option<&str>) -> Result<DeviceKeys> {
    match tpm {
        Some(tcti) => {
            let mut t = zt_keystore::tpm::TpmSealer::open(tcti)?;
            info!(%tcti, "device keys sealed to TPM");
            DeviceKeys::load_or_create_with(path, Some(&mut t))
        }
        None => DeviceKeys::load_or_create(path),
    }
}

#[cfg(not(feature = "tpm"))]
fn load_keys(path: &Path, tpm: Option<&str>) -> Result<DeviceKeys> {
    if tpm.is_some() {
        anyhow::bail!("this build has no TPM support; rebuild with --features tpm");
    }
    DeviceKeys::load_or_create(path)
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .ok()
        .or_else(|| command_line("hostname", &["-s"]))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "device".into())
}

fn command_line(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn os_description() -> String {
    let base = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    #[cfg(target_os = "linux")]
    if let Ok(s) = std::fs::read_to_string("/etc/os-release")
        && let Some(line) = s.lines().find(|l| l.starts_with("PRETTY_NAME="))
    {
        return format!("{} ({base})", line[12..].trim_matches('"'));
    }
    #[cfg(target_os = "macos")]
    if let Some(v) = command_line("sw_vers", &["-productVersion"]) {
        return format!("macOS {v} ({base})");
    }
    base
}

struct UpOpts {
    port: u16,
    tun_name: String,
    status_file: Option<PathBuf>,
    no_local_candidates: bool,
    relay_only: bool,
    advertise_routes: Vec<zt_policy::Ipv4Net>,
    no_dns: bool,
    no_auto_update: bool,
}

async fn run_up(args: &Args, o: UpOpts) -> Result<()> {
    let UpOpts {
        port,
        tun_name,
        status_file,
        no_local_candidates,
        relay_only,
        advertise_routes,
        no_dns,
        no_auto_update,
    } = o;
    let enr = Enrolment::load(&args.state_dir)?;
    let overlay_net = enr.overlay_net;
    let keys = load_keys(&args.state_dir.join("node.key"), args.tpm.as_deref())?;
    let mut builder = tun_rs::DeviceBuilder::new();
    if !tun_name.is_empty() {
        builder = builder.name(&tun_name);
    }
    let dev = builder
        .ipv4(enr.overlay_ip, enr.overlay_net.prefix_len(), None)
        .mtu(OVERLAY_MTU)
        .build_async()
        .context("creating TUN device (needs root or CAP_NET_ADMIN)")?;
    let tun_name = dev.name().unwrap_or(tun_name);
    let tun_name = tun_name.as_str();
    let dev = Arc::new(dev);
    info!(name = %tun_name, ip = %enr.overlay_ip, "TUN device up");

    let cfg = NodeConfig {
        name: enr.name.clone(),
        listen: SocketAddr::from(([0, 0, 0, 0], port)),
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: !no_local_candidates,
        relay_only,
        status_file: Some(status_file.unwrap_or_else(|| args.state_dir.join("status.json"))),
    };
    let mut handle = node::spawn(cfg).await?;
    let ipc_path = args.control_socket.clone();
    let ipc_status = handle.status.clone();
    let ipc_task = tokio::spawn(async move {
        if let Err(e) = zt_node::ipc::serve(&ipc_path, ipc_status).await {
            warn!(error = %e, "local control socket unavailable; `zt-node status` falls back to the status file");
        }
    });
    let control = tokio::spawn(control::run(
        enr,
        keys.identity_secret,
        handle.candidates.clone(),
        handle.control.clone(),
        Some(args.state_dir.join("map.json")),
        advertise_routes.clone(),
        (!no_auto_update).then(|| {
            zt_node::updater::UpdaterConfig::for_this_build(args.state_dir.join("updates"))
        }),
    ));

    let gateway = !advertise_routes.is_empty();
    if gateway {
        os::enable_gateway(tun_name, overlay_net, &advertise_routes);
    }
    // keep operating system routes and split DNS in step with the map
    let mut routes_rx = handle.routes.clone();
    let mut dns_rx = handle.dns_domain.clone();
    let tun_os = tun_name.to_string();
    let os_task = tokio::spawn(async move {
        let mut current: Vec<zt_policy::Ipv4Net> = Vec::new();
        let mut domain: Option<String> = None;
        loop {
            let want = routes_rx.borrow_and_update().clone();
            if want != current {
                let (t, old, new) = (tun_os.clone(), current.clone(), want.clone());
                let _ = tokio::task::spawn_blocking(move || os::sync_routes(&t, &old, &new)).await;
                current = want;
            }
            let d = if no_dns {
                None
            } else {
                dns_rx.borrow_and_update().clone()
            };
            if d != domain {
                let (t, dd) = (tun_os.clone(), d.clone());
                let _ = tokio::task::spawn_blocking(move || os::set_dns(&t, dd.as_deref())).await;
                domain = d;
            }
            tokio::select! {
                r = routes_rx.changed() => if r.is_err() { break },
                r = dns_rx.changed() => if r.is_err() { break },
            }
        }
    });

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

    let result = tokio::select! {
        r = control => {
            if let Ok(Stopped::Revoked) = r {
                Err(anyhow::anyhow!("this device was revoked by an administrator; enrol it again to rejoin"))
            } else {
                Err(anyhow::anyhow!("control loop stopped"))
            }
        }
        _ = zt_node::os::shutdown_signal() => {
            info!("shutting down");
            Ok(())
        }
    };
    os_task.abort();
    ipc_task.abort();
    #[cfg(unix)]
    let _ = std::fs::remove_file(&args.control_socket);
    if !no_dns {
        os::set_dns(tun_name, None);
    }
    if gateway {
        os::disable_gateway();
    }
    result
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
    match &args.cmd {
        Cmd::Enrol {
            controller,
            pin,
            setup_key,
            user,
            name,
        } => {
            if args.state_dir.join("enrolment.json").exists() {
                anyhow::bail!(
                    "{} already holds an enrolment; remove it to enrol again",
                    args.state_dir.display()
                );
            }
            std::fs::create_dir_all(&args.state_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&args.state_dir, std::fs::Permissions::from_mode(0o700))?;
            }
            let auth = match (setup_key, user) {
                (Some(k), None) => EnrolMethod::SetupKey { key: k.clone() },
                (None, Some(u)) => {
                    let password = rpassword::prompt_password(format!("Password for {u}: "))?;
                    let code = prompt("Authenticator code (blank if none): ")?;
                    EnrolMethod::Password {
                        username: u.clone(),
                        password,
                        totp: (!code.is_empty()).then_some(code),
                    }
                }
                (None, None) => EnrolMethod::Browser,
                _ => anyhow::bail!("give --setup-key or --user, not both"),
            };
            let keys = load_keys(&args.state_dir.join("node.key"), args.tpm.as_deref())?;
            let name = name.clone().unwrap_or_else(hostname);
            let console = controller.clone();
            let enr = control::enrol(
                controller,
                pin,
                &keys,
                &name,
                &os_description(),
                auth,
                |p| {
                    println!();
                    println!(
                        "  To add this device, sign in to the ZenTrust console, open My devices,"
                    );
                    println!("  choose Add a device and enter this code:");
                    println!();
                    println!("      {}", p.code);
                    println!();
                    println!(
                        "  The code is valid for 15 minutes. Waiting... (controller {console})"
                    );
                },
            )
            .await?;
            enr.save(&args.state_dir)?;
            println!(
                "enrolled {} as {} ({})",
                enr.name, enr.overlay_ip, enr.device_id
            );
            Ok(())
        }
        Cmd::Up {
            port,
            tun_name,
            status_file,
            no_local_candidates,
            relay_only,
            advertise_routes,
            no_dns,
            no_auto_update,
        } => {
            run_up(
                &args,
                UpOpts {
                    port: *port,
                    tun_name: tun_name.clone(),
                    status_file: status_file.clone(),
                    no_local_candidates: *no_local_candidates,
                    relay_only: *relay_only,
                    advertise_routes: advertise_routes.clone(),
                    no_dns: *no_dns,
                    no_auto_update: *no_auto_update,
                },
            )
            .await
        }
        Cmd::ApplyUpdate => {
            let m = zt_node::updater::apply(
                &args.state_dir.join("updates"),
                &zt_wire::update::release_keys(),
                env!("CARGO_PKG_VERSION"),
            )?;
            println!("installed {} {}", m.product, m.version);
            Ok(())
        }
        Cmd::Status => {
            use zt_node::ipc::{Reply, Request};
            match zt_node::ipc::request(&args.control_socket, &Request::Status).await {
                Ok(Reply::Status(s)) => {
                    println!("{}", serde_json::to_string_pretty(&s)?);
                    return Ok(());
                }
                Ok(Reply::Error(e)) => anyhow::bail!("the node refused: {e}"),
                Err(e) => warn!(error = %e, "control socket; reading the status file instead"),
            }
            let p = args.state_dir.join("status.json");
            let s = std::fs::read_to_string(&p)
                .with_context(|| format!("reading {} (is the node running?)", p.display()))?;
            println!("{s}");
            Ok(())
        }
    }
}
