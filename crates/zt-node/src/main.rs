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
use zt_node::portmap::PortMapping;
use zt_node::{lockdown, os};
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
    /// Seal the key file to this TPM 2.0. Linux: a TCTI string, for example
    /// `device:/dev/tpmrm0` (needs a build with `--features tpm`). Windows:
    /// `platform` (the TPM through CNG) or `software` (tests).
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
        /// Read a one-time key from the input stream instead of the command line.
        #[arg(long,conflicts_with_all=["setup_key","user"])]
        setup_key_stdin: bool,
        /// Enrol as this user (prompts for password and code). Without
        /// --setup-key or --user, the device shows a code to enter in the
        /// console, where you can sign in with SSO or a passkey.
        #[arg(long)]
        user: Option<String>,
        /// Device name. Defaults to the host name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Request network membership from the enrolled controller.
    Join { network_id: String },
    /// Join with an ID or a private invitation read from standard input.
    Connect {
        /// Verify an ID through the managed loopback bridge, using the directory pin.
        #[arg(long)]
        bridge_pin: Option<String>,
        #[arg(long, requires = "bridge_pin")]
        bridge_port: Option<u16>,
    },
    /// Join the mesh.
    Up {
        /// Local UDP port (0 picks one).
        #[arg(long, default_value_t = 41641)]
        port: u16,
        /// TUN interface name (macOS: utunN, or empty for the next free one).
        #[arg(long, default_value = DEFAULT_TUN)]
        tun_name: String,
        /// Bind Windows Connect to the approved membership NICs only.
        #[arg(long)]
        primary_network: Option<String>,
        /// Status JSON written every second. Defaults to status.json in the
        /// state directory.
        #[arg(long)]
        status_file: Option<PathBuf>,
        /// Do not advertise local interface addresses.
        #[arg(long)]
        no_local_candidates: bool,
        /// Ask the local router to forward a public UDP port to this node
        /// (PCP, NAT-PMP or UPnP), so peers behind other NATs can reach it
        /// directly. `off` never asks.
        #[arg(long, value_enum, default_value_t = PortMapping::Auto)]
        port_mapping: PortMapping,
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
        /// Send internet traffic through this exit gateway (a device that
        /// advertises 0.0.0.0/0; a rule must allow 0.0.0.0/0 to it). While
        /// it is unreachable, internet traffic stops rather than leaking.
        /// Linux and Windows.
        #[arg(long)]
        exit_node: Option<String>,
        /// While connected, refuse traffic to and from the local network
        /// (private, link-local and multicast addresses) outside the mesh.
        /// The mesh, DHCP, local DNS and public addresses keep working.
        /// Linux and Windows.
        #[arg(long)]
        lan_lockdown: bool,
        /// Never let traffic for the mesh (or, with --exit-node, for the
        /// internet) leave outside the tunnel, even while the client is
        /// stopped, has crashed or the machine is booting. Stays on until
        /// `zt-node lockdown off` or a start without this flag. Linux and
        /// Windows.
        #[arg(long)]
        kill_switch: bool,
        /// Run under the Windows service control manager (set by the
        /// installer's service registration).
        #[arg(long, hide = true)]
        windows_service: bool,
    },
    /// Print the running node's status (JSON, the stable format for
    /// scripts; --text for people).
    Status {
        /// Readable text instead of JSON.
        #[arg(long)]
        text: bool,
    },
    /// List the peers this device may reach and how it reaches them.
    Peers,
    /// Check the controller, UDP to the edge, the NAT and router port
    /// mapping, and explain how this device will connect. Changes nothing.
    Netcheck,
    /// Print the version and the platform this client takes updates for,
    /// such as `0.0.5 linux-x86_64-rpm`.
    Version,
    /// The LAN lockdown and kill switch while no client runs (root or an
    /// administrator).
    Lockdown {
        #[command(subcommand)]
        action: LockdownCmd,
    },
    /// Install the staged client update after checking its signature,
    /// version and file again (run as root by zentrust-update.service).
    ApplyUpdate,
    /// Read one Connect feed object over the enrolled, pinned mTLS session.
    ConnectFeed {
        #[arg(value_parser = ["release.json", "release.sig", "agent.msi"])]
        file: String,
    },
}

#[derive(Subcommand, Debug)]
enum LockdownCmd {
    /// Re-apply the saved kill switch (zentrust-killswitch.service runs
    /// this at boot, before the network comes up; on Windows the filters
    /// survive reboots by themselves).
    Restore,
    /// Remove the kill switch and the LAN lockdown.
    Off,
    /// Show which protections are in place.
    Status,
}

#[cfg(all(feature = "tpm", not(windows)))]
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

/// Windows: `--tpm platform` seals the key file with a TPM-resident key
/// (CNG Platform Crypto Provider); `--tpm software` uses the software
/// provider instead, for tests on machines without a TPM.
#[cfg(windows)]
fn load_keys(path: &Path, tpm: Option<&str>) -> Result<DeviceKeys> {
    use zt_keystore::cng::{Cng, KEY_NAME, Provider};
    let provider = match tpm {
        None => return DeviceKeys::load_or_create(path),
        Some("platform" | "tpm") => Provider::Tpm,
        Some("software") => Provider::Software,
        Some(o) => anyhow::bail!("--tpm on Windows is platform or software, not {o}"),
    };
    let mut s = Cng::open(provider, KEY_NAME)?;
    info!(?provider, "device keys sealed with a CNG key");
    DeviceKeys::load_or_create_with(path, Some(&mut s))
}

#[cfg(all(not(feature = "tpm"), not(windows)))]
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
    primary_network: Option<String>,
    port: u16,
    tun_name: String,
    status_file: Option<PathBuf>,
    no_local_candidates: bool,
    port_mapping: PortMapping,
    relay_only: bool,
    advertise_routes: Vec<zt_policy::Ipv4Net>,
    no_dns: bool,
    no_auto_update: bool,
    exit_node: Option<String>,
    lan_lockdown: bool,
    kill_switch: bool,
}

/// How soon a protection that could not be put in place is tried again.
const LOCKDOWN_RETRY: std::time::Duration = std::time::Duration::from_secs(10);

/// What the kill switch and LAN lockdown need from the system.
const NEEDS: &str = if cfg!(windows) {
    "needs an administrator and the Base Filtering Engine service"
} else {
    "needs ip, nft and CAP_NET_ADMIN"
};

// A name alone cannot prove that an adapter belongs to this running node.
// Hold its native handle during route reconciliation, never between passes.
type OwnedAdapters =
    Arc<std::sync::Mutex<std::collections::BTreeMap<String, std::sync::Weak<tun_rs::AsyncDevice>>>>;
type NicRoutes = std::collections::BTreeMap<String, Vec<zt_policy::Ipv4Net>>;

#[cfg(windows)]
fn reconcile_memberships(
    owned: &OwnedAdapters,
    mut actual: NicRoutes,
    goal: NicRoutes,
) -> NicRoutes {
    let Ok(mut handles) = owned.lock() else {
        return actual;
    };
    handles.retain(|_, dev| dev.strong_count() > 0);
    let live: std::collections::BTreeMap<_, _> = handles
        .iter()
        .filter_map(|(name, ptr)| {
            let dev = ptr.upgrade()?;
            let index = dev.if_index().ok()?;
            Some((name.clone(), (dev, index)))
        })
        .collect();
    drop(handles);
    let Ok(table) = zt_winsys::net::routes(false) else {
        return actual;
    };
    // An adapter that disappeared also lost its active-store routes.
    // Remove withdrawals before assigning a prefix to a different interface.
    actual.retain(|name, prefixes| {
        let Some((_, index)) = live.get(name) else {
            return false;
        };
        prefixes.retain(|net| {
            table.iter().any(|r| {
                r.if_index == *index
                    && r.prefix_len == net.prefix_len()
                    && r.prefix == std::net::IpAddr::V4(net.addr())
            })
        });
        let keep: Vec<_> = prefixes
            .iter()
            .copied()
            .filter(|p| goal.get(name).is_some_and(|ns| ns.contains(p)))
            .collect();
        if keep != *prefixes {
            *prefixes = os::sync_routes(&index.to_string(), prefixes, &keep);
        }
        goal.contains_key(name) || !prefixes.is_empty()
    });
    for (name, prefixes) in goal {
        let Some((_, index)) = live.get(&name) else {
            continue;
        };
        let wanted: Vec<_> = prefixes
            .into_iter()
            .filter(|net| {
                !table.iter().any(|r| {
                    if r.if_index == *index || r.prefix_len == 0 {
                        return false;
                    }
                    match r.prefix {
                        std::net::IpAddr::V4(addr) => zt_policy::Ipv4Net::new(addr, r.prefix_len)
                            .is_some_and(|other| net.overlaps(&other)),
                        _ => false,
                    }
                })
            })
            .collect();
        let installed = actual.entry(name).or_default();
        if *installed != wanted {
            *installed = os::sync_routes(&index.to_string(), installed, &wanted);
        }
    }
    actual
}

#[cfg(not(windows))]
fn reconcile_memberships(_: &OwnedAdapters, _: NicRoutes, _: NicRoutes) -> NicRoutes {
    NicRoutes::new()
}

/// The mesh interface, or the virtual adapter of one network.
struct Adapter {
    device: Arc<tun_rs::AsyncDevice>,
    /// Reads what the system sends to a network's adapter.
    reader: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Adapter {
    fn drop(&mut self) {
        if let Some(r) = &self.reader {
            r.abort();
        }
    }
}

impl zt_node::deliver::Port for Adapter {
    async fn send(&self, pkt: &[u8]) -> std::io::Result<()> {
        self.device.send(pkt).await.map(|_| ())
    }

    fn stopped(&self) -> bool {
        self.reader.as_ref().is_some_and(|r| r.is_finished())
    }

    async fn close(mut self) {
        // the reader holds the device too: the adapter is gone only once
        // both let go of it
        if let Some(r) = self.reader.take() {
            r.abort();
            let _ = r.await;
        }
        let _ = tokio::task::spawn_blocking(move || drop(self)).await;
    }
}

/// Opens the virtual adapter of network `id`. What the system sends to it
/// goes to `uplink`.
async fn open_adapter(
    id: String,
    (addr, net): zt_node::deliver::Lease,
    uplink: tokio::sync::mpsc::Sender<Vec<u8>>,
    native: bool,
    owned: OwnedAdapters,
) -> Result<Adapter> {
    anyhow::ensure!(
        net.contains(addr)
            && addr.is_private()
            && (16..=29).contains(&net.prefix_len())
            && id.len() == 16
            && id.bytes().all(|v| v.is_ascii_hexdigit()),
        "invalid lease"
    );
    let name = format!("{}{}", node::ADAPTER_PREFIX, &id[..12]);
    // creating an adapter blocks, on Windows for up to seconds
    let runtime = tokio::runtime::Handle::current();
    let device = tokio::task::spawn_blocking(move || -> Result<_> {
        let _runtime = runtime.enter();
        #[cfg(windows)]
        {
            let routes = zt_node::deliver::system_routes().context("reading connected networks")?;
            if let Some(route) = zt_node::deliver::conflict(net, routes) {
                anyhow::bail!("local route conflict with {route}");
            }
        }
        Ok(tun_rs::DeviceBuilder::new()
            .name(&name)
            .ipv4(addr, net.prefix_len(), None)
            .mtu(OVERLAY_MTU)
            .build_async()?)
    })
    .await??;
    let device = Arc::new(device);
    if native {
        owned
            .lock()
            .map_err(|_| anyhow::anyhow!("adapter registry unavailable"))?
            .insert(
                format!("{}{}", node::ADAPTER_PREFIX, &id[..12]),
                Arc::downgrade(&device),
            );
    }
    let input = device.clone();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = input.recv(&mut buf).await {
            if n < 20
                || buf[0] >> 4 != 4
                || buf[12..16] != addr.octets()
                || (!native
                    && !net.contains(std::net::Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19])))
            {
                continue;
            }
            if uplink.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
        }
    });
    Ok(Adapter {
        device,
        reader: Some(reader),
    })
}

async fn run_up(args: &Args, o: UpOpts, stop: impl std::future::Future<Output = ()>) -> Result<()> {
    let UpOpts {
        primary_network,
        port,
        tun_name,
        status_file,
        no_local_candidates,
        port_mapping,
        relay_only,
        advertise_routes,
        no_dns,
        no_auto_update,
        exit_node,
        lan_lockdown,
        kill_switch,
    } = o;
    let enr = Enrolment::load(&args.state_dir)?;
    let overlay_net = enr.overlay_net;
    let keys = load_keys(&args.state_dir.join("node.key"), args.tpm.as_deref())?;
    let reach = Arc::new(zt_node::reach::Reach::for_enrolment(&enr, &args.state_dir));
    #[cfg(windows)]
    tokio::spawn(control::report_inventory(
        enr.clone(),
        keys.identity_secret,
        reach.clone(),
    ));
    if (lan_lockdown || kill_switch) && !cfg!(any(target_os = "linux", windows)) {
        anyhow::bail!("--lan-lockdown and --kill-switch are only supported on Linux and Windows");
    }
    // The kill switch closes before anything else happens. It keeps the
    // networks saved by the last run until the first map says which
    // networks the mesh routes now.
    let state_dir = args.state_dir.clone();
    let kill = if kill_switch {
        let saved = lockdown::KillSwitch::load(&state_dir);
        let carried: Vec<zt_policy::Ipv4Net> =
            saved.as_ref().map(|k| k.nets.clone()).unwrap_or_default();
        let k = lockdown::KillSwitch::new(overlay_net, &carried, exit_node.is_some());
        if !lockdown::apply(&state_dir, saved.as_ref(), &k) {
            anyhow::bail!("could not set up the kill switch ({NEEDS}); not starting");
        }
        info!(nets = ?k.nets, exit = k.exit, "kill switch on");
        Some(k)
    } else {
        // One left by an earlier run, or required by the administrator:
        // it stays until the first map (cached or fresh) says whether the
        // administrator requires it, so a restart opens no gap.
        lockdown::KillSwitch::load(&state_dir)
    };
    let native = primary_network.is_some();
    if let Some(id) = primary_network.as_deref() {
        anyhow::ensure!(
            cfg!(windows)
                && id.len() == 16
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && !lan_lockdown
                && !kill_switch
                && kill.is_none()
                && no_dns
                && exit_node.is_none()
                && advertise_routes.is_empty(),
            "membership mode requires a Windows Connect endpoint without gateway or lockdown settings"
        );
    }
    let dev = if native {
        None
    } else {
        let mut builder = tun_rs::DeviceBuilder::new();
        if !tun_name.is_empty() {
            builder = builder.name(&tun_name);
        }
        let dev = builder
            .ipv4(enr.overlay_ip, enr.overlay_net.prefix_len(), None)
            .mtu(OVERLAY_MTU)
            .build_async()
            .context("creating TUN device (needs root or CAP_NET_ADMIN)")?;
        Some(Arc::new(dev))
    };
    let tun_name = dev.as_ref().and_then(|d| d.name().ok()).unwrap_or(tun_name);
    let tun_name = tun_name.as_str();
    zt_node::probe::set_tunnel(tun_name);
    if !native {
        info!(name = %tun_name, ip = %enr.overlay_ip, "TUN device up");
    }
    // Windows: pin the node's own sockets to the physical network before it
    // opens them, and follow the default route as it moves (see `bypass`).
    #[cfg(windows)]
    let bypass_task = if exit_node.is_some() {
        let index = dev
            .as_ref()
            .context("exit requires mesh interface")?
            .if_index()
            .context("reading the tunnel's interface index")?;
        if !zt_node::bypass::start(index) {
            warn!("no default route yet; the exit gateway is used once the network is up");
        }
        Some(tokio::spawn(async {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let _ = tokio::task::spawn_blocking(zt_node::bypass::refresh_default).await;
            }
        }))
    } else {
        None
    };

    let cfg = NodeConfig {
        name: enr.name.clone(),
        listen: SocketAddr::from(([0, 0, 0, 0], port)),
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: !no_local_candidates,
        relay_only,
        edge_udp_blocked: false,
        status_file: Some(status_file.unwrap_or_else(|| args.state_dir.join("status.json"))),
        lock_file: Some(args.state_dir.join("lock.json")),
        exit_node: exit_node.clone(),
        port_mapping,
        // the LAN lockdown is reported once it is in place, below
        lockdown: lockdown::in_force(false, kill_switch),
    };
    let managed = std::env::var_os("ZT_APPLIANCE_ROUTED").is_some();
    let plan = match std::env::var("ZT_APPLIANCE_ROUTED") {
        Ok(json) => zt_node::routed::Routes::parse(&json, &advertise_routes, overlay_net)?,
        Err(std::env::VarError::NotPresent) => Default::default(),
        Err(e) => return Err(e.into()),
    };
    let gateway = !advertise_routes.is_empty();
    if gateway {
        anyhow::ensure!(
            os::enable_gateway(tun_name, overlay_net, &advertise_routes, &plan) || !managed,
            "could not configure gateway forwarding or return routes"
        );
    }
    let handle = node::spawn_profile(cfg, plan, primary_network).await?;
    let udp_port = handle.status.borrow().local_addr.map_or(port, |a| a.port());
    if lan_lockdown {
        if !lockdown::lan_on(tun_name, udp_port) {
            handle.abort();
            anyhow::bail!("could not set up the LAN lockdown ({NEEDS}); not starting");
        }
        handle
            .lockdown_in_force
            .send_replace(lockdown::in_force(true, kill_switch));
    } else {
        // a client that died with the lockdown on left it behind
        lockdown::lan_off();
    }
    let ipc_path = args.control_socket.clone();
    let ipc_status = handle.status.clone();
    let ipc_task = tokio::spawn(async move {
        if let Err(e) = zt_node::ipc::serve(&ipc_path, ipc_status).await {
            warn!(error = %format!("{e:#}"), "local control socket unavailable; `zt-node status` falls back to the status file");
        }
    });
    // relay over TLS to the controller, used only while UDP to the edge is blocked
    tokio::spawn(control::relay_stream(
        enr.clone(),
        keys.identity_secret,
        handle.want_stream.clone(),
        handle.stream.clone(),
        reach.clone(),
    ));
    // copies an earlier update left for its installer (Windows)
    zt_node::updater::tidy(&args.state_dir.join("updates"));
    let control = tokio::spawn(control::run_with_flows(
        enr,
        keys.identity_secret,
        handle.candidates.clone(),
        handle.links.clone(),
        handle.flows.clone(),
        handle.control.clone(),
        Some(args.state_dir.join("map.json")),
        advertise_routes.clone(),
        (!no_auto_update).then(|| {
            zt_node::updater::UpdaterConfig::for_this_build(args.state_dir.join("updates"))
        }),
        reach,
    ));

    if exit_node.is_some() && !os::set_exit(tun_name, true) {
        // Fail closed: the user asked for internet traffic to go through
        // the exit, so do not run with it going anywhere else.
        os::set_exit(tun_name, false);
        anyhow::bail!(
            "could not set up routing through the exit gateway \
             (Linux and Windows only, needs CAP_NET_ADMIN or an administrator); not starting"
        );
    }
    // keep operating system routes and split DNS in step with the map
    let mut routes_rx = handle.routes.clone();
    let mut native_routes = handle.membership.clone();
    let mut dns_rx = handle.dns_domain.clone();
    let mut lockdown_rx = handle.map_lockdown.clone();
    let tun_os = tun_name.to_string();
    let exit = exit_node.is_some();
    // whether the kill switch is set, for what a stop leaves behind
    let kill_on = Arc::new(std::sync::atomic::AtomicBool::new(kill.is_some()));
    let kill_on_task = kill_on.clone();
    // the status reports a protection only once it is in place
    let in_force_tx = handle.lockdown_in_force.clone();
    // A kill switch from the flag was put in place above; one loaded from
    // an earlier run is applied again before it is reported.
    let mut protect = lockdown::Protections::new(
        (lan_lockdown, kill_switch),
        overlay_net,
        exit,
        lan_lockdown,
        kill,
        kill_switch,
    );
    let mut sys = lockdown::Os {
        tun: tun_os.clone(),
        udp_port,
        state_dir: state_dir.clone(),
        exit,
    };
    // asks the task to stop between steps, so a stop never races a change
    // that is half done (a blocking call cannot be aborted)
    let (os_stop_tx, mut os_stop_rx) = tokio::sync::watch::channel(false);
    let offered = advertise_routes.clone();
    let owned = OwnedAdapters::default();
    let route_handles = owned.clone();
    let os_task = tokio::spawn(async move {
        let mut current: Vec<zt_policy::Ipv4Net> = Vec::new();
        let mut by_nic = std::collections::BTreeMap::<String, Vec<zt_policy::Ipv4Net>>::new();
        let mut domain: Option<String> = None;
        loop {
            let want = os::mesh_routes(&routes_rx.borrow_and_update(), &offered);
            let required = lockdown_rx.borrow_and_update().clone();
            let (routes, mut p, mut s) = (want.clone(), protect, sys);
            let Ok((p, s, retry)) = tokio::task::spawn_blocking(move || {
                let retry = p.step(&mut s, &routes, required.as_ref());
                (p, s, retry)
            })
            .await
            else {
                warn!("changing the protections failed; they stay as they are");
                break;
            };
            (protect, sys) = (p, s);
            kill_on_task.store(protect.kill_set(), std::sync::atomic::Ordering::Relaxed);
            let now = protect.in_force();
            in_force_tx.send_if_modified(|v| {
                let changed = *v != now;
                *v = now;
                changed
            });
            if native {
                let desired = native_routes.borrow_and_update().by_interface();
                let goal = desired.clone();
                let handles = route_handles.clone();
                let Ok(updated) = tokio::task::spawn_blocking(move || {
                    reconcile_memberships(&handles, by_nic, goal)
                })
                .await
                else {
                    break;
                };
                by_nic = updated;
                if by_nic == desired {
                    current = want.clone()
                } else {
                    current.clear()
                }
            } else if want != current {
                let (t, old, new) = (tun_os.clone(), current.clone(), want.clone());
                if let Ok(applied) =
                    tokio::task::spawn_blocking(move || os::sync_routes(&t, &old, &new)).await
                {
                    current = applied;
                }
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
                r = native_routes.changed(), if native => if r.is_err() { break },
                r = routes_rx.changed() => if r.is_err() { break },
                r = dns_rx.changed() => if r.is_err() { break },
                r = lockdown_rx.changed() => if r.is_err() { break },
                _ = tokio::time::sleep(LOCKDOWN_RETRY), if retry => {}
                _ = tokio::time::sleep(std::time::Duration::from_secs(2)), if native || current != want => {}
                _ = os_stop_rx.changed() => break,
            }
        }
    });

    if let Some(reader) = dev.clone() {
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
    }
    let mesh = dev.map(|device| Adapter {
        device,
        reader: None,
    });
    let uplink = handle.from_os.clone();
    // Keep ownership of each adapter only during its signed lease.
    tokio::spawn(zt_node::deliver::run(
        handle.to_os,
        handle.adapters.clone(),
        mesh,
        move |id, lease| open_adapter(id, lease, uplink.clone(), native, owned.clone()),
    ));

    let result = tokio::select! {
        r = control => {
            if let Ok(Stopped::Revoked) = r {
                Err(anyhow::anyhow!("this device was revoked by an administrator; enrol it again to rejoin"))
            } else {
                Err(anyhow::anyhow!("control loop stopped"))
            }
        }
        _ = stop => {
            info!("shutting down");
            Ok(())
        }
    };
    let _ = os_stop_tx.send(true);
    if tokio::time::timeout(std::time::Duration::from_secs(60), os_task)
        .await
        .is_err()
    {
        warn!("routes, DNS or protections still changing at stop");
    }
    ipc_task.abort();
    // the LAN lockdown is for while the client runs, whoever asked for it
    lockdown::lan_off();
    if kill_on.load(std::sync::atomic::Ordering::Relaxed) {
        // The exit rules stay, pointing at an exit table that is left with
        // only the kill switch's unreachable default once the tunnel goes.
        info!(
            "the kill switch stays on while the client is stopped; `zt-node lockdown off` removes it"
        );
    } else if exit_node.is_some() {
        os::set_exit(tun_name, false);
    }
    #[cfg(windows)]
    if let Some(t) = bypass_task {
        t.abort();
    }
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

fn log_filter() -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())
}

fn up_opts(cmd: &Cmd) -> Option<UpOpts> {
    match cmd {
        Cmd::Up {
            primary_network,
            port,
            tun_name,
            status_file,
            no_local_candidates,
            port_mapping,
            relay_only,
            advertise_routes,
            no_dns,
            no_auto_update,
            exit_node,
            lan_lockdown,
            kill_switch,
            windows_service: _,
        } => Some(UpOpts {
            primary_network: primary_network.clone(),
            port: *port,
            tun_name: tun_name.clone(),
            status_file: status_file.clone(),
            no_local_candidates: *no_local_candidates,
            port_mapping: *port_mapping,
            relay_only: *relay_only,
            advertise_routes: advertise_routes.clone(),
            no_dns: *no_dns,
            no_auto_update: *no_auto_update,
            exit_node: exit_node.clone(),
            lan_lockdown: *lan_lockdown,
            kill_switch: *kill_switch,
        }),
        _ => None,
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(windows)]
    if let Cmd::Up {
        windows_service: true,
        ..
    } = &args.cmd
    {
        return windows_service_main(args);
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(log_filter())
        .init();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(cli(args))
}

/// The service control manager starts `zt-node.exe up --windows-service`.
/// Logs go to node.log in the state directory, which only SYSTEM and
/// Administrators can read.
#[cfg(windows)]
fn windows_service_main(args: Args) -> Result<()> {
    std::fs::create_dir_all(&args.state_dir)?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(args.state_dir.join("node.log"))?;
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(log))
        .with_env_filter(log_filter())
        .init();
    zt_winsys::service::run(
        "ZenTrust",
        Box::new(move |stop| {
            let opts = up_opts(&args.cmd).ok_or("not an up command")?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            rt.block_on(async {
                let mut stop = std::pin::pin!(stop);
                // installed but not enrolled yet: wait for `zt-node enrol`
                let enrolment = args.state_dir.join("enrolment.json");
                while !enrolment.exists() {
                    tokio::select! {
                        _ = &mut stop => return Ok(()),
                        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                    }
                }
                run_up(&args, opts, async {
                    let _ = stop.await;
                    info!("service stop requested");
                })
                .await
            })
            .map_err(|e| {
                tracing::error!(error = %e, "node stopped");
                e.to_string()
            })
        }),
    )?;
    Ok(())
}

async fn cli(args: Args) -> Result<()> {
    match &args.cmd {
        Cmd::Enrol {
            controller,
            pin,
            setup_key,
            setup_key_stdin,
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
            let input_key = if *setup_key_stdin {
                let mut line = String::new();
                std::io::stdin().lock().read_line(&mut line)?;
                Some(line.trim().to_owned())
            } else {
                None
            };
            let auth = match (input_key.as_ref().or(setup_key.as_ref()), user) {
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
        Cmd::Up { .. } => {
            let opts = up_opts(&args.cmd).expect("an up command");
            run_up(&args, opts, zt_node::os::shutdown_signal()).await
        }
        Cmd::Version => {
            println!(
                "{} {}",
                env!("CARGO_PKG_VERSION"),
                zt_wire::update::this_platform()
            );
            Ok(())
        }
        Cmd::Lockdown { action } => match action {
            LockdownCmd::Restore => {
                if lockdown::restore(&args.state_dir)? {
                    println!("kill switch restored");
                } else {
                    println!("no kill switch saved");
                }
                Ok(())
            }
            LockdownCmd::Off => {
                let kill = lockdown::kill_switch_off(&args.state_dir);
                let lan = lockdown::lan_off();
                if !(kill && lan) {
                    anyhow::bail!(
                        "could not remove the {} ({NEEDS})",
                        match (kill, lan) {
                            (false, false) => "kill switch and the LAN lockdown",
                            (false, true) => "kill switch",
                            _ => "LAN lockdown",
                        }
                    );
                }
                println!("kill switch and LAN lockdown off");
                Ok(())
            }
            LockdownCmd::Status => {
                match lockdown::KillSwitch::load(&args.state_dir) {
                    Some(k) => {
                        let nets: Vec<String> = k.nets.iter().map(|n| n.to_string()).collect();
                        println!(
                            "kill switch: on ({}{})",
                            nets.join(", "),
                            if k.exit {
                                ", internet through the exit"
                            } else {
                                ""
                            }
                        );
                    }
                    None => println!("kill switch: off"),
                }
                println!(
                    "LAN lockdown: {}",
                    if lockdown::lan_active() { "on" } else { "off" }
                );
                Ok(())
            }
        },
        Cmd::ConnectFeed { file } => {
            let enr = Enrolment::load(&args.state_dir)?;
            let key = args.state_dir.join("node.key");
            anyhow::ensure!(key.is_file(), "missing enrolled key");
            let keys = load_keys(&key, args.tpm.as_deref())?;
            let limit = match file.as_str() {
                "agent.msi" => 64 * 1024 * 1024,
                "release.sig" => 1024,
                _ => 8192,
            };
            let path = format!("/v1/connect-feed/{file}");
            let data = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                control::get_bytes(
                    &enr.controller,
                    &enr.pin,
                    &keys.identity_secret,
                    &path,
                    limit,
                ),
            )
            .await??;
            anyhow::ensure!(data.len() as u64 <= limit, "oversized feed object");
            std::io::stdout().lock().write_all(&data)?;
            Ok(())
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
        Cmd::Connect {
            bridge_pin,
            bridge_port,
        } => {
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            let raw = line
                .trim()
                .strip_prefix("zentrust://join/")
                .unwrap_or(line.trim());
            let (id, invitation) = raw
                .split_once('#')
                .map_or((raw, None), |(id, t)| (id, Some(t.to_owned())));
            anyhow::ensure!(
                id.len() == 16
                    && id.bytes().all(|b| b.is_ascii_hexdigit())
                    && invitation
                        .as_ref()
                        .is_none_or(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())),
                "Check the network ID or invitation."
            );
            let network_id = id.to_ascii_lowercase();
            std::fs::create_dir_all(&args.state_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&args.state_dir, std::fs::Permissions::from_mode(0o700))?;
            }
            let keys = load_keys(&args.state_dir.join("node.key"), args.tpm.as_deref())?;
            if args.state_dir.join("enrolment.json").exists() {
                let enr = Enrolment::load(&args.state_dir)?;
                let approved = control::redeem(
                    &enr,
                    &keys.identity_secret,
                    &network_id,
                    invitation.as_deref(),
                )
                .await?;
                println!(
                    "{}",
                    if approved {
                        "Membership approved. Syncing network policy."
                    } else {
                        "Request sent. Waiting for network approval."
                    }
                );
            } else {
                let (url, pin) = if let Some(pin) = bridge_pin {
                    anyhow::ensure!(
                        pin.starts_with("sha256/") && pin.len() <= 100,
                        "Invalid bridge pin"
                    );
                    (
                        format!("https://127.0.0.1:{}", bridge_port.unwrap_or(41843)),
                        pin.clone(),
                    )
                } else {
                    control::resolve(&keys.identity_secret, &network_id).await?
                };
                let auth = EnrolMethod::Network {
                    network_id,
                    invitation,
                };
                let enr = control::enrol(
                    &url,
                    &pin,
                    &keys,
                    &hostname(),
                    &os_description(),
                    auth,
                    |_| {},
                )
                .await?;
                enr.save(&args.state_dir)?;
                println!("Controller verified. Waiting for device approval.");
            }
            Ok(())
        }
        Cmd::Join { network_id } => {
            let enr = Enrolment::load(&args.state_dir)?;
            let keys = load_keys(&args.state_dir.join("node.key"), args.tpm.as_deref())?;
            let approved = control::join_network(&enr, &keys.identity_secret, network_id).await?;
            println!(
                "{}",
                if approved {
                    "Already a member"
                } else {
                    "Request sent. Waiting for administrator approval."
                }
            );
            Ok(())
        }
        Cmd::Status { text } => {
            let (status, raw) = read_status(&args).await?;
            if *text {
                print!("{}", zt_node::report::status(&status, unix_now()));
            } else {
                println!("{raw}");
            }
            Ok(())
        }
        Cmd::Netcheck => {
            // only a live answer counts; the status file may be stale
            let status =
                match zt_node::ipc::request(&args.control_socket, &zt_node::ipc::Request::Status)
                    .await
                {
                    Ok(zt_node::ipc::Reply::Status(s)) => Some(*s),
                    _ => None,
                };
            let findings = zt_node::netcheck::run(&args.state_dir, status).await;
            print!("{}", zt_node::netcheck::render(&findings));
            if findings
                .iter()
                .any(|f| f.outcome == zt_node::netcheck::Outcome::Fail)
            {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Peers => {
            let (status, _) = read_status(&args).await?;
            print!("{}", zt_node::report::peers(&status.peers));
            Ok(())
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The running node's status, from the control socket or else from the
/// status file it writes every second, with its JSON text.
async fn read_status(args: &Args) -> Result<(zt_node::Status, String)> {
    use zt_node::ipc::{Reply, Request};
    match zt_node::ipc::request(&args.control_socket, &Request::Status).await {
        Ok(Reply::Status(s)) => {
            let raw = serde_json::to_string_pretty(&s)?;
            return Ok((*s, raw));
        }
        Ok(Reply::Error(e)) => anyhow::bail!("the node refused: {e}"),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "control socket; reading the status file instead")
        }
    }
    let p = args.state_dir.join("status.json");
    let raw = std::fs::read_to_string(&p)
        .with_context(|| format!("reading {} (is the node running?)", p.display()))?;
    let s = serde_json::from_str(&raw).with_context(|| format!("reading {}", p.display()))?;
    Ok((s, raw.trim_end().to_string()))
}
