//! The Windows client end to end, as installed: the MSI's `ZenTrust`
//! service enrols with a real controller and carries traffic through
//! Wintun. The test drives Windows' own tools (`ping`, the system resolver,
//! the route table) against a peer that lives in this process, so every
//! packet crosses the Windows network stack, the Wintun adapter, the node's
//! filter and WireGuard.
//!
//! The controller and the peer listen on the machine's own network address
//! (not loopback), as a real controller would be off-host. The last part
//! makes the peer the device's exit gateway: internet traffic must enter
//! the tunnel while the node's own connections stay on the physical
//! network. That part briefly takes the runner's internet away, so it is
//! kept short.
//!
//! Destructive for the machine it runs on and needs an administrator, so it
//! is ignored by default. CI runs it on a disposable runner right after
//! installing the MSI with `ZT_SERVICE_ARGS="--tpm software up
//! --windows-service"`:
//!
//! ```text
//! cargo test -p zt-node --test windows_service -- --ignored --nocapture
//! ```
//!
//! Needs `ZT_TEST_DATABASE_URL` (see `zt_controller::testing`) and an
//! installed service that is not enrolled yet. `ZT_NODE_EXE` overrides the
//! installed `zt-node.exe`.
#![cfg(windows)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time::sleep;
use zt_controller::testing;
use zt_node::control::{self, Enrolment};
use zt_node::keys::DeviceKeys;
use zt_node::node::{self, NodeConfig};
use zt_wire::control::EnrolMethod;

const STATE: &str = r"C:\ProgramData\ZenTrust";

fn exe() -> PathBuf {
    std::env::var_os("ZT_NODE_EXE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\ZenTrust\zt-node.exe"))
}

fn logs() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

/// Runs a command and returns whether it succeeded, with its output.
fn run(program: &str, args: &[&str]) -> (bool, String) {
    match Command::new(program).args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, format!("could not run {program}: {e}")),
    }
}

/// Runs a Windows PowerShell script. CI starts the test from PowerShell 7,
/// whose module path would make Windows PowerShell load PowerShell 7's
/// copies of its own modules (and fail), so the child gets the default.
fn powershell(script: &str) -> (bool, String) {
    match Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env_remove("PSModulePath")
        .output()
    {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, format!("could not run powershell: {e}")),
    }
}

/// Retries `f` for up to `secs` seconds; panics with `what` and the last
/// output (and the service log) if it never succeeds.
async fn eventually(what: &str, secs: u64, mut f: impl FnMut() -> (bool, String)) -> String {
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut last = String::new();
    while Instant::now() < deadline {
        let (ok, out) = f();
        if ok {
            return out;
        }
        last = out;
        sleep(Duration::from_millis(500)).await;
    }
    panic!(
        "never saw: {what}\nlast output:\n{last}\nservice log (tail):\n{}",
        service_log()
    );
}

fn service_log() -> String {
    let log = std::fs::read_to_string(PathBuf::from(STATE).join("node.log")).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    lines[lines.len().saturating_sub(60)..].join("\n")
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in data.chunks(2) {
        let w = if c.len() == 2 {
            u16::from_be_bytes([c[0], c[1]])
        } else {
            u16::from_be_bytes([c[0], 0])
        };
        sum += u32::from(w);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The echo reply to an IPv4 ICMP echo request, with valid checksums (the
/// Windows stack checks them).
fn echo_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 28 || req[0] >> 4 != 4 || req[9] != 1 {
        return None;
    }
    let ihl = usize::from(req[0] & 0x0f) * 4;
    if req.len() < ihl + 8 || req[ihl] != 8 {
        return None;
    }
    let mut p = req.to_vec();
    p.copy_within(12..16, 16);
    p[12..16].copy_from_slice(&req[16..20]);
    p[8] = 64;
    p[10..12].copy_from_slice(&[0, 0]);
    let c = checksum(&p[..ihl]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[ihl] = 0;
    p[ihl + 2..ihl + 4].copy_from_slice(&[0, 0]);
    let c = checksum(&p[ihl..]);
    p[ihl + 2..ihl + 4].copy_from_slice(&c.to_be_bytes());
    Some(p)
}

/// Joins an in-process peer that answers every ping it is sent, and
/// records the destinations it saw.
async fn responder(
    ctl: &zt_controller::Running,
    name: &str,
    key: &str,
    routes: Vec<zt_policy::Ipv4Net>,
) -> (Enrolment, Arc<Mutex<Vec<Ipv4Addr>>>) {
    let keys = DeviceKeys::generate();
    let url = format!("https://{}", ctl.device_addr);
    let enr = control::enrol(
        &url,
        &ctl.app.keys.pin,
        &keys,
        name,
        "test",
        EnrolMethod::SetupKey { key: key.into() },
        |_| {},
    )
    .await
    .expect("enrolment");
    let mut h = node::spawn(NodeConfig {
        name: name.into(),
        listen: "0.0.0.0:0".parse().unwrap(),
        wg_secret: keys.wg_secret,
        disco_secret: keys.disco_secret,
        advertise_local: true,
        relay_only: false,
        edge_udp_blocked: false,
        status_file: None,
        lock_file: None,
        exit_node: None,
        port_mapping: zt_node::portmap::PortMapping::Off,
        lockdown: Vec::new(),
    })
    .await
    .unwrap();
    tokio::spawn(control::relay_stream(
        enr.clone(),
        keys.identity_secret,
        h.want_stream.clone(),
        h.stream.clone(),
        Arc::new(zt_node::reach::Reach::enrolled()),
    ));
    tokio::spawn(control::run(
        enr.clone(),
        keys.identity_secret,
        h.candidates.clone(),
        h.links.clone(),
        h.control.clone(),
        None,
        routes,
        None,
    ));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let from_os = h.from_os.clone();
    tokio::spawn(async move {
        while let Some(pkt) = h.to_os.recv().await {
            if pkt.len() >= 20 {
                let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                seen2.lock().unwrap().push(dst);
            }
            if let Some(reply) = echo_reply(&pkt) {
                let _ = from_os.send(reply).await;
            }
        }
    });
    (enr, seen)
}

/// This machine's address on its default route (no packet is sent).
fn lan_ip() -> Ipv4Addr {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("192.0.2.1:9").unwrap();
    match s.local_addr().unwrap().ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => panic!("no IPv4 default route"),
    }
}

/// A controller with every listener on `ip`.
async fn controller_on(ip: Ipv4Addr, db: String) -> zt_controller::Running {
    let any = |ip: Ipv4Addr| SocketAddr::from((ip, 0));
    zt_controller::start_with_edge_fixup(zt_controller::Config {
        database_url: db,
        state_dir: testing::temp_dir("ctl"),
        device_listen: any(ip),
        admin_listen: any(Ipv4Addr::LOCALHOST),
        edge_listen: Some(any(ip)),
        edges: vec![],
        device_url: String::new(),
        names: vec!["localhost".into(), ip.to_string()],
        console_dir: None,
        overlay_net: "100.64.0.0/10".parse().unwrap(),
        tpm: None,
        release_keys: Vec::new(),
        appliance_dir: zt_controller::testing::temp_dir("appliance"),
    })
    .await
    .expect("controller starts")
}

const FW_RULE: &str = "ZenTrust end-to-end test";

/// Lets this test binary (controller, edge and peer) receive from the
/// service over the machine's own address.
fn allow_inbound() {
    let me = std::env::current_exe().unwrap();
    let (ok, out) = powershell(&format!(
        "New-NetFirewallRule -DisplayName '{FW_RULE}' -Direction Inbound -Action Allow -Program '{}' | Out-Null",
        me.display()
    ));
    assert!(ok, "firewall rule: {out}");
}

fn remove_inbound() {
    let _ = powershell(&format!(
        "Remove-NetFirewallRule -DisplayName '{FW_RULE}' -ErrorAction SilentlyContinue"
    ));
}

/// The installed service's command line, after the executable.
fn set_service_args(args: &str) {
    let (ok, out) = powershell(&format!(
        "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\ZenTrust' ImagePath '\"{}\" {args}'; Restart-Service ZenTrust",
        exe().display()
    ));
    assert!(ok, "reconfiguring the service: {out}");
}

/// The installed service's command line, without starting it.
fn set_service_args_only(args: &str) {
    let (ok, out) = powershell(&format!(
        "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\ZenTrust' ImagePath '\"{}\" {args}'",
        exe().display()
    ));
    assert!(ok, "reconfiguring the service: {out}");
}

/// The interface Windows would send to `ip` out of.
fn route_alias(ip: &str) -> (bool, String) {
    powershell(&format!(
        "(Find-NetRoute -RemoteIPAddress {ip} | Select-Object -First 1).InterfaceAlias"
    ))
}

/// Whether the filtering platform refuses a TCP connection from this
/// process (not zt-node.exe) to `dest`: the connect fails at once with
/// WSAEACCES instead of connecting, being reset or timing out.
async fn refused(dest: SocketAddr) -> bool {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    match tokio::time::timeout(Duration::from_secs(3), s.connect(dest)).await {
        Ok(Err(e)) => e.raw_os_error() == Some(10013),
        _ => false,
    }
}

/// `zt-node lockdown <action>`, as an administrator.
fn lockdown(action: &str) -> String {
    let (ok, out) = run(exe().to_str().unwrap(), &["lockdown", action]);
    assert!(ok, "zt-node lockdown {action}: {out}");
    out
}

const TEST_USER: &str = "zt-e2e-user";

/// Creates a standard local user for this test and returns its password.
fn standard_user() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let password = format!("Zt-{nanos:x}-Aa9!");
    let (ok, out) = powershell(&format!(
        "$pw = ConvertTo-SecureString '{password}' -AsPlainText -Force; \
         Remove-LocalUser -Name '{TEST_USER}' -ErrorAction SilentlyContinue; \
         New-LocalUser -Name '{TEST_USER}' -Password $pw -AccountNeverExpires | Out-Null; \
         Add-LocalGroupMember -Group Users -Member '{TEST_USER}'"
    ));
    assert!(ok, "creating a standard user: {out}");
    password
}

/// Starts a PowerShell script as the standard user (signed in
/// interactively, so with the Interactive group, as a tray app would be).
/// With `wait`, waits and returns what it printed.
fn as_user(password: &str, script: &str, tag: &str, wait: bool) -> String {
    let dir = PathBuf::from(r"C:\Users\Public");
    let file = dir.join(format!("zt-e2e-{tag}.ps1"));
    let out = dir.join(format!("zt-e2e-{tag}.out"));
    std::fs::write(&file, script).unwrap();
    let _ = std::fs::remove_file(&out);
    let (ok, o) = powershell(&format!(
        "$pw = ConvertTo-SecureString '{password}' -AsPlainText -Force; \
         $cred = New-Object System.Management.Automation.PSCredential('{TEST_USER}', $pw); \
         Start-Process -FilePath powershell -Credential $cred -WorkingDirectory '{}' \
           -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','{}' \
           -RedirectStandardOutput '{}' -RedirectStandardError '{}.err' {}",
        dir.display(),
        file.display(),
        out.display(),
        out.display(),
        if wait { "-Wait" } else { "" }
    ));
    assert!(ok, "running as {TEST_USER}: {o}");
    if !wait {
        return String::new();
    }
    let mut text = std::fs::read_to_string(&out).unwrap_or_default();
    text.push_str(&std::fs::read_to_string(format!("{}.err", out.display())).unwrap_or_default());
    text
}

async fn sql(ctl: &zt_controller::Running, q: &str) {
    sqlx::query(sqlx::AssertSqlSafe(q.to_string()))
        .execute(&ctl.app.db)
        .await
        .unwrap_or_else(|e| panic!("{q}: {e}"));
    ctl.app.hub.mark_dirty();
}

fn node_status() -> (bool, String, Option<zt_node::Status>) {
    match Command::new(exe()).arg("status").output() {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout).into_owned();
            let st = serde_json::from_str(&out).ok();
            let all = format!("{out}{}", String::from_utf8_lossy(&o.stderr));
            (o.status.success(), all, st)
        }
        Err(e) => (false, e.to_string(), None),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "changes the machine: needs the installed MSI and an administrator (CI only)"]
async fn installed_service_carries_traffic_through_wintun() {
    logs();
    assert!(
        !PathBuf::from(STATE).join("enrolment.json").exists(),
        "the installed service is already enrolled; this test needs a fresh install"
    );
    let db = testing::fresh_database()
        .await
        .expect("ZT_TEST_DATABASE_URL must be set");
    allow_inbound();
    let ip = lan_ip();
    let ctl = controller_on(ip, db).await;
    println!("controller on {}", ctl.device_addr);
    let wk = testing::setup_key(&ctl.app, &["win"], true).await;
    let gk = testing::setup_key(&ctl.app, &["gw"], true).await;
    let lan: zt_policy::Ipv4Net = "10.77.0.0/24".parse().unwrap();
    let any: zt_policy::Ipv4Net = "0.0.0.0/0".parse().unwrap();
    testing::add_rule(&ctl.app, &["tag:win"], &["tag:gw"], &["icmp"]).await;
    testing::add_rule(&ctl.app, &["tag:win"], &["net:10.77.0.0/24"], &["icmp"]).await;
    testing::add_rule(
        &ctl.app,
        &["tag:win"],
        &["net:0.0.0.0/0"],
        &["icmp", "tcp:443"],
    )
    .await;
    let (gw, seen) = responder(&ctl, "gw", &gk, vec![lan, any]).await;
    sql(
        &ctl,
        &format!(
            "UPDATE devices SET approved_routes = '{{10.77.0.0/24,0.0.0.0/0}}' WHERE id = '{}'",
            gw.device_id
        ),
    )
    .await;
    let saw = |ip: &str| {
        let ip: Ipv4Addr = ip.parse().unwrap();
        seen.lock().unwrap().contains(&ip)
    };

    // 1. enrol the installed service's device with the CLI, as an admin would
    let url = format!("https://{}", ctl.device_addr);
    let exe = exe();
    let (ok, out) = run(
        exe.to_str().unwrap(),
        &[
            "--tpm",
            "software",
            "enrol",
            "--controller",
            &url,
            "--pin",
            &ctl.app.keys.pin,
            "--setup-key",
            &wk,
            "--name",
            "win-e2e",
        ],
    );
    assert!(ok, "enrol failed: {out}");
    let enr = Enrolment::load(&PathBuf::from(STATE)).expect("enrolment saved");
    println!("enrolled as {} ({})", enr.overlay_ip, enr.device_id);

    // 2. the service notices the enrolment and joins; `zt-node status`
    // answers over the named pipe
    let gw_ip = gw.overlay_ip;
    let up_with_gw = |want_exit: bool| {
        move || {
            let (ok, out, st) = node_status();
            // over the pipe, not the fallback to status.json
            let good = ok
                && !out.contains("control socket")
                && st.as_ref().is_some_and(|s| {
                    s.state == zt_node::MeshState::Up
                        && s.overlay_ip == Some(enr.overlay_ip)
                        && s.peers
                            .iter()
                            .any(|p| p.name == "gw" && p.overlay_ip == gw_ip && p.post_quantum)
                        && (s.exit_via.as_deref() == Some("gw")) == want_exit
                });
            (good, out)
        }
    };
    eventually(
        "the service up, with gw as a post-quantum peer",
        90,
        up_with_gw(false),
    )
    .await;

    // 3. Windows' own ping reaches the peer through Wintun and gets its
    // reply back
    let target = gw_ip.to_string();
    eventually("ping to the peer's mesh address", 30, || {
        run("ping", &["-n", "1", "-w", "2000", &target])
    })
    .await;
    assert!(saw(&target));

    // 4. the network behind the gateway is routed into the tunnel
    eventually("a route for 10.77.0.0/24 on the tunnel", 30, || {
        let (ok, out) = route_alias("10.77.0.9");
        (ok && out.trim() == "zt0", out)
    })
    .await;
    eventually("ping to a host behind the gateway", 30, || {
        run("ping", &["-n", "1", "-w", "2000", "10.77.0.9"])
    })
    .await;
    assert!(saw("10.77.0.9"));

    // 5. split DNS: the mesh domain resolves through the node (NRPT)
    let name = "gw.zt.internal";
    let out = eventually("the peer's name resolving through the mesh", 30, || {
        powershell(&format!(
            "[System.Net.Dns]::GetHostAddresses('{name}') | ForEach-Object {{ $_.IPAddressToString }}"
        ))
    })
    .await;
    let got: Vec<IpAddr> = out.lines().filter_map(|l| l.trim().parse().ok()).collect();
    assert_eq!(got, vec![IpAddr::V4(gw_ip)], "{name} resolved to {out}");
    let (_, nrpt) = powershell(
        "Get-DnsClientNrptRule | Where-Object Comment -eq 'ZenTrust' | ForEach-Object { $_.Namespace }",
    );
    assert!(nrpt.contains(".zt.internal"), "NRPT rule: {nrpt}");

    // 5b. a standard user signed in at the computer (a tray app) reads the
    // status over the pipe, but cannot add a pipe instance of their own
    let password = standard_user();
    let out = as_user(
        &password,
        &format!("& '{}' status", exe.display()),
        "status",
        true,
    );
    let st: Option<zt_node::Status> = out.find('{').and_then(|i| {
        serde_json::Deserializer::from_str(&out[i..])
            .into_iter()
            .next()
            .and_then(Result::ok)
    });
    assert!(
        st.is_some_and(|s| s.state == zt_node::MeshState::Up) && !out.contains("control socket"),
        "a standard user's status: {out}"
    );
    // the tray app shows that user the same state (its --print mode), and
    // the installer starts it at every sign-in
    let tray = exe.with_file_name("zt-tray.exe");
    let out = as_user(
        &password,
        &format!(
            "$o = 'C:\\Users\\Public\\zt-e2e-tray.txt'; \
             $p = Start-Process -FilePath '{}' -ArgumentList '--print' -Wait -PassThru -RedirectStandardOutput $o; \
             Get-Content $o; \"exit $($p.ExitCode)\"",
            tray.display()
        ),
        "tray",
        true,
    );
    assert!(
        out.contains("ZenTrust: connected as win-e2e")
            && out.contains("1 peer")
            && out.contains("exit 0"),
        "the tray as a standard user: {out}"
    );
    // the icon itself keeps running, and a second copy leaves at once
    let (_, out) = powershell(&format!(
        "$a = Start-Process -FilePath '{0}' -PassThru; Start-Sleep -Seconds 4; \
         $b = Start-Process -FilePath '{0}' -PassThru -Wait; $alive = -not $a.HasExited; \
         Stop-Process -Id $a.Id -ErrorAction SilentlyContinue; \"alive=$alive second=$($b.ExitCode)\"",
        tray.display()
    ));
    assert!(
        out.contains("alive=True second=0"),
        "the tray icon app: {out}"
    );
    let (_, run_key) = powershell(
        "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run').ZenTrust",
    );
    assert!(
        run_key.trim().ends_with("zt-tray.exe\""),
        "tray not started at sign-in: {run_key}"
    );
    let out = as_user(
        &password,
        "try { $p = [System.IO.Pipes.NamedPipeServerStream]::new('zentrust-node', 'InOut', -1); 'CREATED'; $p.Dispose() } catch { 'DENIED' }",
        "squat",
        true,
    );
    assert!(
        out.contains("DENIED"),
        "a standard user added a pipe instance: {out}"
    );

    // 6. gw offers the internet, but this device did not choose it: the
    // internet stays off the mesh
    let (_, alias) = route_alias("1.1.1.1");
    assert_ne!(
        alias.trim(),
        "zt0",
        "internet routed into the mesh without --exit-node"
    );
    // a public address to connect to later, resolved while DNS still works
    let public: Vec<std::net::SocketAddr> = tokio::net::lookup_host("github.com:443")
        .await
        .expect("resolving github.com")
        .filter(SocketAddr::is_ipv4)
        .collect();
    assert!(!public.is_empty());

    // 7. choose gw as the exit gateway. This takes the runner's internet
    // away until step 8, so keep it short.
    set_service_args("--tpm software up --windows-service --exit-node gw");
    let exit_result = async {
        eventually(
            "the service up again, using gw as its exit",
            90,
            up_with_gw(true),
        )
        .await;
        // internet traffic enters the tunnel; the more specific LAN route
        // and the mesh itself do not move
        let (_, alias) = route_alias("1.1.1.1");
        assert_eq!(alias.trim(), "zt0", "internet not routed into the tunnel");
        let (_, alias) = route_alias(&ip.to_string());
        assert_ne!(alias.trim(), "zt0", "the LAN was routed into the tunnel");
        let (_, v6) = powershell(
            "@(Get-NetRoute -InterfaceAlias zt0 -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object DestinationPrefix -in '::/1','8000::/1').Count",
        );
        assert_eq!(v6.trim(), "2", "IPv6 internet not captured: {v6}");
        // Windows' ping to the internet goes to gw, which answers it
        eventually("ping to the internet through the exit", 30, || {
            run("ping", &["-n", "1", "-w", "2000", "1.1.1.1"])
        })
        .await;
        assert!(saw("1.1.1.1"));
        // the pinning the node uses for its own connections reaches the real
        // internet past the tunnel, while an ordinary connection goes to gw
        let (ok, idx) = powershell("(Get-NetAdapter -Name zt0).ifIndex");
        let tun: u32 = idx
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("zt0 index: {ok} {idx}"));
        assert!(
            zt_node::bypass::start(tun),
            "no default route outside the tunnel"
        );
        let dest = public[0];
        let pinned = tokio::net::TcpSocket::new_v4().unwrap();
        zt_node::bypass::exclude(socket2::SockRef::from(&pinned), Some(dest.ip()));
        let c = tokio::time::timeout(Duration::from_secs(10), pinned.connect(dest)).await;
        assert!(matches!(c, Ok(Ok(_))), "pinned connection to {dest}: {c:?}");
        zt_node::bypass::stop();
        let plain = tokio::net::TcpSocket::new_v4().unwrap();
        let c = tokio::time::timeout(Duration::from_secs(3), plain.connect(dest)).await;
        assert!(
            !matches!(c, Ok(Ok(_))),
            "an ordinary connection bypassed the exit"
        );
        assert!(
            saw(&dest.ip().to_string()),
            "the SYN to {dest} never reached gw"
        );
        // and the node kept its controller connection and its peer
        let (ok, out) = up_with_gw(true)();
        assert!(ok, "{out}");
    };
    let r = tokio::time::timeout(Duration::from_secs(240), exit_result).await;
    // 8. back to no exit gateway, whatever happened: the routes go away
    set_service_args("--tpm software up --windows-service");
    r.expect("the exit gateway checks timed out");
    eventually(
        "the service up again without an exit",
        90,
        up_with_gw(false),
    )
    .await;
    let (_, alias) = route_alias("1.1.1.1");
    assert_ne!(alias.trim(), "zt0", "exit routes left behind");

    // 9. stopping the service takes the routes and the NRPT rule away
    let (ok, out) = powershell("Stop-Service ZenTrust");
    assert!(ok, "{out}");
    // a standard user who creates the pipe while the service is stopped is
    // not believed: `zt-node status` refuses the pipe (and falls back to the
    // status file)
    as_user(
        &password,
        "$p = [System.IO.Pipes.NamedPipeServerStream]::new('zentrust-node', 'InOut', 1); \
         $p.WaitForConnection(); Start-Sleep -Seconds 5",
        "impostor",
        false,
    );
    let out = eventually("zt-node status refusing an impostor's pipe", 30, || {
        let (_, out, _) = node_status();
        (out.contains("neither the ZenTrust service nor yours"), out)
    })
    .await;
    println!("{out}");
    // the impostor gives the name up when it ends
    eventually("the impostor's pipe gone", 30, || {
        let (ok, out) = powershell(
            "@([System.IO.Directory]::GetFiles('\\\\.\\pipe\\') | Where-Object { $_ -like '*\\zentrust-node' }).Count",
        );
        (ok && out.trim() == "0", out)
    })
    .await;
    let _ = powershell(&format!(
        "Remove-LocalUser -Name '{TEST_USER}' -ErrorAction SilentlyContinue"
    ));
    eventually("the NRPT rule removed", 30, || {
        let (ok, out) =
            powershell("@(Get-DnsClientNrptRule | Where-Object Comment -eq 'ZenTrust').Count");
        (ok && out.trim() == "0", out)
    })
    .await;
    eventually("the tunnel gone from the route table", 30, || {
        let (ok, out) = route_alias("10.77.0.9");
        (ok && out.trim() != "zt0", out)
    })
    .await;
    // 10. the kill switch and the LAN lockdown (filtering platform)
    let (ok, out) = powershell(&format!(
        "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\ZenTrust' ImagePath '\"{}\" --tpm software up --windows-service --lan-lockdown --kill-switch'; Start-Service ZenTrust",
        exe.display()
    ));
    assert!(ok, "starting with the protections: {out}");
    eventually("the service up with both protections", 90, || {
        let (good, out) = up_with_gw(false)();
        let (_, _, st) = node_status();
        let on = st.is_some_and(|s| {
            s.lockdown.contains(&"lan".to_string())
                && s.lockdown.contains(&"kill-switch".to_string())
        });
        (good && on, out)
    })
    .await;
    // the mesh, and the private network behind the gateway, still work
    // through the tunnel
    eventually("ping to the peer under the lockdown", 30, || {
        run("ping", &["-n", "1", "-w", "2000", &target])
    })
    .await;
    eventually("ping behind the gateway under the lockdown", 30, || {
        run("ping", &["-n", "1", "-w", "2000", "10.77.0.9"])
    })
    .await;
    // the local network is refused to other programs; the internet is not
    let local: SocketAddr = "192.168.77.1:9".parse().unwrap();
    assert!(
        refused(local).await,
        "the LAN lockdown let a program reach {local}"
    );
    let dest = public[0];
    let c = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(dest),
    )
    .await;
    assert!(
        matches!(c, Ok(Ok(_))),
        "the internet under the LAN lockdown: {c:?}"
    );
    let out = lockdown("status");
    assert!(
        out.contains("kill switch: on") && out.contains("LAN lockdown: on"),
        "{out}"
    );
    // the client itself kept the controller and its peer
    let (ok, out) = up_with_gw(false)();
    assert!(ok, "{out}");

    // with the service stopped, the mesh is refused rather than sent out of
    // the physical network; the LAN lockdown went with the service
    let (ok, out) = powershell("Stop-Service ZenTrust");
    assert!(ok, "{out}");
    let mesh = SocketAddr::from((gw_ip, 9));
    let deadline = Instant::now() + Duration::from_secs(30);
    while !refused(mesh).await {
        assert!(
            Instant::now() < deadline,
            "the kill switch let {mesh} through with the service stopped\n{}",
            service_log()
        );
        sleep(Duration::from_millis(500)).await;
    }
    assert!(
        !refused(local).await,
        "the LAN lockdown outlived the service"
    );
    let out = lockdown("status");
    assert!(
        out.contains("kill switch: on") && out.contains("LAN lockdown: off"),
        "{out}"
    );
    // `lockdown off` opens it; `lockdown restore` closes it again
    let saved = std::fs::read(PathBuf::from(STATE).join(zt_node::lockdown::KILL_SWITCH_FILE))
        .expect("the kill switch saved");
    lockdown("off");
    assert!(
        !refused(mesh).await,
        "the kill switch outlived `lockdown off`"
    );
    assert!(lockdown("status").contains("kill switch: off"));

    // 11. the administrator requires both protections of this device (the
    // appliance's settings); the service, started without the flags, puts
    // them in place from its map and takes them away when no longer required
    let require = |on: bool| {
        let list = if on {
            format!("[\"device:{}\"]", enr.device_id)
        } else {
            "[]".to_string()
        };
        format!(
            "INSERT INTO settings (key, value) VALUES ('general', \
             jsonb_build_object('lockdown_lan', '{list}'::jsonb, 'lockdown_kill_switch', '{list}'::jsonb)) \
             ON CONFLICT (key) DO UPDATE SET value = settings.value || EXCLUDED.value"
        )
    };
    sql(&ctl, &require(true)).await;
    let (ok, out) = powershell(&format!(
        "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\ZenTrust' ImagePath '\"{}\" --tpm software up --windows-service'; Start-Service ZenTrust",
        exe.display()
    ));
    assert!(ok, "starting without the protection flags: {out}");
    let protections = |want: &'static [&'static str]| {
        move || {
            let (good, out) = up_with_gw(false)();
            let (_, _, st) = node_status();
            let now = st.map(|s| s.lockdown).unwrap_or_default();
            (good && now == want, format!("lockdown {now:?}\n{out}"))
        }
    };
    eventually(
        "the protections the administrator requires in force",
        90,
        protections(&["lan", "kill-switch"]),
    )
    .await;
    assert!(
        refused(local).await,
        "the required LAN lockdown let a program reach {local}\nservice log (tail):\n{}",
        service_log()
    );
    eventually("ping to the peer under the required lockdown", 30, || {
        run("ping", &["-n", "1", "-w", "2000", &target])
    })
    .await;
    assert!(lockdown("status").contains("kill switch: on"));
    sql(&ctl, &require(false)).await;
    eventually(
        "the protections lifted with the requirement",
        60,
        protections(&[]),
    )
    .await;
    assert!(
        !refused(local).await,
        "the LAN lockdown stayed after the requirement was lifted"
    );
    let out = lockdown("status");
    assert!(
        out.contains("kill switch: off") && out.contains("LAN lockdown: off"),
        "{out}"
    );
    let (ok, out) = powershell("Stop-Service ZenTrust");
    assert!(ok, "{out}");
    std::fs::write(
        PathBuf::from(STATE).join(zt_node::lockdown::KILL_SWITCH_FILE),
        saved,
    )
    .unwrap();
    assert!(lockdown("restore").contains("kill switch restored"));
    assert!(
        refused(mesh).await,
        "`lockdown restore` did not close the mesh"
    );
    // left on: uninstalling must take the filters away (CI checks that)
    set_service_args_only("--tpm software up --windows-service");

    remove_inbound();
    ctl.abort();
}
