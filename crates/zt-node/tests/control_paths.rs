//! How a device behind a gateway bridge reaches its controller: directly
//! when the signed map names an address where the pinned controller answers,
//! through the gateway otherwise. A real controller on loopback; small TCP
//! forwarders stand for the network paths and can be cut, held up or
//! replaced by an impostor.
//!
//! Needs `ZT_TEST_DATABASE_URL`; see `zt_controller::testing`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use zt_controller::testing;
use zt_node::control::{self, Enrolment};
use zt_node::keys::DeviceKeys;
use zt_node::node::{self, NodeConfig, NodeHandle};
use zt_node::reach::{ControlStatus, Reach, Timing};
use zt_node::{MeshState, Status};
use zt_wire::control::{
    ControlPath, ControllerEndpoint, EndpointKind, EnrolMethod, FallbackReason,
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Net {
    /// Forwards.
    Up,
    /// Accepts and closes at once; open connections break.
    Broken,
    /// Accepts and then nothing arrives any more, also on open connections.
    Silent,
}

/// A network path to `target`.
struct Path {
    addr: SocketAddr,
    net: watch::Sender<Net>,
    seen: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
}

struct Count(Arc<AtomicUsize>);
impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Path {
    async fn to(target: SocketAddr) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (net, rx) = watch::channel(Net::Up);
        let (seen, live) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
        let (s, v) = (seen.clone(), live.clone());
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                s.fetch_add(1, Ordering::SeqCst);
                v.fetch_add(1, Ordering::SeqCst);
                let (rx, count) = (rx.clone(), Count(v.clone()));
                tokio::spawn(async move {
                    let _count = count;
                    carry(c, target, rx).await;
                });
            }
        });
        Self {
            addr,
            net,
            seen,
            live,
        }
    }

    fn set(&self, n: Net) {
        self.net.send_replace(n);
    }
    fn seen(&self) -> usize {
        self.seen.load(Ordering::SeqCst)
    }
    fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
    fn at(&self, kind: EndpointKind) -> ControllerEndpoint {
        ControllerEndpoint {
            kind,
            addr: self.addr,
        }
    }
}

async fn carry(mut c: TcpStream, target: SocketAddr, mut net: watch::Receiver<Net>) {
    if *net.borrow_and_update() == Net::Broken {
        return;
    }
    let Ok(mut t) = TcpStream::connect(target).await else {
        return;
    };
    let (mut a, mut b) = (vec![0; 16384], vec![0; 16384]);
    loop {
        let now = *net.borrow_and_update();
        match now {
            Net::Broken => return,
            Net::Silent => {
                if net.changed().await.is_err() {
                    return;
                }
            }
            Net::Up => tokio::select! {
                r = net.changed() => if r.is_err() { return },
                r = c.read(&mut a) => match r {
                    Ok(n) if n > 0 => if t.write_all(&a[..n]).await.is_err() { return },
                    _ => return,
                },
                r = t.read(&mut b) => match r {
                    Ok(n) if n > 0 => if c.write_all(&b[..n]).await.is_err() { return },
                    _ => return,
                },
            },
        }
    }
}

/// Everything a hundred times faster than in the field, more or less.
fn quick() -> Timing {
    let ms = Duration::from_millis;
    Timing {
        head_start: ms(400),
        wan_delay: ms(50),
        direct: ms(900),
        check_every: ms(150),
        sustain: 3,
        stable: ms(1500),
        hold: (ms(200), ms(400)),
        unstable_hold: (ms(2500), ms(6000)),
        identity_hold: (ms(5000), ms(5000)),
        direct_pace: (ms(150), ms(700)),
        gateway_pace: (ms(300), ms(1500)),
    }
}

struct Device {
    h: NodeHandle,
    enr: Enrolment,
    keys: DeviceKeys,
    dir: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Device {
    /// Enrols through `bridge` and starts the control loop.
    async fn join(ctl: &zt_controller::Running, bridge: &Path, name: &str) -> Self {
        let keys = DeviceKeys::generate();
        let key = testing::setup_key(&ctl.app, &["client"], false).await;
        let enr = control::enrol(
            &format!("https://127.0.0.1:{}", bridge.addr.port()),
            &ctl.app.keys.pin,
            &keys,
            name,
            "test",
            EnrolMethod::SetupKey { key },
            |_| {},
        )
        .await
        .expect("enrolment through the bridge");
        let dir = testing::temp_dir("reach");
        Self::start(enr, keys, dir).await
    }

    async fn start(enr: Enrolment, keys: DeviceKeys, dir: PathBuf) -> Self {
        let h = node::spawn(NodeConfig {
            name: enr.name.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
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
        let reach = Arc::new(Reach::bridged(quick()).allow_loopback());
        let run = control::run_with_flows(
            enr.clone(),
            keys.identity_secret,
            h.candidates.clone(),
            h.links.clone(),
            h.flows.clone(),
            h.control.clone(),
            Some(dir.join("map.json")),
            vec![],
            None,
            reach,
        );
        let task = tokio::spawn(async move {
            run.await;
        });
        Self {
            h,
            enr,
            keys,
            dir,
            task,
        }
    }

    /// Stops and starts again with what is on disk.
    async fn restart(self) -> Self {
        self.task.abort();
        self.h.abort();
        Self::start(self.enr, self.keys, self.dir).await
    }

    fn control(&self) -> ControlStatus {
        self.h.status.borrow().control.clone().unwrap_or_default()
    }

    async fn until(&self, what: &str, f: impl Fn(&Status) -> bool) -> Duration {
        let began = Instant::now();
        let mut st = self.h.status.clone();
        let seen = timeout(Duration::from_secs(12), async {
            while !f(&st.borrow_and_update()) {
                st.changed().await.unwrap();
            }
        })
        .await;
        assert!(
            seen.is_ok(),
            "never saw {what}: {:?}",
            self.h.status.borrow()
        );
        began.elapsed()
    }

    async fn on(&self, path: ControlPath) -> Duration {
        self.until(&format!("control over {path:?}"), |s| {
            s.control
                .as_ref()
                .is_some_and(|c| c.connected && c.path == Some(path))
        })
        .await
    }
}

async fn controller() -> Option<zt_controller::Running> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let db = testing::fresh_database().await?;
    Some(testing::controller(db).await)
}

async fn eventually(what: &str, f: impl Fn() -> bool) {
    let ok = timeout(Duration::from_secs(8), async {
        while !f() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(ok.is_ok(), "never: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verified_direct_path_replaces_the_gateway() {
    let Some(ctl) = controller().await else {
        return;
    };
    let (gateway, lan) = (
        Path::to(ctl.device_addr).await,
        Path::to(ctl.device_addr).await,
    );
    testing::publish_endpoints(&ctl.app, vec![lan.at(EndpointKind::Lan)]);
    let d = Device::join(&ctl, &gateway, "laptop").await;
    d.on(ControlPath::Lan).await;
    let c = d.control();
    assert_eq!(c.remote, Some(lan.addr));
    assert_eq!((c.fallback, c.gateway), (None, None));
    d.until("a round trip", |s| {
        s.control.as_ref().is_some_and(|c| c.rtt_us.is_some())
    })
    .await;
    assert_eq!(d.h.status.borrow().state, MeshState::Up);
    // nothing of this device is left on the gateway
    eventually("the gateway is idle", || gateway.live() == 0).await;
    // the next start goes there at once, from the cached signed map
    let before = gateway.seen();
    let d = d.restart().await;
    d.on(ControlPath::Lan).await;
    assert_eq!(gateway.seen(), before, "the gateway was not needed");
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_impostor_at_the_direct_address_gets_nothing() {
    let Some(ctl) = controller().await else {
        return;
    };
    // it speaks the same TLS, with a key of its own
    let (pem, key) = zt_tls::controller_identity(vec!["localhost".into()]).unwrap();
    use zt_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let cfg = zt_tls::device_server_config(
        vec![CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()],
        PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
    )
    .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tried, talked) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
    let (t1, t2) = (tried.clone(), talked.clone());
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        while let Ok((tcp, _)) = l.accept().await {
            t1.fetch_add(1, Ordering::SeqCst);
            if acceptor.accept(tcp).await.is_ok() {
                t2.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let gateway = Path::to(ctl.device_addr).await;
    testing::publish_endpoints(
        &ctl.app,
        vec![ControllerEndpoint {
            kind: EndpointKind::Lan,
            addr,
        }],
    );
    let d = Device::join(&ctl, &gateway, "laptop").await;
    d.until("the impostor is recognised", |s| {
        s.control
            .as_ref()
            .is_some_and(|c| c.connected && c.fallback == Some(FallbackReason::WrongIdentity))
    })
    .await;
    assert_eq!(d.control().path, Some(ControlPath::Gateway));
    assert_eq!(d.h.status.borrow().state, MeshState::Up);
    // no certificate, no request, and it is not asked again right away
    let n = tried.load(Ordering::SeqCst);
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(tried.load(Ordering::SeqCst), n);
    assert_eq!(talked.load(Ordering::SeqCst), 0);
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_direct_path_falls_back_and_returns_only_when_it_holds() {
    let Some(ctl) = controller().await else {
        return;
    };
    let (gateway, lan) = (
        Path::to(ctl.device_addr).await,
        Path::to(ctl.device_addr).await,
    );
    testing::publish_endpoints(&ctl.app, vec![lan.at(EndpointKind::Lan)]);
    let d = Device::join(&ctl, &gateway, "laptop").await;
    d.on(ControlPath::Lan).await;
    sleep(Duration::from_millis(1700)).await; // a good connection

    // nothing says that the path is gone; silence has to be noticed
    lan.set(Net::Silent);
    d.on(ControlPath::Gateway).await;
    assert_eq!(d.h.status.borrow().state, MeshState::Up, "policy stays");
    d.until("a reason", |s| {
        s.control
            .as_ref()
            .is_some_and(|c| c.fallback == Some(FallbackReason::TimedOut))
    })
    .await;

    // back, and used after three good checks
    lan.set(Net::Up);
    d.until("recovery in progress", |s| {
        s.control
            .as_ref()
            .is_some_and(|c| c.path == Some(ControlPath::Gateway) && c.recovery.is_some())
    })
    .await;
    d.on(ControlPath::Lan).await;
    assert_eq!(d.control().recovery, None);

    // it breaks right after the return: now it has to wait
    lan.set(Net::Broken);
    let took = d.on(ControlPath::Gateway).await;
    assert!(
        took < Duration::from_millis(1500),
        "no pause first: {took:?}"
    );
    lan.set(Net::Up);
    sleep(Duration::from_millis(900)).await;
    assert_eq!(d.control().path, Some(ControlPath::Gateway));
    assert_eq!(d.control().fallback, Some(FallbackReason::Unstable));
    d.on(ControlPath::Lan).await;
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_internet_the_controller_still_decides() {
    let Some(ctl) = controller().await else {
        return;
    };
    let (gateway, lan) = (
        Path::to(ctl.device_addr).await,
        Path::to(ctl.device_addr).await,
    );
    testing::publish_endpoints(&ctl.app, vec![lan.at(EndpointKind::Lan)]);
    let d = Device::join(&ctl, &gateway, "laptop").await;
    d.on(ControlPath::Lan).await;
    gateway.set(Net::Broken);
    // also from a cold start
    let d = d.restart().await;
    d.on(ControlPath::Lan).await;
    // a revocation arrives without the cloud
    testing::set_device_state(&ctl.app, d.enr.device_id, "revoked").await;
    d.until("revoked", |s| s.state == MeshState::Revoked).await;
    assert!(d.h.status.borrow().peers.is_empty());
    assert!(!d.dir.join("map.json").exists(), "no cached policy is left");
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_or_expired_address_is_not_used() {
    let Some(ctl) = controller().await else {
        return;
    };
    let (gateway, lan) = (
        Path::to(ctl.device_addr).await,
        Path::to(ctl.device_addr).await,
    );
    testing::publish_endpoints(&ctl.app, vec![lan.at(EndpointKind::Lan)]);
    let d = Device::join(&ctl, &gateway, "laptop").await;
    d.on(ControlPath::Lan).await;
    let named = std::fs::read(d.dir.join("map.json")).unwrap();
    // the owner turns it off: the device leaves although it works
    testing::publish_endpoints(&ctl.app, vec![]);
    d.on(ControlPath::Gateway).await;
    assert_eq!(d.control().fallback, Some(FallbackReason::NoAddress));
    let before = lan.seen();
    sleep(Duration::from_millis(600)).await;
    assert_eq!(lan.seen(), before, "not even tried");

    // a map that names the address but was signed by another key, or whose
    // time has passed, teaches nothing either
    let signed: zt_wire::control::SignedMap = serde_json::from_slice(&named).unwrap();
    let key = &ctl.app.keys.map_key;
    let mut map = signed
        .verify(&zt_wire::control::public_key(key), d.enr.device_id, None, 0)
        .unwrap();
    assert_eq!(map.controller_endpoints.len(), 1);
    let other = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let forged = zt_wire::control::SignedMap::sign(&map, &other);
    map.expires_at = 1;
    let expired = zt_wire::control::SignedMap::sign(&map, key);
    let mut d = d;
    for bad in [forged, expired] {
        std::fs::write(d.dir.join("map.json"), serde_json::to_vec(&bad).unwrap()).unwrap();
        d = d.restart().await;
        d.on(ControlPath::Gateway).await;
        assert_eq!(lan.seen(), before);
    }
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_reachable_is_never_shown_as_connected() {
    let Some(ctl) = controller().await else {
        return;
    };
    let (gateway, lan) = (
        Path::to(ctl.device_addr).await,
        Path::to(ctl.device_addr).await,
    );
    testing::publish_endpoints(&ctl.app, vec![lan.at(EndpointKind::Lan)]);
    let d = Device::join(&ctl, &gateway, "laptop").await;
    d.on(ControlPath::Lan).await;
    // both still accept connections, but no controller is behind them
    gateway.set(Net::Silent);
    lan.set(Net::Silent);
    d.until("disconnected", |s| {
        s.control.as_ref().is_some_and(|c| !c.connected)
    })
    .await;
    for _ in 0..40 {
        assert!(!d.control().connected, "{:?}", d.control());
        sleep(Duration::from_millis(50)).await;
    }
    // the signed policy holds until it expires
    assert_eq!(d.h.status.borrow().state, MeshState::Up);
    gateway.set(Net::Up);
    d.until("connected again", |s| {
        s.control.as_ref().is_some_and(|c| c.connected)
    })
    .await;
    ctl.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_before_public_before_gateway() {
    let Some(ctl) = controller().await else {
        return;
    };
    let gateway = Path::to(ctl.device_addr).await;
    let (lan, wan) = (
        Path::to(ctl.device_addr).await,
        Path::to(ctl.device_addr).await,
    );
    lan.set(Net::Broken);
    // listed in the wrong order on purpose
    testing::publish_endpoints(
        &ctl.app,
        vec![wan.at(EndpointKind::Wan), lan.at(EndpointKind::Lan)],
    );
    let d = Device::join(&ctl, &gateway, "laptop").await;
    d.on(ControlPath::Wan).await;
    lan.set(Net::Up);
    d.on(ControlPath::Lan).await;
    wan.set(Net::Broken);
    sleep(Duration::from_millis(300)).await;
    assert_eq!(d.control().path, Some(ControlPath::Lan));
    ctl.abort();
}
