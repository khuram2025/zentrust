//! Hands decrypted packets to the operating system: the mesh interface, and
//! one virtual adapter for each network in the signed map.
//!
//! Opening or closing an adapter can take seconds on Windows. That work runs
//! beside the delivery loop, never in it: a network whose adapter cannot be
//! opened must not hold up the traffic of the others.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{info, warn};
use zt_policy::Ipv4Net;

/// The address and network an adapter has under the signed map.
pub type Lease = (Ipv4Addr, Ipv4Net);

/// How soon an adapter that could not be opened, or that stopped, is tried
/// again.
const RETRY: Duration = Duration::from_secs(30);

/// Slower than this, opening an adapter is worth a line in the log.
const SLOW: Duration = Duration::from_secs(1);

/// An interface packets are written to.
pub trait Port: Send + Sync + 'static {
    /// Writes one packet.
    fn send(&self, pkt: &[u8]) -> impl Future<Output = std::io::Result<()>> + Send;
    /// Whether the interface stopped working and has to be opened again.
    fn stopped(&self) -> bool {
        false
    }
    /// Gives the interface back. The next one may take its name afterwards.
    fn close(self) -> impl Future<Output = ()> + Send
    where
        Self: Sized,
    {
        async {}
    }
}

// Never fall through to another membership while its destination adapter is absent.
impl<P: Port> Port for Option<P> {
    async fn send(&self, pkt: &[u8]) -> std::io::Result<()> {
        match self {
            Some(port) => port.send(pkt).await,
            None => Ok(()),
        }
    }
}

/// The first of `routes` that `net` would take traffic from. A default route
/// is no conflict.
pub fn conflict(net: Ipv4Net, routes: impl IntoIterator<Item = Ipv4Net>) -> Option<Ipv4Net> {
    routes
        .into_iter()
        .find(|r| r.prefix_len() != 0 && net.overlaps(r))
}

/// The IPv4 routes of this computer's connected interfaces.
#[cfg(windows)]
pub fn system_routes() -> std::io::Result<Vec<Ipv4Net>> {
    Ok(zt_winsys::net::routes(false)?
        .into_iter()
        .filter_map(|r| match r.prefix {
            std::net::IpAddr::V4(a) => Ipv4Net::new(a, r.prefix_len),
            std::net::IpAddr::V6(_) => None,
        })
        .collect())
}

/// Delivers `packets` until they end. Those for an adapter's address go to
/// that adapter, and are dropped while it is not open; the rest go to
/// `mesh`. `open` is called with a network id and its lease, for one adapter
/// of a network at a time.
pub async fn run<M, P, O, F>(
    mut packets: mpsc::Receiver<Vec<u8>>,
    mut leases: watch::Receiver<BTreeMap<String, Lease>>,
    mesh: M,
    open: O,
) where
    M: Port,
    P: Port,
    O: Fn(String, Lease) -> F,
    F: Future<Output = anyhow::Result<P>> + Send + 'static,
{
    let mut wanted = leases.borrow_and_update().clone();
    let mut ports = BTreeMap::<String, (Lease, P)>::new();
    // networks whose adapter is being opened or closed right now
    let mut busy = BTreeMap::<tokio::task::Id, String>::new();
    let mut work = JoinSet::<Option<(Lease, anyhow::Result<P>)>>::new();
    // when an adapter was last opened, for which lease
    let mut tried = BTreeMap::<String, (Lease, Instant)>::new();
    let mut check = tokio::time::interval(Duration::from_secs(1));
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            pkt = packets.recv() => {
                let Some(pkt) = pkt else { break };
                let Some(dst) = pkt.get(16..20) else { continue };
                let dst = Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]);
                let sent = match wanted.iter().find(|(_, lease)| lease.0 == dst) {
                    Some((id, lease)) => match ports.get(id) {
                        Some((has, port)) if has == lease => port.send(&pkt).await,
                        _ => continue,
                    },
                    None => mesh.send(&pkt).await,
                };
                if let Err(e) = sent {
                    warn!(error = %e, "TUN write failed");
                }
                continue;
            }
            changed = leases.changed() => {
                if changed.is_err() {
                    break;
                }
                wanted = leases.borrow_and_update().clone();
                tried.retain(|id, (lease, _)| wanted.get(id) == Some(lease));
            }
            Some(done) = work.join_next_with_id() => {
                let (task, done) = match done {
                    Ok((task, done)) => (task, done),
                    Err(e) => {
                        warn!(error = %e, "virtual network adapter work failed");
                        (e.id(), None)
                    }
                };
                let Some(id) = busy.remove(&task) else { continue };
                match done {
                    Some((lease, Ok(port))) => {
                        ports.insert(id, (lease, port));
                    }
                    Some((_, Err(e))) => {
                        warn!(network = %id, error = %format!("{e:#}"), "virtual network adapter unavailable");
                    }
                    None => {}
                }
            }
            _ = check.tick() => {}
        }
        // Close what the map no longer grants, and what stopped working.
        let gone: Vec<String> = ports
            .iter()
            .filter(|(id, (lease, port))| wanted.get(*id) != Some(lease) || port.stopped())
            .map(|(id, _)| id.clone())
            .collect();
        for id in gone {
            if let Some((_, port)) = ports.remove(&id) {
                let task = work.spawn(async move {
                    port.close().await;
                    None
                });
                busy.insert(task.id(), id);
            }
        }
        for (id, lease) in &wanted {
            let waits = tried.get(id).is_some_and(|(_, at)| at.elapsed() < RETRY);
            if waits || ports.contains_key(id) || busy.values().any(|b| b == id) {
                continue;
            }
            let (lease, begun) = (*lease, Instant::now());
            tried.insert(id.clone(), (lease, begun));
            let opening = open(id.clone(), lease);
            let network = id.clone();
            let task = work.spawn(async move {
                let port = opening.await;
                let took = begun.elapsed();
                if took >= SLOW {
                    info!(%network, ms = took.as_millis() as u64, "virtual network adapter took long to open");
                }
                Some((lease, port))
            });
            busy.insert(task.id(), id.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    type Log = Arc<Mutex<Vec<String>>>;

    /// Records what it is told, with the time packets waited.
    struct Fake {
        name: String,
        log: Log,
        waited: Option<mpsc::UnboundedSender<Duration>>,
        stopped: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Fake {
        fn new(name: &str, log: &Log) -> Self {
            Self {
                name: name.into(),
                log: log.clone(),
                waited: None,
                stopped: Arc::default(),
            }
        }
    }
    impl Port for Fake {
        async fn send(&self, pkt: &[u8]) -> std::io::Result<()> {
            if let Some(tx) = &self.waited {
                let sent = u64::from_be_bytes(pkt[20..28].try_into().unwrap());
                let _ = tx.send(Duration::from_nanos(clock().saturating_sub(sent)));
            } else {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("{} got one", self.name));
            }
            Ok(())
        }
        fn stopped(&self) -> bool {
            self.stopped.load(std::sync::atomic::Ordering::Relaxed)
        }
        async fn close(self) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            self.log
                .lock()
                .unwrap()
                .push(format!("{} closed", self.name));
        }
    }

    fn clock() -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos() as u64
    }

    fn packet(dst: &str) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
        p[20..28].copy_from_slice(&clock().to_be_bytes());
        p
    }

    fn lease(addr: &str) -> Lease {
        let a: Ipv4Addr = addr.parse().unwrap();
        let [x, y, z, _] = a.octets();
        (a, Ipv4Net::new(Ipv4Addr::new(x, y, z, 0), 24).unwrap())
    }

    fn map(leases: &[(&str, &str)]) -> BTreeMap<String, Lease> {
        leases
            .iter()
            .map(|(id, a)| (id.to_string(), lease(a)))
            .collect()
    }

    /// Lets the loop and its work catch up under the paused clock.
    async fn settle(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    fn drain(log: &Log) -> Vec<String> {
        std::mem::take(&mut *log.lock().unwrap())
    }

    /// The stall this module removes: opening an adapter used to be awaited
    /// between two packets, so all traffic stood still for as long as it
    /// took, and again every 30 seconds while it kept failing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn packets_keep_flowing_while_an_adapter_is_opened() {
        const OPENING: Duration = Duration::from_secs(2);
        let log = Log::default();
        let (waited_tx, mut waited) = mpsc::unbounded_channel();
        let mesh = Fake {
            waited: Some(waited_tx),
            ..Fake::new("mesh", &log)
        };
        let (tx, rx) = mpsc::channel(1024);
        let (leases, leases_rx) = watch::channel(map(&[("a", "10.1.1.2")]));
        let opened = log.clone();
        let task = tokio::spawn(run(rx, leases_rx, mesh, move |id, _| {
            let log = opened.clone();
            async move {
                // a thread that is really blocked, as the system calls do
                tokio::task::spawn_blocking(|| std::thread::sleep(OPENING)).await?;
                log.lock().unwrap().push("opened".into());
                Ok(Fake::new(&id, &log))
            }
        }));
        let begun = std::time::Instant::now();
        let mut sent = 0;
        while begun.elapsed() < OPENING - Duration::from_millis(300) {
            tx.send(packet("100.64.0.9")).await.unwrap();
            sent += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            drain(&log).is_empty(),
            "the adapter opened too soon to test anything"
        );
        let mut worst = Duration::ZERO;
        for _ in 0..sent {
            worst = worst.max(waited.recv().await.unwrap());
        }
        assert!(sent > 50, "{sent} packets");
        assert!(
            worst < Duration::from_millis(500),
            "a packet waited {worst:?}"
        );
        // and the adapter is used once it is there
        tokio::time::sleep(OPENING).await;
        tx.send(packet("10.1.1.2")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(drain(&log), ["opened", "a got one"]);
        drop((tx, leases));
        task.await.unwrap();
    }

    struct Bench {
        log: Log,
        packets: mpsc::Sender<Vec<u8>>,
        leases: watch::Sender<BTreeMap<String, Lease>>,
        fail: Arc<std::sync::atomic::AtomicBool>,
        stop: Arc<std::sync::atomic::AtomicBool>,
    }

    /// Adapters that take 500 ms to open and log under their address.
    fn bench(first: &[(&str, &str)]) -> Bench {
        let log = Log::default();
        let (packets, rx) = mpsc::channel(16);
        let (leases, leases_rx) = watch::channel(map(first));
        let (fail, stop) = (
            Arc::<std::sync::atomic::AtomicBool>::default(),
            Arc::default(),
        );
        let (l, f, s) = (log.clone(), fail.clone(), Arc::clone(&stop));
        tokio::spawn(run(
            rx,
            leases_rx,
            Fake::new("mesh", &log),
            move |_, lease| {
                let (log, fail, stopped) = (l.clone(), f.clone(), Arc::clone(&s));
                async move {
                    log.lock().unwrap().push(format!("{} opening", lease.0));
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    anyhow::ensure!(!fail.load(std::sync::atomic::Ordering::Relaxed), "no");
                    let name = lease.0.to_string();
                    Ok(Fake {
                        stopped,
                        ..Fake::new(&name, &log)
                    })
                }
            },
        ));
        Bench {
            log,
            packets,
            leases,
            fail,
            stop,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn packets_for_a_missing_adapter_are_dropped_not_misdelivered() {
        let b = bench(&[("a", "10.1.1.2")]);
        settle(100).await;
        b.packets.send(packet("10.1.1.2")).await.unwrap();
        b.packets.send(packet("100.64.0.1")).await.unwrap();
        settle(100).await;
        assert_eq!(drain(&b.log), ["10.1.1.2 opening", "mesh got one"]);
        settle(500).await;
        b.packets.send(packet("10.1.1.2")).await.unwrap();
        settle(10).await;
        assert_eq!(drain(&b.log), ["10.1.1.2 got one"]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_adapter_is_closed_before_its_name_is_used_again() {
        let b = bench(&[("a", "10.1.1.2")]);
        settle(600).await;
        b.leases.send_replace(map(&[("a", "10.1.1.3")]));
        settle(2000).await;
        b.packets.send(packet("10.1.1.3")).await.unwrap();
        settle(10).await;
        assert_eq!(
            drain(&b.log),
            [
                "10.1.1.2 opening",
                "10.1.1.2 closed",
                "10.1.1.3 opening",
                "10.1.1.3 got one"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_lease_that_ends_while_its_adapter_opens_leaves_none() {
        let b = bench(&[("a", "10.1.1.2")]);
        settle(100).await;
        b.leases.send_replace(map(&[]));
        settle(2000).await;
        assert_eq!(drain(&b.log), ["10.1.1.2 opening", "10.1.1.2 closed"]);
        // moved instead: only the new lease ends up open
        b.leases.send_replace(map(&[("a", "10.1.1.4")]));
        settle(100).await;
        b.leases.send_replace(map(&[("a", "10.1.1.5")]));
        settle(3000).await;
        assert_eq!(
            drain(&b.log),
            ["10.1.1.4 opening", "10.1.1.4 closed", "10.1.1.5 opening"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failures_and_stopped_adapters_are_tried_again_later() {
        let b = bench(&[]);
        b.fail.store(true, std::sync::atomic::Ordering::Relaxed);
        b.leases.send_replace(map(&[("a", "10.1.1.2")]));
        settle(29_000).await;
        assert_eq!(drain(&b.log), ["10.1.1.2 opening"], "not before 30 seconds");
        b.fail.store(false, std::sync::atomic::Ordering::Relaxed);
        settle(3_000).await;
        assert_eq!(drain(&b.log), ["10.1.1.2 opening"]);
        settle(60_000).await;
        assert!(drain(&b.log).is_empty(), "an open adapter is left alone");
        b.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for _ in 0..100 {
            if !b.log.lock().unwrap().is_empty() {
                break;
            }
            settle(20).await;
        }
        b.stop.store(false, std::sync::atomic::Ordering::Relaxed);
        settle(1_000).await;
        assert_eq!(drain(&b.log), ["10.1.1.2 closed", "10.1.1.2 opening"]);
    }

    #[test]
    fn only_routes_that_share_addresses_conflict() {
        let net = |s: &str| s.parse::<Ipv4Net>().unwrap();
        let pool = net("10.20.0.0/24");
        assert_eq!(
            conflict(
                pool,
                [net("0.0.0.0/0"), net("10.21.0.0/16"), net("224.0.0.0/4")]
            ),
            None
        );
        assert_eq!(
            conflict(pool, [net("0.0.0.0/0"), net("10.0.0.0/8")]),
            Some(net("10.0.0.0/8"))
        );
        assert_eq!(
            conflict(pool, [net("10.20.0.7/32")]),
            Some(net("10.20.0.7/32"))
        );
    }

    /// The check that used to start PowerShell for each adapter.
    #[cfg(windows)]
    #[test]
    fn system_routes_are_read_quickly() {
        let begun = std::time::Instant::now();
        let routes = system_routes().unwrap();
        let took = begun.elapsed();
        let local: Ipv4Net = "127.0.0.0/8".parse().unwrap();
        assert_eq!(
            conflict("127.0.0.0/24".parse().unwrap(), routes),
            Some(local)
        );
        assert!(took < Duration::from_millis(500), "{took:?}");
    }
}
