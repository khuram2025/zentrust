//! Readable text for `zt-node status --text` and `zt-node peers`. The JSON
//! status stays the stable format for scripts; this is for people.

use crate::node::{MeshState, PeerStatus, Status};
use crate::reach::ControlStatus;
use zt_wire::control::{ControlPath, FallbackReason};

/// The mesh state in words.
pub fn state_text(s: MeshState) -> &'static str {
    match s {
        MeshState::WaitingForMap => "waiting for the controller",
        MeshState::PendingApproval => "waiting for an administrator to approve this device",
        MeshState::Up => "up",
        MeshState::MapExpired => "map expired: no traffic until the controller answers",
        MeshState::AccessEnded => {
            "access ended: renew this device under My devices in the console, or ask an administrator"
        }
        MeshState::Revoked => "revoked by an administrator",
    }
}

/// Why traffic to a peer goes through the relay, in words.
pub fn relay_reason(r: zt_wire::control::RelayReason) -> &'static str {
    use zt_wire::control::RelayReason::*;
    match r {
        PolicyRelayOnly => "the network allows the relay only",
        LocalRelayOnly => "this device is set to relay only",
        UdpBlocked => "this network blocks UDP",
        NoCandidates => "the peer has no address to try",
        Probing => "still looking for a direct path",
        DirectLost => "the direct path was lost",
        NoResponse => "the peer does not answer directly",
        SymmetricNatSuspected => "the router here changes ports",
        PeerOffline => "the peer is offline",
        SymmetricNatBoth => "the routers on both sides change ports",
        Unknown => "reason unknown",
    }
}

/// `1.5 KiB`, `12 B`, `3.2 GiB`.
pub fn bytes(n: usize) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// `45s`, `12m 3s`, `5h 2m`, `3d 4h`.
pub fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m {}s", secs / 60, secs % 60),
        3600..86400 => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d {}h", secs / 86400, secs % 86400 / 3600),
    }
}

/// The peer table: one line per peer under a header, columns aligned.
pub fn peers(list: &[PeerStatus]) -> String {
    if list.is_empty() {
        return "no peers: no rule lets this device reach another one yet\n".into();
    }
    let mut rows = vec![[
        "PEER".to_string(),
        "ADDRESS".into(),
        "PATH".into(),
        "HANDSHAKE".into(),
        "SENT".into(),
        "RECEIVED".into(),
        "PQ".into(),
    ]];
    for p in list {
        rows.push([
            p.name.clone(),
            p.overlay_ip.to_string(),
            match p.relay_reason {
                Some(r) => format!("{}: {}", p.path, relay_reason(r)),
                None => p.path.clone(),
            },
            p.handshake_age_secs
                .map_or_else(|| "never".into(), |s| format!("{} ago", duration(s))),
            bytes(p.tx_bytes),
            bytes(p.rx_bytes),
            if p.post_quantum { "yes" } else { "no" }.into(),
        ]);
    }
    let mut width = [0usize; 7];
    for r in &rows {
        for (w, c) in width.iter_mut().zip(r) {
            *w = (*w).max(c.chars().count());
        }
    }
    let mut out = String::new();
    for r in &rows {
        let line: Vec<String> = r
            .iter()
            .zip(width)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

/// Why the controller is not reached directly.
pub fn no_direct_path(why: FallbackReason) -> &'static str {
    match why {
        FallbackReason::NoAddress => "the controller names no direct address",
        FallbackReason::Refused => "nothing listens at the direct address",
        FallbackReason::Unreachable => "there is no route to the direct address",
        FallbackReason::TimedOut => "the direct address does not answer",
        FallbackReason::WrongIdentity => {
            "something else answers at the direct address, so it is not used"
        }
        FallbackReason::InsideTunnel => "the direct address is only reached through the mesh",
        FallbackReason::Unstable => "the direct path broke soon after it was used",
        FallbackReason::Failed | FallbackReason::Unknown => "the direct path failed",
    }
}

/// How the controller is reached, in one line. Peers are listed separately.
fn control(c: &ControlStatus, now: u64) -> String {
    let way = match (c.path, &c.gateway) {
        (Some(ControlPath::Lan), _) => "directly, on the private network".to_string(),
        (Some(ControlPath::Wan), _) => "directly, at a public address".to_string(),
        (Some(ControlPath::Gateway), Some(g)) => format!("through gateway {g}"),
        (Some(ControlPath::Gateway), None) => "through a gateway".to_string(),
        (Some(ControlPath::Enrolled), _) => "at the enrolled address".to_string(),
        (Some(ControlPath::Unknown) | None, _) => "path unknown".to_string(),
    };
    let mut out = if c.connected {
        format!("connected {way}")
    } else {
        "not connected".to_string()
    };
    if let Some(us) = c.rtt_us {
        out.push_str(&format!(", {:.1} ms", us as f64 / 1000.0));
    }
    if let Some(at) = c.answered_at {
        out.push_str(&format!(
            ", last answer {} ago",
            duration(now.saturating_sub(at))
        ));
    }
    if let Some(why) = c.fallback {
        out.push_str(&format!("; {}", no_direct_path(why)));
    }
    if let Some(r) = c.recovery {
        out.push_str(&format!(
            "; a direct path is back, check {} of {}",
            r.passed, r.needed
        ));
    }
    out
}

/// The whole status as text. `now` is the current Unix time, for the map's
/// remaining lifetime.
pub fn status(s: &Status, now: u64) -> String {
    let mut out = format!("{}: {}\n", s.name, state_text(s.state));
    let mut line = |k: &str, v: String| out.push_str(&format!("  {k:<13}{v}\n"));
    if let Some(ip) = s.overlay_ip {
        line("address", ip.to_string());
    }
    if let (Some(serial), Some(exp)) = (s.map_serial, s.map_expires_at) {
        let left = if exp > now {
            format!("expires in {}", duration(exp - now))
        } else {
            "expired".into()
        };
        line("map", format!("serial {serial}, {left}"));
    }
    if let Some(c) = &s.control {
        line("controller", control(c, now));
    }
    if let Some(end) = s.access_until.filter(|t| *t > now) {
        line(
            "access",
            format!("ends in {}, renew it before", duration(end - now)),
        );
    }
    let mut net = Vec::new();
    if let Some(a) = s.local_addr {
        net.push(format!("local {a}"));
    }
    match s.reflexive {
        Some(r) => net.push(format!("public {r}")),
        None => net.push("public address unknown".into()),
    }
    if let Some(m) = &s.port_mapping {
        net.push(format!("router mapping {m}"));
    }
    line("network", net.join(", "));
    if let Some(t) = &s.relay_transport {
        line(
            "relay",
            match t.as_str() {
                "tcp" => "over TLS to the controller (UDP is blocked)".into(),
                other => other.to_string(),
            },
        );
    }
    if let Some(e) = &s.exit_via {
        line("exit", format!("internet traffic goes through {e}"));
    }
    if !s.lockdown.is_empty() {
        line("lockdown", s.lockdown.join(", "));
    }
    if let Some(l) = s.lock.as_ref().filter(|l| l.enabled()) {
        line(
            "network lock",
            format!("on, version {}, {} key(s)", l.version, l.keys.len()),
        );
    }
    line("filtered", format!("{} packet(s)", s.filtered_packets));
    out.push('\n');
    out.push_str(&peers(&s.peers));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_control_line_never_claims_a_connection_that_did_not_answer() {
        let mut c = ControlStatus {
            connected: true,
            path: Some(ControlPath::Gateway),
            gateway: Some("gw.example".into()),
            answered_at: Some(97),
            rtt_us: Some(21_400),
            fallback: Some(FallbackReason::TimedOut),
            recovery: Some(crate::reach::Recovery {
                passed: 2,
                needed: 3,
            }),
            ..Default::default()
        };
        assert_eq!(
            control(&c, 100),
            "connected through gateway gw.example, 21.4 ms, last answer 3s ago; \
             the direct address does not answer; a direct path is back, check 2 of 3"
        );
        c.connected = false;
        assert!(control(&c, 100).starts_with("not connected"));
        let lan = ControlStatus {
            connected: true,
            path: Some(ControlPath::Lan),
            ..Default::default()
        };
        assert_eq!(
            control(&lan, 100),
            "connected directly, on the private network"
        );
    }

    fn peer(name: &str, path: &str, hs: Option<u64>) -> PeerStatus {
        PeerStatus {
            name: name.into(),
            overlay_ip: "100.64.0.2".parse().unwrap(),
            path: path.into(),
            handshake_age_secs: hs,
            direct_rtt_us: None,
            tx_bytes: 1536,
            rx_bytes: 92,
            post_quantum: true,
            relay_reason: None,
        }
    }

    #[test]
    fn units() {
        assert_eq!(bytes(92), "92 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
        assert_eq!(duration(5), "5s");
        assert_eq!(duration(723), "12m 3s");
        assert_eq!(duration(18_120), "5h 2m");
        assert_eq!(duration(273_600), "3d 4h");
    }

    #[test]
    fn table_is_aligned() {
        let t = peers(&[
            peer("b", "direct 203.0.113.12:41641", Some(5)),
            peer("printer-gw", "relay", None),
        ]);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("PEER        ADDRESS"), "{t}");
        let col = lines[0].find("PATH").unwrap();
        assert_eq!(&lines[1][col..col + 6], "direct");
        assert_eq!(&lines[2][col..col + 5], "relay");
        assert!(lines[1].contains("5s ago") && lines[2].contains("never"));
        assert!(peers(&[]).starts_with("no peers"));
    }

    #[test]
    fn whole_status() {
        let s = Status {
            name: "a".into(),
            state: MeshState::Up,
            overlay_ip: Some("100.64.0.1".parse().unwrap()),
            map_serial: Some(7),
            map_expires_at: Some(1000 + 3600),
            access_until: Some(1000 + 3 * 86400),
            reflexive: Some("203.0.113.11:41641".parse().unwrap()),
            relay_transport: Some("tcp".into()),
            lockdown: vec!["lan".into(), "kill-switch".into()],
            peers: vec![peer("b", "relay", Some(70))],
            ..Status::default()
        };
        let t = status(&s, 1000);
        assert!(t.starts_with("a: up\n"), "{t}");
        assert!(t.contains("map          serial 7, expires in 1h 0m"), "{t}");
        assert!(t.contains("access       ends in 3d 0h"), "{t}");
        assert!(t.contains("public 203.0.113.11:41641"), "{t}");
        assert!(t.contains("over TLS to the controller"), "{t}");
        assert!(t.contains("lockdown     lan, kill-switch"), "{t}");
        assert!(t.contains("1m 10s ago"), "{t}");
        assert!(!t.contains("network lock"), "{t}");
    }
}
