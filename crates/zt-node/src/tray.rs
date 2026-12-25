//! What the tray app (`zt-tray`) shows, worked out from the node's status.
//! Plain data, tested on every platform; the icon itself is
//! `zt_winsys::tray`.

use crate::node::{MeshState, Status};
use std::net::Ipv4Addr;

/// How things stand, for the icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Connected to the mesh.
    Connected,
    /// Running, but not carrying traffic yet or any more.
    Attention,
    /// Not running, or this device was removed.
    Disconnected,
}

/// The tray's view of the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The icon.
    pub health: Health,
    /// Hover text (one line, at most 127 characters).
    pub tip: String,
    /// Lines for the menu, most important first.
    pub lines: Vec<String>,
    /// The device's mesh address, to copy.
    pub mesh_ip: Option<Ipv4Addr>,
}

const TIP_MAX: usize = 127;

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

/// The summary of a status answer, or of the error asking for it.
pub fn summarize(status: Result<&Status, &str>) -> Summary {
    let s = match status {
        Ok(s) => s,
        Err(e) => {
            let first = e.lines().next().unwrap_or_default();
            return Summary {
                health: Health::Disconnected,
                tip: "ZenTrust: not running".into(),
                lines: vec!["ZenTrust is not running".into(), cut(first, 80)],
                mesh_ip: None,
            };
        }
    };
    let (health, state) = match s.state {
        MeshState::Up => (Health::Connected, "connected".to_string()),
        MeshState::WaitingForMap => (Health::Attention, "waiting for the controller".to_string()),
        MeshState::PendingApproval => (
            Health::Attention,
            "waiting for an administrator to approve this device".to_string(),
        ),
        MeshState::MapExpired => (
            Health::Attention,
            "not connected (no recent word from the controller)".to_string(),
        ),
        MeshState::AccessEnded => (
            Health::Attention,
            "access ended; renew this device in the console".to_string(),
        ),
        MeshState::Revoked => (
            Health::Disconnected,
            "removed by an administrator".to_string(),
        ),
    };
    let mut lines = Vec::new();
    let who = match (s.name.is_empty(), s.overlay_ip) {
        (false, Some(ip)) => format!(" as {} ({ip})", s.name),
        (false, None) => format!(" as {}", s.name),
        (true, Some(ip)) => format!(" ({ip})"),
        (true, None) => String::new(),
    };
    lines.push(format!("ZenTrust: {state}{who}"));
    let mut tip = format!("ZenTrust: {state}");
    if s.state == MeshState::Up {
        let peers = s.peers.len();
        let direct = s
            .peers
            .iter()
            .filter(|p| p.path.starts_with("direct"))
            .count();
        let peers_line = match peers {
            0 => "no peers".to_string(),
            1 => format!("1 peer, {direct} direct"),
            n => format!("{n} peers, {direct} direct"),
        };
        tip.push_str(&format!(", {peers_line}"));
        lines.push(peers_line);
        if let Some(exit) = &s.exit_via {
            lines.push(format!("Internet through {exit}"));
            tip.push_str(&format!(", internet through {exit}"));
        }
        if s.relay_transport.as_deref() == Some("tcp") {
            lines.push("Relayed over TLS (UDP is blocked here)".into());
        }
    }
    let protections: Vec<&str> = s
        .lockdown
        .iter()
        .map(|p| match p.as_str() {
            "kill-switch" => "kill switch",
            "lan" => "LAN lockdown",
            other => other,
        })
        .collect();
    if !protections.is_empty() {
        lines.push(format!("On: {}", protections.join(", ")));
    }
    Summary {
        health,
        tip: cut(&tip, TIP_MAX),
        lines,
        mesh_ip: s.overlay_ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::PeerStatus;

    fn peer(name: &str, path: &str) -> PeerStatus {
        PeerStatus {
            name: name.into(),
            overlay_ip: "100.64.0.9".parse().unwrap(),
            path: path.into(),
            handshake_age_secs: Some(3),
            direct_rtt_us: None,
            tx_bytes: 0,
            rx_bytes: 0,
            post_quantum: true,
            relay_reason: None,
        }
    }

    #[test]
    fn connected_with_peers_exit_and_protections() {
        let s = Status {
            name: "laptop".into(),
            state: MeshState::Up,
            overlay_ip: Some("100.64.0.2".parse().unwrap()),
            peers: vec![peer("gw", "direct 192.0.2.1:41641"), peer("nas", "relay")],
            exit_via: Some("gw".into()),
            lockdown: vec!["lan".into(), "kill-switch".into()],
            ..Status::default()
        };
        let m = summarize(Ok(&s));
        assert_eq!(m.health, Health::Connected);
        assert_eq!(
            m.tip,
            "ZenTrust: connected, 2 peers, 1 direct, internet through gw"
        );
        assert_eq!(
            m.lines,
            vec![
                "ZenTrust: connected as laptop (100.64.0.2)",
                "2 peers, 1 direct",
                "Internet through gw",
                "On: LAN lockdown, kill switch",
            ]
        );
        assert_eq!(m.mesh_ip, s.overlay_ip);
    }

    #[test]
    fn states_that_need_attention() {
        for (state, health, words) in [
            (
                MeshState::WaitingForMap,
                Health::Attention,
                "waiting for the controller",
            ),
            (MeshState::PendingApproval, Health::Attention, "approve"),
            (MeshState::MapExpired, Health::Attention, "not connected"),
            (MeshState::AccessEnded, Health::Attention, "renew"),
            (MeshState::Revoked, Health::Disconnected, "removed"),
        ] {
            let s = Status {
                state,
                ..Status::default()
            };
            let m = summarize(Ok(&s));
            assert_eq!(m.health, health, "{state:?}");
            assert!(m.lines[0].contains(words), "{state:?}: {:?}", m.lines);
            assert_eq!(m.lines.len(), 1, "no peer line unless connected");
        }
    }

    #[test]
    fn not_running() {
        let m = summarize(Err("opening \\\\.\\pipe\\zentrust-node: not found\nmore"));
        assert_eq!(m.health, Health::Disconnected);
        assert_eq!(m.tip, "ZenTrust: not running");
        assert_eq!(m.lines.len(), 2);
        assert!(!m.lines[1].contains("more"));
        assert_eq!(m.mesh_ip, None);
    }

    #[test]
    fn tips_fit_windows() {
        let s = Status {
            state: MeshState::Up,
            exit_via: Some("x".repeat(300)),
            ..Status::default()
        };
        let m = summarize(Ok(&s));
        assert_eq!(m.tip.chars().count(), TIP_MAX);
        assert!(m.tip.ends_with('…'));
    }
}
