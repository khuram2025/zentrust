//! Turns the database snapshot into policy inputs at a moment in time.
//!
//! This is where time-based access, just-in-time grants, posture and
//! quarantine meet the pure policy compiler in `zt-policy`:
//!
//! - a rule outside its validity period or schedule is left out; a rule
//!   inside one carries the time its grants end;
//! - a requestable rule grants nothing by itself; each approved, unexpired
//!   request becomes a copy limited to the requesting user's devices and
//!   ending when the request does;
//! - a device passes the posture checks whose latest fresh result is a pass,
//!   plus every check that does not apply to its platform;
//! - a device is quarantined if an administrator said so or if it fails a
//!   required check, anywhere in the mesh, as before health profiles;
//! - in each network with a health profile, the member's health status
//!   (see `health.rs`) may limit the grants it gets through that network
//!   (remediation only, or none), or quarantine it everywhere, as the
//!   network says;
//! - a rule that needs recent MFA becomes one copy per user whose last MFA
//!   is recent enough, limited to that user's devices and ending when the
//!   MFA grows too old. Devices without a user never satisfy it;
//! - a rule may put conditions on its source and destination devices
//!   (`zt_policy::When`); the facts they read, such as the client version
//!   and the last check-in, are put on each device here.

use crate::db::{DeviceRow, PostureRow, Snapshot};
use crate::signals::ServerCheck;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use zt_policy::{Device, Ipv4Net, Rule, When};
use zt_wire::control::{CheckKind, DnsRecord, Lockdown, PostureCheck, PostureResult};
use zt_wire::update::compare_versions;

/// Policy inputs at one moment.
pub struct Inputs {
    pub rules: Vec<Rule>,
    pub devices: Vec<Device>,
    /// Why each quarantined device is quarantined.
    pub quarantine: BTreeMap<Uuid, String>,
    /// The next time a rule starts or stops applying, or a grace period
    /// ends (Unix seconds).
    pub next_change: Option<i64>,
    /// Each device's health in its networks that have a health profile.
    pub health: BTreeMap<Uuid, Vec<crate::health::NetworkHealth>>,
}

/// `linux`, `windows`, `macos` or `other`, from a device's OS string.
pub fn platform_of(os: &str) -> &'static str {
    let os = os.to_ascii_lowercase();
    if os.contains("windows") {
        "windows"
    } else if os.contains("macos") || os.contains("darwin") {
        "macos"
    } else if os.contains("linux") {
        "linux"
    } else {
        "other"
    }
}

pub(crate) fn applies(snap: &Snapshot, check: &PostureRow, dev: &DeviceRow) -> bool {
    check.network_id.as_ref().is_none_or(|id| {
        snap.networks
            .get(&dev.id)
            .is_some_and(|m| m.contains_key(id))
    }) && matches_platform(check, dev)
}

pub(crate) fn matches_platform(check: &PostureRow, dev: &DeviceRow) -> bool {
    check.device_id.is_none_or(|id| id == dev.id)
        && (check.platforms.is_empty() || check.platforms.iter().any(|p| p == platform_of(&dev.os)))
}

/// A check's spec, if this controller can hand it to a device.
pub fn parse_kind(spec: &serde_json::Value) -> Option<CheckKind> {
    serde_json::from_value::<CheckKind>(spec.clone())
        .ok()
        .filter(|k| *k != CheckKind::Unsupported)
}

/// Whether the device's client can run this kind. Older clients cannot
/// even read a map that lists a newer kind, so it is left out of their maps.
pub fn client_runs(dev: &DeviceRow, kind: &CheckKind) -> bool {
    let min = kind.min_client_version();
    min == "0.0.1"
        || compare_versions(&dev.client_version, min).is_some_and(|o| o != std::cmp::Ordering::Less)
}

/// The posture checks a device must run.
pub fn checks_for(snap: &Snapshot, dev: &DeviceRow) -> Vec<PostureCheck> {
    snap.posture
        .iter()
        .filter(|c| applies(snap, c, dev))
        .filter_map(|c| {
            Some(PostureCheck {
                name: c.name.clone(),
                kind: parse_kind(&c.spec).filter(|k| client_runs(dev, k))?,
            })
        })
        .collect()
}

pub(crate) fn posture_expired(at: Option<i64>, interval: u64, now: i64) -> bool {
    let max_age = interval.saturating_mul(3).saturating_add(60);
    at.is_none_or(|t| now.saturating_sub(t).max(0) as u64 > max_age)
}

/// Latest results, if fresh enough to trust.
pub fn fresh_results(dev: &DeviceRow, interval: u64, now: i64) -> Vec<PostureResult> {
    if posture_expired(dev.posture_at, interval, now) {
        return Vec::new();
    }
    serde_json::from_value(dev.posture.clone()).unwrap_or_default()
}

/// Why a check that applies to the device cannot run there, if it cannot.
pub fn cannot_run(c: &PostureRow, dev: &DeviceRow) -> Option<String> {
    if ServerCheck::parse(&c.spec).is_some() {
        // judged by the controller; every device can be judged
        return None;
    }
    match parse_kind(&c.spec) {
        // a check whose spec no longer parses cannot be run
        None => Some("check spec not understood".into()),
        Some(k) if !client_runs(dev, &k) => Some(format!(
            "client {} cannot run {} checks; needs {}",
            if dev.client_version.is_empty() {
                "of unknown version"
            } else {
                &dev.client_version
            },
            k.name(),
            k.min_client_version()
        )),
        Some(_) => None,
    }
}

/// Results of the checks the controller judges itself, for display.
pub fn server_results(snap: &Snapshot, dev: &DeviceRow, now: i64) -> Vec<PostureResult> {
    snap.posture
        .iter()
        .filter(|c| applies(snap, c, dev))
        .filter_map(|c| {
            let (ok, detail) = ServerCheck::parse(&c.spec)?.judge(snap, dev.id, now);
            Some(PostureResult {
                name: c.name.clone(),
                ok,
                detail,
            })
        })
        .collect()
}

/// Checks the device passes, and required checks it fails (with why, when
/// the device cannot run them).
fn posture_of(
    snap: &Snapshot,
    dev: &DeviceRow,
    interval: u64,
    now: i64,
) -> (BTreeSet<String>, Vec<String>) {
    let results = fresh_results(dev, interval, now);
    let mut ok = BTreeSet::new();
    let mut failing_required = Vec::new();
    for c in &snap.posture {
        if !applies(snap, c, dev) {
            if c.device_id.is_none() && c.network_id.is_none() {
                ok.insert(c.name.clone());
            }
            continue;
        }
        let why = cannot_run(c, dev);
        let pass = match ServerCheck::parse(&c.spec) {
            Some(sc) => sc.judge(snap, dev.id, now).0,
            None => why.is_none() && results.iter().any(|r| r.name == c.name && r.ok),
        };
        if pass {
            ok.insert(c.name.clone());
        } else if c.required {
            failing_required.push(match why {
                Some(w) => format!("{} ({w})", c.name),
                None => c.name.clone(),
            });
        }
    }
    (ok, failing_required)
}

fn earliest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Builds the inputs for [`zt_policy::compile`].
pub fn build(snap: &Snapshot, posture_interval: u64, online: &BTreeSet<Uuid>, now: i64) -> Inputs {
    let mut quarantine = BTreeMap::new();
    let health = crate::health::evaluate_all(snap, posture_interval, now);
    let mut next_change = health
        .values()
        .flatten()
        .filter_map(|h| h.next_change)
        .chain(
            snap.devices
                .values()
                .filter_map(|d| d.access_until.filter(|t| *t > now)),
        )
        .min();
    // Re-evaluate source checks even if the old socket never closes.
    if snap
        .posture
        .iter()
        .any(|c| c.spec["kind"] == "source_network")
    {
        let deadline = snap
            .control_peers
            .values()
            .map(|p| p.heard.saturating_add(crate::signals::SOURCE_TTL))
            .filter(|end| *end > now)
            .min();
        next_change = earliest(next_change, deadline);
    }
    let devices: Vec<Device> = snap
        .devices
        .values()
        .map(|d| {
            let (posture_ok, failing) = posture_of(snap, d, posture_interval, now);
            let nets = health.get(&d.id).map(Vec::as_slice).unwrap_or_default();
            // required checks keep their mesh-wide quarantine; health
            // profiles add to it, never relax it
            let reason = if d.quarantined {
                Some(if d.quarantine_reason.is_empty() {
                    "quarantined by an administrator".to_string()
                } else {
                    d.quarantine_reason.clone()
                })
            } else if !failing.is_empty() {
                Some(format!("fails required posture: {}", failing.join(", ")))
            } else {
                crate::health::quarantine_reason(nets)
            };
            if let Some(r) = &reason {
                quarantine.insert(d.id, r.clone());
            }
            let routes: Vec<Ipv4Net> = d
                .approved_routes
                .iter()
                .filter(|r| d.advertised_routes.contains(r))
                .filter(|r| {
                    snap.appliance_routes
                        .get(&d.id)
                        .is_none_or(|active| active.contains_key(*r))
                })
                .filter_map(|r| r.parse().ok())
                .collect();
            Device {
                id: d.id,
                ip: d.ip(),
                user: d.user_id,
                groups: d
                    .user_id
                    .and_then(|u| snap.groups_of.get(&u).cloned())
                    .unwrap_or_default(),
                tags: d.tags.iter().cloned().collect(),
                active: d.state == "approved",
                quarantined: reason.is_some(),
                posture_ok,
                routes,
                online: online.contains(&d.id),
                platform: platform_of(&d.os).into(),
                client_version: d.client_version.clone(),
                silent_secs: if online.contains(&d.id) {
                    Some(0)
                } else {
                    d.last_seen.map(|t| now.saturating_sub(t).max(0) as u64)
                },
                health: nets
                    .iter()
                    .map(|h| (h.network_id.clone(), h.status))
                    .collect(),
                network_limits: nets
                    .iter()
                    .filter_map(|h| Some((h.network_id.clone(), h.consequence.limit()?)))
                    .collect(),
                // appliance routes and device routes scoped in route settings
                route_scopes: d
                    .approved_routes
                    .iter()
                    .filter_map(|r| {
                        let scope =
                            crate::fabric::scope_of(snap, d.id, r).filter(|s| !s.is_empty())?;
                        Some((r.parse().ok()?, scope.to_string()))
                    })
                    .collect(),
            }
        })
        .collect();

    let mut rules = Vec::new();
    for row in snap.rules.iter().filter(|r| r.enabled) {
        if let Some(from) = row.valid_from
            && from > now
        {
            next_change = earliest(next_change, Some(from));
            continue;
        }
        let mut until = match row.valid_until {
            Some(u) if u <= now => continue,
            Some(u) => {
                next_change = earliest(next_change, Some(u));
                Some(u)
            }
            None => None,
        };
        match row.schedule() {
            None => {}
            Some(Ok(s)) => {
                let st = s.state(now);
                next_change = earliest(next_change, st.next_change);
                match st.open_until {
                    Some(e) => until = earliest(until, Some(e)),
                    None => continue,
                }
            }
            // a schedule that cannot be read is closed
            Some(Err(_)) => continue,
        }
        let base = row.to_policy();
        // an offline device falls out of a check-in condition by itself
        for within in base
            .src_when
            .iter()
            .chain(&base.dst_when)
            .flat_map(When::tests)
            .filter_map(|t| match t {
                When::CheckedIn { within_minutes } => Some(i64::from(*within_minutes) * 60),
                _ => None,
            })
        {
            let ends = snap
                .devices
                .values()
                .filter(|d| !online.contains(&d.id))
                .filter_map(|d| Some(d.last_seen? + within + 1))
                .filter(|end| *end > now)
                .min();
            next_change = earliest(next_change, ends);
        }
        if let Some(minutes) = row.mfa_max_age_minutes
            && snap.verification.enabled()
        {
            for device in &devices {
                let Some(uid) = device.user else { continue };
                if !device.active || !base.src.iter().any(|s| s.matches(device)) {
                    continue;
                }
                let Some(proof) = snap.verification.decisions.get(&device.id) else {
                    continue;
                };
                let (Some(at), Some(end)) = (proof.verified_at, proof.until) else {
                    continue;
                };
                let mut end = end.min(at + i64::from(minutes) * 60);
                if row.requestable {
                    let Some(grant) = snap
                        .grants
                        .iter()
                        .filter(|g| g.rule_id == row.id && g.user_id == uid)
                        .map(|g| g.expires_at)
                        .max()
                    else {
                        continue;
                    };
                    end = end.min(grant)
                }
                if end <= now {
                    continue;
                }
                next_change = earliest(next_change, Some(end));
                let mut r = base.clone();
                r.src = vec![zt_policy::Selector::Device(device.id)];
                r.for_user = Some(uid);
                r.until = earliest(until, Some(end)).map(|t| t as u64);
                rules.push(r);
            }
            continue;
        }
        // when the user's MFA stops being recent enough for this rule; None
        // if it already has (or the user never did MFA)
        let mfa_end = |user: Uuid| -> Option<i64> {
            let age = i64::from(row.mfa_max_age_minutes?) * 60;
            snap.mfa_at
                .get(&user)
                .map(|at| at + age)
                .filter(|end| *end > now)
        };
        if row.requestable {
            for g in snap.grants.iter().filter(|g| g.rule_id == row.id) {
                let mut end = Some(g.expires_at);
                if row.mfa_max_age_minutes.is_some() {
                    match mfa_end(g.user_id) {
                        Some(m) => end = earliest(end, Some(m)),
                        None => continue,
                    }
                }
                next_change = earliest(next_change, end);
                let mut r = base.clone();
                r.for_user = Some(g.user_id);
                r.until = earliest(until, end).map(|t| t as u64);
                rules.push(r);
            }
        } else if row.mfa_max_age_minutes.is_some() {
            // users with a device among the rule's sources
            let users: BTreeSet<Uuid> = devices
                .iter()
                .filter(|d| base.src.iter().any(|s| s.matches(d)))
                .filter_map(|d| d.user)
                .collect();
            for user in &users {
                let Some(end) = mfa_end(*user) else { continue };
                next_change = earliest(next_change, Some(end));
                let mut r = base.clone();
                r.for_user = Some(*user);
                r.until = earliest(until, Some(end)).map(|t| t as u64);
                rules.push(r);
            }
        } else {
            let mut r = base;
            r.until = until.map(|t| t as u64);
            rules.push(r);
        }
    }
    // a network's "members can reach each other" setting, as the rule the
    // firewall API shows with the network's rule set
    rules.extend(
        snap.members_reach
            .iter()
            .map(|n| crate::firewall::network_default(n)),
    );
    Inputs {
        rules,
        devices,
        quarantine,
        next_change,
        health,
    }
}

/// Checks lockdown selectors from the settings: device selectors only
/// (`net:` names networks, which cannot lock anything down).
pub fn check_lockdown_selectors(list: &[String]) -> Result<(), String> {
    if list.len() > 64 {
        return Err("at most 64 lockdown selectors".into());
    }
    for s in list {
        if matches!(
            s.parse::<zt_policy::Selector>()?,
            zt_policy::Selector::Net(_)
        ) {
            return Err(format!("{s:?}: lockdown applies to devices, not networks"));
        }
    }
    Ok(())
}

/// The lockdown the settings require of a device, if any.
pub fn lockdown_for(settings: &crate::db::Settings, dev: &Device) -> Option<Lockdown> {
    let hit = |list: &[String]| {
        list.iter()
            .filter_map(|s| s.parse::<zt_policy::Selector>().ok())
            .any(|s| s.matches(dev))
    };
    let l = Lockdown {
        lan: hit(&settings.lockdown_lan),
        kill_switch: hit(&settings.lockdown_kill_switch),
    };
    (l != Lockdown::default()).then_some(l)
}

fn label(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let mut out = out.trim_end_matches('-').to_string();
    out.truncate(48);
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() { "device".into() } else { out }
}

/// A unique DNS label for every device: its name, lower case, with
/// anything but letters and digits turned into dashes. Clashes get `-2`,
/// `-3` and so on, by enrolment order, so a name never moves to another
/// device.
pub fn dns_labels(devices: &BTreeMap<Uuid, DeviceRow>) -> BTreeMap<Uuid, String> {
    let mut order: Vec<&DeviceRow> = devices.values().collect();
    order.sort_by_key(|d| (d.created_at, d.id));
    let mut used = BTreeSet::new();
    let mut out = BTreeMap::new();
    for d in order {
        let base = label(&d.name);
        let mut l = base.clone();
        let mut n = 2;
        while !used.insert(l.clone()) {
            l = format!("{base}-{n}");
            n += 1;
        }
        out.insert(d.id, l);
    }
    out
}

/// DNS records a device may see: itself and its peers.
pub fn dns_records(
    labels: &BTreeMap<Uuid, String>,
    snap: &Snapshot,
    me: Uuid,
    peers: impl Iterator<Item = Uuid>,
    domain: &str,
) -> Vec<DnsRecord> {
    std::iter::once(me)
        .chain(peers)
        .filter_map(|id| {
            Some(DnsRecord {
                name: format!("{}.{domain}", labels.get(&id)?),
                ip: snap.devices.get(&id)?.ip(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renewed_check_crosses_the_same_expiry_boundary_as_policy() {
        assert!(posture_expired(None, 30, 1000));
        assert!(!posture_expired(Some(850), 30, 1000));
        assert!(posture_expired(Some(849), 30, 1000));
        assert!(!posture_expired(Some(1000), 30, 1000));
        assert!(!posture_expired(Some(849), 3600, 1000));
    }

    #[test]
    fn lockdown_by_selector() {
        let settings = crate::db::Settings {
            lockdown_lan: vec!["group:contractors".into(), "tag:kiosk".into()],
            lockdown_kill_switch: vec!["*".into()],
            ..Default::default()
        };
        let contractor = Device {
            groups: ["contractors".to_string()].into(),
            ..Default::default()
        };
        assert_eq!(
            lockdown_for(&settings, &contractor),
            Some(Lockdown {
                lan: true,
                kill_switch: true
            })
        );
        let other = Device::default();
        assert_eq!(
            lockdown_for(&settings, &other),
            Some(Lockdown {
                lan: false,
                kill_switch: true
            })
        );
        assert_eq!(
            lockdown_for(&crate::db::Settings::default(), &contractor),
            None
        );
        assert!(check_lockdown_selectors(&["net:10.0.0.0/8".into()]).is_err());
        assert!(check_lockdown_selectors(&["group:".into()]).is_err());
        assert!(check_lockdown_selectors(&["*".into(), "tag:kiosk".into()]).is_ok());
    }

    #[test]
    fn labels() {
        assert_eq!(label("Husnain's Laptop"), "husnain-s-laptop");
        assert_eq!(label("--DB_01--"), "db-01");
        assert_eq!(label("ثثث"), "device");
        assert_eq!(platform_of("Ubuntu 24.04 LTS (linux x86_64)"), "linux");
        assert_eq!(platform_of("windows x86_64"), "windows");
    }

    fn device(os: &str, client: &str, posture: serde_json::Value) -> DeviceRow {
        DeviceRow {
            id: Uuid::from_u128(1),
            name: "pc".into(),
            user_id: None,
            os: os.into(),
            wg_key: vec![1; 32],
            disco_key: vec![2; 32],
            identity_key: vec![3; 32],
            overlay_ip: 0x6440_0001,
            tags: vec![],
            state: "approved".into(),
            setup_key_id: None,
            created_at: 0,
            approved_at: Some(0),
            last_seen: Some(0),
            quarantined: false,
            quarantine_reason: String::new(),
            posture,
            posture_at: Some(1_000),
            client_version: client.into(),
            advertised_routes: vec![],
            approved_routes: vec![],
            platform: String::new(),
            lock_sig: None,
            access_until: None,
            access_unlimited: false,
            temporary: false,
        }
    }

    fn snapshot(dev: &DeviceRow, checks: Vec<PostureRow>) -> Snapshot {
        Snapshot {
            devices: [(dev.id, dev.clone())].into(),
            groups_of: BTreeMap::new(),
            rules: vec![],
            posture: checks,
            grants: vec![],
            mfa_at: BTreeMap::new(),
            verification: Default::default(),
            control_peers: BTreeMap::new(),
            signals: BTreeMap::new(),
            networks: BTreeMap::new(),
            adapters: Default::default(),
            appliance_routes: Default::default(),
            split_dns: Default::default(),
            routing: Default::default(),
            health: Default::default(),
            members_reach: Default::default(),
            objects: Default::default(),
        }
    }

    #[test]
    fn appliance_scope_tracks_approved_membership_and_fails_closed_when_paused() {
        let client = device("windows", "0.0.40", serde_json::Value::Null);
        let mut snap = snapshot(&client, vec![]);
        let mut gw = client.clone();
        gw.id = Uuid::from_u128(2);
        gw.overlay_ip += 1;
        let prefix = "172.21.0.0/24";
        gw.approved_routes = vec![prefix.into()];
        gw.advertised_routes = gw.approved_routes.clone();
        snap.devices.insert(gw.id, gw.clone());
        let can_route = |s: &Snapshot| {
            let mut inputs = build(s, 60, &BTreeSet::new(), 1000);
            inputs.rules.push(Rule::allow(
                "service",
                vec!["*".parse().unwrap()],
                vec!["net:172.21.0.0/16".parse().unwrap()],
                vec!["tcp:443".parse().unwrap()],
            ));
            crate::fabric::views(s, &inputs)[&client.id]
                .peers
                .contains_key(&gw.id)
        };
        assert!(can_route(&snap));
        let scope = "0123456789abcdef";
        snap.appliance_routes
            .insert(gw.id, [(prefix.into(), scope.into())].into());
        assert!(!can_route(&snap));
        snap.networks
            .insert(client.id, [(scope.into(), "Test".into())].into());
        assert!(can_route(&snap));
        snap.networks.clear();
        assert!(!can_route(&snap));
        snap.appliance_routes
            .get_mut(&gw.id)
            .unwrap()
            .insert(prefix.into(), String::new());
        assert!(can_route(&snap));
        snap.appliance_routes.get_mut(&gw.id).unwrap().clear();
        assert!(!can_route(&snap));
    }

    fn check(name: &str, spec: serde_json::Value, platforms: &[&str]) -> PostureRow {
        PostureRow {
            network_id: None,
            device_id: None,
            name: name.into(),
            description: String::new(),
            platforms: platforms.iter().map(|p| p.to_string()).collect(),
            spec,
            required: true,
        }
    }

    #[test]
    fn control_source_rechecks_and_quarantines_silent_connections() {
        let dev = device("windows", "0.0.40", serde_json::Value::Null);
        let c = check(
            "office",
            serde_json::json!({"kind":"source_network","networks":["0.0.0.0/0"]}),
            &[],
        );
        let mut snap = snapshot(&dev, vec![c]);
        let online = BTreeSet::from([dev.id]);
        let denied = |s: &Snapshot, t| build(s, 300, &online, t).quarantine.contains_key(&dev.id);
        assert!(denied(&snap, 1000));
        snap.control_peers.insert(
            dev.id,
            crate::signals::ControlPeer {
                remote: Some("198.51.100.17".parse().unwrap()),
                heard: 1000,
            },
        );
        let input = build(&snap, 300, &online, 1089);
        assert!(!input.quarantine.contains_key(&dev.id));
        assert_eq!(input.next_change, Some(1090));
        assert!(denied(&snap, 1090));
        let peer = snap.control_peers.get_mut(&dev.id).unwrap();
        peer.remote = Some("127.0.0.1".parse().unwrap());
        peer.heard = 1091;
        assert!(denied(&snap, 1091));
    }

    #[test]
    fn scoped_checks_neither_grant_access_nor_quarantine_other_devices() {
        let mut dev = device("windows x86_64", "0.0.26", serde_json::json!([]));
        let mut c = check("fw", serde_json::json!({"kind":"firewall"}), &["windows"]);
        c.device_id = Some(dev.id);
        let snap = snapshot(&dev, vec![c]);
        assert_eq!(checks_for(&snap, &dev).len(), 1);
        assert_eq!(posture_of(&snap, &dev, 300, 1000).1.len(), 1);
        dev.id = uuid::Uuid::new_v4();
        assert!(checks_for(&snap, &dev).is_empty());
        assert_eq!(posture_of(&snap, &dev, 300, 1000), Default::default());
    }

    #[test]
    fn network_check_tracks_approved_members_only() {
        let dev = device("windows x86_64", "0.0.28", serde_json::json!([]));
        let mut c = check("av", serde_json::json!({"kind":"defender"}), &["windows"]);
        c.network_id = Some("network".into());
        let mut snap = snapshot(&dev, vec![c]);
        assert!(checks_for(&snap, &dev).is_empty());
        assert_eq!(posture_of(&snap, &dev, 3600, 1000), Default::default());
        snap.networks
            .entry(dev.id)
            .or_default()
            .insert("network".into(), "Test".into());
        assert_eq!(checks_for(&snap, &dev).len(), 1);
        assert_eq!(posture_of(&snap, &dev, 3600, 1000).1.len(), 1);
        snap.networks.clear();
        assert!(checks_for(&snap, &dev).is_empty());
    }

    #[test]
    fn older_clients_never_see_newer_check_kinds() {
        let checks = vec![
            check("fw", serde_json::json!({ "kind": "firewall" }), &[]),
            check(
                "sb",
                serde_json::json!({ "kind": "secure_boot" }),
                &["windows", "linux"],
            ),
            check(
                "lock",
                serde_json::json!({ "kind": "screen_lock", "max_idle_minutes": 10 }),
                &[],
            ),
            check(
                "future",
                serde_json::json!({ "kind": "from_the_future" }),
                &[],
            ),
        ];
        let passed = serde_json::json!([
            { "name": "fw", "ok": true, "detail": "" },
            { "name": "sb", "ok": true, "detail": "" },
            { "name": "lock", "ok": true, "detail": "" },
            { "name": "future", "ok": true, "detail": "" },
        ]);
        for old in ["0.0.1", "0.0.3", "", "garbage"] {
            let dev = device("Ubuntu 26.04 (linux x86_64)", old, passed.clone());
            let snap = snapshot(&dev, checks.clone());
            let names: Vec<String> = checks_for(&snap, &dev)
                .into_iter()
                .map(|c| c.name)
                .collect();
            assert_eq!(names, ["fw"], "client {old:?}");
            // what an old client can read: every kind in its map is one it knows
            let (ok, failing) = posture_of(&snap, &dev, 300, 1_000);
            assert!(ok.contains("fw") && !ok.contains("sb") && !ok.contains("lock"));
            assert_eq!(failing.len(), 3, "client {old:?}: {failing:?}");
            assert!(failing[0].starts_with("sb (client "), "{failing:?}");
            assert!(failing[0].ends_with("cannot run secure_boot checks; needs 0.0.4)"));
            assert!(
                failing
                    .iter()
                    .any(|f| f.starts_with("future (check spec not understood"))
            );
        }
        let dev = device("Ubuntu 26.04 (linux x86_64)", "0.0.4", passed);
        let snap = snapshot(&dev, checks.clone());
        let names: Vec<String> = checks_for(&snap, &dev)
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(names, ["fw", "sb", "lock"]);
        let (ok, failing) = posture_of(&snap, &dev, 300, 1_000);
        assert_eq!(ok.len(), 3);
        assert_eq!(failing, ["future (check spec not understood)"]);
    }

    #[test]
    fn device_certificate_and_mdm_checks_need_0_0_13() {
        let checks = vec![
            check(
                "cert",
                serde_json::json!({ "kind": "device_certificate", "ca_pem": "PEM" }),
                &["windows"],
            ),
            check("mdm", serde_json::json!({ "kind": "mdm" }), &["windows"]),
        ];
        let passed = serde_json::json!([
            { "name": "cert", "ok": true, "detail": "" },
            { "name": "mdm", "ok": true, "detail": "" },
        ]);
        for (version, runs) in [("0.0.12", false), ("0.0.13", true), ("0.1.0", true)] {
            let dev = device("Windows 11 (windows x86_64)", version, passed.clone());
            let snap = snapshot(&dev, checks.clone());
            assert_eq!(checks_for(&snap, &dev).len(), if runs { 2 } else { 0 });
            let (ok, failing) = posture_of(&snap, &dev, 300, 1_000);
            if runs {
                assert_eq!(ok.len(), 2, "{failing:?}");
            } else {
                assert_eq!(
                    failing,
                    [
                        "cert (client 0.0.12 cannot run device_certificate checks; needs 0.0.13)",
                        "mdm (client 0.0.12 cannot run mdm checks; needs 0.0.13)"
                    ]
                );
            }
        }
    }

    #[test]
    fn newer_kinds_off_platform_do_not_apply() {
        let checks = vec![check(
            "reg",
            serde_json::json!({ "kind": "registry", "key": "HKLM\\SOFTWARE\\X", "value": "On" }),
            &["windows"],
        )];
        let dev = device(
            "Ubuntu 26.04 (linux x86_64)",
            "0.0.1",
            serde_json::json!([]),
        );
        let snap = snapshot(&dev, checks);
        assert!(checks_for(&snap, &dev).is_empty());
        let (ok, failing) = posture_of(&snap, &dev, 300, 1_000);
        assert!(ok.contains("reg") && failing.is_empty());
    }
}
