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
//!   required check.

use crate::db::{DeviceRow, PostureRow, Snapshot};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use zt_policy::{Device, Ipv4Net, Rule};
use zt_wire::control::{CheckKind, DnsRecord, PostureCheck, PostureResult};

/// Policy inputs at one moment.
pub struct Inputs {
    pub rules: Vec<Rule>,
    pub devices: Vec<Device>,
    /// Why each quarantined device is quarantined.
    pub quarantine: BTreeMap<Uuid, String>,
    /// The next time a rule starts or stops applying (Unix seconds).
    pub next_change: Option<i64>,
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

fn applies(check: &PostureRow, dev: &DeviceRow) -> bool {
    check.platforms.is_empty() || check.platforms.iter().any(|p| p == platform_of(&dev.os))
}

/// The posture checks a device must run.
pub fn checks_for(snap: &Snapshot, dev: &DeviceRow) -> Vec<PostureCheck> {
    snap.posture
        .iter()
        .filter(|c| applies(c, dev))
        .filter_map(|c| {
            Some(PostureCheck {
                name: c.name.clone(),
                kind: serde_json::from_value::<CheckKind>(c.spec.clone()).ok()?,
            })
        })
        .collect()
}

/// Latest results, if fresh enough to trust.
pub fn fresh_results(dev: &DeviceRow, interval: u64, now: i64) -> Vec<PostureResult> {
    let max_age = (interval as i64).saturating_mul(3) + 60;
    if dev.posture_at.is_none_or(|t| now - t > max_age) {
        return Vec::new();
    }
    serde_json::from_value(dev.posture.clone()).unwrap_or_default()
}

/// Checks the device passes, and required checks it fails.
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
        let pass = !applies(c, dev)
            || results.iter().any(|r| r.name == c.name && r.ok)
                // a check whose spec no longer parses cannot be run, so it
                // cannot pass
                && serde_json::from_value::<CheckKind>(c.spec.clone()).is_ok();
        if pass {
            ok.insert(c.name.clone());
        } else if c.required {
            failing_required.push(c.name.clone());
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
    let devices = snap
        .devices
        .values()
        .map(|d| {
            let (posture_ok, failing) = posture_of(snap, d, posture_interval, now);
            let reason = if d.quarantined {
                Some(if d.quarantine_reason.is_empty() {
                    "quarantined by an administrator".to_string()
                } else {
                    d.quarantine_reason.clone()
                })
            } else if !failing.is_empty() {
                Some(format!("fails required posture: {}", failing.join(", ")))
            } else {
                None
            };
            if let Some(r) = &reason {
                quarantine.insert(d.id, r.clone());
            }
            let routes: Vec<Ipv4Net> = d
                .approved_routes
                .iter()
                .filter(|r| d.advertised_routes.contains(r))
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
            }
        })
        .collect();

    let mut rules = Vec::new();
    let mut next_change = None;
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
        if row.requestable {
            for g in snap.grants.iter().filter(|g| g.rule_id == row.id) {
                next_change = earliest(next_change, Some(g.expires_at));
                let mut r = base.clone();
                r.for_user = Some(g.user_id);
                r.until = earliest(until, Some(g.expires_at)).map(|t| t as u64);
                rules.push(r);
            }
        } else {
            let mut r = base;
            r.until = until.map(|t| t as u64);
            rules.push(r);
        }
    }
    Inputs {
        rules,
        devices,
        quarantine,
        next_change,
    }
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
    fn labels() {
        assert_eq!(label("Husnain's Laptop"), "husnain-s-laptop");
        assert_eq!(label("--DB_01--"), "db-01");
        assert_eq!(label("ثثث"), "device");
        assert_eq!(platform_of("Ubuntu 24.04 LTS (linux x86_64)"), "linux");
        assert_eq!(platform_of("windows x86_64"), "windows");
    }
}
