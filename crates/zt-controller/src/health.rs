//! Health profiles and per-network health status.
//!
//! A health profile is a named set of posture checks, each critical or
//! warning, with an optional grace period. A network may require one
//! profile of its members. For every approved member the controller then
//! judges one status in that network:
//!
//! - **unhealthy** when a critical check fails (past its grace period);
//! - **unknown** when a check has no fresh result from the device (a missing
//!   report may hide a failing critical check, so this ranks above at risk);
//! - **at risk** when a warning check fails (past its grace period);
//! - **healthy** otherwise.
//!
//! A device can be at risk in one network and healthy in another, because
//! each network has its own profile.
//!
//! A failure first counts once it has lasted the check's grace period in
//! that profile. Until then the status carries a "failing since / grace
//! until" marker, and the policy is recompiled when the grace ends. When
//! the controller first saw each failure is kept in `health_failures`.
//!
//! Each network says what happens to an unhealthy member (also used for an
//! unknown critical check) and to an at-risk one (also used for an unknown
//! warning check): warn only, only remediation rules through the network,
//! block the network, or quarantine the device everywhere. When several
//! apply the strictest wins. New networks default to blocking the network.
//!
//! Posture checks marked required keep quarantining failing devices across
//! the whole mesh as before (see `policy.rs`), with or without profiles.
//!
//! Evaluation is a pure function of the snapshot and the time, so tests
//! inject the clock.

use crate::audit::{self, Actor};
use crate::db::{DeviceRow, PostureRow, Snapshot};
use crate::policy;
use crate::signals::ServerCheck;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
use zt_policy::{HealthStatus, NetworkLimit};
use zt_wire::control::PostureResult;

/// Timeline entries older than this are removed.
pub const TIMELINE_MAX_AGE_SECS: i64 = 90 * 24 * 3600;
/// At most this many timeline entries are kept per device.
pub const TIMELINE_MAX_PER_DEVICE: i64 = 500;
/// The longest grace period.
pub const MAX_GRACE_SECS: i64 = 30 * 24 * 3600;

/// How much a failing check of a profile weighs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Failing makes the device at risk.
    Warning,
    /// Failing makes the device unhealthy.
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }

    /// A stored severity; anything unknown counts as critical.
    pub fn parse(s: &str) -> Self {
        match s {
            "warning" => Severity::Warning,
            _ => Severity::Critical,
        }
    }
}

/// What happens to a member that does not meet a network's health
/// requirement. Ordered from mildest to strictest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Consequence {
    /// Report only.
    Warn,
    /// Only remediation rules apply through the network.
    Remediation,
    /// Nothing applies through the network; other networks keep working.
    BlockNetwork,
    /// The device is quarantined across the whole mesh.
    Quarantine,
}

impl Consequence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Consequence::Warn => "warn",
            Consequence::Remediation => "remediation",
            Consequence::BlockNetwork => "block_network",
            Consequence::Quarantine => "quarantine",
        }
    }

    /// A stored consequence; anything unknown is the strictest.
    pub fn parse(s: &str) -> Self {
        match s {
            "warn" => Consequence::Warn,
            "remediation" => Consequence::Remediation,
            "block_network" => Consequence::BlockNetwork,
            _ => Consequence::Quarantine,
        }
    }

    /// The limit on the network's grants, if any. Quarantine is not a
    /// network limit: it takes the device out of the whole mesh.
    pub fn limit(&self) -> Option<NetworkLimit> {
        match self {
            Consequence::Warn | Consequence::Quarantine => None,
            Consequence::Remediation => Some(NetworkLimit::RemediationOnly),
            Consequence::BlockNetwork => Some(NetworkLimit::Blocked),
        }
    }
}

/// A check in a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub check: String,
    pub severity: Severity,
    /// How long the check may fail before the failure counts.
    pub grace_secs: i64,
}

/// A profile as policy uses it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    pub members: Vec<Member>,
}

/// A network's health requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub network_id: String,
    pub network: String,
    pub profile_id: Uuid,
    pub on_unhealthy: Consequence,
    pub on_at_risk: Consequence,
}

/// Everything about health that policy reads, part of the snapshot.
#[derive(Clone, Debug, Default)]
pub struct Config {
    pub profiles: BTreeMap<Uuid, Profile>,
    /// By network ID.
    pub networks: BTreeMap<String, Binding>,
    /// When the controller first saw each (device, check) fail.
    pub failing_since: BTreeMap<(Uuid, String), i64>,
}

/// Reads the health configuration inside the snapshot transaction.
pub(crate) async fn load(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> sqlx::Result<Config> {
    let profiles: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM health_profiles")
        .fetch_all(&mut **tx)
        .await?;
    let members: Vec<(Uuid, String, String, i64)> = sqlx::query_as(
        "SELECT profile_id, check_name, severity, grace_secs FROM health_profile_checks
         ORDER BY profile_id, check_name",
    )
    .fetch_all(&mut **tx)
    .await?;
    let bindings: Vec<(String, String, Uuid, String, String)> = sqlx::query_as(
        "SELECT h.network_id, n.name, h.profile_id, h.on_unhealthy, h.on_at_risk
         FROM network_health h JOIN mesh_networks n ON n.id = h.network_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let failures: Vec<(Uuid, String, i64)> =
        sqlx::query_as("SELECT device_id, check_name, since FROM health_failures")
            .fetch_all(&mut **tx)
            .await?;
    let mut config = Config {
        profiles: profiles
            .into_iter()
            .map(|(id, name)| {
                (
                    id,
                    Profile {
                        id,
                        name,
                        members: Vec::new(),
                    },
                )
            })
            .collect(),
        ..Default::default()
    };
    for (profile, check, severity, grace_secs) in members {
        if let Some(p) = config.profiles.get_mut(&profile) {
            p.members.push(Member {
                check,
                severity: Severity::parse(&severity),
                grace_secs,
            });
        }
    }
    for (network_id, network, profile_id, on_unhealthy, on_at_risk) in bindings {
        config.networks.insert(
            network_id.clone(),
            Binding {
                network_id,
                network,
                profile_id,
                on_unhealthy: Consequence::parse(&on_unhealthy),
                on_at_risk: Consequence::parse(&on_at_risk),
            },
        );
    }
    config.failing_since = failures
        .into_iter()
        .map(|(d, c, since)| ((d, c), since))
        .collect();
    Ok(config)
}

/// The result of one check on one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    /// No fresh result from the device.
    Unknown,
    /// The check does not apply to the device's platform.
    NotApplicable,
}

/// One check of a profile as judged for a device, with why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CheckState {
    pub name: String,
    pub severity: Severity,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// When the controller first saw this check fail (failing or unknown).
    pub failing_since: Option<i64>,
    /// When the failure starts or started to count, for a check with a
    /// grace period.
    pub grace_until: Option<i64>,
    /// Failing, but still within the grace period: the status does not
    /// reflect it yet.
    pub in_grace: bool,
    /// Lowers the status now.
    pub counts: bool,
}

/// What [`assess`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub status: HealthStatus,
    pub checks: Vec<CheckState>,
    /// The earliest end of a grace period still running.
    pub next_change: Option<i64>,
    /// A critical check fails or is unknown.
    pub critical: bool,
    /// A warning check fails or is unknown.
    pub warning: bool,
}

impl Assessment {
    /// The consequence that applies: the strictest of those the network
    /// sets for what was found.
    pub fn consequence(&self, on_unhealthy: Consequence, on_at_risk: Consequence) -> Consequence {
        let mut c = Consequence::Warn;
        if self.critical {
            c = c.max(on_unhealthy);
        }
        if self.warning {
            c = c.max(on_at_risk);
        }
        c
    }
}

/// Judges a profile from check outcomes at `now`. `since` says when the
/// controller first saw a check fail; a failure it has not seen before
/// starts now.
pub fn assess(
    members: &[Member],
    outcome: impl Fn(&str) -> (Outcome, String),
    since: impl Fn(&str) -> Option<i64>,
    now: i64,
) -> Assessment {
    let mut unhealthy = false;
    let mut at_risk = false;
    let mut unknown_critical = false;
    let mut unknown_warning = false;
    let mut next_change: Option<i64> = None;
    let mut checks = Vec::with_capacity(members.len());
    for m in members {
        let (o, detail) = outcome(&m.check);
        let mut st = CheckState {
            name: m.check.clone(),
            severity: m.severity,
            outcome: o,
            detail,
            failing_since: None,
            grace_until: None,
            in_grace: false,
            counts: false,
        };
        match o {
            Outcome::Fail => {
                let start = since(&m.check).unwrap_or(now).min(now);
                let until = start.saturating_add(m.grace_secs.clamp(0, MAX_GRACE_SECS));
                st.failing_since = Some(start);
                if m.grace_secs > 0 {
                    st.grace_until = Some(until);
                }
                if now < until {
                    st.in_grace = true;
                    next_change = Some(next_change.map_or(until, |t| t.min(until)));
                } else {
                    st.counts = true;
                    match m.severity {
                        Severity::Critical => unhealthy = true,
                        Severity::Warning => at_risk = true,
                    }
                }
            }
            Outcome::Unknown => {
                st.failing_since = since(&m.check);
                st.counts = true;
                match m.severity {
                    Severity::Critical => unknown_critical = true,
                    Severity::Warning => unknown_warning = true,
                }
            }
            Outcome::Pass | Outcome::NotApplicable => {}
        }
        checks.push(st);
    }
    let status = if unhealthy {
        HealthStatus::Unhealthy
    } else if unknown_critical || unknown_warning {
        HealthStatus::Unknown
    } else if at_risk {
        HealthStatus::AtRisk
    } else {
        HealthStatus::Healthy
    };
    Assessment {
        status,
        checks,
        next_change,
        critical: unhealthy || unknown_critical,
        warning: at_risk || unknown_warning,
    }
}

/// A device's health in one network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkHealth {
    pub network_id: String,
    pub network: String,
    pub profile_id: Uuid,
    pub profile: String,
    pub status: HealthStatus,
    /// What applies to the device now because of this status.
    pub consequence: Consequence,
    /// What the network sets for unhealthy and at-risk members.
    pub on_unhealthy: Consequence,
    pub on_at_risk: Consequence,
    pub checks: Vec<CheckState>,
    /// When the status may change by itself (a grace period ends).
    pub next_change: Option<i64>,
}

impl NetworkHealth {
    /// Why this status, in a line: the checks that count now.
    pub fn reason(&self) -> String {
        let what: Vec<String> = self
            .checks
            .iter()
            .filter(|c| c.counts)
            .map(|c| {
                format!(
                    "{} ({} {})",
                    c.name,
                    c.severity.as_str(),
                    match c.outcome {
                        Outcome::Unknown => "not reported",
                        _ => "failing",
                    }
                )
            })
            .collect();
        format!(
            "{} in network {} (profile {}): {}",
            self.status.as_str().replace('_', " "),
            self.network,
            self.profile,
            what.join(", ")
        )
    }
}

/// How one check of a profile came out on a device.
pub fn outcome(
    snap: &Snapshot,
    check: Option<&PostureRow>,
    dev: &DeviceRow,
    results: Option<&[PostureResult]>,
    now: i64,
) -> (Outcome, String) {
    let Some(c) = check else {
        return (Outcome::Fail, "the check no longer exists".into());
    };
    if !policy::matches_platform(c, dev) {
        return (Outcome::NotApplicable, String::new());
    }
    if let Some(sc) = ServerCheck::parse(&c.spec) {
        let (ok, detail) = sc.judge(snap, dev.id, now);
        return (if ok { Outcome::Pass } else { Outcome::Fail }, detail);
    }
    if let Some(why) = policy::cannot_run(c, dev) {
        return (Outcome::Fail, why);
    }
    let Some(results) = results else {
        return (Outcome::Unknown, "no fresh report from the device".into());
    };
    match results.iter().find(|r| r.name == c.name) {
        Some(r) if r.ok => (Outcome::Pass, r.detail.clone()),
        Some(r) => (Outcome::Fail, r.detail.clone()),
        None => (Outcome::Unknown, "not reported yet".into()),
    }
}

/// The device's health in each of its networks that has a profile.
pub fn evaluate(snap: &Snapshot, dev: &DeviceRow, interval: u64, now: i64) -> Vec<NetworkHealth> {
    let Some(nets) = snap.networks.get(&dev.id) else {
        return Vec::new();
    };
    let results: Option<Vec<PostureResult>> =
        (!policy::posture_expired(dev.posture_at, interval, now))
            .then(|| serde_json::from_value(dev.posture.clone()).unwrap_or_default());
    let mut out = Vec::new();
    for network_id in nets.keys() {
        let Some(b) = snap.health.networks.get(network_id) else {
            continue;
        };
        let Some(p) = snap.health.profiles.get(&b.profile_id) else {
            continue;
        };
        let a = assess(
            &p.members,
            |name| {
                outcome(
                    snap,
                    snap.posture.iter().find(|c| c.name == name),
                    dev,
                    results.as_deref(),
                    now,
                )
            },
            |name| {
                snap.health
                    .failing_since
                    .get(&(dev.id, name.to_string()))
                    .copied()
            },
            now,
        );
        out.push(NetworkHealth {
            network_id: network_id.clone(),
            network: b.network.clone(),
            profile_id: p.id,
            profile: p.name.clone(),
            status: a.status,
            consequence: a.consequence(b.on_unhealthy, b.on_at_risk),
            on_unhealthy: b.on_unhealthy,
            on_at_risk: b.on_at_risk,
            checks: a.checks,
            next_change: a.next_change,
        });
    }
    out
}

/// Health of every device that is in a network with a profile.
pub fn evaluate_all(
    snap: &Snapshot,
    interval: u64,
    now: i64,
) -> BTreeMap<Uuid, Vec<NetworkHealth>> {
    if snap.health.networks.is_empty() {
        return BTreeMap::new();
    }
    snap.devices
        .values()
        .filter_map(|d| {
            let v = evaluate(snap, d, interval, now);
            (!v.is_empty()).then_some((d.id, v))
        })
        .collect()
}

/// Why the device is quarantined because of its health, if it is.
pub fn quarantine_reason(health: &[NetworkHealth]) -> Option<String> {
    let why: Vec<String> = health
        .iter()
        .filter(|h| h.consequence == Consequence::Quarantine)
        .map(NetworkHealth::reason)
        .collect();
    (!why.is_empty()).then(|| why.join("; "))
}

/// The device's health as its map carries it: status, what applies, and
/// the checks that fail or have no result, with grace markers.
pub fn wire(health: &[NetworkHealth]) -> Vec<zt_wire::control::NetworkHealth> {
    health
        .iter()
        .map(|h| zt_wire::control::NetworkHealth {
            network_id: h.network_id.clone(),
            status: h.status.as_str().into(),
            consequence: h.consequence.as_str().into(),
            checks: h
                .checks
                .iter()
                .filter(|c| matches!(c.outcome, Outcome::Fail | Outcome::Unknown))
                .map(|c| zt_wire::control::HealthCheck {
                    name: c.name.clone(),
                    severity: c.severity.as_str().into(),
                    outcome: match c.outcome {
                        Outcome::Fail => "fail",
                        _ => "unknown",
                    }
                    .into(),
                    failing_since: c.failing_since.map(|t| t.max(0) as u64),
                    grace_until: c
                        .grace_until
                        .filter(|_| c.in_grace)
                        .map(|t| t.max(0) as u64),
                })
                .collect(),
        })
        .collect()
}

/// Keeps grace bookkeeping and the timeline up to date after a recompute:
/// records when failures were first seen, forgets those that ended, and
/// stores each status transition with the checks behind it, plus an audit
/// event. Old timeline entries are pruned.
pub(crate) async fn record(
    pool: &sqlx::PgPool,
    snap: &Snapshot,
    health: &BTreeMap<Uuid, Vec<NetworkHealth>>,
    now: i64,
) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    // one recorder at a time, so concurrent recomputes cannot interleave
    sqlx::query("SELECT pg_advisory_xact_lock(7461018)")
        .execute(&mut *tx)
        .await?;

    // failures to remember: failing ones, and unknown ones already known to
    // be failing (a device that stops reporting does not restart its grace)
    let mut keep: BTreeMap<(Uuid, String), i64> = BTreeMap::new();
    for (dev, list) in health {
        for c in list.iter().flat_map(|h| &h.checks) {
            if let (Outcome::Fail | Outcome::Unknown, Some(s)) = (c.outcome, c.failing_since) {
                let e = keep.entry((*dev, c.name.clone())).or_insert(s);
                *e = (*e).min(s);
            }
        }
    }
    let current: BTreeMap<(Uuid, String), i64> = sqlx::query_as::<_, (Uuid, String, i64)>(
        "SELECT device_id, check_name, since FROM health_failures FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(d, c, s)| ((d, c), s))
    .collect();
    for (d, c) in current.keys().filter(|k| !keep.contains_key(*k)) {
        sqlx::query("DELETE FROM health_failures WHERE device_id = $1 AND check_name = $2")
            .bind(d)
            .bind(c)
            .execute(&mut *tx)
            .await?;
    }
    for ((d, c), since) in keep.iter().filter(|(k, _)| !current.contains_key(*k)) {
        sqlx::query(
            "INSERT INTO health_failures (device_id, check_name, since)
             SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM devices WHERE id = $1)
               AND EXISTS (SELECT 1 FROM posture_checks WHERE name = $2)
             ON CONFLICT (device_id, check_name) DO NOTHING",
        )
        .bind(d)
        .bind(c)
        .bind(since)
        .execute(&mut *tx)
        .await?;
    }

    // transitions
    let previous: BTreeMap<(Uuid, String), (Uuid, String)> =
        sqlx::query_as::<_, (Uuid, String, Uuid, String)>(
            "SELECT device_id, network_id, profile_id, status FROM health_state FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(d, n, p, s)| ((d, n), (p, s)))
        .collect();
    let mut assessed = BTreeSet::new();
    let mut touched = Vec::new();
    for (id, list) in health {
        let Some(dev) = snap.devices.get(id).filter(|d| d.state == "approved") else {
            continue;
        };
        for h in list {
            let key = (*id, h.network_id.clone());
            assessed.insert(key.clone());
            let old = previous.get(&key);
            if old.is_some_and(|(p, s)| *p == h.profile_id && s == h.status.as_str()) {
                continue;
            }
            let n = sqlx::query(
                "INSERT INTO health_state (device_id, network_id, profile_id, status, since)
                 SELECT $1, $2, $3, $4, $5 WHERE EXISTS (SELECT 1 FROM devices WHERE id = $1)
                   AND EXISTS (SELECT 1 FROM mesh_networks WHERE id = $2)
                 ON CONFLICT (device_id, network_id) DO UPDATE
                 SET profile_id = EXCLUDED.profile_id, status = EXCLUDED.status, since = EXCLUDED.since",
            )
            .bind(id)
            .bind(&h.network_id)
            .bind(h.profile_id)
            .bind(h.status.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                continue;
            }
            let checks: Vec<serde_json::Value> = h
                .checks
                .iter()
                .filter(|c| c.counts || c.in_grace)
                .map(|c| {
                    json!({
                        "name": c.name, "severity": c.severity, "outcome": c.outcome,
                        "in_grace": c.in_grace, "failing_since": c.failing_since,
                        "grace_until": c.grace_until,
                    })
                })
                .collect();
            let from = old.map(|(_, s)| s.as_str());
            sqlx::query(
                "INSERT INTO health_timeline
                 (device_id, network_id, profile_id, at, from_status, to_status, consequence, checks)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(id)
            .bind(&h.network_id)
            .bind(h.profile_id)
            .bind(now)
            .bind(from)
            .bind(h.status.as_str())
            .bind(h.consequence.as_str())
            .bind(json!(checks))
            .execute(&mut *tx)
            .await?;
            audit::append(
                &mut tx,
                &Actor::System,
                "health.changed",
                &id.to_string(),
                json!({
                    "device": dev.name, "network_id": h.network_id, "network": h.network,
                    "profile": h.profile, "from": from, "to": h.status.as_str(),
                    "consequence": h.consequence.as_str(), "checks": checks,
                }),
            )
            .await?;
            touched.push(*id);
        }
    }
    for (d, n) in previous.keys().filter(|k| !assessed.contains(*k)) {
        sqlx::query("DELETE FROM health_state WHERE device_id = $1 AND network_id = $2")
            .bind(d)
            .bind(n)
            .execute(&mut *tx)
            .await?;
    }

    // retention
    sqlx::query("DELETE FROM health_timeline WHERE at < $1")
        .bind(now.saturating_sub(TIMELINE_MAX_AGE_SECS))
        .execute(&mut *tx)
        .await?;
    if !touched.is_empty() {
        touched.sort();
        touched.dedup();
        sqlx::query(
            "DELETE FROM health_timeline WHERE id IN (
               SELECT id FROM (
                 SELECT id, row_number() OVER (PARTITION BY device_id ORDER BY at DESC, id DESC) AS n
                 FROM health_timeline WHERE device_id = ANY($1)
               ) ranked WHERE n > $2)",
        )
        .bind(&touched)
        .bind(TIMELINE_MAX_PER_DEVICE)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(check: &str, severity: Severity, grace_secs: i64) -> Member {
        Member {
            check: check.into(),
            severity,
            grace_secs,
        }
    }

    fn outcomes(v: &[(&str, Outcome)]) -> impl Fn(&str) -> (Outcome, String) + use<> {
        let m: BTreeMap<String, Outcome> = v.iter().map(|(n, o)| (n.to_string(), *o)).collect();
        move |n: &str| (m.get(n).copied().unwrap_or(Outcome::Unknown), String::new())
    }

    #[test]
    fn statuses_and_their_order() {
        use Outcome::*;
        use Severity::*;
        let p = [member("disk", Critical, 0), member("patch", Warning, 0)];
        let at = |v: &[(&str, Outcome)]| assess(&p, outcomes(v), |_| None, 1000);
        assert_eq!(
            at(&[("disk", Pass), ("patch", Pass)]).status,
            HealthStatus::Healthy
        );
        let risk = at(&[("disk", Pass), ("patch", Fail)]);
        assert_eq!(risk.status, HealthStatus::AtRisk);
        assert!(risk.warning && !risk.critical);
        let sick = at(&[("disk", Fail), ("patch", Fail)]);
        assert_eq!(sick.status, HealthStatus::Unhealthy);
        assert!(sick.critical && sick.warning);
        // no report: unknown, and it ranks above at risk but below unhealthy
        assert_eq!(
            at(&[("disk", Unknown), ("patch", Fail)]).status,
            HealthStatus::Unknown
        );
        assert_eq!(
            at(&[("disk", Fail), ("patch", Unknown)]).status,
            HealthStatus::Unhealthy
        );
        // a check that does not apply is ignored
        assert_eq!(
            at(&[("disk", NotApplicable), ("patch", Pass)]).status,
            HealthStatus::Healthy
        );
        // an empty profile is healthy
        assert_eq!(
            assess(&[], outcomes(&[]), |_| None, 0).status,
            HealthStatus::Healthy
        );
    }

    #[test]
    fn at_risk_in_one_network_and_healthy_in_another() {
        use Outcome::*;
        use Severity::*;
        // the same device results judged by two profiles
        let device = outcomes(&[("disk", Pass), ("patch", Fail)]);
        let corporate = [member("disk", Critical, 0), member("patch", Warning, 0)];
        let lab = [member("disk", Critical, 0)];
        assert_eq!(
            assess(&corporate, &device, |_| None, 5).status,
            HealthStatus::AtRisk
        );
        assert_eq!(
            assess(&lab, &device, |_| None, 5).status,
            HealthStatus::Healthy
        );
    }

    #[test]
    fn grace_period_boundary() {
        use Severity::*;
        let p = [member("edr", Critical, 600)];
        let failing = outcomes(&[("edr", Outcome::Fail)]);
        let since = |_: &str| Some(10_000);
        // first seen now: grace runs from now
        let a = assess(&p, &failing, |_| None, 10_000);
        assert_eq!(a.status, HealthStatus::Healthy);
        assert_eq!(a.checks[0].failing_since, Some(10_000));
        assert_eq!(a.checks[0].grace_until, Some(10_600));
        assert!(a.checks[0].in_grace && !a.checks[0].counts);
        assert_eq!(a.next_change, Some(10_600));
        assert!(!a.critical);
        // one second before the end: still in grace
        let a = assess(&p, &failing, since, 10_599);
        assert_eq!(a.status, HealthStatus::Healthy);
        assert!(a.checks[0].in_grace);
        assert_eq!(
            a.consequence(Consequence::Quarantine, Consequence::Quarantine),
            Consequence::Warn
        );
        // at the end: counts
        let a = assess(&p, &failing, since, 10_600);
        assert_eq!(a.status, HealthStatus::Unhealthy);
        assert!(!a.checks[0].in_grace && a.checks[0].counts);
        assert_eq!(a.checks[0].grace_until, Some(10_600));
        assert_eq!(a.next_change, None);
        // a pass clears it; without grace a failure counts at once
        let ok = outcomes(&[("edr", Outcome::Pass)]);
        assert_eq!(assess(&p, ok, since, 99_999).status, HealthStatus::Healthy);
        let none = [member("edr", Critical, 0)];
        let a = assess(&none, &failing, |_| None, 5);
        assert_eq!(a.status, HealthStatus::Unhealthy);
        assert_eq!(a.checks[0].grace_until, None);
        // a recorded start in the future (clock moved back) cannot extend grace
        let a = assess(&p, &failing, |_| Some(50_000), 10_000);
        assert_eq!(a.checks[0].failing_since, Some(10_000));
    }

    #[test]
    fn consequences_take_the_strictest_that_applies() {
        use Consequence::*;
        use Outcome::*;
        use Severity::*;
        let p = [member("disk", Critical, 0), member("patch", Warning, 0)];
        let c = |v: &[(&str, Outcome)], unhealthy, risk| {
            assess(&p, outcomes(v), |_| None, 0).consequence(unhealthy, risk)
        };
        assert_eq!(
            c(&[("disk", Pass), ("patch", Pass)], Quarantine, Quarantine),
            Warn
        );
        assert_eq!(
            c(&[("disk", Pass), ("patch", Fail)], BlockNetwork, Warn),
            Warn
        );
        assert_eq!(
            c(&[("disk", Pass), ("patch", Fail)], Quarantine, Remediation),
            Remediation
        );
        assert_eq!(
            c(&[("disk", Fail), ("patch", Pass)], BlockNetwork, Warn),
            BlockNetwork
        );
        assert_eq!(
            c(
                &[("disk", Fail), ("patch", Fail)],
                Remediation,
                BlockNetwork
            ),
            BlockNetwork
        );
        // unknown critical uses the unhealthy consequence, unknown warning the at-risk one
        assert_eq!(
            c(&[("disk", Unknown), ("patch", Pass)], BlockNetwork, Warn),
            BlockNetwork
        );
        assert_eq!(
            c(&[("disk", Pass), ("patch", Unknown)], BlockNetwork, Warn),
            Warn
        );
        assert_eq!(Remediation.limit(), Some(NetworkLimit::RemediationOnly));
        assert_eq!(BlockNetwork.limit(), Some(NetworkLimit::Blocked));
        assert_eq!(Quarantine.limit(), None);
        assert_eq!(Warn.limit(), None);
        assert_eq!(Consequence::parse("something new"), Quarantine);
        assert_eq!(Severity::parse("something new"), Critical);
        for c in [Warn, Remediation, BlockNetwork, Quarantine] {
            assert_eq!(Consequence::parse(c.as_str()), c);
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
    }
}

/// Health through the whole policy pipeline: snapshot, `policy::build` and
/// the compiled views.
#[cfg(test)]
mod policy_tests {
    use super::*;
    use crate::db::RuleRow;

    const RED: &str = "00000000000000aa";
    const BLUE: &str = "00000000000000bb";
    const NOW: i64 = 1_000_000;

    fn device(n: u128, name: &str, nets: &[&str], posture: serde_json::Value) -> DeviceRow {
        DeviceRow {
            id: Uuid::from_u128(n),
            name: name.into(),
            user_id: None,
            os: "Windows 11 (windows x86_64)".into(),
            wg_key: vec![n as u8; 32],
            disco_key: vec![n as u8 + 1; 32],
            identity_key: vec![n as u8 + 2; 32],
            overlay_ip: 0x6440_0000 + n as i64,
            tags: nets
                .iter()
                .map(|id| format!("network:{id}"))
                .chain([name.to_string()])
                .collect(),
            state: "approved".into(),
            setup_key_id: None,
            created_at: 0,
            approved_at: Some(0),
            last_seen: Some(0),
            quarantined: false,
            quarantine_reason: String::new(),
            posture,
            posture_at: Some(NOW),
            client_version: "0.0.40".into(),
            advertised_routes: vec![],
            approved_routes: vec![],
            platform: String::new(),
            lock_sig: None,
            access_until: None,
            access_unlimited: false,
            temporary: false,
        }
    }

    fn check(name: &str) -> PostureRow {
        PostureRow {
            network_id: None,
            device_id: None,
            name: name.into(),
            description: String::new(),
            platforms: vec![],
            spec: json!({ "kind": "firewall" }),
            required: false,
        }
    }

    fn rule(name: &str, src: &str, dst: &str, remediation: bool) -> RuleRow {
        RuleRow {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            position: 0,
            src: vec![src.into()],
            dst: vec![dst.into()],
            ports: vec!["tcp:22".into()],
            action: "allow".into(),
            schedule: None,
            valid_from: None,
            valid_until: None,
            require_posture: vec![],
            remediation,
            requestable: false,
            max_request_minutes: 60,
            mfa_max_age_minutes: None,
            network_id: None,
            log: false,
            min_health: None,
            src_when: None,
            dst_when: None,
        }
    }

    fn results(disk: bool, patch: bool) -> serde_json::Value {
        json!([
            { "name": "disk", "ok": disk, "detail": "" },
            { "name": "patch", "ok": patch, "detail": "" },
        ])
    }

    struct World {
        snap: Snapshot,
        laptop: Uuid,
        red_srv: Uuid,
        blue_srv: Uuid,
        wiki: Uuid,
        patch_srv: Uuid,
    }

    /// A laptop in two networks that passes `disk` and fails `patch`. Red
    /// requires the corporate profile (disk critical, patch warning), blue
    /// the lab profile (disk critical only).
    fn world(on_at_risk: Consequence, patch_grace: i64) -> World {
        let laptop = device(1, "laptop", &[RED, BLUE], results(true, false));
        let red_srv = device(2, "red-srv", &[RED], results(true, true));
        let blue_srv = device(3, "blue-srv", &[BLUE], results(true, true));
        let wiki = device(4, "wiki", &[], results(true, true));
        let patch_srv = device(5, "patch-srv", &[], results(true, true));
        let mut networks: BTreeMap<Uuid, BTreeMap<String, String>> = BTreeMap::new();
        for (d, nets) in [
            (&laptop, &[RED, BLUE][..]),
            (&red_srv, &[RED][..]),
            (&blue_srv, &[BLUE][..]),
        ] {
            for n in nets {
                networks
                    .entry(d.id)
                    .or_default()
                    .insert(n.to_string(), n.to_string());
            }
        }
        let corporate = Uuid::from_u128(100);
        let lab = Uuid::from_u128(101);
        let mut health = Config::default();
        health.profiles.insert(
            corporate,
            Profile {
                id: corporate,
                name: "Corporate laptop".into(),
                members: vec![
                    Member {
                        check: "disk".into(),
                        severity: Severity::Critical,
                        grace_secs: 0,
                    },
                    Member {
                        check: "patch".into(),
                        severity: Severity::Warning,
                        grace_secs: patch_grace,
                    },
                ],
            },
        );
        health.profiles.insert(
            lab,
            Profile {
                id: lab,
                name: "Lab".into(),
                members: vec![Member {
                    check: "disk".into(),
                    severity: Severity::Critical,
                    grace_secs: 0,
                }],
            },
        );
        for (net, profile) in [(RED, corporate), (BLUE, lab)] {
            health.networks.insert(
                net.into(),
                Binding {
                    network_id: net.into(),
                    network: net.into(),
                    profile_id: profile,
                    on_unhealthy: Consequence::BlockNetwork,
                    on_at_risk,
                },
            );
        }
        let snap = Snapshot {
            devices: [&laptop, &red_srv, &blue_srv, &wiki, &patch_srv]
                .into_iter()
                .map(|d| (d.id, d.clone()))
                .collect(),
            groups_of: BTreeMap::new(),
            rules: vec![
                rule(
                    "red",
                    &format!("network:{RED}"),
                    &format!("network:{RED}"),
                    false,
                ),
                rule(
                    "blue",
                    &format!("network:{BLUE}"),
                    &format!("network:{BLUE}"),
                    false,
                ),
                rule("wiki", "tag:laptop", "tag:wiki", false),
                rule("fix", &format!("network:{RED}"), "tag:patch-srv", true),
            ],
            posture: vec![check("disk"), check("patch")],
            grants: vec![],
            mfa_at: BTreeMap::new(),
            verification: Default::default(),
            control_peers: BTreeMap::new(),
            signals: BTreeMap::new(),
            networks,
            adapters: Default::default(),
            appliance_routes: Default::default(),
            split_dns: Default::default(),
            routing: Default::default(),
            health,
            members_reach: Default::default(),
            objects: Default::default(),
        };
        World {
            laptop: laptop.id,
            red_srv: red_srv.id,
            blue_srv: blue_srv.id,
            wiki: wiki.id,
            patch_srv: patch_srv.id,
            snap,
        }
    }

    fn reach(snap: &Snapshot, now: i64, id: Uuid) -> (BTreeSet<Uuid>, policy::Inputs) {
        let inputs = policy::build(snap, 300, &BTreeSet::new(), now);
        let views = crate::fabric::views(snap, &inputs);
        let peers = views
            .get(&id)
            .map(|v| v.peers.keys().copied().collect())
            .unwrap_or_default();
        (peers, inputs)
    }

    fn status(inputs: &policy::Inputs, dev: Uuid, net: &str) -> (HealthStatus, Consequence) {
        let h = inputs.health[&dev]
            .iter()
            .find(|h| h.network_id == net)
            .unwrap();
        (h.status, h.consequence)
    }

    #[test]
    fn at_risk_in_one_network_healthy_in_another_and_warn_changes_nothing() {
        let w = world(Consequence::Warn, 0);
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        assert_eq!(
            status(&inputs, w.laptop, RED),
            (HealthStatus::AtRisk, Consequence::Warn)
        );
        assert_eq!(
            status(&inputs, w.laptop, BLUE),
            (HealthStatus::Healthy, Consequence::Warn)
        );
        let d = inputs.devices.iter().find(|d| d.id == w.laptop).unwrap();
        assert_eq!(d.health[RED], HealthStatus::AtRisk);
        assert_eq!(d.health[BLUE], HealthStatus::Healthy);
        assert!(d.network_limits.is_empty());
        assert_eq!(
            peers,
            [w.red_srv, w.blue_srv, w.wiki, w.patch_srv].into(),
            "warn only changes nothing"
        );
        assert!(inputs.quarantine.is_empty());
        // the reason names the check and its weight
        let red = &inputs.health[&w.laptop][0];
        assert_eq!(red.network_id, RED);
        let patch = red.checks.iter().find(|c| c.name == "patch").unwrap();
        assert_eq!(
            (patch.severity, patch.outcome, patch.counts),
            (Severity::Warning, Outcome::Fail, true)
        );
        assert!(
            red.reason().contains("patch (warning failing)"),
            "{}",
            red.reason()
        );
    }

    #[test]
    fn block_network_removes_only_that_networks_grants() {
        let w = world(Consequence::BlockNetwork, 0);
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        assert_eq!(
            status(&inputs, w.laptop, RED),
            (HealthStatus::AtRisk, Consequence::BlockNetwork)
        );
        assert_eq!(
            peers,
            [w.blue_srv, w.wiki].into(),
            "red and red's remediation rule are gone; blue and global rules keep working"
        );
        let (red_peers, _) = reach(&w.snap, NOW, w.red_srv);
        assert!(!red_peers.contains(&w.laptop), "nor can red reach it");
        let (blue_peers, _) = reach(&w.snap, NOW, w.blue_srv);
        assert!(blue_peers.contains(&w.laptop));
        assert!(inputs.quarantine.is_empty(), "not quarantined");
    }

    #[test]
    fn remediation_keeps_only_that_networks_remediation_rules() {
        let w = world(Consequence::Remediation, 0);
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        assert_eq!(status(&inputs, w.laptop, RED).1, Consequence::Remediation);
        assert_eq!(peers, [w.blue_srv, w.wiki, w.patch_srv].into());
        assert!(inputs.quarantine.is_empty());
    }

    #[test]
    fn quarantine_takes_the_device_out_everywhere() {
        let w = world(Consequence::Quarantine, 0);
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        let why = inputs.quarantine.get(&w.laptop).expect("quarantined");
        assert!(why.starts_with("at risk in network"), "{why}");
        // only remediation rules, of any network, are left
        assert_eq!(peers, [w.patch_srv].into());
    }

    #[test]
    fn grace_holds_the_status_until_it_ends() {
        let w = world(Consequence::BlockNetwork, 600);
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        assert_eq!(
            status(&inputs, w.laptop, RED),
            (HealthStatus::Healthy, Consequence::Warn)
        );
        let patch = inputs.health[&w.laptop][0]
            .checks
            .iter()
            .find(|c| c.name == "patch")
            .unwrap()
            .clone();
        assert!(patch.in_grace);
        assert_eq!(
            (patch.failing_since, patch.grace_until),
            (Some(NOW), Some(NOW + 600))
        );
        assert_eq!(
            inputs.next_change,
            Some(NOW + 600),
            "recompiled when grace ends"
        );
        assert!(peers.contains(&w.red_srv));
        // the map tells the device
        let pushed = wire(&inputs.health[&w.laptop]);
        assert_eq!(pushed[0].checks[0].grace_until, Some((NOW + 600) as u64));

        // the controller recorded the failure at NOW
        let mut snap = w.snap;
        snap.health
            .failing_since
            .insert((w.laptop, "patch".into()), NOW);
        let (peers, inputs) = reach(&snap, NOW + 599, w.laptop);
        assert_eq!(status(&inputs, w.laptop, RED).0, HealthStatus::Healthy);
        assert!(peers.contains(&w.red_srv));
        let (peers, inputs) = reach(&snap, NOW + 600, w.laptop);
        assert_eq!(
            status(&inputs, w.laptop, RED),
            (HealthStatus::AtRisk, Consequence::BlockNetwork)
        );
        assert!(!peers.contains(&w.red_srv) && peers.contains(&w.blue_srv));
        assert_eq!(
            wire(&inputs.health[&w.laptop])[0].checks[0].grace_until,
            None
        );
    }

    #[test]
    fn a_stale_report_is_unknown_and_fails_closed() {
        let mut w = world(Consequence::Warn, 0);
        w.snap.devices.get_mut(&w.laptop).unwrap().posture_at = Some(NOW - 10_000);
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        // an unknown critical check takes the unhealthy consequence
        assert_eq!(
            status(&inputs, w.laptop, RED),
            (HealthStatus::Unknown, Consequence::BlockNetwork)
        );
        assert_eq!(
            status(&inputs, w.laptop, BLUE),
            (HealthStatus::Unknown, Consequence::BlockNetwork)
        );
        assert_eq!(peers, [w.wiki].into());
    }

    #[test]
    fn required_checks_still_quarantine_everywhere_with_profiles() {
        let mut w = world(Consequence::Warn, 0);
        // a required check scoped to blue, as before health profiles
        let mut legacy = check("edr");
        legacy.network_id = Some(BLUE.into());
        legacy.required = true;
        w.snap.posture.push(legacy);
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        assert_eq!(
            inputs.quarantine.get(&w.laptop).map(String::as_str),
            Some("fails required posture: edr")
        );
        assert_eq!(
            status(&inputs, w.laptop, BLUE).0,
            HealthStatus::Healthy,
            "the profile does not judge edr"
        );
        assert_eq!(
            peers,
            [w.patch_srv].into(),
            "only remediation remains, mesh-wide"
        );
        // and red's server, which only shares red, is cut off too
        let (red_peers, _) = reach(&w.snap, NOW, w.red_srv);
        assert!(!red_peers.contains(&w.laptop));
    }

    #[test]
    fn networks_without_a_profile_are_not_judged() {
        let mut w = world(Consequence::BlockNetwork, 0);
        w.snap.health.networks.clear();
        let (peers, inputs) = reach(&w.snap, NOW, w.laptop);
        assert!(inputs.health.is_empty());
        assert_eq!(peers, [w.red_srv, w.blue_srv, w.wiki, w.patch_srv].into());
    }
}
