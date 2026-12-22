//! Whether gateways still reach the networks they offer.
//!
//! A connected gateway can lose the network behind it: an unplugged port, a
//! dead switch. Its heartbeat stays fine, so traffic would keep going there.
//! An administrator names a target behind a route (`route_settings`:
//! `check_target`, `check_port`); the gateway checks it every
//! [`INTERVAL_SECS`] and reports. After [`CHANGE_AFTER`] failures in a row
//! the gateway ranks behind every one that works
//! ([`crate::fabric::gateway_rank`]), and after as many answers in a row it
//! takes its routes back. The first report after the check is set, or after
//! a restart, decides at once.
//!
//! No report is no evidence: a gateway whose client cannot check stays as
//! eligible as its heartbeat makes it.

use crate::{
    App,
    audit::{self, Actor},
    db::{DeviceRow, Snapshot},
    events::Event,
    routing::Key,
    util::now,
};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;
use zt_policy::Ipv4Net;
use zt_wire::control::{RouteCheck, RouteCheckResult, RouteChecks};

/// Seconds between checks.
pub const INTERVAL_SECS: u64 = 10;
/// Results in a row that change the verdict.
pub const CHANGE_AFTER: u32 = 3;
/// A verdict older than this many seconds says nothing any more.
const STALE: i64 = 90;
/// A connected gateway that has not reported for this long does not check.
const SILENT: i64 = 45;

/// What answers when the network behind a route is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Target {
    pub address: Ipv4Addr,
    /// A TCP port; without one the address is pinged.
    pub port: Option<u16>,
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.address)?;
        match self.port {
            Some(p) => write!(f, " port {p}"),
            None => Ok(()),
        }
    }
}

/// The verdict on one route of one gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub down: bool,
    /// When it became so.
    pub since: i64,
    /// The latest report.
    pub at: i64,
    pub rtt_ms: Option<u32>,
    pub detail: String,
    /// Results in a row against the verdict.
    against: u32,
}

/// One check and what it found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub target: Target,
    pub verdict: Option<Verdict>,
    /// Since when the gateway has been connected without a report.
    asked: Option<i64>,
}

impl Check {
    /// Why the gateway should not carry the route, if it should not.
    pub fn failing(&self) -> Option<String> {
        let v = self.verdict.as_ref().filter(|v| v.down)?;
        let mut s = format!("{} behind this gateway does not answer", self.target);
        if !v.detail.is_empty() && v.detail != "no answer" {
            s = format!("{s} ({})", v.detail);
        }
        Some(s)
    }

    /// `ok`, `failing`, `waiting` or `silent` (the client does not check).
    pub fn state(&self, now: i64) -> &'static str {
        match &self.verdict {
            Some(v) if v.down => "failing",
            Some(_) => "ok",
            None if self.asked.is_some_and(|t| now - t > SILENT) => "silent",
            None => "waiting",
        }
    }
}

/// A verdict that changed.
#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub prefix: String,
    pub target: Target,
    pub down: bool,
    pub detail: String,
}

/// Every check in force and its verdict. Pure: every call passes the time.
#[derive(Default)]
pub struct Checks(Mutex<BTreeMap<Key, Check>>);

impl Checks {
    fn all(&self) -> std::sync::MutexGuard<'_, BTreeMap<Key, Check>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The checks as they stand.
    pub fn current(&self) -> BTreeMap<Key, Check> {
        self.all().clone()
    }

    /// Takes the checks in force now. A verdict is kept while its target
    /// stays the same and reports keep coming. Returns the checks, and when
    /// a verdict that holds a gateway back expires by itself.
    pub fn expect(
        &self,
        now: i64,
        wanted: BTreeMap<Key, Target>,
        connected: &BTreeSet<Uuid>,
    ) -> (BTreeMap<Key, Check>, Option<i64>) {
        let mut all = self.all();
        *all = wanted
            .into_iter()
            .map(|(key, target)| {
                let before = all.remove(&key).filter(|c| c.target == target);
                let (verdict, asked) = before.map_or((None, None), |c| (c.verdict, c.asked));
                let verdict = verdict.filter(|v| now - v.at <= STALE);
                let asked =
                    (verdict.is_none() && connected.contains(&key.0)).then(|| asked.unwrap_or(now));
                (
                    key,
                    Check {
                        target,
                        verdict,
                        asked,
                    },
                )
            })
            .collect();
        let wake = all
            .values()
            .filter_map(|c| c.verdict.as_ref().filter(|v| v.down))
            .map(|v| v.at + STALE + 1)
            .min();
        (all.clone(), wake)
    }

    /// Takes one gateway's report. Results for a check that is no longer in
    /// force, or that names another target, are ignored.
    pub fn report(&self, gateway: Uuid, results: &[RouteCheckResult], now: i64) -> Vec<Change> {
        let mut all = self.all();
        let mut changes = Vec::new();
        for r in results.iter().take(64) {
            let prefix = r.check.prefix.to_string();
            let Some(c) = all.get_mut(&(gateway, prefix.clone())) else {
                continue;
            };
            if (c.target.address, c.target.port) != (r.check.target, r.check.port) {
                continue;
            }
            let detail: String = r.detail.chars().take(160).collect();
            c.asked = None;
            let first = c.verdict.is_none();
            let v = c.verdict.get_or_insert(Verdict {
                down: !r.ok,
                since: now,
                at: now,
                rtt_ms: None,
                detail: String::new(),
                against: 0,
            });
            v.at = now;
            v.rtt_ms = r.rtt_ms.filter(|_| r.ok);
            v.against = if v.down == r.ok { v.against + 1 } else { 0 };
            let changed = v.against >= CHANGE_AFTER;
            if changed {
                v.down = !r.ok;
                v.since = now;
                v.against = 0;
            }
            if v.down != r.ok {
                v.detail = detail.clone();
            }
            // a first answer is what everybody expects
            if changed || (first && !r.ok) {
                changes.push(Change {
                    prefix,
                    target: c.target,
                    down: !r.ok,
                    detail,
                });
            }
        }
        changes
    }
}

/// The checks of every route that is approved and offered now.
fn wanted(snap: &Snapshot) -> BTreeMap<Key, Target> {
    snap.routing
        .settings
        .iter()
        .filter_map(|(key, s)| Some((key.clone(), s.check?)))
        .filter(|((gw, prefix), _)| {
            snap.devices.get(gw).is_some_and(|d| {
                d.state == "approved"
                    && d.approved_routes.contains(prefix)
                    && d.advertised_routes.contains(prefix)
            })
        })
        .collect()
}

/// Puts the current verdicts into a recompute's snapshot. Returns when they
/// next change by themselves.
pub(crate) fn track(
    app: &App,
    snap: &mut Snapshot,
    connected: &BTreeSet<Uuid>,
    now: i64,
) -> Option<i64> {
    let (checks, wake) = app.route_checks.expect(now, wanted(snap), connected);
    snap.routing.checks = checks;
    wake
}

/// What the map asks one gateway to check.
pub(crate) fn for_map(snap: &Snapshot, gateway: &DeviceRow) -> Option<RouteChecks> {
    let checks: Vec<RouteCheck> = snap
        .routing
        .checks
        .range((gateway.id, String::new())..)
        .take_while(|((gw, _), _)| *gw == gateway.id)
        .filter_map(|((_, prefix), c)| {
            Some(RouteCheck {
                prefix: prefix.parse::<Ipv4Net>().ok()?,
                target: c.target.address,
                port: c.target.port,
            })
        })
        .collect();
    (!checks.is_empty()).then_some(RouteChecks {
        interval_secs: INTERVAL_SECS,
        checks,
    })
}

/// A gateway reported: keep the verdicts, and move routes when one changed.
pub(crate) async fn received(app: &App, gateway: Uuid, results: Vec<RouteCheckResult>) {
    let changes = app.route_checks.report(gateway, &results, now());
    if changes.is_empty() {
        return;
    }
    for c in &changes {
        info!(gateway = %gateway, prefix = %c.prefix, down = c.down, "route check changed");
        let recorded = audit::record(
            &app.db,
            &Actor::Device(gateway),
            if c.down {
                "route.check_failed"
            } else {
                "route.check_recovered"
            },
            &gateway.to_string(),
            json!({"prefix": c.prefix, "target": c.target.to_string(), "detail": c.detail}),
        )
        .await;
        if let Err(e) = recorded {
            warn!(error = %e, "could not record a route check");
        }
    }
    app.hub
        .events
        .publish(Event::RouteChanged { device: gateway });
    app.hub.mark_dirty();
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: Uuid = Uuid::from_u128(7);

    fn target(last: u8) -> Target {
        Target {
            address: Ipv4Addr::new(10, 1, 0, last),
            port: None,
        }
    }

    fn key() -> Key {
        (GW, "10.1.0.0/16".into())
    }

    fn result(last: u8, ok: bool) -> Vec<RouteCheckResult> {
        vec![RouteCheckResult {
            check: RouteCheck {
                prefix: "10.1.0.0/16".parse().unwrap(),
                target: target(last).address,
                port: None,
            },
            ok,
            rtt_ms: ok.then_some(2),
            detail: if ok {
                String::new()
            } else {
                "no answer".into()
            },
        }]
    }

    fn set(c: &Checks, now: i64, last: u8) -> Check {
        let on = BTreeSet::from([GW]);
        c.expect(now, [(key(), target(last))].into(), &on).0[&key()].clone()
    }

    #[test]
    fn three_in_a_row_change_the_verdict_either_way() {
        let c = Checks::default();
        assert_eq!(set(&c, 0, 1).state(0), "waiting");
        assert!(c.report(GW, &result(1, true), 5).is_empty());
        assert_eq!(set(&c, 6, 1).state(6), "ok");
        for (t, ok) in [
            (10, false),
            (20, false),
            (30, true),
            (40, false),
            (50, false),
        ] {
            assert!(c.report(GW, &result(1, ok), t).is_empty(), "{t}");
        }
        assert_eq!(set(&c, 51, 1).failing(), None, "never three in a row");
        let change = c.report(GW, &result(1, false), 60);
        assert!(change.len() == 1 && change[0].down);
        let down = set(&c, 61, 1);
        assert_eq!(down.state(61), "failing");
        assert_eq!(
            down.failing().as_deref(),
            Some("10.1.0.1 behind this gateway does not answer")
        );
        assert_eq!(down.verdict.unwrap().since, 60);
        assert!(c.report(GW, &result(1, false), 70).is_empty(), "still down");
        assert!(c.report(GW, &result(1, true), 80).is_empty());
        assert!(c.report(GW, &result(1, true), 90).is_empty());
        let change = c.report(GW, &result(1, true), 100);
        assert!(change.len() == 1 && !change[0].down);
        assert_eq!(set(&c, 101, 1).failing(), None);
    }

    #[test]
    fn the_first_report_decides_and_silence_is_no_evidence() {
        let c = Checks::default();
        set(&c, 0, 1);
        assert_eq!(c.report(GW, &result(1, false), 1).len(), 1);
        let on = BTreeSet::from([GW]);
        let (all, wake) = c.expect(2, [(key(), target(1))].into(), &on);
        assert!(all[&key()].failing().is_some());
        assert_eq!(wake, Some(92), "looks again when the verdict is too old");
        // no more reports: the gateway counts as before the check
        let check = set(&c, 92, 1);
        assert_eq!((check.failing(), check.state(92)), (None, "waiting"));
        assert_eq!(set(&c, 138, 1).state(138), "silent");
        // not connected: nothing to expect from it
        let (all, _) = c.expect(139, [(key(), target(1))].into(), &BTreeSet::new());
        assert_eq!(all[&key()].state(500), "waiting");
    }

    #[test]
    fn a_changed_target_starts_over_and_stray_reports_are_ignored() {
        let c = Checks::default();
        set(&c, 0, 1);
        c.report(GW, &result(1, false), 1);
        assert!(set(&c, 2, 2).verdict.is_none(), "another target");
        assert!(c.report(GW, &result(1, false), 3).is_empty(), "an old one");
        assert!(set(&c, 4, 2).verdict.is_none());
        assert!(c.report(Uuid::nil(), &result(2, false), 5).is_empty());
        let (all, wake) = c.expect(6, BTreeMap::new(), &BTreeSet::new());
        assert!(all.is_empty() && wake.is_none());
        assert!(c.report(GW, &result(2, false), 7).is_empty());
    }
}
