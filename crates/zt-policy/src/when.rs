//! Conditions a rule puts on a device, on either side of the rule.
//!
//! A [`When`] is one test or a group of them, met when all (or any) of its
//! members are. Tests read facts the caller put on the [`Device`]; anything
//! the caller does not know fails, so a condition never opens access on a
//! guess.

use crate::model::{Device, HealthStatus, Unmet};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

/// A condition on one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum When {
    /// Every member is met.
    All(Vec<When>),
    /// At least one member is met. An empty group never is.
    Any(Vec<When>),
    /// The device's health is at least `least`.
    Health {
        /// The worst status that is still accepted.
        least: HealthStatus,
        /// The network whose health profile judges the device. Absent: the
        /// rule's own network, or for a global rule every network of the
        /// device that has a profile (the worst status counts).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
    },
    /// The device passes a posture check.
    Posture {
        /// The check's name.
        check: String,
    },
    /// The device runs one of these systems.
    Os {
        /// `windows`, `linux` or `macos`.
        platforms: Vec<String>,
    },
    /// The device runs this client version or a later one.
    Client {
        /// Such as `0.0.54`.
        at_least: String,
    },
    /// The device is connected to the controller, or was within this time.
    CheckedIn {
        /// Minutes since it was last connected.
        within_minutes: u32,
    },
}

/// `1.2.3` as numbers, and whether it is a pre-release (`1.2.3-rc1`), which
/// comes before its release.
fn version(v: &str) -> Option<([u64; 4], bool)> {
    let core = v.split('+').next()?;
    let (core, pre) = match core.split_once('-') {
        Some((c, rest)) => (c, !rest.is_empty()),
        None => (core, false),
    };
    let mut out = [0; 4];
    let mut parts = core.split('.');
    for (slot, part) in out.iter_mut().zip(parts.by_ref()) {
        *slot = part.parse().ok()?;
    }
    parts.next().is_none().then_some((out, pre))
}

fn at_least(have: &str, want: &str) -> bool {
    let (Some((h, hp)), Some((w, wp))) = (version(have), version(want)) else {
        return false;
    };
    h.cmp(&w).then(wp.cmp(&hp)) != Ordering::Less
}

/// Whether `actual` is good enough. Unknown and missing never are.
pub(crate) fn healthy_enough(actual: Option<HealthStatus>, least: HealthStatus) -> bool {
    actual.is_some_and(|a| a <= least && a != HealthStatus::Unknown)
}

impl When {
    /// A condition no device meets, for one that cannot be read.
    pub fn never() -> Self {
        When::Any(Vec::new())
    }

    /// Whether `d` meets the condition in a rule of `network` (`None` for
    /// the global section), or what it does not meet.
    pub fn check(&self, d: &Device, network: Option<&str>) -> Result<(), Unmet> {
        match self {
            When::All(of) => of.iter().try_for_each(|w| w.check(d, network)),
            When::Any(of) => {
                let mut unmet = Vec::with_capacity(of.len());
                for w in of {
                    match w.check(d, network) {
                        Ok(()) => return Ok(()),
                        Err(u) => unmet.push(u),
                    }
                }
                Err(match unmet.len() {
                    1 => unmet.remove(0),
                    _ => Unmet::AnyOf { of: unmet },
                })
            }
            When::Health { least, network: n } => {
                let (at, actual) = match n.as_deref().or(network) {
                    Some(n) => (n.to_string(), d.health.get(n).copied()),
                    None => d
                        .health
                        .iter()
                        .max_by_key(|(_, s)| **s)
                        .map(|(n, s)| (n.clone(), Some(*s)))
                        .unwrap_or_default(),
                };
                if healthy_enough(actual, *least) {
                    return Ok(());
                }
                Err(Unmet::Health {
                    network: at,
                    required: *least,
                    actual,
                })
            }
            When::Posture { check } => {
                if d.posture_ok.contains(check) {
                    return Ok(());
                }
                Err(Unmet::Posture {
                    missing: vec![check.clone()],
                })
            }
            When::Os { platforms } => {
                if platforms.contains(&d.platform) {
                    return Ok(());
                }
                Err(Unmet::Os {
                    allowed: platforms.clone(),
                    actual: d.platform.clone(),
                })
            }
            When::Client { at_least: want } => {
                if at_least(&d.client_version, want) {
                    return Ok(());
                }
                Err(Unmet::Client {
                    required: want.clone(),
                    actual: d.client_version.clone(),
                })
            }
            When::CheckedIn { within_minutes } => {
                if d.silent_secs
                    .is_some_and(|s| s <= u64::from(*within_minutes) * 60)
                {
                    return Ok(());
                }
                Err(Unmet::CheckedIn {
                    within_minutes: *within_minutes,
                    silent_secs: d.silent_secs,
                })
            }
        }
    }

    /// Every test, without the groups around them.
    pub fn tests(&self) -> Vec<&When> {
        match self {
            When::All(of) | When::Any(of) => of.iter().flat_map(When::tests).collect(),
            w => vec![w],
        }
    }

    /// Groups inside groups: 0 for a single test.
    pub fn depth(&self) -> usize {
        match self {
            When::All(of) | When::Any(of) => {
                1 + of.iter().map(When::depth).max().unwrap_or_default()
            }
            _ => 0,
        }
    }

    /// Whether the condition holds for a member of `network` whose health
    /// there is `status`, as far as health alone decides it: `None` when it
    /// also depends on something else about the device. `section` is the
    /// network of the rule.
    pub fn by_health(
        &self,
        network: &str,
        status: HealthStatus,
        section: Option<&str>,
    ) -> Option<bool> {
        match self {
            When::All(of) => {
                let mut all = Some(true);
                for w in of {
                    match w.by_health(network, status, section) {
                        Some(false) => return Some(false),
                        None => all = None,
                        Some(true) => {}
                    }
                }
                all
            }
            When::Any(of) => {
                let mut any = Some(false);
                for w in of {
                    match w.by_health(network, status, section) {
                        Some(true) => return Some(true),
                        None => any = None,
                        Some(false) => {}
                    }
                }
                any
            }
            When::Health { least, network: n } => {
                let ok = healthy_enough(Some(status), *least);
                match n.as_deref().or(section) {
                    Some(n) if n == network => Some(ok),
                    // the worst of several networks: this one can fail it,
                    // another may still
                    None if !ok => Some(false),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: &str = "00000000000000aa";
    const BLUE: &str = "00000000000000bb";

    fn health(least: HealthStatus) -> When {
        When::Health {
            least,
            network: None,
        }
    }

    fn device() -> Device {
        Device {
            platform: "windows".into(),
            client_version: "0.0.54".into(),
            silent_secs: Some(0),
            health: [(RED.to_string(), HealthStatus::Healthy)].into(),
            posture_ok: ["disk".to_string()].into(),
            ..Device::default()
        }
    }

    #[test]
    fn each_test_fails_closed() {
        let d = device();
        let blank = Device::default();
        for w in [
            health(HealthStatus::AtRisk),
            When::Posture {
                check: "disk".into(),
            },
            When::Os {
                platforms: vec!["linux".into(), "windows".into()],
            },
            When::Client {
                at_least: "0.0.54".into(),
            },
            When::CheckedIn { within_minutes: 5 },
        ] {
            assert_eq!(w.check(&d, None), Ok(()), "{w:?}");
            assert!(w.check(&blank, None).is_err(), "{w:?}");
        }
        assert!(When::never().check(&d, None).is_err());
    }

    #[test]
    fn versions() {
        for (have, want, ok) in [
            ("0.0.54", "0.0.54", true),
            ("0.0.100", "0.0.54", true),
            ("0.1.0", "0.0.54", true),
            ("0.0.53", "0.0.54", false),
            ("0.0.54-rc1", "0.0.54", false),
            ("0.0.54+build", "0.0.54", true),
            ("0.0.54", "0.0", true),
            ("", "0.0.1", false),
            ("dev", "0.0.1", false),
        ] {
            assert_eq!(at_least(have, want), ok, "{have:?} {want:?}");
        }
    }

    #[test]
    fn groups() {
        let d = device();
        let good = || When::Client {
            at_least: "0.0.1".into(),
        };
        let bad = || When::Os {
            platforms: vec!["linux".into()],
        };
        assert!(When::All(vec![good(), good()]).check(&d, None).is_ok());
        assert!(When::All(vec![good(), bad()]).check(&d, None).is_err());
        assert!(When::Any(vec![bad(), good()]).check(&d, None).is_ok());
        assert!(matches!(
            When::Any(vec![bad(), bad()]).check(&d, None),
            Err(Unmet::AnyOf { of }) if of.len() == 2
        ));
        let nested = When::All(vec![good(), When::Any(vec![bad(), good()])]);
        assert!(nested.check(&d, None).is_ok());
        assert_eq!(nested.depth(), 2);
        assert_eq!(nested.tests().len(), 3);
    }

    #[test]
    fn health_is_judged_in_the_right_network() {
        let mut d = device();
        d.health.insert(BLUE.into(), HealthStatus::AtRisk);
        let w = health(HealthStatus::Healthy);
        assert!(w.check(&d, Some(RED)).is_ok());
        assert!(w.check(&d, Some(BLUE)).is_err());
        // a global rule without a network looks at the worst
        assert_eq!(
            w.check(&d, None),
            Err(Unmet::Health {
                network: BLUE.into(),
                required: HealthStatus::Healthy,
                actual: Some(HealthStatus::AtRisk),
            })
        );
        let named = When::Health {
            least: HealthStatus::Healthy,
            network: Some(RED.into()),
        };
        assert!(named.check(&d, None).is_ok());
        d.health.insert(RED.into(), HealthStatus::Unknown);
        assert!(
            health(HealthStatus::Unhealthy)
                .check(&d, Some(RED))
                .is_err()
        );
    }

    #[test]
    fn what_health_alone_decides() {
        let os = || When::Os {
            platforms: vec!["windows".into()],
        };
        let healthy = || health(HealthStatus::Healthy);
        let at = |w: &When, s| w.by_health(RED, s, Some(RED));
        assert_eq!(at(&healthy(), HealthStatus::Healthy), Some(true));
        assert_eq!(at(&healthy(), HealthStatus::AtRisk), Some(false));
        let both = When::All(vec![healthy(), os()]);
        assert_eq!(at(&both, HealthStatus::Healthy), None);
        assert_eq!(at(&both, HealthStatus::AtRisk), Some(false));
        let either = When::Any(vec![healthy(), os()]);
        assert_eq!(at(&either, HealthStatus::Healthy), Some(true));
        assert_eq!(at(&either, HealthStatus::AtRisk), None);
        // health in another network says nothing about this one
        assert_eq!(
            healthy().by_health(RED, HealthStatus::AtRisk, Some(BLUE)),
            None
        );
        assert_eq!(
            healthy().by_health(RED, HealthStatus::AtRisk, None),
            Some(false)
        );
        assert_eq!(healthy().by_health(RED, HealthStatus::Healthy, None), None);
    }

    #[test]
    fn json_form() {
        let text = r#"{"all":[{"health":{"least":"healthy"}},{"any":[{"os":{"platforms":["windows"]}},{"client":{"at_least":"0.0.54"}},{"checked_in":{"within_minutes":60}},{"posture":{"check":"disk"}}]}]}"#;
        let w: When = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&w).unwrap(), text);
        for bad in [
            r#"{"all":[{"mood":{}}]}"#,
            r#"{"client":{"at_least":"1","at_most":"2"}}"#,
        ] {
            assert!(serde_json::from_str::<When>(bad).is_err(), "{bad}");
        }
    }
}
