//! Why a connection is allowed or denied.
//!
//! [`explain`] walks the same per-rule conditions the compiler uses
//! ([`Rule::source_check`], [`Rule::destination_check`],
//! [`Rule::restricts`]) for one source device, one destination address and
//! one protocol and port. The verdict itself comes from the compiled view
//! (what the client's filter will do); the explanation names what decided
//! it: a deny or isolate rule, the allow rule (or network default) that
//! grants it, a condition an allow rule needs that the source does not
//! meet (health, posture, quarantine, membership), or the default deny.

use crate::model::{Action, Device, Rule, Selector, Unmet};
use crate::{Port, Proto};
use serde::Serialize;
use std::net::Ipv4Addr;
use uuid::Uuid;

/// The connection asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The device that opens the connection.
    pub src: Uuid,
    /// The destination address.
    pub dst_ip: Ipv4Addr,
    /// The destination device, when the address is a device's own (its
    /// overlay address or one of its network addresses). `None` for an
    /// address behind a gateway.
    pub dst_device: Option<Uuid>,
    /// Protocol.
    pub proto: Proto,
    /// Destination port (TCP and UDP).
    pub port: Option<u16>,
}

/// What one rule does to the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// The allow rule grants it.
    Allows,
    /// The deny rule removes it.
    Denies,
    /// The isolation rule separates the two devices.
    Isolates,
    /// The rule names both ends but a condition is not met.
    NotApplied,
    /// Not a rule: the source is quarantined, so only remediation rules
    /// apply to it. Listed first whenever the source is quarantined, whether
    /// or not any rule names the connection; its `rule` is the nil id.
    Quarantined,
}

/// One rule whose selectors, section and ports match the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Step {
    /// Rule id.
    pub rule: Uuid,
    /// Rule name.
    pub name: String,
    /// Allow, deny or isolate.
    pub action: Action,
    /// The rule's network, `None` for the global section.
    pub network: Option<String>,
    /// What it does here.
    pub effect: Effect,
    /// Which side a condition fails on (`source`, `destination` or
    /// `route`), when it does not apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub side: Option<&'static str>,
    /// The condition that is not met.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unmet: Option<Unmet>,
    /// The same, in words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether the rule logs what it decides.
    pub log: bool,
}

/// What decided the verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Decision {
    /// An allow rule grants it.
    Allow { rule: Uuid },
    /// A deny rule removes it.
    Deny { rule: Uuid },
    /// An isolation rule separates the two devices.
    Isolate { rule: Uuid },
    /// The source is quarantined and no remediation rule applies.
    Quarantine,
    /// Allow rules name the connection but a condition is not met; the
    /// first such rule.
    Condition { rule: Uuid },
    /// An allow rule applies, but no gateway serves the address for this
    /// source.
    NoGateway { rule: Uuid },
    /// No rule allows it.
    DefaultDeny,
    /// The compiled policy allows it but no single rule accounts for it
    /// (for example a grant only on a network address).
    Unattributed,
}

impl Decision {
    /// The rule that decided, if one did.
    pub fn rule(&self) -> Option<Uuid> {
        match self {
            Decision::Allow { rule }
            | Decision::Deny { rule }
            | Decision::Isolate { rule }
            | Decision::Condition { rule }
            | Decision::NoGateway { rule } => Some(*rule),
            _ => None,
        }
    }
}

/// The answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Explanation {
    /// The verdict, from the compiled policy.
    pub allowed: bool,
    /// What decided it.
    pub decision: Decision,
    /// Every rule that names the connection, in rule order.
    pub steps: Vec<Step>,
}

fn port_matches(rule: &Rule, q: &Query) -> bool {
    rule.ports.iter().any(|p: &Port| p.matches(q.proto, q.port))
}

fn names_address(rule: &Rule, ip: Ipv4Addr) -> bool {
    rule.dst.iter().any(|s| match s {
        Selector::Net(n) => n.covers(ip),
        _ => false,
    })
}

/// Explains `q`. `rules` and `devices` are the compiler's inputs; `allowed`
/// is the compiled verdict (see [`crate::View::permits`]); `gateway` is the
/// device that would carry a routed destination for the source, if any.
pub fn explain(
    rules: &[Rule],
    devices: &[Device],
    q: &Query,
    allowed: bool,
    gateway: Option<&Device>,
) -> Explanation {
    let src = devices.iter().find(|d| d.id == q.src);
    let dst = q
        .dst_device
        .and_then(|id| devices.iter().find(|d| d.id == id));
    let mut steps = Vec::new();
    let Some(src) = src else {
        return Explanation {
            allowed,
            decision: Decision::DefaultDeny,
            steps,
        };
    };
    if src.quarantined {
        // shown even when no rule names the connection, so the answer
        // never hides that the source is quarantined
        steps.push(Step {
            rule: Uuid::nil(),
            name: "Quarantine".into(),
            action: Action::Deny,
            network: None,
            effect: Effect::Quarantined,
            side: Some("source"),
            reason: Some(Unmet::Quarantined.to_string()),
            unmet: Some(Unmet::Quarantined),
            log: false,
        });
    }
    for rule in rules.iter().filter(|r| r.enabled) {
        let step = |effect: Effect, side: Option<&'static str>, unmet: Option<Unmet>| Step {
            rule: rule.id,
            name: rule.name.clone(),
            action: rule.action,
            network: rule.network.clone(),
            effect,
            side,
            reason: unmet.as_ref().map(|u| u.to_string()),
            unmet,
            log: rule.log,
        };
        match rule.action {
            Action::Isolate => {
                // isolation separates the source from the gateway too
                let Some(d) = dst.or(gateway) else { continue };
                let covers = |side: &[Selector], x: &Device| {
                    side.iter().any(|s| s.matches(x)) && rule.covers_member(x)
                };
                if (covers(&rule.src, src) && covers(&rule.dst, d))
                    || (covers(&rule.src, d) && covers(&rule.dst, src))
                {
                    steps.push(step(Effect::Isolates, None, None));
                }
            }
            Action::Deny => {
                if !port_matches(rule, q) || !rule.restricts(&rule.src, src) {
                    continue;
                }
                let hit = match dst {
                    Some(d) => rule.restricts(&rule.dst, d),
                    None => {
                        names_address(rule, q.dst_ip)
                            && gateway.is_none_or(|g| {
                                rule.network.is_none()
                                    || g.route_scopes.iter().any(|(r, n)| {
                                        Some(n) == rule.network.as_ref() && r.covers(q.dst_ip)
                                    })
                            })
                    }
                };
                if hit {
                    steps.push(step(Effect::Denies, None, None));
                }
            }
            Action::Allow => {
                if !port_matches(rule, q) {
                    continue;
                }
                let Some(s) = rule.source_check(src) else {
                    continue;
                };
                let d = match dst {
                    Some(d) => match rule.destination_check(d) {
                        Some(r) => r,
                        None => continue,
                    },
                    None if names_address(rule, q.dst_ip) => Ok(()),
                    None => continue,
                };
                match (s, d) {
                    (Err(u), _) => steps.push(step(Effect::NotApplied, Some("source"), Some(u))),
                    (Ok(()), Err(u)) => {
                        steps.push(step(Effect::NotApplied, Some("destination"), Some(u)))
                    }
                    (Ok(()), Ok(())) => {
                        // a network rule reaches routes scoped to its network only
                        let routed_ok = dst.is_some()
                            || gateway.is_none_or(|g| {
                                g.routes
                                    .iter()
                                    .filter(|r| r.covers(q.dst_ip))
                                    .any(|r| rule.route_in_section(g, r))
                            });
                        if routed_ok {
                            steps.push(step(Effect::Allows, None, None));
                        } else {
                            let mut st = step(Effect::NotApplied, Some("route"), None);
                            st.reason = Some(
                                "the gateway's route is not scoped to the rule's network".into(),
                            );
                            steps.push(st);
                        }
                    }
                }
            }
        }
    }
    let first = |e: Effect| steps.iter().find(|s| s.effect == e).map(|s| s.rule);
    let decision = if allowed {
        match first(Effect::Allows) {
            Some(rule) => Decision::Allow { rule },
            None => Decision::Unattributed,
        }
    } else if let Some(rule) = first(Effect::Denies) {
        Decision::Deny { rule }
    } else if let Some(rule) = first(Effect::Isolates) {
        Decision::Isolate { rule }
    } else if let Some(rule) = first(Effect::Allows) {
        Decision::NoGateway { rule }
    } else if src.quarantined
        && steps.iter().any(|s| {
            s.effect == Effect::NotApplied
                && s.unmet == Some(Unmet::Quarantined)
                && s.side == Some("source")
        })
    {
        Decision::Quarantine
    } else if let Some(rule) = steps
        .iter()
        .filter(|s| s.effect == Effect::NotApplied)
        // a rule of the device's own network says more than one of
        // another network
        .min_by_key(|s| matches!(s.unmet, Some(Unmet::NotMember { .. })))
        .map(|s| s.rule)
    {
        Decision::Condition { rule }
    } else {
        Decision::DefaultDeny
    };
    Explanation {
        allowed,
        decision,
        steps,
    }
}
