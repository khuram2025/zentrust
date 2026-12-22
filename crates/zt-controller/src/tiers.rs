//! What each health state may reach in a network, in one view.
//!
//! For every allow rule that serves the network's members, says whether a
//! healthy, at-risk, unhealthy or unreported member may use it as a source,
//! from the rule's own conditions and from what the network does with
//! members in that state (`health.rs`). Where something besides health also
//! decides, such as the client version or MFA, the answer is `depends`.
//! Nothing here grants access; the compiler does, from the same conditions.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::admin_zt;
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::firewall;
use crate::health::Consequence;
use crate::operations::{MAX_DRAFTS, RuleDraft, put_draft};
use crate::policy;
use crate::util::now;
use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use zt_policy::{Action, Device, HealthStatus, NetworkLimit, Rule, Selector};

/// Whether members in one health state may use a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Yes,
    /// Another condition of the rule decides.
    Depends,
    No,
}

const STATES: [HealthStatus; 4] = [
    HealthStatus::Healthy,
    HealthStatus::AtRisk,
    HealthStatus::Unhealthy,
    HealthStatus::Unknown,
];

/// Whether members of `network` whose health there is `status`, and to whom
/// `consequence` applies, may use the allow rule as sources. `extra`: the
/// rule also needs a request or recent MFA.
pub fn access(
    rule: &Rule,
    network: &str,
    status: HealthStatus,
    consequence: Consequence,
    extra: bool,
) -> Access {
    if consequence == Consequence::Quarantine && !rule.remediation {
        return Access::No;
    }
    let limited = match consequence.limit() {
        None => false,
        Some(NetworkLimit::RemediationOnly) => !rule.remediation,
        Some(NetworkLimit::Blocked) => true,
    };
    let here = |s: &Selector| matches!(s, Selector::Network(n) if n == network);
    // the limit is on access through the network: its own rules, and global
    // rules that name members only by the network
    if limited && (rule.network.as_deref() == Some(network) || rule.src.iter().all(here)) {
        return Access::No;
    }
    if rule
        .min_health
        .is_some_and(|least| status == HealthStatus::Unknown || status > least)
    {
        return Access::No;
    }
    let by_health = match &rule.src_when {
        Some(w) => w.by_health(network, status, rule.network.as_deref()),
        None => Some(true),
    };
    match by_health {
        Some(false) => Access::No,
        Some(true) if !extra && rule.require_posture.is_empty() && rule.dst_when.is_none() => {
            Access::Yes
        }
        _ => Access::Depends,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Drafts {
    rules: Vec<RuleDraft>,
}

pub(crate) async fn read(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    view(&app, id, Vec::new()).await
}

/// The same with rule drafts in place of what they change. Saves nothing.
pub(crate) async fn preview(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(d): Json<Drafts>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Rules)?;
    if d.rules.len() > MAX_DRAFTS {
        return Err(ApiError::bad("preview at most 64 rules at a time"));
    }
    view(&app, id, d.rules).await
}

async fn view(app: &App, id: String, drafts: Vec<RuleDraft>) -> ApiResult<Json<Value>> {
    let mut snap = db::snapshot(&app.db).await?;
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM mesh_networks WHERE id = $1)")
            .bind(&id)
            .fetch_one(&app.db)
            .await?;
    if !known {
        return Err(ApiError::not_found());
    }
    // which draft each drafted rule came from
    let mut drafted = BTreeMap::new();
    // as written, with the objects they name
    let mut written: BTreeMap<_, _> = db::rules(&app.db)
        .await?
        .into_iter()
        .map(|r| (r.id, r))
        .collect();
    for (i, d) in drafts.into_iter().enumerate() {
        let row = put_draft(app, &mut snap, d).await?;
        drafted.insert(row.id, i);
        written.insert(row.id, row);
    }
    let settings = db::settings(&app.db).await?;
    let t = now();
    // the online set only decides which gateway serves a route
    let inputs = policy::build(
        &snap,
        settings.posture_interval_secs,
        &Default::default(),
        t,
    );
    let tag = format!("network:{id}");
    let members: Vec<&Device> = inputs
        .devices
        .iter()
        .filter(|d| d.active && d.tags.contains(&tag))
        .collect();
    let binding = snap.health.networks.get(&id);
    // an unreported check counts by its weight; the stricter case is shown
    let consequence = |st: HealthStatus| match (binding, st) {
        (None, _) | (_, HealthStatus::Healthy) => Consequence::Warn,
        (Some(b), HealthStatus::AtRisk) => b.on_at_risk,
        (Some(b), _) => b.on_unhealthy,
    };
    let states: Vec<Value> = STATES
        .iter()
        .map(|st| {
            let devices: Vec<Value> = members
                .iter()
                .filter(|d| d.health.get(&id) == Some(st))
                .filter_map(|d| Some(json!({ "id": d.id, "name": snap.devices.get(&d.id)?.name })))
                .collect();
            json!({ "status": st, "consequence": consequence(*st), "devices": devices })
        })
        .collect();
    let row = |rule: &Rule, extra: bool, view: Value| {
        let mut out = serde_json::Map::new();
        for st in STATES {
            out.insert(
                st.as_str().into(),
                json!(access(rule, &id, st, consequence(st), extra)),
            );
        }
        json!({ "rule": view, "access": out, "draft": drafted.get(&rule.id) })
    };
    let mut rules = Vec::new();
    let on: bool = sqlx::query_scalar("SELECT members_reach FROM mesh_networks WHERE id = $1")
        .bind(&id)
        .fetch_one(&app.db)
        .await?;
    if on {
        let r = firewall::network_default(&id);
        rules.push(row(
            &r,
            false,
            json!({ "id": r.id, "name": r.name, "builtin": true, "enabled": true, "network": id,
                    "src": r.src, "dst": r.dst, "ports": r.ports, "action": "allow", "status": "active" }),
        ));
    }
    let mut restrictions = 0;
    for r in &snap.rules {
        let rule = r.to_policy();
        let ours = r.network_id.as_deref() == Some(id.as_str());
        // a global rule counts when it names a member as a source
        let global = r.network_id.is_none()
            && members
                .iter()
                .any(|d| rule.src.iter().any(|s: &Selector| s.matches(d)));
        if !rule.enabled || !(ours || global) {
            continue;
        }
        if rule.action != Action::Allow {
            restrictions += 1;
            continue;
        }
        let extra = r.requestable || r.mfa_max_age_minutes.is_some();
        let shown = written.remove(&r.id).unwrap_or_else(|| r.clone());
        rules.push(row(&rule, extra, json!(admin_zt::rule_view(shown, t))));
    }
    let unjudged = members
        .iter()
        .filter(|d| !d.health.contains_key(&id))
        .count();
    Ok(Json(json!({
        "network_id": id,
        "profile": binding.map(|b| b.profile_id),
        "states": states,
        "unjudged": unjudged,
        "rules": rules,
        "restrictions": restrictions,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use HealthStatus::*;
    use uuid::Uuid;
    use zt_policy::{Port, When};

    const NET: &str = "00000000000000aa";

    fn rule(network: Option<&str>, src: &str, least: Option<HealthStatus>) -> Rule {
        let mut r = Rule::allow(
            "r",
            vec![src.parse().unwrap()],
            vec![Selector::Any],
            vec![Port::Any],
        );
        r.id = Uuid::nil();
        r.network = network.map(Into::into);
        r.src_when = least.map(|least| {
            When::All(vec![When::Health {
                least,
                network: network.is_none().then(|| NET.to_string()),
            }])
        });
        r
    }

    fn all(r: &Rule, at_risk: Consequence, unhealthy: Consequence) -> [Access; 4] {
        [
            (Healthy, Consequence::Warn),
            (AtRisk, at_risk),
            (Unhealthy, unhealthy),
            (Unknown, unhealthy),
        ]
        .map(|(s, c)| access(r, NET, s, c, false))
    }

    #[test]
    fn tiers_follow_the_rule_and_the_network() {
        use Access::*;
        use Consequence::*;
        for section in [Some(NET), None] {
            let servers = rule(section, "*", Some(Healthy));
            assert_eq!(all(&servers, Warn, Warn), [Yes, No, No, No]);
            let desk = rule(section, "*", Some(AtRisk));
            assert_eq!(all(&desk, Warn, Warn), [Yes, Yes, No, No]);
        }
        let open = rule(Some(NET), "*", None);
        assert_eq!(all(&open, Warn, Warn), [Yes; 4]);
        assert_eq!(all(&open, Warn, BlockNetwork), [Yes, Yes, No, No]);
        // a global rule for everyone does not run through the network
        assert_eq!(all(&rule(None, "*", None), Warn, BlockNetwork), [Yes; 4]);
        let members = rule(None, &format!("network:{NET}"), None);
        assert_eq!(all(&members, Warn, BlockNetwork), [Yes, Yes, No, No]);
        // quarantine leaves remediation rules only, wherever they are
        assert_eq!(
            all(&rule(None, "*", None), Warn, Quarantine),
            [Yes, Yes, No, No]
        );
        let mut patch = rule(Some(NET), "*", None);
        patch.remediation = true;
        assert_eq!(all(&patch, Remediation, Quarantine), [Yes; 4]);
        assert_eq!(all(&patch, Warn, BlockNetwork), [Yes, Yes, No, No]);
    }

    #[test]
    fn other_conditions_make_it_depend() {
        let mut r = rule(Some(NET), "*", Some(Healthy));
        r.require_posture = vec!["disk".into()];
        assert_eq!(
            access(&r, NET, Healthy, Consequence::Warn, false),
            Access::Depends
        );
        assert_eq!(
            access(&r, NET, AtRisk, Consequence::Warn, false),
            Access::No
        );
        let r = rule(Some(NET), "*", None);
        assert_eq!(
            access(&r, NET, Healthy, Consequence::Warn, true),
            Access::Depends
        );
    }
}
