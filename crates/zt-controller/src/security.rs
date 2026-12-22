//! A read-only view of compiled mesh permissions and a history of decision changes.
//! A grant describes authority, not an observed connection.
use crate::{
    App,
    admin_api::{Perm, Session},
    audit::{self, Actor},
    db,
    error::ApiResult,
    health::{Consequence, NetworkHealth, Severity},
    policy,
    util::now,
};
use axum::{Json, extract::State};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use uuid::Uuid;
use zt_policy::HealthStatus;

/// The selectors a rule may name each device by.
pub(crate) fn selectors(input: &policy::Inputs) -> BTreeMap<Uuid, Vec<String>> {
    input
        .devices
        .iter()
        .map(|d| {
            let mut selectors = vec!["*".to_string(), format!("device:{}", d.id)];
            if let Some(id) = d.user {
                selectors.push(format!("user:{id}"));
            }
            selectors.extend(d.groups.iter().map(|g| format!("group:{g}")));
            selectors.extend(d.tags.iter().map(|t| {
                if t.starts_with("network:") {
                    t.clone()
                } else {
                    format!("tag:{t}")
                }
            }));
            (d.id, selectors)
        })
        .collect()
}

/// What failing a check does to the device's access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    /// Nothing: the check is report only.
    Never,
    /// The check fails, and this is when its grace period ends. Until then
    /// the device keeps its access.
    From(i64),
    /// It takes access away as soon as it fails.
    AtOnce,
}

/// The device's rules, as stored and as the policy reads them.
type Rules<'a> = Vec<(&'a db::RuleRow, zt_policy::Rule)>;

/// The enabled rules that can be about the device in one of its networks.
fn rules_of<'a>(snap: &'a db::Snapshot, d: &db::DeviceRow) -> Rules<'a> {
    let member = |id: &String| snap.networks.get(&d.id).is_some_and(|n| n.contains_key(id));
    snap.rules
        .iter()
        .filter(|r| r.enabled && r.network_id.as_ref().is_none_or(member))
        .map(|r| (r, r.to_policy()))
        .collect()
}

/// Whether a source and a destination in `network` lose the rule when their
/// health there falls to `status`.
fn lost_by_health(rule: &zt_policy::Rule, network: &str, status: HealthStatus) -> (bool, bool) {
    let section = rule.network.as_deref();
    let lost = |w: &Option<zt_policy::When>| {
        w.as_ref().is_some_and(|w| {
            w.by_health(network, status, section) == Some(false)
                && w.by_health(network, HealthStatus::Healthy, section) != Some(false)
        })
    };
    let least = section == Some(network) && rule.min_health.is_some_and(|least| status > least);
    (least || lost(&rule.src_when), lost(&rule.dst_when))
}

/// Whether failing `check` takes access away from the device: it is required
/// for everything, an enabled rule for the device asks for it, or its failure
/// lowers the device's health in a network that then does more than report,
/// or that a rule for the device wants healthy. Only health waits for the
/// grace period the profile gives the check.
fn limit(
    nets: &[NetworkHealth],
    rules: &Rules,
    selectors: &[String],
    check: &db::PostureRow,
) -> Limit {
    let about = |side: &[String]| side.iter().any(|s| selectors.contains(s));
    let asked = check.required
        || rules.iter().any(|(r, _)| {
            let (src, dst) = r.posture_needed();
            src.contains(&check.name) && about(&r.src) || dst.contains(&check.name) && about(&r.dst)
        });
    if asked {
        return Limit::AtOnce;
    }
    let mut grace = Limit::Never;
    for n in nets {
        for c in n.checks.iter().filter(|c| c.name == check.name) {
            let (consequence, status) = match c.severity {
                Severity::Critical => (n.on_unhealthy, HealthStatus::Unhealthy),
                Severity::Warning => (n.on_at_risk, HealthStatus::AtRisk),
            };
            let limits = consequence != Consequence::Warn
                || rules.iter().any(|(r, rule)| {
                    let (src, dst) = lost_by_health(rule, &n.network_id, status);
                    src && about(&r.src) || dst && about(&r.dst)
                });
            if !limits {
                continue;
            }
            match c.grace_until.filter(|_| c.in_grace) {
                None => return Limit::AtOnce,
                // the network where the grace ends first
                Some(t) => {
                    grace = match grace {
                        Limit::From(first) => Limit::From(first.min(t)),
                        _ => Limit::From(t),
                    }
                }
            }
        }
    }
    grace
}

/// The names of the checks that fail and limit access now, of what
/// [`health`] says. One in its grace period does not yet.
pub(crate) fn limiting(checks: &[Value]) -> Vec<&str> {
    checks
        .iter()
        .filter(|c| {
            c["ok"] == json!(false) && c["enforced"] == json!(true) && c["grace_until"].is_null()
        })
        .filter_map(|c| c["name"].as_str())
        .collect()
}

/// The checks that apply to a device, with their results. `enforced` says
/// that failing the check takes access away, `grace_until` that it fails and
/// will do so only then.
pub(crate) fn health(
    snap: &db::Snapshot,
    d: &db::DeviceRow,
    nets: &[NetworkHealth],
    selectors: &[String],
    interval: u64,
    t: i64,
) -> Vec<Value> {
    let client = policy::fresh_results(d, interval, t);
    let server = policy::server_results(snap, d, t);
    let rules = rules_of(snap, d);
    snap.posture.iter().filter(|c| policy::applies(snap,c,d)).map(|c| {
                let remote = server.iter().find(|r| r.name == c.name);
                let result = remote.or_else(|| client.iter().find(|r| r.name == c.name));
                let why = policy::cannot_run(c,d);
                let limit = limit(nets,&rules,selectors,c);
                json!({"name":c.name,"required":c.required,"enforced":limit != Limit::Never,
                    "grace_until": match limit { Limit::From(t) => Some(t), _ => None },"scoped":c.device_id.is_some(),"network_id":c.network_id,
                    "source": if remote.is_some() { "Controller" } else { "Agent" },
                    "ok": if why.is_some() { Some(false) } else { result.map(|r| r.ok) },
                    "detail":why.as_deref().or_else(||result.map(|r| r.detail.as_str()))})
            }).collect::<Vec<_>>()
}

/// What `map` holds for a device, or nothing.
pub(crate) fn slice<T>(map: &BTreeMap<Uuid, Vec<T>>, id: Uuid) -> &[T] {
    map.get(&id).map(Vec::as_slice).unwrap_or_default()
}

/// How long a compiled snapshot may be served without a change event. Only
/// time-driven drift (health evidence ageing out) waits this long; schedule
/// changes end the snapshot at their own time, and every change that goes
/// through [`crate::hub::Hub::mark_dirty`] ends it at once.
pub(crate) const SNAPSHOT_TTL_SECS: i64 = 10;

/// The device facts the path read models need.
pub(crate) struct DeviceMeta {
    pub name: String,
    pub state: String,
    pub agent: String,
}

/// Compiled mesh permissions at one generation of policy inputs. Live
/// observations are not part of it; they are merged per request.
pub(crate) struct Compiled {
    generation: u64,
    valid_until: i64,
    pub interval: u64,
    pub online: BTreeSet<Uuid>,
    /// The `/api/security` entry of each device, without its observation.
    pub devices: Vec<(Uuid, Value)>,
    pub meta: BTreeMap<Uuid, DeviceMeta>,
    pub views: BTreeMap<Uuid, zt_policy::View>,
    /// Approved memberships: device to network id and name.
    pub memberships: BTreeMap<Uuid, BTreeMap<String, String>>,
    /// Path policy of each network that has one other than automatic.
    pub path_policies: BTreeMap<String, zt_wire::control::PathPolicy>,
}

/// The compiled snapshot that concurrent console viewers share. A viewer
/// that finds it stale compiles it while holding the lock, so viewers that
/// arrive meanwhile wait for that one computation instead of starting their
/// own.
#[derive(Default)]
pub(crate) struct Cache {
    slot: tokio::sync::Mutex<Option<Arc<Compiled>>>,
    builds: std::sync::atomic::AtomicU64,
}

impl Cache {
    pub(crate) fn builds(&self) -> u64 {
        self.builds.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) async fn get(&self, app: &App) -> sqlx::Result<Arc<Compiled>> {
        let mut slot = self.slot.lock().await;
        // read before compiling: a change during the compilation leaves the
        // result already stale
        let generation = app.hub.generation();
        let t = now();
        if let Some(c) = slot.as_ref()
            && c.generation == generation
            && t < c.valid_until
        {
            return Ok(c.clone());
        }
        let c = Arc::new(compile(app, generation, t).await?);
        self.builds
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *slot = Some(c.clone());
        Ok(c)
    }
}

async fn compile(app: &App, generation: u64, t: i64) -> sqlx::Result<Compiled> {
    let mut snap = db::snapshot(&app.db).await?;
    // the same gateway hold-downs as the maps devices really receive
    crate::routing::overlay(app, &mut snap);
    let interval = db::settings(&app.db).await?.posture_interval_secs;
    let path_policies = crate::paths::policies(&app.db).await?;
    let online: BTreeSet<Uuid> = app.hub.connected().await.into_iter().collect();
    let input = policy::build(&snap, interval, &online, t);
    let views = crate::fabric::views(&snap, &input);
    let matches = selectors(&input);
    let devices = snap
        .devices
        .values()
        .map(|d| {
            (d.id, json!({
                "id":d.id,"name":d.name,"routes":d.approved_routes,"advertised":d.advertised_routes,"ip":d.ip().to_string(),"os":d.os,"state":d.state,
                "online":online.contains(&d.id),"agent":d.client_version,"tags":d.tags,
                "selectors":matches.get(&d.id),"networks":snap.networks.get(&d.id),"quarantine":input.quarantine.get(&d.id),
                "health":health(&snap,d,slice(&input.health,d.id),slice(&matches,d.id),interval,t),"reported":d.posture_at,
                "peers":views.get(&d.id).map(|v|&v.peers)
            }))
        })
        .collect::<Vec<_>>();
    let meta = snap
        .devices
        .values()
        .map(|d| {
            (
                d.id,
                DeviceMeta {
                    name: d.name.clone(),
                    state: d.state.clone(),
                    agent: d.client_version.clone(),
                },
            )
        })
        .collect();
    let valid_until = input
        .next_change
        .map_or(t + SNAPSHOT_TTL_SECS, |n| n.min(t + SNAPSHOT_TTL_SECS));
    Ok(Compiled {
        generation,
        valid_until,
        interval,
        online,
        devices,
        meta,
        views,
        memberships: snap.networks,
        path_policies,
    })
}

pub(crate) async fn snapshot(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let c = app.hub.security.get(&app).await?;
    let observations = app.hub.observations().await;
    let devices = c
        .devices
        .iter()
        .map(|(id, d)| {
            let mut d = d.clone();
            if let Some(o) = d.as_object_mut() {
                o.insert("observation".into(), json!(observations.get(id)));
            }
            d
        })
        .collect::<Vec<_>>();
    Ok(Json(
        json!({"at":now(),"devices":devices,"interval":c.interval}),
    ))
}

// Keep the previous decision across service restarts. Only emit a new audit
// event on a transition, even if several recomputations see the same state.
pub(crate) async fn record(
    pool: &sqlx::PgPool,
    snap: &db::Snapshot,
    views: &BTreeMap<Uuid, zt_policy::View>,
    quarantine: &BTreeMap<Uuid, String>,
) -> sqlx::Result<Vec<(Uuid, &'static str)>> {
    let mut changes = Vec::new();
    let mut tx = pool.begin().await?;
    let previous: BTreeMap<Uuid, Value> = sqlx::query_as(
        "SELECT device_id,decision FROM security_state ORDER BY device_id FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    for (id, d) in &snap.devices {
        if d.state != "approved" && !previous.contains_key(id) {
            continue;
        }
        let state = json!({"quarantine":quarantine.get(id),"peers":views.get(id).map(|v|&v.peers)});
        let old = previous.get(id);
        if old == Some(&state) {
            continue;
        }
        let changed=sqlx::query("INSERT INTO security_state(device_id,decision)
           SELECT id,$2 FROM devices WHERE id=$1 ON CONFLICT(device_id) DO UPDATE SET decision=excluded.decision
           WHERE security_state.decision IS DISTINCT FROM excluded.decision")
           .bind(id).bind(&state).execute(&mut *tx).await?.rows_affected();
        if changed == 0 {
            continue;
        }
        let prior = old.and_then(|v| v["quarantine"].as_str());
        let action = if quarantine.contains_key(id) {
            "access.quarantined"
        } else if prior.is_some() {
            "access.released"
        } else if old.is_none() {
            "access.baseline"
        } else {
            "access.changed"
        };
        let empty = serde_json::Map::new();
        let before = old.and_then(|v| v["peers"].as_object()).unwrap_or(&empty);
        let after = state["peers"].as_object().unwrap_or(&empty);
        let names = |ids: Vec<&String>| {
            ids.iter()
                .filter_map(|k| {
                    snap.devices
                        .get(&Uuid::parse_str(k).ok()?)
                        .map(|dev| dev.name.clone())
                })
                .collect::<Vec<_>>()
        };
        let added = names(after.keys().filter(|k| !before.contains_key(*k)).collect());
        let removed = names(before.keys().filter(|k| !after.contains_key(*k)).collect());
        let modified = names(
            after
                .keys()
                .filter(|k| before.contains_key(*k) && before.get(*k) != after.get(*k))
                .collect(),
        );
        changes.push((*id, action));
        audit::append(&mut tx,&Actor::System,action,&id.to_string(),json!({"device":d.name,"reason":quarantine.get(id).map(String::as_str).or(prior),"added":added,"removed":removed,"modified":modified,"peer_count":after.len()})).await?;
    }
    tx.commit().await?;
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: Uuid) -> db::DeviceRow {
        db::DeviceRow {
            id,
            name: "laptop".into(),
            user_id: None,
            os: "Windows 11".into(),
            wg_key: vec![1; 32],
            disco_key: vec![2; 32],
            identity_key: vec![3; 32],
            overlay_ip: 0x6440_0001,
            tags: vec!["staff".into()],
            state: "approved".into(),
            setup_key_id: None,
            created_at: 0,
            approved_at: Some(0),
            last_seen: Some(0),
            quarantined: false,
            quarantine_reason: String::new(),
            posture: json!([{ "name": "disk", "ok": false, "detail": "off" }]),
            posture_at: Some(1000),
            client_version: "0.0.54".into(),
            advertised_routes: vec![],
            approved_routes: vec![],
            platform: String::new(),
            lock_sig: None,
            last_addr: None,
            access_until: None,
            access_unlimited: false,
            temporary: false,
        }
    }

    /// What the views say about the failing `disk` check at 1000.
    fn disk(snap: &db::Snapshot, id: Uuid) -> Value {
        let input = policy::build(snap, 300, &BTreeSet::new(), 1000);
        let selectors = selectors(&input);
        let d = &snap.devices[&id];
        let checks = health(
            snap,
            d,
            slice(&input.health, id),
            slice(&selectors, id),
            300,
            1000,
        );
        assert_eq!(checks[0]["ok"], json!(false));
        let limits = limiting(&checks) == ["disk"];
        json!({ "limits": limits, "grace_until": checks[0]["grace_until"] })
    }

    /// Whether the failing `disk` check limits the device's access now.
    fn limits(snap: &db::Snapshot, id: Uuid) -> bool {
        disk(snap, id)["limits"] == json!(true)
    }

    #[test]
    fn only_checks_that_take_access_away_are_enforced() {
        const NET: &str = "00000000000000aa";
        let id = Uuid::from_u128(1);
        let mut snap = db::Snapshot::default();
        snap.devices.insert(id, device(id));
        snap.networks
            .insert(id, [(NET.to_string(), "Lab".to_string())].into());
        snap.posture.push(db::PostureRow {
            network_id: None,
            device_id: None,
            name: "disk".into(),
            description: String::new(),
            platforms: vec![],
            spec: json!({ "kind": "disk_encryption" }),
            required: false,
        });
        assert!(!limits(&snap, id), "nothing asks for the check");

        // a network that only warns reports; one that blocks takes access away
        let profile = Uuid::from_u128(9);
        snap.health.profiles.insert(
            profile,
            crate::health::Profile {
                id: profile,
                name: "Laptops".into(),
                members: vec![crate::health::Member {
                    check: "disk".into(),
                    severity: Severity::Critical,
                    grace_secs: 0,
                }],
            },
        );
        let bind = |on_unhealthy| crate::health::Binding {
            network_id: NET.into(),
            network: "Lab".into(),
            profile_id: profile,
            on_unhealthy,
            on_at_risk: Consequence::Quarantine,
        };
        snap.health
            .networks
            .insert(NET.into(), bind(Consequence::Warn));
        assert!(!limits(&snap, id), "warn only");
        snap.health
            .networks
            .insert(NET.into(), bind(Consequence::BlockNetwork));
        assert!(limits(&snap, id));

        // in its grace period the failure limits nothing yet
        snap.health.profiles.get_mut(&profile).unwrap().members[0].grace_secs = 60;
        let grace = json!({ "limits": false, "grace_until": 1060 });
        assert_eq!(disk(&snap, id), grace, "first seen now");
        let seen = (id, "disk".to_string());
        snap.health.failing_since.insert(seen.clone(), 941);
        assert!(!limits(&snap, id), "a second left");
        snap.health.failing_since.insert(seen, 940);
        let over = json!({ "limits": true, "grace_until": null });
        assert_eq!(disk(&snap, id), over);
        snap.health.networks.clear();

        // a rule counts only when it is for the device
        let rule = |src: &str| db::RuleRow {
            id: Uuid::from_u128(5),
            name: "files".into(),
            enabled: true,
            position: 0,
            src: vec![src.into()],
            dst: vec!["*".into()],
            ports: vec!["tcp:445".into()],
            action: "allow".into(),
            schedule: None,
            valid_from: None,
            valid_until: None,
            require_posture: vec!["disk".into()],
            remediation: false,
            requestable: false,
            max_request_minutes: 60,
            mfa_max_age_minutes: None,
            network_id: None,
            log: false,
            min_health: None,
            src_when: None,
            dst_when: None,
        };
        snap.rules = vec![rule("tag:servers")];
        assert!(!limits(&snap, id));
        snap.rules = vec![rule("tag:staff")];
        assert!(limits(&snap, id));

        // a rule that wants a healthy device, where the network only reports
        let healthy = json!({ "health": { "least": "healthy" } });
        snap.health
            .networks
            .insert(NET.into(), bind(Consequence::Warn));
        let by_health = |least: Option<&str>, src: Option<&Value>, dst: Option<&Value>| {
            let mut r = rule("tag:staff");
            (r.require_posture, r.network_id) = (vec![], Some(NET.into()));
            r.dst = vec!["tag:staff".into()];
            r.min_health = least.map(str::to_string);
            (r.src_when, r.dst_when) = (src.cloned(), dst.cloned());
            vec![r]
        };
        for (least, src, dst, expected) in [
            (None, None, None, false),
            (Some("healthy"), None, None, true),
            (None, Some(&healthy), None, true),
            (None, None, Some(&healthy), true),
        ] {
            snap.rules = by_health(least, src, dst);
            assert_eq!(limits(&snap, id), expected, "{least:?} {src:?} {dst:?}");
        }
        // which also waits for the grace period
        snap.health.failing_since.clear();
        assert_eq!(disk(&snap, id), grace);
        snap.rules.clear();
        snap.health.networks.clear();

        snap.posture[0].required = true;
        assert!(limits(&snap, id));
    }
}
