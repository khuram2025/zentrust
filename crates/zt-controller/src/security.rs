//! A read-only view of compiled mesh permissions and a history of decision changes.
//! A grant describes authority, not an observed connection.
use crate::{
    App,
    admin_api::{Perm, Session},
    audit::{self, Actor},
    db,
    error::ApiResult,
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

pub(crate) fn health(snap: &db::Snapshot, d: &db::DeviceRow, interval: u64, t: i64) -> Vec<Value> {
    let client = policy::fresh_results(d, interval, t);
    let server = policy::server_results(snap, d, t);
    snap.posture.iter().filter(|c| policy::applies(snap,c,d)).map(|c| {
                let remote = server.iter().find(|r| r.name == c.name);
                let result = remote.or_else(|| client.iter().find(|r| r.name == c.name));
                let why = policy::cannot_run(c,d);
                json!({"name":c.name,"required":c.required,"scoped":c.device_id.is_some(),"network_id":c.network_id,
                    "source": if remote.is_some() { "Controller" } else { "Agent" },
                    "ok": if why.is_some() { Some(false) } else { result.map(|r| r.ok) },
                    "detail":why.as_deref().or_else(||result.map(|r| r.detail.as_str()))})
            }).collect::<Vec<_>>()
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
    let matches: BTreeMap<_, _> = input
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
        .collect();
    let devices = snap
        .devices
        .values()
        .map(|d| {
            (d.id, json!({
                "id":d.id,"name":d.name,"routes":d.approved_routes,"advertised":d.advertised_routes,"ip":d.ip().to_string(),"os":d.os,"state":d.state,
                "online":online.contains(&d.id),"agent":d.client_version,"tags":d.tags,
                "selectors":matches.get(&d.id),"networks":snap.networks.get(&d.id),"quarantine":input.quarantine.get(&d.id),
                "health":health(&snap,d,interval,t),"reported":d.posture_at,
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
