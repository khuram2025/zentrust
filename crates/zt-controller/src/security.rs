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

pub(crate) async fn snapshot(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let snap = db::snapshot(&app.db).await?;
    let interval = db::settings(&app.db).await?.posture_interval_secs;
    let online: BTreeSet<Uuid> = app.hub.connected().await.into_iter().collect();
    let t = now();
    let input = policy::build(&snap, interval, &online, t);
    let views = zt_policy::compile(&input.rules, &input.devices);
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
    let observations = app.hub.observations().await;
    let devices = snap
        .devices
        .values()
        .map(|d| {
            json!({
                "id":d.id,"name":d.name,"observation":observations.get(&d.id),"routes":d.approved_routes,"advertised":d.advertised_routes,"ip":d.ip().to_string(),"os":d.os,"state":d.state,
                "online":online.contains(&d.id),"agent":d.client_version,"tags":d.tags,
                "selectors":matches.get(&d.id),"networks":snap.networks.get(&d.id),"quarantine":input.quarantine.get(&d.id),
                "health":health(&snap,d,interval,t),"reported":d.posture_at,
                "peers":views.get(&d.id).map(|v|&v.peers)
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({"at":t,"devices":devices,"interval":interval})))
}

// Keep the previous decision across service restarts. Only emit a new audit
// event on a transition, even if several recomputations see the same state.
pub(crate) async fn record(
    pool: &sqlx::PgPool,
    snap: &db::Snapshot,
    views: &BTreeMap<Uuid, zt_policy::View>,
    quarantine: &BTreeMap<Uuid, String>,
) -> sqlx::Result<()> {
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
        audit::append(&mut tx,&Actor::System,action,&id.to_string(),json!({"device":d.name,"reason":quarantine.get(id).map(String::as_str).or(prior),"added":added,"removed":removed,"modified":modified,"peer_count":after.len()})).await?;
    }
    tx.commit().await
}
