//! Network-specific addresses, admission and signed interface policy.
use crate::{
    App,
    admin_api::{Perm, Session},
    audit::{self, Actor},
    db,
    error::{ApiError, ApiResult},
    policy,
    util::now,
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};
use uuid::Uuid;
use zt_policy::{Ipv4Net, OwnerRank, View};

type Tx<'a> = Transaction<'a, Postgres>;
pub type Adapters = BTreeMap<Uuid, BTreeMap<String, (Ipv4Addr, Ipv4Net)>>;

pub(crate) async fn lock(tx: &mut Tx<'_>, id: &str) -> ApiResult<String> {
    sqlx::query_scalar("SELECT pool FROM mesh_networks WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(ApiError::not_found)
}

/// A running appliance binds its return routes to these network pools.
pub(crate) async fn ensure_unbound(tx: &mut Tx<'_>, id: &str) -> ApiResult<()> {
    let bound: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM settings s, jsonb_each(s.value) AS gw,
        jsonb_each_text(gw.value) AS route WHERE s.key='appliance_routes' AND route.value=$1)",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    if bound {
        return Err(ApiError::conflict(
            "Remove the network's appliance routes first.",
        ));
    }
    Ok(())
}

fn validate_pool(pool: &str, overlay: Ipv4Net) -> ApiResult<Ipv4Net> {
    let net = pool
        .parse::<Ipv4Net>()
        .map_err(|_| ApiError::bad("Enter a private IPv4 subnet in CIDR notation"))?;
    if !(16..=29).contains(&net.prefix_len())
        || !net.addr().is_private()
        || net.to_string() != pool
        || net.overlaps(&overlay)
    {
        return Err(ApiError::bad(
            "Use a private, aligned /16 through /29 outside the controller overlay",
        ));
    }
    Ok(net)
}

async fn reserved(tx: &mut Tx<'_>, id: &str) -> ApiResult<Vec<Ipv4Net>> {
    let mut ranges: Vec<String> = sqlx::query_scalar(
        "SELECT pool FROM mesh_networks WHERE id<>$1 AND pool<>'' UNION SELECT unnest(approved_routes) FROM devices",
    ).bind(id).fetch_all(&mut **tx).await?;
    if let Ok(local) = std::env::var("ZT_LOCAL_NETWORKS") {
        ranges.extend(local.split(',').map(str::to_string));
    }
    Ok(ranges
        .iter()
        .filter_map(|r| r.parse::<Ipv4Net>().ok())
        .filter(|r| r.prefix_len() > 0)
        .collect())
}

pub(crate) async fn check_pool(
    tx: &mut Tx<'_>,
    id: &str,
    pool: &str,
    overlay: Ipv4Net,
) -> ApiResult<()> {
    let net = validate_pool(pool, overlay)?;
    if reserved(tx, id)
        .await?
        .iter()
        .any(|other| net.overlaps(other))
    {
        return Err(ApiError::conflict(
            "Address range overlaps a local subnet, another network or an approved route",
        ));
    }
    Ok(())
}

fn suggestion(excluded: &[Ipv4Net]) -> Option<String> {
    for second in (0..=246).rev() {
        for third in 0..=255 {
            let text = format!("10.{second}.{third}.0/24");
            let net = text.parse::<Ipv4Net>().ok()?;
            if !excluded.iter().any(|other| net.overlaps(other)) {
                return Some(text);
            }
        }
    }
    None
}

pub(crate) async fn suggest(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::Groups)?;
    let mut tx = app.db.begin().await?;
    let mut excluded = reserved(&mut tx, "").await?;
    excluded.push(app.cfg.overlay_net);
    Ok(Json(json!({"pool":suggestion(&excluded)})))
}

pub(crate) async fn allocate(tx: &mut Tx<'_>, id: &str) -> ApiResult<()> {
    let pool = lock(tx, id).await?;
    if pool.is_empty() {
        return Ok(());
    }
    let net: Ipv4Net = pool
        .parse()
        .map_err(|_| ApiError::bad("Invalid address pool"))?;
    let used: Vec<String> = sqlx::query_scalar(
        "SELECT address FROM mesh_members WHERE network_id=$1 AND address IS NOT NULL",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await?;
    let used: BTreeSet<String> = used.into_iter().collect();
    let queued:Vec<Uuid>=sqlx::query_scalar("SELECT device_id FROM mesh_members WHERE network_id=$1 AND approved AND address IS NULL ORDER BY requested_at,device_id FOR UPDATE").bind(id).fetch_all(&mut **tx).await?;
    let mut available = (1..(1u32 << (32 - net.prefix_len())) - 1)
        .map(|offset| Ipv4Addr::from(u32::from(net.addr()) + offset).to_string())
        .filter(|ip| !used.contains(ip));
    for device in queued {
        let address = available
            .next()
            .ok_or_else(|| ApiError::conflict("Network address pool is full"))?;
        sqlx::query("UPDATE mesh_members SET address=$3 WHERE network_id=$1 AND device_id=$2")
            .bind(id)
            .bind(device)
            .bind(address)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
#[derive(Deserialize)]
pub(crate) struct Config {
    pool: String,
    auto_join: bool,
    discoverable: bool,
}

pub(crate) async fn configure(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(input): Json<Config>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    s.require(Perm::Rules)?;
    let mut tx = app.db.begin().await?;
    sqlx::query("LOCK TABLE mesh_networks IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let old = lock(&mut tx, &id).await?;
    let pool = input.pool.trim();
    if !pool.is_empty() {
        check_pool(&mut tx, &id, pool, app.cfg.overlay_net).await?;
    }
    if old != pool {
        ensure_unbound(&mut tx, &id).await?;
        sqlx::query("UPDATE mesh_members SET address=NULL WHERE network_id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE mesh_networks SET pool=$2,auto_join=$3,discoverable=$4 WHERE id=$1")
        .bind(&id)
        .bind(pool)
        .bind(input.auto_join)
        .bind(input.discoverable)
        .execute(&mut *tx)
        .await?;
    allocate(&mut tx, &id).await?;
    audit::append(
        &mut tx,
        &s.actor(),
        "network.configure",
        &id,
        json!({"pool":pool,"auto_join":input.auto_join,"discoverable":input.discoverable}),
    )
    .await?;
    tx.commit().await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn read(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let (pool, auto, discover): (String, bool, bool) =
        sqlx::query_as("SELECT pool,auto_join,discoverable FROM mesh_networks WHERE id=$1")
            .bind(&id)
            .fetch_optional(&app.db)
            .await?
            .ok_or_else(ApiError::not_found)?;
    let addresses: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT device_id,address FROM mesh_members WHERE network_id=$1 AND address IS NOT NULL",
    )
    .bind(&id)
    .fetch_all(&app.db)
    .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM network_invitations WHERE network_id=$1 AND expires_at>$2",
    )
    .bind(&id)
    .bind(now())
    .fetch_one(&app.db)
    .await?;
    Ok(Json(
        json!({"pool":pool,"auto_join":auto,"discoverable":discover,"addresses":addresses.into_iter().collect::<BTreeMap<_,_>>(),"invitations":count,"relays":app.cfg.edges}),
    ))
}

pub(crate) async fn invite(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Groups)?;
    s.require(Perm::SetupKeys)?;
    let mut tx = app.db.begin().await?;
    lock(&mut tx, &id).await?;
    sqlx::query("DELETE FROM network_invitations WHERE expires_at<=$1")
        .bind(now())
        .execute(&mut *tx)
        .await?;
    let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let expires = now() + 900;
    sqlx::query("INSERT INTO network_invitations(digest,network_id,expires_at) VALUES($1,$2,$3)")
        .bind(Sha256::digest(secret.as_bytes()).to_vec())
        .bind(&id)
        .bind(expires)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &s.actor(),
        "network.invite",
        &id,
        json!({"expires":expires}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"link":format!("zentrust://join/{id}#{secret}"),"expires":expires}),
    ))
}
pub(crate) async fn cancel(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    s.require(Perm::SetupKeys)?;
    let mut tx = app.db.begin().await?;
    lock(&mut tx, &id).await?;
    sqlx::query("DELETE FROM network_invitations WHERE network_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &s.actor(),
        "network.invites_revoked",
        &id,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(crate) async fn discover(db: &sqlx::PgPool, id: &str) -> ApiResult<()> {
    if id.len() != 16
        || !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM mesh_networks WHERE id=$1 AND discoverable)",
        )
        .bind(id)
        .fetch_one(db)
        .await?
    {
        return Err(ApiError::not_found());
    }
    Ok(())
}
pub(crate) async fn request(
    app: &App,
    id: &str,
    dev: Uuid,
    secret: Option<&str>,
    new: bool,
) -> ApiResult<bool> {
    let mut tx = app.db.begin().await?;
    lock(&mut tx, id).await?;
    let (auto, discover): (bool, bool) =
        sqlx::query_as("SELECT auto_join,discoverable FROM mesh_networks WHERE id=$1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if new && !discover {
        return Err(ApiError::not_found());
    }
    let invited = if let Some(token) = secret {
        let result = sqlx::query(
            "DELETE FROM network_invitations WHERE digest=$1 AND network_id=$2 AND expires_at>$3",
        )
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .bind(id)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(ApiError::forbidden("Invitation expired or invalid"));
        }
        true
    } else {
        false
    };
    // Even an invited membership never bypasses device approval, network lock or health policy.
    let verified:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=$1 AND d.state='approved' AND NOT u.disabled AND NOT d.quarantined)").bind(dev).fetch_one(&mut *tx).await?;
    let approved = invited || (auto && verified);
    let changed=sqlx::query("INSERT INTO mesh_members(network_id,device_id,requested_at,approved) VALUES($1,$2,$3,$4) ON CONFLICT(network_id,device_id) DO UPDATE SET approved=true WHERE NOT mesh_members.approved AND excluded.approved").bind(id).bind(dev).bind(now()).bind(approved).execute(&mut *tx).await?.rows_affected();
    let result: bool = sqlx::query_scalar(
        "SELECT approved FROM mesh_members WHERE network_id=$1 AND device_id=$2",
    )
    .bind(id)
    .bind(dev)
    .fetch_one(&mut *tx)
    .await?;
    if changed > 0 || invited {
        allocate(&mut tx, id).await?;
        audit::append(
            &mut tx,
            &Actor::Device(dev),
            if result {
                "network.auto_approve"
            } else {
                "network.request"
            },
            id,
            json!({"device":dev,"invited":invited}),
        )
        .await?;
    }
    tx.commit().await?;
    if changed > 0 {
        app.hub.mark_dirty()
    }
    Ok(result)
}

/// The network a route of `gateway` is limited to ("" for global), or
/// `None` for a dedicated appliance gateway that does not forward `prefix`
/// now. Appliance routes take their scope from the appliance; routes that
/// devices advertise from `route_settings`.
pub(crate) fn scope_of<'a>(snap: &'a db::Snapshot, gateway: Uuid, prefix: &str) -> Option<&'a str> {
    match snap.appliance_routes.get(&gateway) {
        Some(routes) => routes.get(prefix).map(String::as_str),
        None => Some(snap.routing.network(gateway, prefix).unwrap_or("")),
    }
}

/// A gateway's rank for a route regardless of the source (scope 0).
pub(crate) fn gateway_rank(snap: &db::Snapshot, gw: &zt_policy::Device, prefix: &str) -> OwnerRank {
    OwnerRank {
        ineligible: if !gw.online {
            3
        } else if snap.routing.failing(gw.id, prefix).is_some() {
            2
        } else if snap.routing.held.contains_key(&gw.id) {
            1
        } else {
            0
        },
        scope: 0,
        priority: snap.routing.priority(gw.id, prefix),
        offline: !gw.online,
        id: gw.id,
    }
}

/// How `gw` ranks as the gateway of `prefix` for `source`; `None` when the
/// route is not visible to the source. Only approved memberships in this
/// snapshot count: a wildcard rule or a manually assigned tag cannot expand
/// a scoped route.
pub(crate) fn owner_rank(
    snap: &db::Snapshot,
    source: Uuid,
    gw: &zt_policy::Device,
    prefix: Ipv4Net,
) -> Option<OwnerRank> {
    let key = prefix.to_string();
    let scope = scope_of(snap, gw.id, &key)?;
    let scope = if scope.is_empty() {
        1
    } else if snap
        .networks
        .get(&source)
        .is_some_and(|nets| nets.contains_key(scope))
    {
        0
    } else {
        return None;
    };
    Some(OwnerRank {
        scope,
        ..gateway_rank(snap, gw, &key)
    })
}

// The transport overlay remains available to old clients. A new virtual address
// is usable only for explicit grants within that exact network. Retain isolation,
// time, posture, JIT and identity restrictions in the normal compiler.
pub fn views(snap: &db::Snapshot, inputs: &policy::Inputs) -> BTreeMap<Uuid, View> {
    let mut base =
        zt_policy::compile_ranked(&inputs.rules, &inputs.devices, |source, gw, prefix| {
            owner_rank(snap, source, gw, prefix)
        });
    let ids: BTreeSet<&String> = snap.adapters.values().flat_map(|v| v.keys()).collect();
    for id in ids {
        let selector = format!("network:{id}");
        let permits: BTreeSet<_> = snap
            .rules
            .iter()
            .filter(|r| r.src.contains(&selector) && r.dst.contains(&selector))
            .map(|r| r.id)
            .collect();
        // network addresses carry the network's own rule set (and its
        // default), global rules that name the network on both sides, and
        // every isolation and deny rule, which only ever take away
        let rules: Vec<_> = inputs
            .rules
            .iter()
            .filter(|r| {
                permits.contains(&r.id)
                    || r.network.as_deref() == Some(id.as_str())
                    || r.action != zt_policy::Action::Allow
            })
            .cloned()
            .collect();
        let members: Vec<_> = inputs
            .devices
            .iter()
            .filter_map(|d| {
                let (addr, _) = snap.adapters.get(&d.id)?.get(id)?;
                let mut member = d.clone();
                member.ip = *addr;
                member.routes.clear();
                Some(member)
            })
            .collect();
        for (from, v) in zt_policy::compile(&rules, &members) {
            for (to, access) in v.peers {
                if let Some(peer) = base.get_mut(&from).and_then(|v| v.peers.get_mut(&to)) {
                    peer.outbound.extend(access.outbound);
                    peer.inbound.extend(access.inbound);
                }
            }
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suggestions_skip_entire_reserved_ranges() {
        let excluded = [
            "10.246.0.0/16".parse().unwrap(),
            "10.245.0.128/25".parse().unwrap(),
        ];
        assert_eq!(suggestion(&excluded).as_deref(), Some("10.245.1.0/24"));
    }
    #[test]
    fn pools_are_private_aligned_and_bounded() {
        let overlay = "100.64.0.0/16".parse().unwrap();
        for bad in [
            "0.0.0.0/0",
            "10.0.0.7/24",
            "8.8.8.0/24",
            "192.168.4.0/30",
            "10.0.0.0/8",
            "127.0.0.0/24",
        ] {
            assert!(validate_pool(bad, overlay).is_err())
        }
        assert!(validate_pool("10.25.5.0/24", overlay).is_ok());
        assert!(validate_pool("10.25.5.0/24", "10.25.0.0/16".parse().unwrap()).is_err());
    }
}
