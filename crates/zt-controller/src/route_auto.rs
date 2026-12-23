//! Routes that need no approval: a device that carries a trusted tag may
//! offer any subnet inside a prefix an administrator named. Everything else
//! still waits in the approvals inbox.
//!
//! Tags are set by administrators and setup keys, never by the device, so a
//! device cannot trust itself. A route is approved here only if an
//! administrator could approve it by hand, and never after one declined it
//! or withdrew its approval.

use crate::{
    App,
    admin_api::{Perm, Session},
    audit::{self, Actor},
    error::{ApiError, ApiResult},
    routing::{approvable, pools},
    util::now,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgExecutor;
use std::sync::Arc;
use tracing::info;
use uuid::Uuid;
use zt_policy::{Ipv4Net, Selector};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/route-auto-approvals", get(list).post(create))
        .route("/route-auto-approvals/{id}", delete(remove))
}

struct Trusted {
    id: Uuid,
    tag: String,
    prefix: Ipv4Net,
}

impl Trusted {
    /// Whether it approves `route`. The internet exit has to be named: a
    /// rule for it approves nothing else, and no other rule approves it.
    fn covers(&self, tags: &[String], route: Ipv4Net) -> bool {
        tags.contains(&self.tag)
            && (self.prefix.prefix_len() == 0) == (route.prefix_len() == 0)
            && self.prefix.prefix_len() <= route.prefix_len()
            && self.prefix.contains(route.addr())
    }
}

async fn trusted<'e, E: PgExecutor<'e>>(db: E) -> sqlx::Result<Vec<Trusted>> {
    let rows: Vec<(Uuid, String, String)> =
        sqlx::query_as("SELECT id, tag, prefix FROM route_auto_approvals ORDER BY tag, prefix")
            .fetch_all(db)
            .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, tag, prefix)| {
            Some(Trusted {
                id,
                tag,
                prefix: prefix.parse().ok()?,
            })
        })
        .collect())
}

async fn reviewed_gateways<'e, E: PgExecutor<'e>>(
    db: E,
    dual: bool,
) -> sqlx::Result<std::collections::BTreeSet<(Uuid, Uuid)>> {
    if !dual {
        return Ok(Default::default());
    }
    Ok(sqlx::query_as::<_,(Uuid,Uuid)>(
            "SELECT r.id, (d->>'id')::uuid FROM route_auto_approvals r
             JOIN change_requests c ON c.change->'route'->>'id'=r.id::text
             CROSS JOIN LATERAL jsonb_array_elements(c.before->'gateways') d
             WHERE c.state='approved' AND c.change->>'op'='route' AND c.change->'route'->>'action'='trust'")
            .fetch_all(db).await?.into_iter().collect())
}

/// Approves every offered route a trusted tag covers. Runs before each
/// policy recompute, so a new offer, a new tag and a new rule all count at
/// once.
pub(crate) async fn apply(app: &App) -> ApiResult<usize> {
    if trusted(&app.db).await?.is_empty() {
        return Ok(0);
    }
    let mut tx = app.db.begin().await?;
    let dual = crate::route_review::dual(&mut tx).await?;
    // Serialize rule removal against automatic grants. Only reviewed gateway
    // identities are eligible, even if another operator later assigns the tag.
    sqlx::query("LOCK TABLE route_auto_approvals IN SHARE MODE")
        .execute(&mut *tx)
        .await?;
    let reviewed = reviewed_gateways(&mut *tx, dual).await?;
    // as when a person approves: no address pool may appear meanwhile
    sqlx::query("LOCK TABLE mesh_networks IN SHARE MODE")
        .execute(&mut *tx)
        .await?;
    let rules = trusted(&mut *tx).await?;
    let pools = pools(&mut *tx).await?;
    type Row = (Uuid, Vec<String>, Vec<String>, Vec<String>);
    let devices: Vec<Row> = sqlx::query_as(
        "SELECT d.id, d.tags,
                ARRAY(SELECT p FROM unnest(d.advertised_routes) AS p
                       WHERE NOT (p = ANY(d.approved_routes))
                         AND NOT EXISTS (SELECT 1 FROM route_settings r
                                          WHERE r.gateway_id = d.id AND r.prefix = p
                                            AND r.rejected_at IS NOT NULL)
                       ORDER BY p),
                d.approved_routes
           FROM devices d
          WHERE d.state = 'approved' AND NOT (d.advertised_routes <@ d.approved_routes)
            FOR UPDATE OF d",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut total = 0;
    for (id, tags, offered, mut approved) in devices {
        let mut by: Vec<(String, &Trusted)> = Vec::new();
        for prefix in offered {
            let Ok(net) = approvable(&prefix, app.cfg.overlay_net, &pools) else {
                continue;
            };
            if approved.len() < 64
                && let Some(rule) = rules
                    .iter()
                    .find(|r| r.covers(&tags, net) && (!dual || reviewed.contains(&(r.id, id))))
            {
                approved.push(prefix.clone());
                by.push((prefix, rule));
            }
        }
        if by.is_empty() {
            continue;
        }
        approved.sort();
        sqlx::query("UPDATE devices SET approved_routes = $2 WHERE id = $1")
            .bind(id)
            .bind(&approved)
            .execute(&mut *tx)
            .await?;
        for (prefix, rule) in by {
            info!(gateway = %id, %prefix, tag = %rule.tag, "route approved for a trusted tag");
            audit::append(
                &mut tx,
                &Actor::System,
                "route.auto_approve",
                &id.to_string(),
                json!({"prefix": prefix, "tag": rule.tag, "within": rule.prefix.to_string()}),
            )
            .await?;
            total += 1;
        }
    }
    tx.commit().await?;
    if total > 0 {
        app.hub.invalidate();
    }
    Ok(total)
}

/// An administrator took back approvals: a trusted tag must not give them
/// again. With dual approval, remember withdrawals even when a tag was removed first.
pub(crate) async fn withdrawn(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    gateway: Uuid,
    prefixes: &[String],
) -> sqlx::Result<()> {
    if prefixes.is_empty() {
        return Ok(());
    }
    let dual:bool=sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM settings WHERE key='general' AND value->'two_person_approval'='true'::jsonb)").fetch_one(&mut **tx).await?;
    let rules = trusted(&mut **tx).await?;
    let tags: Vec<String> = sqlx::query_scalar("SELECT unnest(tags) FROM devices WHERE id = $1")
        .bind(gateway)
        .fetch_all(&mut **tx)
        .await?;
    for p in prefixes {
        let covered = p
            .parse::<Ipv4Net>()
            .is_ok_and(|n| rules.iter().any(|r| r.covers(&tags, n)));
        if dual || covered {
            sqlx::query(
                "INSERT INTO route_settings (gateway_id, prefix, rejected_at, updated_at) VALUES ($1, $2, $3, $3)
                 ON CONFLICT (gateway_id, prefix) DO UPDATE SET rejected_at = $3, updated_at = $3",
            )
            .bind(gateway)
            .bind(p)
            .bind(now())
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let devices: Vec<(Uuid, String, Vec<String>, Vec<String>)> = sqlx::query_as(
        "SELECT id, name, tags, approved_routes FROM devices WHERE state = 'approved' ORDER BY name",
    )
    .fetch_all(&app.db)
    .await?;
    let dual = crate::changes::required(&app).await?;
    let reviewed = reviewed_gateways(&app.db, dual).await?;
    let items: Vec<Value> = trusted(&app.db)
        .await?
        .iter()
        .map(|r| {
            let tagged: Vec<Value> = devices
                .iter()
                .filter(|(id, _, tags, _)| {
                    tags.contains(&r.tag) && (!dual || reviewed.contains(&(r.id, *id)))
                })
                .map(|(id, name, tags, approved)| {
                    let routes: Vec<&String> = approved
                        .iter()
                        .filter(|p| p.parse().is_ok_and(|n| r.covers(tags, n)))
                        .collect();
                    json!({"id": id, "name": name, "routes": routes})
                })
                .collect();
            json!({"id": r.id, "tag": r.tag, "prefix": r.prefix.to_string(), "devices": tagged})
        })
        .collect();
    Ok(Json(json!({"items": items,"two_person":dual})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRule {
    tag: String,
    prefix: String,
}

async fn create(
    State(app): State<Arc<App>>,
    s: Session,
    Json(r): Json<NewRule>,
) -> ApiResult<axum::response::Response> {
    // it stands for approving routes, which has this permission
    s.require(Perm::SetupKeys)?;
    let tag = r.tag.trim().trim_start_matches("tag:").to_string();
    if format!("tag:{tag}").parse::<Selector>().is_err() {
        return Err(ApiError::bad(
            "tags use letters, digits, '-', '_' and '.' (at most 64)",
        ));
    }
    let net: Ipv4Net = r.prefix.trim().parse().map_err(ApiError::bad)?;
    if net.to_string() != r.prefix.trim() {
        return Err(ApiError::bad(format!("use the network address {net}")));
    }
    if (1..8).contains(&net.prefix_len()) {
        return Err(ApiError::bad(format!(
            "{net} is too wide; use /8 or longer, or 0.0.0.0/0 for the internet exit"
        )));
    }
    crate::route_review::RouteEdit::Trust {
        id: Uuid::new_v4(),
        tag,
        prefix: net.to_string(),
    }
    .submit(&app, &s)
    .await
}

pub(crate) async fn trust_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &audit::Actor,
    id: Uuid,
    tag: &str,
    prefix: &str,
    check_only: bool,
) -> ApiResult<()> {
    if check_only {
        if sqlx::query("SELECT id FROM route_auto_approvals WHERE tag=$1 AND prefix=$2")
            .bind(tag)
            .bind(prefix)
            .fetch_optional(&mut **tx)
            .await?
            .is_some()
        {
            return Err(ApiError::conflict("This tag is already trusted for it."));
        }
        return Ok(());
    }
    let added = sqlx::query(
        "INSERT INTO route_auto_approvals (id, tag, prefix, created_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tag, prefix) DO NOTHING",
    )
    .bind(id)
    .bind(tag)
    .bind(prefix)
    .bind(now())
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if added == 0 {
        return Err(ApiError::conflict("This tag is already trusted for it."));
    }
    audit::append(
        tx,
        actor,
        "route.auto_approval_add",
        &format!("tag:{tag}"),
        json!({"prefix": prefix}),
    )
    .await?;
    Ok(())
}

async fn remove(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.require(Perm::SetupKeys)?;
    let mut tx = app.db.begin().await?;
    let (tag, prefix): (String, String) =
        sqlx::query_as("DELETE FROM route_auto_approvals WHERE id = $1 RETURNING tag, prefix")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(ApiError::not_found)?;
    audit::append(
        &mut tx,
        &s.actor(),
        "route.auto_approval_remove",
        &format!("tag:{tag}"),
        json!({"prefix": prefix}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trusted_prefix_covers_subnets_and_the_exit_only_by_name() {
        let rule = |prefix: &str| Trusted {
            id: Uuid::nil(),
            tag: "router".into(),
            prefix: prefix.parse().unwrap(),
        };
        let tags = ["router".to_string()];
        let covers = |r: &str, net: &str| rule(r).covers(&tags, net.parse().unwrap());
        assert!(covers("10.0.0.0/8", "10.1.0.0/16"));
        assert!(covers("10.1.0.0/16", "10.1.0.0/16"));
        assert!(!covers("10.1.0.0/16", "10.0.0.0/8"), "wider than trusted");
        assert!(!covers("10.0.0.0/8", "192.168.1.0/24"));
        assert!(!covers("0.0.0.0/0", "10.1.0.0/16"));
        assert!(!covers("10.0.0.0/8", "0.0.0.0/0"));
        assert!(covers("0.0.0.0/0", "0.0.0.0/0"));
        assert!(!rule("10.0.0.0/8").covers(&["db".into()], "10.1.0.0/16".parse().unwrap()));
    }
}
