//! How long devices keep their access.
//!
//! # Access that ends
//!
//! A device a user enrolls keeps its access for `device_access_days` (180
//! unless changed). Then policy treats it as inactive ([`crate::db::ENDED`]):
//! it gets a map without peers and disappears from everybody else's, but
//! stays enrolled and connected. Its user renews it by signing in to the
//! console, or an administrator does. A device without a user (servers, which
//! enroll with a setup key) has no end, and an administrator can lift the end
//! of any other device. The device's keys are not replaced: what ends is the
//! trust in whoever holds them.
//!
//! Devices enrolled before this existed have no end until
//! `POST /api/devices/access` gives them one.
//!
//! # Temporary devices
//!
//! A setup key can mark its devices as temporary, for containers and test
//! machines. One that has been offline for [`REMOVE_AFTER`] is deleted. The
//! time counts from when this process first saw it offline, so a restart or
//! an outage of the controller never removes devices that could not connect.

use crate::{
    App,
    admin_api::{Perm, Session},
    audit::{self, Actor},
    db::{self, Settings},
    error::{ApiError, ApiResult},
    util::now,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    routing::{post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Seconds a temporary device may be offline before it is removed.
pub const REMOVE_AFTER: i64 = 3600;

/// When access that starts or is renewed at `from` ends.
pub fn access_until(s: &Settings, from: i64) -> Option<i64> {
    (s.device_access_days > 0).then(|| from + i64::from(s.device_access_days) * 86_400)
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/devices/access", post(give_all))
        .route("/devices/{id}/access", put(set_access))
        .route("/me/devices/{id}/renew", post(renew_mine))
}

#[derive(Deserialize)]
struct Access {
    /// Whether the access has no end. Otherwise it is renewed from now.
    unlimited: bool,
}

async fn change(app: &App, s: &Session, id: Uuid, unlimited: bool) -> ApiResult<Json<Value>> {
    let dev = db::device(&app.db, id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if dev.state == "revoked" {
        return Err(ApiError::conflict("revoked devices must enrol again"));
    }
    let until = match unlimited {
        true => None,
        false => access_until(&db::settings(&app.db).await?, now()),
    };
    sqlx::query("UPDATE devices SET access_until = $2, access_unlimited = $3 WHERE id = $1")
        .bind(id)
        .bind(until)
        .bind(unlimited)
        .execute(&app.db)
        .await?;
    audit::record(
        &app.db,
        &s.actor(),
        "device.access",
        &id.to_string(),
        json!({ "name": dev.name, "was_until": dev.access_until, "until": until }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(Json(json!({ "access_until": until })))
}

async fn set_access(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(a): Json<Access>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Devices)?;
    change(&app, &s, id, a.unlimited).await
}

/// A user renews a device of their own. That takes a person who signed in:
/// an API token does not show that anybody still has the account.
async fn renew_mine(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    if s.token.is_some() {
        return Err(ApiError::forbidden(
            "renew your devices in a console session",
        ));
    }
    let dev = db::device(&app.db, id)
        .await?
        .filter(|d| d.user_id == Some(s.user.id))
        .ok_or_else(ApiError::not_found)?;
    if dev.access_unlimited || dev.access_until.is_none() {
        return Err(ApiError::conflict("this device's access has no end"));
    }
    change(&app, &s, id, false).await
}

/// Gives the user devices that have no end one, counted from now. Leaves out
/// those an administrator exempted and gateways, which others depend on.
async fn give_all(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::Admins)?;
    let Some(until) = access_until(&db::settings(&app.db).await?, now()) else {
        return Err(ApiError::bad(
            "set after how many days devices are renewed first",
        ));
    };
    let changed = sqlx::query(
        "UPDATE devices SET access_until = $1
         WHERE user_id IS NOT NULL AND access_until IS NULL AND NOT access_unlimited
           AND state <> 'revoked' AND approved_routes = '{}'",
    )
    .bind(until)
    .execute(&app.db)
    .await?
    .rows_affected();
    audit::record(
        &app.db,
        &s.actor(),
        "device.access_all",
        "devices",
        json!({ "devices": changed, "until": until }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(Json(json!({ "devices": changed, "access_until": until })))
}

/// Which devices have been offline and since when, as this process saw it.
#[derive(Default)]
pub struct Offline(HashMap<Uuid, i64>);

impl Offline {
    /// Takes who is offline now and returns those that have been for at
    /// least `secs` seconds.
    pub fn track(&mut self, now: i64, offline: &BTreeSet<Uuid>, secs: i64) -> Vec<Uuid> {
        self.0.retain(|id, _| offline.contains(id));
        for id in offline {
            self.0.entry(*id).or_insert(now);
        }
        let mut long: Vec<Uuid> = self
            .0
            .iter()
            .filter(|(_, since)| now - **since >= secs)
            .map(|(id, _)| *id)
            .collect();
        long.sort();
        long
    }
}

/// Removes temporary devices that have been offline for long enough.
/// Returns how many.
pub async fn sweep(app: &App, seen: &mut Offline, now: i64) -> sqlx::Result<usize> {
    let temporary: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM devices WHERE temporary")
        .fetch_all(&app.db)
        .await?;
    let connected = app.hub.connected().await;
    let offline = temporary
        .into_iter()
        .filter(|id| !connected.contains(id))
        .collect();
    let mut removed = 0;
    for id in seen.track(now, &offline, REMOVE_AFTER) {
        let name: Option<String> =
            sqlx::query_scalar("DELETE FROM devices WHERE id = $1 AND temporary RETURNING name")
                .bind(id)
                .fetch_optional(&app.db)
                .await?;
        let Some(name) = name else { continue };
        removed += 1;
        audit::record(
            &app.db,
            &Actor::System,
            "device.delete",
            &id.to_string(),
            json!({ "name": name, "reason": "temporary device, offline for an hour" }),
        )
        .await?;
    }
    if removed > 0 {
        app.hub.mark_dirty();
    }
    Ok(removed)
}

/// Sweeps once a minute until the process exits.
pub async fn run(app: Arc<App>) {
    let mut seen = Offline::default();
    loop {
        if let Err(e) = sweep(&app, &mut seen, now()).await {
            tracing::warn!(error = %e, "could not remove temporary devices");
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_ends_after_the_days_set() {
        let mut s = Settings::default();
        assert_eq!(access_until(&s, 100), Some(100 + 180 * 86_400));
        s.device_access_days = 0;
        assert_eq!(access_until(&s, 100), None);
    }

    #[test]
    fn only_an_unbroken_absence_counts() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut o = Offline::default();
        let both: BTreeSet<Uuid> = [a, b].into();
        assert!(o.track(1000, &both, 3600).is_empty());
        // b came back for a moment
        assert!(o.track(2000, &[a].into(), 3600).is_empty());
        assert_eq!(o.track(4600, &both, 3600), vec![a]);
        assert_eq!(o.track(8200, &both, 3600), vec![a, b]);
    }
}
