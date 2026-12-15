//! Network lock on the controller: it stores the chain of lock states and
//! the device signatures that administrators make with their lock keys, and
//! hands both to devices in their maps. It cannot make either itself, so a
//! compromised controller cannot add a device to a locked network
//! (`zt_wire::lock`, ADR 0010).

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::error::{ApiError, ApiResult};
use crate::util::now;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use zt_wire::Key32;
use zt_wire::lock::{DeviceSignature, LockState, LockUpdate, apply, device_allowed};

/// The stored chain, oldest first.
pub async fn chain(db: &PgPool) -> sqlx::Result<Vec<LockUpdate>> {
    let rows: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT body FROM lock_updates ORDER BY version")
            .fetch_all(db)
            .await?;
    Ok(rows
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect())
}

/// The current lock state, if the lock was ever set up.
pub async fn state(db: &PgPool) -> anyhow::Result<Option<LockState>> {
    Ok(apply(None, &chain(db).await?)?)
}

/// Admin API routes.
pub fn admin_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/lock", get(show))
        .route("/lock/updates", post(add_update))
        .route("/lock/signatures", post(add_signatures))
}

/// Id, name, WireGuard key, discovery key, lock signature.
type DeviceKeysRow = (Uuid, String, Vec<u8>, Vec<u8>, Option<serde_json::Value>);

/// What a lock key holder needs: the chain, the state, and every approved
/// device with its keys and whether its signature is valid.
async fn show(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::View)?;
    let chain = chain(&app.db).await?;
    let state = apply(None, &chain).map_err(|e| ApiError::bad(e.to_string()))?;
    let rows: Vec<DeviceKeysRow> = sqlx::query_as(
        "SELECT id, name, wg_key, disco_key, lock_sig FROM devices WHERE state = 'approved' ORDER BY name",
    )
    .fetch_all(&app.db)
    .await?;
    let devices: Vec<_> = rows
        .into_iter()
        .filter_map(|(id, name, wg, disco, sig)| {
            let wg = Key32(wg.try_into().ok()?);
            let disco = Key32(disco.try_into().ok()?);
            let sig: Option<DeviceSignature> = sig.and_then(|v| serde_json::from_value(v).ok());
            let signed = state
                .as_ref()
                .is_some_and(|st| st.enabled() && device_allowed(st, &wg, &disco, sig.as_ref()));
            Some(json!({ "id": id, "name": name, "wg_key": wg, "disco_key": disco, "signed": signed }))
        })
        .collect();
    Ok(Json(json!({
        "enabled": state.as_ref().is_some_and(LockState::enabled),
        "state": state,
        "chain": chain,
        "devices": devices,
    })))
}

async fn add_update(
    State(app): State<Arc<App>>,
    s: Session,
    Json(u): Json<LockUpdate>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Admins)?;
    let current = state(&app.db)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    let next = apply(current.as_ref(), std::slice::from_ref(&u))
        .map_err(|e| ApiError::bad(e.to_string()))?;
    if next == current {
        return Err(ApiError::conflict("that lock version is already applied"));
    }
    sqlx::query("INSERT INTO lock_updates (version, body, created_at) VALUES ($1, $2, $3)")
        .bind(i64::try_from(u.state.version).map_err(|_| ApiError::bad("version too large"))?)
        .bind(serde_json::to_value(&u).map_err(|e| ApiError::bad(e.to_string()))?)
        .bind(now())
        .execute(&app.db)
        .await?;
    crate::audit::record(
        &app.db,
        &s.actor(),
        "lock.update",
        &u.state.version.to_string(),
        json!({ "keys": u.state.keys, "signer": u.signer, "enabled": u.state.enabled() }),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct NewSignature {
    device_id: Uuid,
    signature: DeviceSignature,
}

async fn add_signatures(
    State(app): State<Arc<App>>,
    s: Session,
    Json(sigs): Json<Vec<NewSignature>>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::Admins)?;
    let Some(st) = state(&app.db)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?
        .filter(LockState::enabled)
    else {
        return Err(ApiError::bad("the network lock is not on"));
    };
    let mut stored = 0;
    for n in sigs {
        let keys: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT wg_key, disco_key FROM devices WHERE id = $1")
                .bind(n.device_id)
                .fetch_optional(&app.db)
                .await?;
        let Some((wg, disco)) = keys else {
            return Err(ApiError::bad(format!("no device {}", n.device_id)));
        };
        let (Ok(wg), Ok(disco)) = (<[u8; 32]>::try_from(wg), <[u8; 32]>::try_from(disco)) else {
            return Err(ApiError::bad("device keys are malformed"));
        };
        if !device_allowed(&st, &Key32(wg), &Key32(disco), Some(&n.signature)) {
            return Err(ApiError::bad(format!(
                "the signature for device {} is not valid under the current lock keys",
                n.device_id
            )));
        }
        sqlx::query("UPDATE devices SET lock_sig = $2 WHERE id = $1")
            .bind(n.device_id)
            .bind(serde_json::to_value(&n.signature).map_err(|e| ApiError::bad(e.to_string()))?)
            .execute(&app.db)
            .await?;
        crate::audit::record(
            &app.db,
            &s.actor(),
            "lock.sign_device",
            &n.device_id.to_string(),
            json!({ "signer": n.signature.signer }),
        )
        .await?;
        stored += 1;
    }
    app.hub.mark_dirty();
    Ok(Json(json!({ "stored": stored })))
}
