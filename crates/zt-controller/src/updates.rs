//! Client updates: the controller stores releases signed with a release key
//! and offers them to devices. It checks the signature when a release is
//! added, but devices check it again against the keys built into them, so
//! the controller is only a distribution point, not a source of trust.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::error::{ApiError, ApiResult};
use crate::util::now;
use anyhow::{Context, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use std::cmp::Ordering;
use std::path::PathBuf;
use std::sync::Arc;
use zt_wire::Key32;
use zt_wire::update::{Manifest, SignedManifest, compare_versions};

/// The product name devices run.
pub const CLIENT: &str = "zt-node";

/// Where release files live.
pub fn dir(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join("updates")
}

/// Adds a signed release: checks the signature against `trusted`, checks
/// the file, stores it under its SHA-256 and records it (not yet offered).
pub async fn add(
    db: &PgPool,
    state_dir: &std::path::Path,
    trusted: &[Key32],
    signed: &SignedManifest,
    data: &[u8],
) -> Result<Manifest> {
    if trusted.is_empty() {
        anyhow::bail!(
            "this controller was built without release keys (ZT_RELEASE_KEYS), so it accepts no updates"
        );
    }
    let m = signed.verify(trusted)?;
    m.check_file(data)?;
    let d = dir(state_dir);
    std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    let path = d.join(m.sha256.to_ascii_lowercase());
    let tmp = path.with_extension("part");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, &path)?;
    sqlx::query(
        "INSERT INTO updates (sha256, product, platform, version, kind, file_name, size, manifest, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (sha256) DO NOTHING",
    )
    .bind(m.sha256.to_ascii_lowercase())
    .bind(&m.product)
    .bind(&m.platform)
    .bind(&m.version)
    .bind(serde_json::to_value(m.kind)?.as_str().unwrap_or_default())
    .bind(&m.file_name)
    .bind(i64::try_from(m.size)?)
    .bind(serde_json::to_value(signed)?)
    .bind(now())
    .execute(db)
    .await?;
    crate::audit::record(
        db,
        &crate::audit::Actor::System,
        "update.add",
        &m.sha256,
        json!({ "product": m.product, "platform": m.platform, "version": m.version }),
    )
    .await?;
    Ok(m)
}

/// Client releases an administrator offers.
pub async fn offered(db: &PgPool) -> Result<Vec<(String, String, SignedManifest)>> {
    let rows: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT platform, version, manifest FROM updates WHERE offered AND product = $1",
    )
    .bind(CLIENT)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(p, v, m)| Some((p, v, serde_json::from_value(m).ok()?)))
        .collect())
}

/// The newest offered release for `platform` that is newer than `current`.
pub fn pick(
    offers: &[(String, String, SignedManifest)],
    platform: &str,
    current: &str,
) -> Option<SignedManifest> {
    offers
        .iter()
        .filter(|(p, v, _)| {
            p == platform && compare_versions(v, current) == Some(Ordering::Greater)
        })
        .max_by(|a, b| compare_versions(&a.1, &b.1).unwrap_or(Ordering::Equal))
        .map(|(_, _, m)| m.clone())
}

#[derive(Serialize, sqlx::FromRow)]
struct UpdateView {
    sha256: String,
    product: String,
    platform: String,
    version: String,
    kind: String,
    file_name: String,
    size: i64,
    offered: bool,
    created_at: i64,
}

/// Admin API routes.
pub fn admin_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/updates", get(list))
        .route("/updates/portal/{id}", post(portal_update))
        .route("/updates/{sha}/offer", post(offer))
        .route("/updates/{sha}/withdraw", post(withdraw))
}

async fn portal_update(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::Admins)?;
    let eligible:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM devices WHERE id=$1 AND state='approved' AND platform='windows-x86_64')")
        .bind(id).fetch_one(&app.db).await?;
    if !eligible {
        return Err(ApiError::not_found());
    }
    let request=app.hub.request_portal_update(id).await.ok_or_else(||ApiError::conflict(
        "No request sent. Check the device connection, Connect version and one-minute cooldown."
    ))?;
    crate::audit::record(
        &app.db,
        &s.actor(),
        "update.portal.request",
        &id.to_string(),
        json!({"request":request}),
    )
    .await?;
    Ok(Json(json!({"request":request})))
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<serde_json::Value>> {
    s.require(Perm::View)?;
    let rows: Vec<UpdateView> = sqlx::query_as(
        "SELECT sha256, product, platform, version, kind, file_name, size, offered, created_at FROM updates ORDER BY created_at DESC",
    )
    .fetch_all(&app.db)
    .await?;
    let running: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT platform, client_version, count(*) FROM devices WHERE state = 'approved' AND platform <> '' GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .fetch_all(&app.db)
    .await?;
    let devices:Vec<(uuid::Uuid,String,i64,String)>=sqlx::query_as(
        "SELECT id,name,overlay_ip,client_version FROM devices WHERE state='approved' AND platform='windows-x86_64' ORDER BY name,id"
    ).fetch_all(&app.db).await?;
    let connections = app.hub.portal_clients().await;
    let clients=devices.into_iter().map(|(id,name,ip,version)|json!({
        "id":id,"name":name,"ip":crate::util::ip_from_db(ip),"version":version,"connection":connections.get(&id)
    })).collect::<Vec<_>>();
    Ok(Json(json!({
        "clients":clients,
        "updates": rows,
        "accepts_updates": !app.cfg.release_keys.is_empty(),
        "running": running.into_iter().map(|(p, v, n)| json!({ "platform": p, "version": v, "devices": n })).collect::<Vec<_>>(),
    })))
}

async fn set_offered(app: &App, s: &Session, sha: &str, offered: bool) -> ApiResult<StatusCode> {
    s.require(Perm::Admins)?;
    let n = sqlx::query("UPDATE updates SET offered = $2 WHERE sha256 = $1")
        .bind(sha)
        .bind(offered)
        .execute(&app.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    crate::audit::record(
        &app.db,
        &s.actor(),
        if offered {
            "update.offer"
        } else {
            "update.withdraw"
        },
        sha,
        json!({}),
    )
    .await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn offer(
    State(app): State<Arc<App>>,
    s: Session,
    Path(sha): Path<String>,
) -> ApiResult<StatusCode> {
    set_offered(&app, &s, &sha, true).await
}

async fn withdraw(
    State(app): State<Arc<App>>,
    s: Session,
    Path(sha): Path<String>,
) -> ApiResult<StatusCode> {
    set_offered(&app, &s, &sha, false).await
}

/// Whether a device may download the file with this hash: it must be an
/// offered release.
pub async fn downloadable(db: &PgPool, sha: &str) -> Result<bool> {
    if sha.len() != 64
        || !sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Ok(false);
    }
    Ok(
        sqlx::query_scalar::<_, bool>("SELECT offered FROM updates WHERE sha256 = $1")
            .bind(sha)
            .fetch_optional(db)
            .await?
            .unwrap_or(false),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use zt_wire::update::Kind;

    fn offer(platform: &str, version: &str) -> (String, String, SignedManifest) {
        let m = Manifest {
            product: CLIENT.into(),
            platform: platform.into(),
            version: version.into(),
            kind: Kind::Deb,
            file_name: "f.deb".into(),
            sha256: "0".repeat(64),
            size: 1,
            released_at: 0,
        };
        (
            platform.into(),
            version.into(),
            SignedManifest::sign(&m, &SigningKey::from_bytes(&[1; 32])),
        )
    }

    #[test]
    fn newest_matching_release_is_picked() {
        let offers = [
            offer("linux-x86_64", "0.2.0"),
            offer("linux-x86_64", "0.10.0"),
            offer("windows-x86_64", "0.11.0"),
        ];
        let got = pick(&offers, "linux-x86_64", "0.1.0").unwrap();
        let m = got
            .verify(&[zt_wire::control::public_key(&SigningKey::from_bytes(
                &[1; 32],
            ))])
            .unwrap();
        assert_eq!(m.version, "0.10.0");
        assert!(
            pick(&offers, "linux-x86_64", "0.10.0").is_none(),
            "nothing newer"
        );
        assert!(pick(&offers, "macos-aarch64", "0.1.0").is_none());
        assert!(
            pick(&offers, "", "0.1.0").is_none(),
            "old clients without a platform get nothing"
        );
    }
}
