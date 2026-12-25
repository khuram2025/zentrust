//! Step-up grants are tied to a single device, account, membership set and lifetime.
//! The only source of a pairing code is the enrolled device's own signed map.
use crate::{
    App,
    admin_api::{PartialSession, Perm, Session},
    audit, auth,
    db::{self, Snapshot},
    error::{ApiError, ApiResult},
    util::now,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction, types::Json as DbJson};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use uuid::Uuid;
use zt_wire::control::Verification;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Disabled,
    Optional,
    Required,
    Adaptive,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    mode: Mode,
    minutes: i64,
    admin_minutes: i64,
    trusted_minutes: i64,
    method: String,
    networks: BTreeMap<String, i64>,
    groups: BTreeMap<String, i64>,
    devices: BTreeMap<Uuid, i64>,
    trusted: BTreeSet<Uuid>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Disabled,
            minutes: 1440,
            admin_minutes: 480,
            trusted_minutes: 10080,
            method: "any".into(),
            networks: BTreeMap::new(),
            groups: BTreeMap::new(),
            devices: BTreeMap::new(),
            trusted: BTreeSet::new(),
        }
    }
}
impl Policy {
    fn validate(&self) -> ApiResult<()> {
        if !matches!(self.method.as_str(), "any" | "passkey" | "totp" | "sso")
            || self.networks.len() + self.groups.len() + self.devices.len() + self.trusted.len()
                > 10000
            || self
                .networks
                .keys()
                .chain(self.groups.keys())
                .any(|k| k.is_empty() || k.len() > 128 || k.trim() != k)
            || [self.minutes, self.admin_minutes, self.trusted_minutes]
                .iter()
                .chain(self.networks.values())
                .chain(self.groups.values())
                .chain(self.devices.values())
                .any(|v| !(5..=10080).contains(v))
        {
            return Err(ApiError::bad(
                "Choose a supported method and 5 to 10080 minutes per session",
            ));
        }
        Ok(())
    }
    fn effective(
        &self,
        id: Uuid,
        admin: bool,
        assigned: bool,
        nets: &[String],
        groups: Option<&BTreeSet<String>>,
    ) -> (bool, i64) {
        let mut limit = if self.mode == Mode::Adaptive && self.trusted.contains(&id) && !admin {
            self.trusted_minutes
        } else {
            self.minutes
        };
        if admin {
            limit = limit.min(self.admin_minutes)
        }
        let mut required = matches!(self.mode, Mode::Required | Mode::Adaptive);
        if self.mode != Mode::Disabled {
            for m in self
                .devices
                .get(&id)
                .into_iter()
                .chain(nets.iter().filter_map(|n| self.networks.get(n)))
                .chain(
                    groups
                        .into_iter()
                        .flatten()
                        .filter_map(|g| self.groups.get(g)),
                )
            {
                required = true;
                limit = limit.min(*m)
            }
            // An unassigned workstation cannot silently avoid a group requirement.
            required |= !assigned && !self.groups.is_empty();
        }
        (required, limit)
    }
}
#[derive(Clone, Debug, sqlx::FromRow)]
struct Grant {
    device_id: Uuid,
    user_id: Uuid,
    verified_at: i64,
    expires_at: i64,
    method: String,
    scope: Vec<String>,
    revoked_at: Option<i64>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Decision {
    pub state: String,
    pub required: bool,
    pub minutes: i64,
    pub until: Option<i64>,
    pub verified_at: Option<i64>,
    pub method: String,
    #[serde(skip)]
    scope: Vec<String>,
}
#[derive(Default)]
pub struct Context {
    pub policy: Policy,
    pub decisions: BTreeMap<Uuid, Decision>,
}
impl Context {
    pub fn enabled(&self) -> bool {
        self.policy.mode != Mode::Disabled
    }
}
pub async fn load(tx: &mut Transaction<'_, Postgres>, s: &mut Snapshot) -> sqlx::Result<()> {
    let policy = sqlx::query_scalar::<_, DbJson<Policy>>(
        "SELECT value FROM settings WHERE key='device_mfa'",
    )
    .fetch_optional(&mut **tx)
    .await?
    .map(|v| v.0)
    .unwrap_or_default();
    let grants: BTreeMap<_, _> = if policy.mode == Mode::Disabled {
        BTreeMap::new()
    } else {
        sqlx::query_as::<_, Grant>("SELECT * FROM device_verifications")
            .fetch_all(&mut **tx)
            .await?
            .into_iter()
            .map(|g| (g.device_id, g))
            .collect()
    };
    let admins: BTreeSet<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE admin_role IS NOT NULL AND NOT disabled")
            .fetch_all(&mut **tx)
            .await?
            .into_iter()
            .collect();
    let t = now();
    for (id, d) in &mut s.devices {
        if d.setup_key_id.is_some() || s.appliance_routes.contains_key(id) {
            continue;
        }
        let scope: Vec<_> = s
            .networks
            .get(id)
            .into_iter()
            .flat_map(|m| m.keys().cloned())
            .collect();
        let (required, minutes) = policy.effective(
            *id,
            d.user_id.is_some_and(|u| admins.contains(&u)),
            d.user_id.is_some(),
            &scope,
            d.user_id.and_then(|u| s.groups_of.get(&u)),
        );
        let g = grants.get(id).filter(|g| Some(g.user_id) == d.user_id);
        let revoked = g.is_some_and(|g| g.revoked_at.is_some());
        let valid = g.filter(|g| {
            g.revoked_at.is_none()
                && g.scope == scope
                && g.verified_at <= t
                && (policy.method == "any" || policy.method == g.method)
        });
        let until = valid.map(|g| g.expires_at.min(g.verified_at + minutes * 60));
        let verified = until.is_some_and(|e| e > t);
        let state = if policy.mode == Mode::Disabled {
            "disabled"
        } else if revoked {
            "revoked"
        } else if verified {
            "verified"
        } else if !required {
            "optional"
        } else if d.user_id.is_none() {
            "unassigned"
        } else if until.is_some() {
            "expired"
        } else {
            "required"
        };
        if policy.mode != Mode::Disabled && (required || revoked) && d.state == "approved" {
            if verified {
                d.access_until = d.access_until.into_iter().chain(until).min()
            } else {
                d.state = db::ENDED.to_owned();
                d.access_until = Some(0);
            }
        }
        s.verification.decisions.insert(
            *id,
            Decision {
                state: state.into(),
                required,
                minutes,
                until,
                verified_at: valid.filter(|_| verified).map(|g| g.verified_at),
                method: valid.map(|g| g.method.clone()).unwrap_or_default(),
                scope,
            },
        );
    }
    s.verification.policy = policy;
    Ok(())
}

pub async fn challenges(
    app: &App,
    s: &Snapshot,
    online: &BTreeSet<Uuid>,
    url: &str,
) -> sqlx::Result<BTreeMap<Uuid, Verification>> {
    let mut result = BTreeMap::new();
    if s.verification.policy.mode == Mode::Disabled {
        return Ok(result);
    }
    let t = now();
    let ids: Vec<Uuid> = online
        .iter()
        .filter(|id| {
            s.verification.decisions.contains_key(id)
                && s.devices.get(id).is_some_and(|d| {
                    d.user_id.is_some() && matches!(d.state.as_str(), "approved" | db::ENDED)
                })
        })
        .copied()
        .collect();
    if !ids.is_empty() {
        sqlx::query("INSERT INTO device_pairings(device_id,expires_at) SELECT id,$2 FROM devices WHERE id=ANY($1) AND NOT EXISTS(SELECT 1 FROM device_pairings WHERE device_id=devices.id AND expires_at>$3) ON CONFLICT(device_id) DO UPDATE SET code=gen_random_uuid(),expires_at=$2 WHERE device_pairings.expires_at<=$3")
 .bind(&ids).bind(t+600).bind(t).execute(&app.db).await?;
    }
    let codes:BTreeMap<_,_>=sqlx::query_as::<_,(Uuid,Uuid,i64)>("SELECT device_id,code,expires_at FROM device_pairings WHERE device_id=ANY($1) AND expires_at>$2").bind(&ids).bind(t).fetch_all(&app.db).await?.into_iter().map(|(id,c,e)|(id,(c.simple().to_string()[..16].to_ascii_uppercase(),e))).collect();
    for id in online {
        let Some(d) = s.verification.decisions.get(id) else {
            continue;
        };
        let (code, code_until) = codes.get(id).cloned().unwrap_or_default();
        result.insert(
            *id,
            Verification {
                state: d.state.clone(),
                portal: portal(url).unwrap_or_default(),
                code,
                code_until,
                until: d.until,
                method: s.verification.policy.method.clone(),
            },
        );
    }
    Ok(result)
}
fn portal(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw).ok()?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.path() != "/"
    {
        return None;
    }
    Some(format!(
        "{}/request-access?verify=device",
        u.origin().ascii_serialization()
    ))
}
pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/device-mfa", get(list).put(save))
        .route("/device-mfa/{id}/revoke", post(revoke))
        .route("/device-mfa/{id}/assign", post(assign))
        .route("/me/device-verification", post(confirm))
        .route("/me/recovery-codes", post(recovery))
}
fn owner(s: &Session) -> ApiResult<()> {
    s.require(Perm::Admins)?;
    if s.token.is_some() {
        return Err(ApiError::forbidden("Use an owner console session"));
    }
    Ok(())
}
async fn list(State(a): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    owner(&s)?;
    let snap = db::snapshot(&a.db).await?;
    let policy = &snap.verification.policy;
    let devices:Vec<_>=snap.devices.values().filter(|d|d.state!="revoked").map(|d|json!({"id":d.id,"name":d.name,"user":d.user_id,"client":d.client_version,"decision":snap.verification.decisions.get(&d.id)})).collect();
    let st = db::settings(&a.db).await?;
    let users: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id,username FROM users WHERE NOT disabled ORDER BY username")
            .fetch_all(&a.db)
            .await?;
    let networks: Vec<(String, String)> =
        sqlx::query_as("SELECT id,name FROM mesh_networks ORDER BY name")
            .fetch_all(&a.db)
            .await?;
    let groups: Vec<String> = sqlx::query_scalar("SELECT name FROM groups ORDER BY name")
        .fetch_all(&a.db)
        .await?;
    Ok(Json(
        json!({"policy":policy,"devices":devices,"users":users,"groups":groups,"networks":networks,"portal":portal(&st.console_url)}),
    ))
}
async fn save(
    State(a): State<Arc<App>>,
    s: Session,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    owner(&s)?;
    if !body.get("mode").is_some_and(Value::is_string) {
        return Err(ApiError::bad("Select an enforcement mode"));
    }
    let p: Policy =
        serde_json::from_value(body).map_err(|_| ApiError::bad("Invalid verification policy"))?;
    p.validate()?;
    let mut tx = a.db.begin().await?;
    sqlx::query(
        "INSERT INTO settings(key,value) VALUES('device_mfa',$1) ON CONFLICT (key) DO NOTHING",
    )
    .bind(DbJson(Policy::default()))
    .execute(&mut *tx)
    .await?;
    let current = sqlx::query_scalar::<_, DbJson<Policy>>(
        "SELECT value FROM settings WHERE key='device_mfa' FOR UPDATE",
    )
    .fetch_optional(&mut *tx)
    .await?
    .map(|p| p.0)
    .unwrap_or_default();
    if current.mode != p.mode || current.method != p.method {
        sqlx::query("DELETE FROM device_verifications")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM device_pairings")
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("INSERT INTO settings(key,value) VALUES('device_mfa',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(DbJson(&p)).execute(&mut *tx).await?;
    tx.commit().await?;
    a.hub.mark_dirty();
    audit::record(
        &a.db,
        &s.actor(),
        "device_mfa.policy",
        "general",
        json!({"before":current,"after":p}),
    )
    .await?;
    Ok(Json(json!({"ok":true})))
}
#[derive(Deserialize)]
struct Assignment {
    user: Uuid,
}
async fn assign(
    State(a): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Json(x): Json<Assignment>,
) -> ApiResult<Json<Value>> {
    owner(&s)?;
    let mut tx = a.db.begin().await?;
    let changed=sqlx::query("UPDATE devices SET user_id=$2 WHERE id=$1 AND state IN ('approved','pending') AND user_id IS NULL AND setup_key_id IS NULL AND EXISTS(SELECT 1 FROM users WHERE id=$2 AND NOT disabled) AND EXISTS(SELECT 1 FROM mesh_members WHERE device_id=$1)").bind(id).bind(x.user).execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(ApiError::conflict(
            "Only unassigned network devices may be linked to an active user",
        ));
    }
    sqlx::query("DELETE FROM device_pairings WHERE device_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    a.hub.mark_dirty();
    audit::record(
        &a.db,
        &s.actor(),
        "device_mfa.assign",
        &id.to_string(),
        json!({"user":x.user}),
    )
    .await?;
    Ok(Json(json!({"ok":true})))
}
async fn revoke(
    State(a): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    owner(&s)?;
    let mut tx = a.db.begin().await?;
    let n = sqlx::query(
        "UPDATE device_verifications SET revoked_at=$2 WHERE device_id=$1 AND revoked_at IS NULL",
    )
    .bind(id)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    if n.rows_affected() != 1 {
        return Err(ApiError::conflict("No current verification"));
    }
    sqlx::query("DELETE FROM device_pairings WHERE device_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    a.hub.mark_dirty();
    audit::record(
        &a.db,
        &s.actor(),
        "device_mfa.revoke",
        &id.to_string(),
        json!({}),
    )
    .await?;
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
struct Pair {
    code: String,
}
fn interactive(s: &PartialSession) -> ApiResult<()> {
    if s.user.password_reset || !s.mfa_ok {
        return Err(ApiError::forbidden(
            "Finish signing in with MFA before continuing",
        ));
    }
    Ok(())
}
async fn consume(
    tx: &mut Transaction<'_, Postgres>,
    s: &PartialSession,
) -> ApiResult<(i64, String)> {
    interactive(s)?;
    let t = now();
    let row:Option<(i64,String)>=sqlx::query_as("SELECT factor_at,factor_method FROM sessions WHERE token_hash=$1 AND user_id=$2 AND mfa_ok AND expires_at>$3 AND factor_at BETWEEN $3-180 AND $3 AND factor_method IN ('totp','passkey','sso') FOR UPDATE")
 .bind(&s.token_hash).bind(s.user.id).bind(t).fetch_optional(&mut **tx).await?;
    let row=row.ok_or_else(||ApiError::forbidden("Verify again using your authenticator or sign in again with a passkey or MFA-enabled SSO. Verification must be within three minutes."))?;
    sqlx::query("UPDATE sessions SET factor_at=NULL WHERE token_hash=$1")
        .bind(&s.token_hash)
        .execute(&mut **tx)
        .await?;
    Ok(row)
}
async fn confirm(
    State(a): State<Arc<App>>,
    s: PartialSession,
    Json(req): Json<Pair>,
) -> ApiResult<Json<Value>> {
    interactive(&s)?;
    let t = now();
    let code = req.code.replace([' ', '-'], "").to_ascii_lowercase();
    let bad = || {
        ApiError::forbidden(
            "Check the code in ZenTrust Connect and confirm the device belongs to this account",
        )
    };
    if code.len() != 16 || !code.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let snap = db::snapshot(&a.db).await?;
    let mut tx = a.db.begin().await?;
    let current = sqlx::query_scalar::<_, DbJson<Policy>>(
        "SELECT value FROM settings WHERE key='device_mfa' FOR SHARE",
    )
    .fetch_optional(&mut *tx)
    .await?
    .map(|p| p.0)
    .unwrap_or_default();
    if current.mode == Mode::Disabled || current != snap.verification.policy {
        return Err(ApiError::conflict(
            "Device policy changed. Refresh and check the latest policy.",
        ));
    }
    let id:Uuid=sqlx::query_scalar("SELECT p.device_id FROM device_pairings p JOIN devices d ON d.id=p.device_id WHERE d.state='approved' AND d.user_id=$1 AND d.setup_key_id IS NULL AND p.expires_at>$2 AND left(replace(p.code::text,'-',''),16)=$3 FOR UPDATE OF d,p")
 .bind(s.user.id).bind(t).bind(code).fetch_optional(&mut *tx).await?.ok_or_else(bad)?;
    let decision = snap.verification.decisions.get(&id).ok_or_else(bad)?;
    let (at, method) = consume(&mut tx, &s).await?;
    if current.method != "any" && current.method != method {
        return Err(ApiError::forbidden(
            "Sign in again using the method required by your network policy",
        ));
    }
    let until = at + decision.minutes * 60;
    let written=sqlx::query("INSERT INTO device_verifications (device_id,user_id,verified_at,expires_at,method,scope) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT(device_id) DO UPDATE SET user_id=$2,verified_at=$3,expires_at=$4,method=$5,scope=$6,revoked_at=NULL WHERE device_verifications.revoked_at IS NULL OR device_verifications.revoked_at<$3")
 .bind(id).bind(s.user.id).bind(at).bind(until).bind(&method).bind(&decision.scope).execute(&mut *tx).await?;
    if written.rows_affected() != 1 {
        return Err(ApiError::forbidden(
            "The session was revoked. Complete MFA again.",
        ));
    }
    sqlx::query("DELETE FROM device_pairings WHERE device_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    a.hub.mark_dirty();
    audit::record(
        &a.db,
        &audit::Actor::User(s.user.username),
        "device_mfa.verify",
        &id.to_string(),
        json!({"method":method,"until":until}),
    )
    .await?;
    Ok(Json(json!({"until":until,"name":snap.devices[&id].name})))
}
async fn recovery(State(a): State<Arc<App>>, s: PartialSession) -> ApiResult<Json<Value>> {
    if s.user.totp_secret.is_none() {
        return Err(ApiError::bad("Set up an authenticator first"));
    }
    let mut tx = a.db.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(s.user.id)
        .execute(&mut *tx)
        .await?;
    consume(&mut tx, &s).await?;
    sqlx::query("DELETE FROM authenticator_recovery WHERE user_id=$1")
        .bind(s.user.id)
        .execute(&mut *tx)
        .await?;
    let codes: Vec<_> = (0..8)
        .map(|_| format!("ZT-{}", Uuid::new_v4().simple()))
        .collect();
    for c in &codes {
        sqlx::query(
            "INSERT INTO authenticator_recovery(user_id,digest,created_at) VALUES($1,$2,$3)",
        )
        .bind(s.user.id)
        .bind(auth::sha256(c.as_bytes()))
        .bind(now())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    audit::record(
        &a.db,
        &audit::Actor::User(s.user.username),
        "recovery.generated",
        "account",
        json!({}),
    )
    .await?;
    Ok(Json(json!({"codes":codes})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strongest_limit_wins() {
        let id = Uuid::new_v4();
        let mut p = Policy {
            mode: Mode::Adaptive,
            ..Default::default()
        };
        p.trusted.insert(id);
        assert_eq!(p.effective(id, false, true, &[], None), (true, 10080));
        assert_eq!(p.effective(id, true, true, &[], None), (true, 480));
        p.devices.insert(id, 360);
        p.groups.insert("operators".into(), 120);
        p.networks.insert("lab".into(), 60);
        assert_eq!(p.effective(id, false, true, &[], None), (true, 360));
        let g = BTreeSet::from(["operators".into()]);
        assert_eq!(p.effective(id, false, true, &[], Some(&g)), (true, 120));
        assert_eq!(
            p.effective(id, false, true, &["lab".into()], Some(&g)),
            (true, 60)
        );
        p.mode = Mode::Optional;
        assert!(p.effective(id, false, true, &[], None).0);
        assert!(!p.effective(Uuid::nil(), false, true, &[], None).0);
        p.minutes = 0;
        assert!(p.validate().is_err());
    }
    #[test]
    fn only_https_console_origins() {
        for raw in [
            "http://example.org",
            "file:///a",
            "https://host/path",
            "https://user@host",
            "https://host/?k=v",
        ] {
            assert!(portal(raw).is_none())
        }
        assert_eq!(
            portal("https://console.example.org:9443/").unwrap(),
            "https://console.example.org:9443/request-access?verify=device"
        )
    }
}
