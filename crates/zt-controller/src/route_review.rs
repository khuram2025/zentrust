//! Route grant decisions use the existing pending changes inbox. Check the
//! reviewed state, take the decision and write the grant under the same locks.
use crate::{
    App,
    admin_api::{self, Perm, Session},
    audit::{self, Actor},
    changes::{Change, PENDING_SECS},
    error::{ApiError, ApiResult},
    routing::{self, SettingsReq},
    util::now,
};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RouteEdit {
    Approve {
        gateway: Uuid,
        prefix: String,
    },
    Replace {
        gateway: Uuid,
        approved: Vec<String>,
    },
    Settings(SettingsReq),
    Trust {
        id: Uuid,
        tag: String,
        prefix: String,
    },
    Appliance {
        revision: String,
        config: Value,
    },
}

type Tx<'a> = Transaction<'a, Postgres>;

pub(crate) async fn dual(tx: &mut Tx<'_>) -> ApiResult<bool> {
    let value: Option<Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='general' FOR SHARE")
            .fetch_optional(&mut **tx)
            .await?;
    match value.as_ref().and_then(|v| v.get("two_person_approval")) {
        None => Ok(false),
        Some(Value::Bool(v)) => Ok(*v),
        _ => Err(ApiError::conflict("Check the two-person approval setting.")),
    }
}

impl RouteEdit {
    fn gateway(&self) -> Option<Uuid> {
        match self {
            Self::Approve { gateway, .. } | Self::Replace { gateway, .. } => Some(*gateway),
            Self::Settings(r) => Some(r.gateway),
            _ => None,
        }
    }

    pub(crate) fn target(&self) -> String {
        match self {
            Self::Trust { tag, prefix, .. } => format!("tag:{tag} {prefix}"),
            Self::Appliance { .. } => "appliance gateway".into(),
            _ => self.gateway().expect("device route").to_string(),
        }
    }

    pub(crate) fn perm(&self) -> Perm {
        if matches!(self, Self::Appliance { .. }) {
            Perm::Admins
        } else {
            Perm::SetupKeys
        }
    }

    // The snapshot deliberately excludes counters and connection state.
    // A change to offered destinations, grants, tags, gateway identity,
    // appliance scopes or a related route setting requires a fresh request.
    async fn snapshot(&self, tx: &mut Tx<'_>) -> ApiResult<Value> {
        if let Self::Appliance { revision, .. } = self {
            let doc = routing::appliance_state()
                .await
                .ok_or_else(|| ApiError::conflict("The gateway state is unavailable."))?;
            if doc["revision"] != *revision {
                return Err(ApiError::conflict(
                    "The gateway configuration changed. Refresh and review.",
                ));
            }
            return Ok(doc["config"].clone());
        }
        // Take the same lock order as the automatic approval worker before
        // acquiring device rows or the audit chain lock.
        if matches!(self, Self::Trust { .. }) {
            sqlx::query("LOCK TABLE route_auto_approvals IN ROW EXCLUSIVE MODE")
                .execute(&mut **tx)
                .await?;
        }
        sqlx::query("LOCK TABLE mesh_networks IN SHARE MODE")
            .execute(&mut **tx)
            .await?;
        if let Self::Trust { tag, .. } = self {
            let devices: Vec<Value> = sqlx::query_scalar(
                "SELECT jsonb_build_object('id',id,'name',name,'offers',advertised_routes)
             FROM devices WHERE state='approved' AND $1=ANY(tags) ORDER BY id FOR SHARE",
            )
            .bind(tag)
            .fetch_all(&mut **tx)
            .await?;
            return Ok(json!({"tag":tag,"gateways":devices}));
        }
        let id = self.gateway().expect("device route");
        let mut snapshot: Value = sqlx::query_scalar(
            "SELECT jsonb_build_object('id',id,'name',name,'tags',tags,'state',state,'advertised',advertised_routes,'approved',approved_routes)
             FROM devices WHERE id=$1 FOR UPDATE")
             .bind(id).fetch_optional(&mut **tx).await?.ok_or_else(ApiError::not_found)?;
        let settings: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(r) FROM route_settings r WHERE gateway_id=$1 ORDER BY prefix FOR SHARE")
             .bind(id).fetch_all(&mut **tx).await?;
        snapshot["settings"] = json!(settings);
        let scopes: Option<Value> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='appliance_routes' FOR SHARE")
                .fetch_optional(&mut **tx)
                .await?;
        snapshot["appliance_scopes"] = scopes
            .and_then(|v| v.get(id.to_string()).cloned())
            .unwrap_or_default();
        Ok(snapshot)
    }

    fn withdrawal(&self, before: &Value) -> bool {
        match self {
            Self::Replace { approved, .. } => approved.iter().all(|p| {
                before["approved"]
                    .as_array()
                    .is_some_and(|old| old.iter().any(|a| a == p))
            }),
            Self::Appliance { config, .. } => {
                config["ports"] == before["ports"]
                    && config["routes"].as_array().is_some_and(|new| {
                        before["routes"]
                            .as_array()
                            .is_some_and(|old| new.iter().all(|r| old.contains(r)))
                    })
            }
            _ => false,
        }
    }

    // Run the same validation before queueing and immediately before applying.
    async fn execute(
        &self,
        app: &App,
        tx: &mut Tx<'_>,
        actor: &Actor,
        check_only: bool,
    ) -> ApiResult<()> {
        match self {
            Self::Approve { gateway, prefix } => {
                routing::approve_in(app, tx, actor, *gateway, prefix, check_only).await
            }
            Self::Replace { gateway, approved } => {
                crate::admin_zt::replace_in(app, tx, actor, *gateway, approved, check_only).await
            }
            Self::Settings(r) => routing::settings_in(tx, actor, r, check_only).await,
            Self::Trust { id, tag, prefix } => {
                crate::route_auto::trust_in(tx, actor, *id, tag, prefix, check_only).await
            }
            Self::Appliance { revision, config } => {
                if !check_only {
                    admin_api::publish_gateway(tx, actor, revision, config).await?;
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn submit(self, app: &App, s: &Session) -> ApiResult<Response> {
        s.require(self.perm())?;
        let mut tx = app.db.begin().await?;
        if dual(&mut tx).await? {
            let before = self.snapshot(&mut tx).await?;
            if !self.withdrawal(&before) {
                self.execute(app, &mut tx, &s.actor(), true).await?;
                let id = Uuid::new_v4();
                let target = self.target();
                let body = json!(Change::Route { route: self });
                sqlx::query("INSERT INTO change_requests(id,change,before,requested_by,requested_via,created_at,state)
                    VALUES ($1,$2,$3,$4,$5,$6,'pending')")
                    .bind(id).bind(&body).bind(&before).bind(s.user.id).bind(s.token.as_deref()).bind(now()).execute(&mut *tx).await?;
                audit::append(
                    &mut tx,
                    &s.actor(),
                    "change.request",
                    &id.to_string(),
                    json!({"change":body,"target":target}),
                )
                .await?;
                tx.commit().await?;
                return Ok((
                    StatusCode::ACCEPTED,
                    Json(
                        json!({"pending":id,"message":"Waiting for a second route administrator."}),
                    ),
                )
                    .into_response());
            }
        }
        self.execute(app, &mut tx, &s.actor(), false).await?;
        tx.commit().await?;
        let response = match self {
            Self::Trust { id, .. } => {
                let count = crate::route_auto::apply(app).await?;
                Json(json!({"id":id,"approved":count})).into_response()
            }
            Self::Appliance { .. } => StatusCode::ACCEPTED.into_response(),
            _ => StatusCode::NO_CONTENT.into_response(),
        };
        app.hub.mark_dirty();
        Ok(response)
    }

    pub(crate) async fn approve(
        &self,
        app: &App,
        s: &Session,
        request: &crate::changes::Row,
        note: &str,
    ) -> ApiResult<Json<Value>> {
        let mut tx = app.db.begin().await?;
        let id = request.id;
        sqlx::query("SELECT id FROM change_requests WHERE id=$1 AND state='pending' AND created_at>$2 FOR UPDATE")
            .bind(id).bind(now()-PENDING_SECS).fetch_optional(&mut *tx).await?
            .ok_or_else(||ApiError::conflict("This change has expired or already been decided."))?;
        let requester: Option<(String,String)> = sqlx::query_as(
            "SELECT username, admin_role FROM users WHERE id=$1 AND NOT disabled AND admin_role IS NOT NULL FOR SHARE")
            .bind(request.requested_by).fetch_optional(&mut *tx).await?;
        let valid = requester
            .filter(|(_, role)| admin_api::Role::parse(role).is_some_and(|r| r.can(self.perm())));
        let check = async {
            let (who, _) = valid.ok_or_else(|| {
                ApiError::conflict("The requester can no longer make this change.")
            })?;
            let before = self.snapshot(&mut tx).await?;
            if Some(&before) != request.before.as_ref() {
                return Err(ApiError::conflict(
                    "The route, gateway or trust membership changed. Review and submit again.",
                ));
            }
            self.execute(app, &mut tx, &s.actor(), true).await?;
            Ok(Actor::User(format!(
                "{who} (approved by {})",
                s.user.username
            )))
        }
        .await;
        let (state, event, reason) = match &check {
            Ok(_) => ("approved", "change.approve", note),
            Err(e) => ("failed", "change.failed", e.message.as_str()),
        };
        sqlx::query(
            "UPDATE change_requests SET state=$1,decided_by=$2,decided_at=$3,note=$4 WHERE id=$5",
        )
        .bind(state)
        .bind(s.user.id)
        .bind(now())
        .bind(reason)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        audit::append(
            &mut tx,
            &s.actor(),
            event,
            &id.to_string(),
            json!({"target":self.target(),"note":reason}),
        )
        .await?;
        let actor = match check {
            Ok(actor) => actor,
            Err(e) => {
                tx.commit().await?;
                return Err(ApiError::conflict(e.message));
            }
        };
        self.execute(app, &mut tx, &actor, false).await?;
        tx.commit().await?;
        app.hub.mark_dirty();
        Ok(Json(json!({"applied":true,"target":self.target()})))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_same_port_withdrawals_and_draft_edits_bypass_review() {
        let ports = json!([{"name":"eth0","enabled":true}]);
        let route =
            json!({"prefix":"192.0.2.0/24","interface":"eth0","network":"0123456789abcdef"});
        let original = json!({"ports":ports,"routes":[route]});
        let immediate = |config| {
            RouteEdit::Appliance {
                revision: String::new(),
                config,
            }
            .withdrawal(&original)
        };
        assert!(immediate(
            json!({"ports":ports,"routes":[],"drafts":[route]})
        ));
        assert!(immediate(
            json!({"ports":ports,"routes":[route],"drafts":[]})
        ));
        assert!(!immediate(json!({"ports":[],"routes":[]})));
        let mut wider = original.clone();
        wider["routes"][0]["network"] = Value::Null;
        assert!(!immediate(wider));
    }
}
