//! Local access: which computers reach this appliance's console, SSH and
//! ping, per interface. Owners only, from an interactive session.
//!
//! The rules and the 90-second test live in the root-owned appliance service
//! (`appliance/managed/local_access.py`). The controller only passes the
//! request on, with the address the owner connects from and how old that
//! connection is, and writes the audit log.
use crate::{
    App,
    admin_api::{Session, maintenance_owner},
    audit::{self, Actor},
    error::{ApiError, ApiResult},
    server::{Connection, RemoteAddr},
};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

/// What the audit log calls the thing that changed.
const TARGET: &str = "local access";
/// When an unconfirmed test has certainly ended, so its outcome can be read.
const AFTER_TEST: Duration = Duration::from_secs(94);

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/v1/appliance/local-access", get(read).post(change))
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Action {
    /// Try new rules on the running firewall for 90 seconds.
    Stage,
    /// Keep the rules being tested.
    Confirm,
    /// Go back to the saved rules now.
    Revert,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Stage => "stage",
            Self::Confirm => "confirm",
            Self::Revert => "revert",
        }
    }
    /// The audit event for this action once it worked.
    fn done(self) -> &'static str {
        match self {
            Self::Stage => "appliance.access.testing",
            Self::Confirm => "appliance.access.confirmed",
            Self::Revert => "appliance.access.reverted",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    action: Action,
    /// The rules this change starts from, or the test it ends.
    revision: String,
    #[serde(default)]
    rules: Option<Vec<Rule>>,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    source: String,
    /// An interface name, or empty for all of them.
    port: String,
    https: bool,
    ssh: bool,
    ping: bool,
    enabled: bool,
}

impl Change {
    fn valid(&self) -> bool {
        self.revision.len() == 64
            && self.revision.bytes().all(|c| c.is_ascii_hexdigit())
            && self.rules.is_some() == (self.action == Action::Stage)
            && self.rules.as_ref().is_none_or(|rules| {
                rules.len() <= 48
                    && rules
                        .iter()
                        .all(|r| r.source.len() <= 32 && r.port.len() <= 15)
            })
    }
}

/// The firewall rules are IPv4 rules, so the owner must be on IPv4 too.
fn owner_address(remote: &RemoteAddr) -> ApiResult<Ipv4Addr> {
    match remote.0.ip().to_canonical() {
        IpAddr::V4(v4) => Ok(v4),
        IpAddr::V6(_) => Err(ApiError::conflict(
            "Open the console at the appliance's IPv4 address to manage local access",
        )),
    }
}

async fn read(
    s: Session,
    Extension(remote): Extension<RemoteAddr>,
    Extension(conn): Extension<Connection>,
) -> ApiResult<Response> {
    maintenance_owner(&s)?;
    let view = ask(owner_address(&remote)?, conn.age(), "read", None).await?;
    Ok(reply(view, &conn))
}

async fn change(
    State(app): State<Arc<App>>,
    s: Session,
    Extension(remote): Extension<RemoteAddr>,
    Extension(conn): Extension<Connection>,
    Json(change): Json<Change>,
) -> ApiResult<Response> {
    maintenance_owner(&s)?;
    if !change.valid() {
        return Err(ApiError::bad("Invalid local access change"));
    }
    let source = owner_address(&remote)?;
    let (actor, age) = (s.actor(), conn.age());
    // Runs to its end, audit entry included, also when the browser goes away.
    let view = tokio::spawn(async move { apply(app, actor, source, age, change).await })
        .await
        .map_err(|_| ApiError::conflict("Refresh to see the rules in use"))??;
    Ok(reply(view, &conn))
}

async fn apply(
    app: Arc<App>,
    actor: Actor,
    source: Ipv4Addr,
    age: Duration,
    change: Change,
) -> ApiResult<Value> {
    let detail = json!({ "from": source, "revision": change.revision, "rules": change.rules });
    audit::record(
        &app.db,
        &actor,
        "appliance.access.request",
        TARGET,
        json!({ "action": change.action.name(), "request": detail }),
    )
    .await?;
    let answer = ask(source, age, change.action.name(), Some(&change)).await;
    let (code, detail) = match &answer {
        Ok(_) => (change.action.done(), detail),
        Err(e) => (
            "appliance.access.refused",
            json!({ "action": change.action.name(), "from": source, "reason": e.message }),
        ),
    };
    audit::record(&app.db, &actor, code, TARGET, detail).await?;
    let view = answer?;
    if change.action == Action::Stage
        && let Some(revision) = view["revision"].as_str()
    {
        tokio::spawn(watch(app, source, revision.to_owned()));
    }
    Ok(view)
}

/// Writes the end of a test nobody answered to the audit log.
async fn watch(app: Arc<App>, source: Ipv4Addr, revision: String) {
    tokio::time::sleep(AFTER_TEST).await;
    for _ in 0..5 {
        if let Ok(view) = ask(source, Duration::ZERO, "read", None).await {
            let last = &view["last"];
            if last["revision"] == revision.as_str() && last["result"] == "expired" {
                let detail = json!({ "revision": revision });
                if let Err(e) = audit::record(
                    &app.db,
                    &Actor::System,
                    "appliance.access.expired",
                    TARGET,
                    detail,
                )
                .await
                {
                    tracing::warn!(error = %e, "could not record the end of a local access test");
                }
            }
            return;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// While a test runs, an answer also ends the connection it went out on once
/// that connection is older than the test. The browser then has to open a
/// new one, which only works if the tested rules let it in. A header cannot
/// do this: browsers use HTTP/2 here, which has no `Connection: close`.
fn reply(view: Value, conn: &Connection) -> Response {
    if view["pending"] == true && view["fresh"] != true {
        conn.retire();
    }
    let mut res = Json(view).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[cfg(unix)]
async fn ask(
    source: Ipv4Addr,
    age: Duration,
    operation: &str,
    change: Option<&Change>,
) -> ApiResult<Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let sent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut msg = serde_json::to_vec(&json!({
        "action": "local-access",
        "operation": operation,
        "source": source,
        "age": u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
        "sent": u64::try_from(sent.as_millis()).unwrap_or(u64::MAX),
        "revision": change.map(|c| &c.revision),
        "rules": change.and_then(|c| c.rules.as_ref()),
    }))
    .map_err(|_| ApiError::bad("Invalid local access change"))?;
    msg.push(b'\n');
    let answer = tokio::time::timeout(Duration::from_secs(12), async {
        let mut conn = tokio::net::UnixStream::connect("/run/zt-maintenance.sock").await?;
        conn.write_all(&msg).await?;
        let mut raw = Vec::new();
        conn.take(65536).read_to_end(&mut raw).await?;
        Ok::<Value, std::io::Error>(serde_json::from_slice(&raw)?)
    })
    .await;
    match answer {
        Ok(Ok(v)) if v["error"].is_string() => Err(ApiError::conflict(
            v["error"].as_str().unwrap_or_default().to_owned(),
        )),
        Ok(Ok(v)) if v.is_object() => Ok(v),
        _ => Err(ApiError::conflict(
            "The appliance service did not answer. Refresh to see the rules in use.",
        )),
    }
}

#[cfg(not(unix))]
#[allow(clippy::unused_async)]
async fn ask(_: Ipv4Addr, _: Duration, _: &str, _: Option<&Change>) -> ApiResult<Value> {
    Err(ApiError::conflict(
        "Local access needs a ZenTrust appliance",
    ))
}
