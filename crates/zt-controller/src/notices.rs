//! Tells administrators what needs them, by webhook and by email.
//!
//! Every [`EVERY`] the controller works out what needs someone now
//! ([`collect`]) and compares it with what is on record (`notices`). A new
//! matter is recorded once and sent once over each channel, together with
//! everything else that is new. A matter that is over stays on record for
//! [`SETTLE`]: when it comes back within that time, nobody is told again, so
//! a gateway with a bad line does not send a message per minute. After that
//! it is settled, and for the kinds where it matters the channels that
//! announced it also say that it is over.
//!
//! A channel that fails is tried again, first after a minute, later less
//! often; nothing is lost meanwhile, because a notice counts as sent only
//! when the channel took it. Messages hold names, not addresses, keys or
//! health details of a device beyond the names of failed checks.

use crate::{
    App,
    admin_api::{Perm, Session},
    audit, db,
    error::{ApiError, ApiResult},
    lifecycle::Offline,
    smtp::Email,
    util::now,
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

/// Time between two looks.
const EVERY: Duration = Duration::from_secs(30);
/// Seconds after which a matter that is over is settled.
const SETTLE: i64 = 600;
/// Seconds a gateway may be offline before anybody is told.
const OFFLINE_FOR: i64 = 120;
/// Rules and device access are announced this long before they end, and
/// again a day before.
const ENDS_SOON: i64 = 7 * 86_400;
const DAY: i64 = 86_400;
/// The license is announced this long before it ends, and again three days
/// before.
const LICENSE_SOON: i64 = 14 * 86_400;
/// Days settled notices are kept to look at.
const KEEP_DAYS: i64 = 30;
/// Most matters one message lists.
const MOST: usize = 20;

/// What a notice is about. Each kind can be turned off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A device is quarantined, or its access is limited by failed checks.
    DeviceBlocked,
    /// A gateway is offline or no longer reaches a network behind it.
    GatewayDown,
    /// Something waits for an administrator.
    ApprovalWaiting,
    /// A rule is about to stop applying.
    RuleEnding,
    /// A device's access is about to end, or has.
    AccessEnding,
    /// The appliance's license is about to end, or has.
    LicenseEnding,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Kind::DeviceBlocked,
        Kind::GatewayDown,
        Kind::ApprovalWaiting,
        Kind::RuleEnding,
        Kind::AccessEnding,
        Kind::LicenseEnding,
    ];

    fn name(self) -> &'static str {
        match self {
            Kind::DeviceBlocked => "device_blocked",
            Kind::GatewayDown => "gateway_down",
            Kind::ApprovalWaiting => "approval_waiting",
            Kind::RuleEnding => "rule_ending",
            Kind::AccessEnding => "access_ending",
            Kind::LicenseEnding => "license_ending",
        }
    }

    /// Whether the end of the matter is news.
    fn says_over(self) -> bool {
        matches!(self, Kind::DeviceBlocked | Kind::GatewayDown)
    }
}

// ---- settings ----------------------------------------------------------------

/// Where to post. The address is as secret as a password: whoever knows it
/// can post there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub url: String,
    #[serde(default)]
    pub ca_pem: Option<String>,
}

fn every_kind() -> BTreeSet<Kind> {
    Kind::ALL.into()
}

/// Channels and what goes over them (`settings` key `notices`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub webhook: Option<Webhook>,
    #[serde(default)]
    pub email: Option<Email>,
    #[serde(default = "every_kind")]
    pub kinds: BTreeSet<Kind>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            webhook: None,
            email: None,
            kinds: every_kind(),
        }
    }
}

const KEY: &str = "notices";

pub async fn config(db: &sqlx::PgPool) -> sqlx::Result<Config> {
    let v: Option<Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(KEY)
        .fetch_optional(db)
        .await?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default())
}

pub async fn save_config(db: &sqlx::PgPool, c: &Config) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(KEY)
    .bind(serde_json::to_value(c).unwrap_or_default())
    .execute(db)
    .await?;
    Ok(())
}

/// The host a webhook posts to, which may be shown.
fn host_of(url: &str) -> &str {
    let rest = url.strip_prefix("https://").unwrap_or_default();
    &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())]
}

// ---- what needs someone --------------------------------------------------------

/// One matter that needs someone now. `key` names it across looks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matter {
    pub key: String,
    pub kind: Kind,
    pub title: String,
    /// Where in the console it is dealt with.
    pub link: String,
}

fn matter(kind: Kind, key: String, title: String, link: String) -> Matter {
    Matter {
        key: format!("{}:{key}", kind.name()),
        kind,
        title,
        link,
    }
}

fn date(at: i64) -> String {
    jiff::Timestamp::from_second(at)
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

/// The stage of an ending: none while it is far away, then `soon`, `last`
/// and `over`. Each stage is a matter of its own.
fn stage(end: i64, now: i64, soon: i64, last: i64) -> Option<&'static str> {
    match end - now {
        s if s <= 0 => Some("over"),
        s if s <= last => Some("last"),
        s if s <= soon => Some("soon"),
        _ => None,
    }
}

/// When the appliance's license ends, as its cloud connection last said.
#[derive(Deserialize)]
struct License {
    until: Option<i64>,
    plan: Option<String>,
}

fn license(raw: &str, now: i64) -> Option<Matter> {
    let l: License = serde_json::from_str(raw).ok()?;
    let end = l.until?;
    let stage = stage(end, now, LICENSE_SOON, 3 * DAY)?;
    let what = match l.plan.as_deref() {
        Some("Trial") => "The trial license",
        _ => "The license",
    };
    let title = if stage == "over" {
        format!(
            "{what} ended on {}. Cloud discovery, remote connections and update checks are paused.",
            date(end)
        )
    } else {
        format!(
            "{what} ends on {}. Cloud discovery, remote connections and update checks then pause.",
            date(end)
        )
    };
    Some(matter(
        Kind::LicenseEnding,
        format!("{end}:{stage}"),
        title,
        "/system?tab=cloud".into(),
    ))
}

/// Everything that needs someone at `now`.
pub async fn collect(app: &App, offline: &mut Offline, now: i64) -> ApiResult<Vec<Matter>> {
    let mut out = Vec::new();
    let devices = crate::admin_api::device_views(app, db::devices(&app.db).await?).await?;
    let checks = app.route_checks.current();
    let gateways: BTreeSet<Uuid> = devices
        .iter()
        .filter(|d| d.is_gateway() && !d.online)
        .map(|d| d.id)
        .collect();
    let gone: BTreeSet<Uuid> = offline
        .track(now, &gateways, OFFLINE_FOR)
        .into_iter()
        .collect();
    for d in devices.iter().filter(|d| d.state != "revoked") {
        let page = |tab: &str| format!("/devices?device={}&tab={tab}", d.id);
        if d.state == "pending" {
            out.push(matter(
                Kind::ApprovalWaiting,
                format!("device:{}", d.id),
                format!("{} waits for approval as a new device.", d.name),
                "/devices?tab=approvals".into(),
            ));
            continue;
        }
        if let Some(why) = &d.quarantine {
            out.push(matter(
                Kind::DeviceBlocked,
                format!("quarantine:{}", d.id),
                format!("{} is quarantined: {why}.", d.name),
                page("health"),
            ));
        } else if !d.limited_by.is_empty() {
            out.push(matter(
                Kind::DeviceBlocked,
                format!("limited:{}", d.id),
                format!(
                    "{} has limited access because it fails {}.",
                    d.name,
                    d.limited_by.join(", ")
                ),
                page("health"),
            ));
        }
        if gone.contains(&d.id) {
            out.push(matter(
                Kind::GatewayDown,
                d.id.to_string(),
                format!(
                    "The gateway {} is offline. It carries {}.",
                    d.name,
                    d.approved_routes.join(", ")
                ),
                "/routing?tab=gateways".into(),
            ));
        } else if d.online {
            for (key, check) in checks.iter().filter(|(k, _)| k.0 == d.id) {
                let Some(why) = check.failing() else { continue };
                out.push(matter(
                    Kind::GatewayDown,
                    format!("{}:{}", d.id, key.1),
                    format!("The gateway {} no longer reaches {}: {why}.", d.name, key.1),
                    "/routing?tab=gateways".into(),
                ));
            }
        }
        if let Some(end) = d.access_until
            && let Some(stage) = stage(end, now, ENDS_SOON, DAY)
        {
            let whose = d
                .user
                .as_ref()
                .map_or(String::new(), |u| format!(" of {u}"));
            let title = if stage == "over" {
                format!(
                    "The access of {}{whose} ended on {}. It reaches nothing until it is renewed.",
                    d.name,
                    date(end)
                )
            } else {
                format!("The access of {}{whose} ends on {}.", d.name, date(end))
            };
            out.push(matter(
                Kind::AccessEnding,
                format!("{}:{end}:{stage}", d.id),
                title,
                page("overview"),
            ));
        }
    }
    let approval = |key: String, title: String, link: &str| {
        matter(Kind::ApprovalWaiting, key, title, link.to_string())
    };
    let members: Vec<(Uuid, String, String, String)> = sqlx::query_as(
        "SELECT d.id, d.name, n.id, n.name FROM mesh_members m
           JOIN devices d ON d.id = m.device_id JOIN mesh_networks n ON n.id = m.network_id
         WHERE NOT m.approved AND d.state = 'approved'",
    )
    .fetch_all(&app.db)
    .await?;
    for (device, name, id, network) in members {
        out.push(approval(
            format!("member:{device}:{id}"),
            format!("{name} asks to join the network {network}."),
            "/devices?tab=approvals",
        ));
    }
    let requests: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT a.id, u.username, r.name FROM access_requests a
           JOIN users u ON u.id = a.user_id JOIN rules r ON r.id = a.rule_id
         WHERE a.state = 'pending'",
    )
    .fetch_all(&app.db)
    .await?;
    for (id, user, rule) in requests {
        out.push(approval(
            format!("request:{id}"),
            format!("{user} asks for the access of the rule {rule}."),
            "/users?tab=requests",
        ));
    }
    // the same routes as the approvals list and the menu's count
    let routes: Vec<(Uuid, String, Vec<String>)> = sqlx::query_as(
        "SELECT d.id, d.name, array_agg(DISTINCT p.prefix ORDER BY p.prefix)
         FROM devices d, unnest(d.advertised_routes) AS p(prefix)
         WHERE d.state = 'approved' AND NOT (p.prefix = ANY(d.approved_routes))
           AND NOT EXISTS (SELECT 1 FROM route_settings r
                            WHERE r.gateway_id = d.id AND r.prefix = p.prefix
                              AND r.rejected_at IS NOT NULL)
         GROUP BY d.id, d.name",
    )
    .fetch_all(&app.db)
    .await?;
    for (id, name, prefixes) in routes {
        out.push(approval(
            format!("routes:{id}:{}", prefixes.join(",")),
            format!(
                "{name} offers routes that wait for approval: {}.",
                prefixes.join(", ")
            ),
            "/devices?tab=approvals",
        ));
    }
    let changes: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT c.id, u.username FROM change_requests c JOIN users u ON u.id = c.requested_by
         WHERE c.state = 'pending'",
    )
    .fetch_all(&app.db)
    .await?;
    for (id, user) in changes {
        out.push(approval(
            format!("change:{id}"),
            format!("A policy change by {user} waits for a second administrator."),
            "/policy?tab=changes",
        ));
    }
    let rules: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT id, name, valid_until FROM rules
         WHERE enabled AND valid_until > $1 AND valid_until <= $2",
    )
    .bind(now)
    .bind(now + ENDS_SOON)
    .fetch_all(&app.db)
    .await?;
    for (id, name, end) in rules {
        let stage = stage(end, now, ENDS_SOON, DAY).unwrap_or("soon");
        out.push(matter(
            Kind::RuleEnding,
            format!("{id}:{end}:{stage}"),
            format!("The rule {name} ends on {}.", date(end)),
            format!("/policy?edit={id}"),
        ));
    }
    if let Ok(raw) = tokio::fs::read_to_string("/etc/zentrust/directory-state.json").await {
        out.extend(license(&raw, now));
    }
    Ok(out)
}

// ---- the record ----------------------------------------------------------------

/// Brings the record in line with what needs someone now.
pub async fn note(db: &sqlx::PgPool, matters: &[Matter], now: i64) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    for m in matters {
        // back within the settling time: the same matter, not a new one
        sqlx::query(
            "INSERT INTO notices (key, kind, title, link, at) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (key) WHERE NOT settled
             DO UPDATE SET title = EXCLUDED.title, link = EXCLUDED.link, ended_at = NULL",
        )
        .bind(&m.key)
        .bind(m.kind.name())
        .bind(&m.title)
        .bind(&m.link)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    let keys: Vec<&str> = matters.iter().map(|m| m.key.as_str()).collect();
    sqlx::query(
        "UPDATE notices SET ended_at = $1
         WHERE NOT settled AND ended_at IS NULL AND NOT (key = ANY($2))",
    )
    .bind(now)
    .bind(&keys)
    .execute(&mut *tx)
    .await?;
    let says_over: Vec<&str> = Kind::ALL
        .iter()
        .filter(|k| k.says_over())
        .map(|k| k.name())
        .collect();
    // whoever heard of it hears that it is over; a channel that did not is
    // marked as done with it
    sqlx::query(
        "INSERT INTO notices (key, kind, title, link, at, ended_at, settled, webhook_at, email_at)
         SELECT 'over:' || key, kind, 'Over: ' || title, link, $1, ended_at, true,
                CASE WHEN webhook_at IS NULL THEN $1 END, CASE WHEN email_at IS NULL THEN $1 END
         FROM notices
         WHERE NOT settled AND ended_at <= $2 AND kind = ANY($3)
           AND (webhook_at IS NOT NULL OR email_at IS NOT NULL)",
    )
    .bind(now)
    .bind(now - SETTLE)
    .bind(&says_over)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE notices SET settled = true, webhook_at = coalesce(webhook_at, $1),
                email_at = coalesce(email_at, $1)
         WHERE NOT settled AND ended_at <= $2",
    )
    .bind(now)
    .bind(now - SETTLE)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM notices WHERE settled AND at < $1")
        .bind(now - KEEP_DAYS * DAY)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// A recorded notice.
#[derive(Clone, Debug, sqlx::FromRow, Serialize)]
pub struct Notice {
    pub id: i64,
    pub kind: String,
    pub title: String,
    pub link: String,
    pub at: i64,
    pub ended_at: Option<i64>,
}

// ---- sending -------------------------------------------------------------------

/// A way to reach administrators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Webhook,
    Email,
}

/// How a channel did last.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Health {
    /// When it last took a message.
    pub sent_at: Option<i64>,
    /// Why the latest attempt failed, if it did.
    pub error: Option<String>,
    #[serde(skip)]
    failures: u32,
    #[serde(skip)]
    not_before: i64,
}

/// How the channels did, kept in memory.
#[derive(Default)]
pub struct Channels(Mutex<[Health; 2]>);

impl Channels {
    fn with<T>(&self, c: Channel, f: impl FnOnce(&mut Health) -> T) -> T {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut all[c as usize])
    }

    fn done(&self, c: Channel, now: i64, result: &Result<()>) {
        self.with(c, |h| match result {
            Ok(()) => {
                *h = Health {
                    sent_at: Some(now),
                    ..Default::default()
                }
            }
            Err(e) => {
                h.failures = (h.failures + 1).min(6);
                // a minute, then twice as long each time, half an hour at most
                h.not_before = now + (30_i64 << h.failures).min(1800);
                h.error = Some(format!("{e:#}").chars().take(300).collect());
            }
        })
    }
}

fn subject(list: &[Notice]) -> String {
    match list {
        [one] => format!("ZenTrust: {}", one.title.trim_end_matches('.')),
        many => format!("ZenTrust: {} notices", many.len()),
    }
}

/// The lines of a message. `base`: the console's address, if it is known.
fn text(list: &[Notice], base: &str) -> String {
    let base = base.trim_end_matches('/');
    let mut lines: Vec<String> = list
        .iter()
        .take(MOST)
        .map(|n| match base {
            "" => n.title.clone(),
            b => format!("{} {b}{}", n.title, n.link),
        })
        .collect();
    if list.len() > MOST {
        lines.push(format!("And {} more.", list.len() - MOST));
    }
    lines.join("\n")
}

/// Posts to the webhook. `text` alone is what Slack, Mattermost and others
/// show; the rest is for programs.
async fn send_webhook(w: &Webhook, list: &[Notice], base: &str) -> Result<()> {
    let body = json!({
        "source": "zentrust",
        "text": text(list, base),
        "notices": list.iter().take(MOST).map(|n| json!({
            "kind": n.kind, "title": n.title, "at": n.at, "over": n.ended_at.is_some(),
            "link": n.link,
        })).collect::<Vec<_>>(),
    });
    let r = crate::httpc::post_json(&w.url, &body, w.ca_pem.as_deref())
        .await
        // an error may quote the address, which is secret
        .map_err(|e| anyhow::anyhow!("{}", format!("{e:#}").replace(&w.url, host_of(&w.url))))?;
    ensure!(
        (200..300).contains(&r.status),
        "{} answered with status {}",
        host_of(&w.url),
        r.status
    );
    Ok(())
}

async fn send(cfg: &Config, channel: Channel, list: &[Notice], base: &str) -> Result<()> {
    match (channel, &cfg.webhook, &cfg.email) {
        (Channel::Webhook, Some(w), _) => send_webhook(w, list, base).await,
        (Channel::Email, _, Some(m)) => {
            let mut body = text(list, base);
            body.push_str(
                "\n\nSent by the ZenTrust controller. Owners choose what it sends under System, Integrations.\n",
            );
            crate::smtp::send(m, &subject(list), &body).await
        }
        _ => Ok(()),
    }
}

/// Sends over `channel` what it has not taken yet.
async fn deliver(app: &App, cfg: &Config, channel: Channel, base: &str, now: i64) -> Result<usize> {
    let on = match channel {
        Channel::Webhook => cfg.webhook.is_some(),
        Channel::Email => cfg.email.is_some(),
    };
    if !on || app.channels.with(channel, |h| h.not_before) > now {
        return Ok(0);
    }
    let column = match channel {
        Channel::Webhook => "webhook_at",
        Channel::Email => "email_at",
    };
    let kinds: Vec<&str> = cfg.kinds.iter().map(|k| k.name()).collect();
    // what ended before anybody was told is not worth telling. Settled
    // rows here say that something is over; an old one is no news either
    let list: Vec<Notice> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, kind, title, link, at, ended_at FROM notices
         WHERE {column} IS NULL AND (CASE WHEN settled THEN at > $2 ELSE ended_at IS NULL END)
           AND kind = ANY($1)
         ORDER BY id LIMIT 500"
    )))
    .bind(&kinds)
    .bind(now - DAY)
    .fetch_all(&app.db)
    .await?;
    if list.is_empty() {
        return Ok(0);
    }
    let result = send(cfg, channel, &list, base).await;
    app.channels.done(channel, now, &result);
    result?;
    let ids: Vec<i64> = list.iter().map(|n| n.id).collect();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE notices SET {column} = $1 WHERE id = ANY($2)"
    )))
    .bind(now)
    .bind(&ids)
    .execute(&app.db)
    .await?;
    Ok(list.len())
}

/// One look: what needs someone, what is new, and telling them.
pub async fn look(app: &App, offline: &mut Offline, now: i64) -> Result<()> {
    let matters = collect(app, offline, now)
        .await
        .map_err(|e| anyhow::anyhow!(e.message))?;
    note(&app.db, &matters, now).await?;
    let cfg = config(&app.db).await?;
    let base = db::settings(&app.db).await?.console_url;
    let (a, b) = tokio::join!(
        deliver(app, &cfg, Channel::Webhook, &base, now),
        deliver(app, &cfg, Channel::Email, &base, now),
    );
    for (name, r) in [("webhook", a), ("email", b)] {
        if let Err(e) = r {
            tracing::warn!(error = %format!("{e:#}"), "could not send notices by {name}");
        }
    }
    Ok(())
}

/// Looks for as long as the controller runs.
pub async fn run(app: Arc<App>) {
    let mut offline = Offline::default();
    loop {
        tokio::time::sleep(EVERY).await;
        if let Err(e) = look(&app, &mut offline, now()).await {
            tracing::warn!(error = %e, "could not work out what needs an administrator");
        }
    }
}

// ---- API -----------------------------------------------------------------------

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/notices", get(recent))
        .route("/notices/settings", get(get_config).put(put_config))
        .route("/notices/test", post(test))
}

/// The latest notices, and whether anybody is told.
async fn recent(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let list: Vec<Notice> = sqlx::query_as(
        "SELECT id, kind, title, link, at, ended_at FROM notices
         WHERE key NOT LIKE 'over:%'
         ORDER BY (settled OR ended_at IS NOT NULL), id DESC LIMIT 100",
    )
    .fetch_all(&app.db)
    .await?;
    let cfg = config(&app.db).await?;
    let health = |on: bool, c: Channel| on.then(|| app.channels.with(c, |h| h.clone()));
    Ok(Json(json!({
        "notices": list,
        "webhook": health(cfg.webhook.is_some(), Channel::Webhook),
        "email": health(cfg.email.is_some(), Channel::Email),
    })))
}

/// The settings without their secrets.
fn shown(c: &Config) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or_default();
    if let Some(w) = &c.webhook {
        v["webhook"]["url"] = json!("");
        v["webhook"]["host"] = json!(host_of(&w.url));
    }
    if let Some(m) = &c.email {
        v["email"]["password"] = json!("");
        v["email"]["has_password"] = json!(!m.password.is_empty());
    }
    v
}

async fn get_config(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Value>> {
    s.require(Perm::Admins)?;
    Ok(Json(shown(&config(&app.db).await?)))
}

async fn put_config(
    State(app): State<Arc<App>>,
    s: Session,
    Json(mut new): Json<Config>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::Admins)?;
    let old = config(&app.db).await?;
    if let Some(w) = &mut new.webhook {
        // an empty secret keeps the stored one
        if w.url.is_empty()
            && let Some(o) = &old.webhook
        {
            w.url = o.url.clone();
        }
        if w.url.len() > 2048 || crate::httpc::check_url(&w.url).is_err() {
            return Err(ApiError::bad(
                "the webhook needs an address that starts with https://",
            ));
        }
    }
    if let Some(m) = &mut new.email {
        m.to.retain(|a| !a.trim().is_empty());
        // the stored password only goes to the server it was given for
        if m.password.is_empty()
            && let Some(o) = &old.email
            && !m.username.is_empty()
            && (&m.host, m.port, &m.username) == (&o.host, o.port, &o.username)
        {
            m.password = o.password.clone();
        }
        m.validate().map_err(ApiError::bad)?;
    }
    save_config(&app.db, &new).await?;
    app.channels
        .with(Channel::Webhook, |h| *h = Health::default());
    app.channels
        .with(Channel::Email, |h| *h = Health::default());
    let shown = shown(&new);
    audit::record(
        &app.db,
        &s.actor(),
        "settings.notices",
        "general",
        shown.clone(),
    )
    .await?;
    Ok(Json(shown))
}

#[derive(Deserialize)]
struct Test {
    channel: Channel,
}

/// Sends a test message over a saved channel and says how it went.
async fn test(
    State(app): State<Arc<App>>,
    s: Session,
    Json(t): Json<Test>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Admins)?;
    let cfg = config(&app.db).await?;
    let on = match t.channel {
        Channel::Webhook => cfg.webhook.is_some(),
        Channel::Email => cfg.email.is_some(),
    };
    if !on {
        return Err(ApiError::bad("save the settings first"));
    }
    let at = now();
    let list = [Notice {
        id: 0,
        kind: "test".into(),
        title: format!("This is a test, asked for by {}.", s.user.username),
        link: "/system?tab=integrations".into(),
        at,
        ended_at: None,
    }];
    let base = db::settings(&app.db).await?.console_url;
    let result = send(&cfg, t.channel, &list, &base).await;
    app.channels.done(t.channel, at, &result);
    match result {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => Err(ApiError::bad(format!("The test was not sent: {e:#}."))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(title: &str) -> Notice {
        Notice {
            id: 1,
            kind: "gateway_down".into(),
            title: title.into(),
            link: "/routing?tab=gateways".into(),
            at: 0,
            ended_at: None,
        }
    }

    #[test]
    fn endings_are_told_in_stages() {
        assert_eq!(stage(1000, 0, 500, 100), None);
        assert_eq!(stage(1000, 500, 500, 100), Some("soon"));
        assert_eq!(stage(1000, 900, 500, 100), Some("last"));
        assert_eq!(stage(1000, 1000, 500, 100), Some("over"));
        let l = license(
            r#"{"until":1000000,"plan":"Trial","id":"x"}"#,
            1_000_000 - DAY,
        )
        .unwrap();
        assert!(
            l.title.starts_with("The trial license ends on 1970-01-12"),
            "{}",
            l.title
        );
        assert!(l.key.ends_with(":last"));
        assert!(license(r#"{"until":100000000}"#, 0).is_none());
        assert!(license(r#"{"paused":true}"#, 0).is_none());
        assert!(license("", 0).is_none());
    }

    #[test]
    fn messages() {
        let one = [notice("The gateway Office is offline.")];
        assert_eq!(subject(&one), "ZenTrust: The gateway Office is offline");
        assert_eq!(
            text(&one, "https://zt.example.com:9443/"),
            "The gateway Office is offline. https://zt.example.com:9443/routing?tab=gateways"
        );
        assert_eq!(text(&one, ""), "The gateway Office is offline.");
        let many: Vec<Notice> = (0..23).map(|i| notice(&format!("{i}."))).collect();
        assert_eq!(subject(&many), "ZenTrust: 23 notices");
        assert!(text(&many, "").ends_with("19.\nAnd 3 more."));
    }

    #[test]
    fn secrets_are_not_shown() {
        let c = Config {
            webhook: Some(Webhook {
                url: "https://hooks.example.com/services/T0/S3CRET?x=1".into(),
                ca_pem: None,
            }),
            ..Default::default()
        };
        let v = shown(&c);
        assert_eq!(v["webhook"]["host"], "hooks.example.com");
        assert!(!v.to_string().contains("S3CRET"));
        assert_eq!(host_of("https://h.example?token=1"), "h.example");
    }

    #[test]
    fn a_failing_channel_waits_longer_each_time() {
        let c = Channels::default();
        let wait = |c: &Channels| c.with(Channel::Email, |h| h.not_before);
        let fail = || Err(anyhow::anyhow!("no"));
        c.done(Channel::Email, 0, &fail());
        assert_eq!(wait(&c), 60);
        c.done(Channel::Email, 0, &fail());
        assert_eq!(wait(&c), 120);
        for _ in 0..20 {
            c.done(Channel::Email, 0, &fail());
        }
        assert_eq!(wait(&c), 1800);
        c.done(Channel::Email, 5, &Ok(()));
        assert_eq!(
            (wait(&c), c.with(Channel::Email, |h| h.sent_at)),
            (0, Some(5))
        );
    }
}
