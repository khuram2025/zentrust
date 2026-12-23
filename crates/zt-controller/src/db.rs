//! Database access.

use crate::schedule::Schedule;
use crate::util::{ip_from_db, ip_to_db, now};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use uuid::Uuid;
use zt_policy::{Action, HealthStatus, Ipv4Net, Rule, When};
use zt_wire::Key32;

/// Embedded schema migrations.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// A device row.
#[derive(Clone, Debug, sqlx::FromRow, serde::Serialize)]
pub struct DeviceRow {
    pub id: Uuid,
    pub name: String,
    pub user_id: Option<Uuid>,
    pub os: String,
    #[serde(skip)]
    pub wg_key: Vec<u8>,
    #[serde(skip)]
    pub disco_key: Vec<u8>,
    #[serde(skip)]
    pub identity_key: Vec<u8>,
    #[serde(skip)]
    pub overlay_ip: i64,
    pub tags: Vec<String>,
    pub state: String,
    pub setup_key_id: Option<Uuid>,
    pub created_at: i64,
    pub approved_at: Option<i64>,
    pub last_seen: Option<i64>,
    pub quarantined: bool,
    pub quarantine_reason: String,
    pub posture: serde_json::Value,
    pub posture_at: Option<i64>,
    pub client_version: String,
    pub advertised_routes: Vec<String>,
    pub approved_routes: Vec<String>,
    pub platform: String,
    pub lock_sig: Option<serde_json::Value>,
    /// When the device's access ends (Unix seconds), if it does.
    pub access_until: Option<i64>,
    /// An administrator decided that it does not end.
    pub access_unlimited: bool,
    /// Removed once it has been offline for a while.
    pub temporary: bool,
}

/// The state policy sees for an approved device whose access has ended. It is
/// never stored.
pub const ENDED: &str = "ended";

impl DeviceRow {
    /// Whether the device is approved but its access has ended.
    pub fn access_ended(&self, now: i64) -> bool {
        self.state == "approved" && self.access_until.is_some_and(|t| t <= now)
    }

    pub fn ip(&self) -> Ipv4Addr {
        ip_from_db(self.overlay_ip)
    }

    pub fn wg(&self) -> Key32 {
        Key32(self.wg_key.as_slice().try_into().unwrap_or([0; 32]))
    }

    pub fn disco(&self) -> Key32 {
        Key32(self.disco_key.as_slice().try_into().unwrap_or([0; 32]))
    }
}

/// A user row, without secrets.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub password_hash: Option<String>,
    pub password_reset: bool,
    pub totp_secret: Option<Vec<u8>>,
    pub totp_pending: Option<Vec<u8>>,
    pub totp_last_step: i64,
    pub admin_role: Option<String>,
    pub disabled: bool,
    pub failed_logins: i32,
    pub locked_until: i64,
    pub created_at: i64,
    /// When the user last completed MFA.
    pub mfa_at: Option<i64>,
    /// Created or managed by the directory over SCIM.
    pub scim: bool,
    /// Synced from LDAP: the user's id in the directory.
    pub ldap_id: Option<String>,
}

pub async fn connect(url: &str) -> anyhow::Result<PgPool> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(url)
        .await?;
    if let Err(e) = MIGRATOR.run(&pool).await {
        if let sqlx::migrate::MigrateError::VersionMissing(v) = e {
            anyhow::bail!(
                "the database has migration {v} from a newer controller, which this version \
                 does not know: the package was downgraded without its database. Install the \
                 newer package again, then go back with /usr/share/zentrust/appliance/rollback.sh, \
                 which also restores the database dump taken before the upgrade"
            );
        }
        return Err(e.into());
    }
    Ok(pool)
}

/// Column list matching [`DeviceRow`], as a literal for `concat!`.
#[macro_export]
macro_rules! device_cols {
    () => {
        "id, name, user_id, os, wg_key, disco_key, identity_key, overlay_ip, tags, state, setup_key_id, created_at, approved_at, last_seen, quarantined, quarantine_reason, posture, posture_at, client_version, advertised_routes, approved_routes, platform, lock_sig, access_until, access_unlimited, temporary"
    };
}

/// Column list matching [`UserRow`], as a literal for `concat!`.
#[macro_export]
macro_rules! user_cols {
    () => {
        "id, username, display_name, password_hash, password_reset, totp_secret, totp_pending, totp_last_step, admin_role, disabled, failed_logins, locked_until, created_at, mfa_at, scim, ldap_id"
    };
}

pub async fn device(db: &PgPool, id: Uuid) -> sqlx::Result<Option<DeviceRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        device_cols!(),
        " FROM devices WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await
}

pub async fn device_by_identity(db: &PgPool, key: &Key32) -> sqlx::Result<Option<DeviceRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        device_cols!(),
        " FROM devices WHERE identity_key = $1"
    ))
    .bind(&key.0[..])
    .fetch_optional(db)
    .await
}

pub async fn devices(db: &PgPool) -> sqlx::Result<Vec<DeviceRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        device_cols!(),
        " FROM devices ORDER BY name, id"
    ))
    .fetch_all(db)
    .await
}

pub async fn user_by_name(db: &PgPool, username: &str) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        user_cols!(),
        " FROM users WHERE lower(username) = lower($1)"
    ))
    .bind(username)
    .fetch_optional(db)
    .await
}

pub async fn user(db: &PgPool, id: Uuid) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        user_cols!(),
        " FROM users WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await
}

/// A rule as stored.
#[derive(Clone, Debug, sqlx::FromRow, serde::Serialize, serde::Deserialize)]
pub struct RuleRow {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub position: i32,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub ports: Vec<String>,
    pub action: String,
    pub schedule: Option<serde_json::Value>,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub require_posture: Vec<String>,
    pub remediation: bool,
    pub requestable: bool,
    pub max_request_minutes: i32,
    /// Source users must have completed MFA within this many minutes.
    pub mfa_max_age_minutes: Option<i32>,
    /// The network whose firewall rule set holds the rule; `None` for the
    /// global section.
    #[serde(default, alias = "network")]
    pub network_id: Option<String>,
    /// Connections the rule decides go to the flow log.
    #[serde(default)]
    pub log: bool,
    /// `healthy` or `at_risk`: the least health a source needs in the
    /// rule's network.
    #[serde(default)]
    pub min_health: Option<String>,
    /// What source and destination devices must meet ([`When`] as JSON).
    #[serde(default)]
    pub src_when: Option<serde_json::Value>,
    #[serde(default)]
    pub dst_when: Option<serde_json::Value>,
}

/// A stored condition. One that cannot be read admits nobody.
fn stored_when(v: &serde_json::Value) -> When {
    serde_json::from_value(v.clone()).unwrap_or_else(|_| When::never())
}

/// Column list matching [`RuleRow`].
#[macro_export]
macro_rules! rule_cols {
    () => {
        "id, name, enabled, position, src, dst, ports, action, schedule, valid_from, valid_until, require_posture, remediation, requestable, max_request_minutes, mfa_max_age_minutes, network_id, log, min_health, src_when, dst_when"
    };
}

impl RuleRow {
    /// The policy form of the rule, ignoring time. Stored values were
    /// validated on write; anything that no longer parses is skipped rather
    /// than widening access (a rule left with no sources grants nothing).
    pub fn to_policy(&self) -> Rule {
        let action = match self.action.as_str() {
            "isolate" => Action::Isolate,
            "deny" => Action::Deny,
            _ => Action::Allow,
        };
        Rule {
            id: self.id,
            name: self.name.clone(),
            enabled: self.enabled,
            src: self.src.iter().filter_map(|s| s.parse().ok()).collect(),
            dst: self.dst.iter().filter_map(|s| s.parse().ok()).collect(),
            ports: self.ports.iter().filter_map(|s| s.parse().ok()).collect(),
            action,
            until: None,
            require_posture: self.require_posture.clone(),
            remediation: self.remediation,
            for_user: None,
            network: self.network_id.clone(),
            log: self.log,
            // a condition that cannot be read admits nobody
            min_health: self.min_health.as_deref().map(|h| match h {
                "healthy" => HealthStatus::Healthy,
                "at_risk" => HealthStatus::AtRisk,
                _ => HealthStatus::Unknown,
            }),
            src_when: self.src_when.as_ref().map(stored_when),
            dst_when: self.dst_when.as_ref().map(stored_when),
        }
    }

    /// The posture checks the rule asks a source or destination to pass.
    pub fn posture_needed(&self) -> (Vec<String>, Vec<String>) {
        let named = |w: &Option<serde_json::Value>| -> Vec<String> {
            w.as_ref()
                .map(stored_when)
                .iter()
                .flat_map(When::tests)
                .filter_map(|t| match t {
                    When::Posture { check } => Some(check.clone()),
                    _ => None,
                })
                .collect()
        };
        let mut src = self.require_posture.clone();
        src.extend(named(&self.src_when));
        (src, named(&self.dst_when))
    }

    pub fn schedule(&self) -> Option<Result<Schedule, String>> {
        self.schedule
            .as_ref()
            .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
    }
}

/// Rules in evaluation order.
pub async fn rules<'e, E: sqlx::PgExecutor<'e>>(db: E) -> sqlx::Result<Vec<RuleRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        rule_cols!(),
        " FROM rules ORDER BY position, created_at"
    ))
    .fetch_all(db)
    .await
}

/// A posture check as stored.
#[derive(Clone, Debug, sqlx::FromRow, serde::Serialize, serde::Deserialize)]
pub struct PostureRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub platforms: Vec<String>,
    pub spec: serde_json::Value,
    #[serde(default)]
    pub required: bool,
}

pub async fn posture_checks<'e, E: sqlx::PgExecutor<'e>>(db: E) -> sqlx::Result<Vec<PostureRow>> {
    sqlx::query_as(
        "SELECT name, description, platforms, spec, required, device_id, network_id FROM posture_checks ORDER BY name",
    )
    .fetch_all(db)
    .await
}

/// An approved just-in-time grant that has not expired.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ActiveGrant {
    pub rule_id: Uuid,
    pub user_id: Uuid,
    pub expires_at: i64,
}

/// Everything policy compilation needs, read in one transaction.
#[derive(Default)]
pub struct Snapshot {
    pub verification: crate::verification::Context,
    pub devices: BTreeMap<Uuid, DeviceRow>,
    pub groups_of: BTreeMap<Uuid, BTreeSet<String>>,
    pub rules: Vec<RuleRow>,
    pub posture: Vec<PostureRow>,
    pub grants: Vec<ActiveGrant>,
    /// When each user last completed MFA (Unix seconds).
    pub mfa_at: BTreeMap<Uuid, i64>,
    /// What outside systems last reported about each device.
    pub signals: crate::signals::Signals,
    /// Supplied only by App::live_snapshot for this process and connection.
    pub control_peers: BTreeMap<Uuid, crate::signals::ControlPeer>,
    pub networks: BTreeMap<Uuid, BTreeMap<String, String>>,
    pub adapters: crate::fabric::Adapters,
    pub split_dns: BTreeMap<String, crate::networks::Resolvers>,
    /// Dedicated gateways have an explicit list of active prefixes. Empty scope means global.
    pub appliance_routes: BTreeMap<Uuid, BTreeMap<String, String>>,
    /// Route priorities, network scopes and gateway health (`crate::routing`).
    pub routing: crate::routing::Routing,
    /// Health profiles, network health requirements and failure starts.
    pub health: crate::health::Config,
    /// Networks whose members may reach each other by default
    /// (`crate::firewall::network_default`).
    pub members_reach: BTreeSet<String>,
    /// Reusable objects; `rules` have their members in place already.
    pub objects: crate::objects::Objects,
}

pub async fn snapshot(db: &PgPool) -> sqlx::Result<Snapshot> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let devices: Vec<DeviceRow> =
        sqlx::query_as(concat!("SELECT ", device_cols!(), " FROM devices"))
            .fetch_all(&mut *tx)
            .await?;
    let members: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT gm.group_name, gm.user_id FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE NOT u.disabled")
            .fetch_all(&mut *tx)
            .await?;
    let disabled: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE disabled")
        .fetch_all(&mut *tx)
        .await?;
    let appliance_routes = sqlx::query_scalar::<
        _,
        sqlx::types::Json<BTreeMap<Uuid, BTreeMap<String, String>>>,
    >("SELECT value FROM settings WHERE key = 'appliance_routes'")
    .fetch_optional(&mut *tx)
    .await?
    .map(|v| v.0)
    .unwrap_or_default();
    let split_dns = sqlx::query_as::<_, (String, sqlx::types::Json<crate::networks::Resolvers>)>(
        "SELECT n.id,s.value FROM mesh_networks n JOIN settings s ON s.key='network_dns:'||n.id",
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(id, rules)| (id, rules.0))
    .collect();
    let memberships: Vec<(Uuid, String,String,String,Option<String>)> =
        sqlx::query_as("SELECT m.device_id,m.network_id,n.name,n.pool,m.address FROM mesh_members m JOIN mesh_networks n ON n.id=m.network_id WHERE m.approved")
            .fetch_all(&mut *tx)
            .await?;
    let objects = crate::objects::Objects::load(&mut *tx).await?;
    let mut rules = rules(&mut *tx).await?;
    for r in &mut rules {
        objects.apply(r);
    }
    let posture = posture_checks(&mut *tx).await?;
    let grants: Vec<ActiveGrant> = sqlx::query_as(
        "SELECT rule_id, user_id, expires_at FROM access_requests WHERE state = 'approved' AND expires_at > $1",
    )
    .bind(now())
    .fetch_all(&mut *tx)
    .await?;
    let mfa_at: Vec<(Uuid, i64)> =
        sqlx::query_as("SELECT id, mfa_at FROM users WHERE mfa_at IS NOT NULL AND NOT disabled")
            .fetch_all(&mut *tx)
            .await?;
    let signal_rows: Vec<(Uuid, String, bool, String, i64)> =
        sqlx::query_as("SELECT device_id, attribute, value, source, at FROM device_signals")
            .fetch_all(&mut *tx)
            .await?;
    let routing = crate::routing::Routing::load(&mut *tx).await?;
    let health = crate::health::load(&mut tx).await?;
    let members_reach: BTreeSet<String> =
        sqlx::query_scalar("SELECT id FROM mesh_networks WHERE members_reach")
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
    let mut signals = crate::signals::Signals::new();
    for (d, attribute, value, source, at) in signal_rows {
        signals.entry(d).or_default().push(crate::signals::Signal {
            attribute,
            value,
            source,
            at,
        });
    }
    let mut groups_of: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
    for (g, u) in members {
        groups_of.entry(u).or_default().insert(g);
    }
    let mut devices: BTreeMap<Uuid, DeviceRow> = devices
        .into_iter()
        // a disabled user's devices drop out of the mesh
        .filter(|d| !d.user_id.is_some_and(|u| disabled.contains(&u)))
        .map(|d| (d.id, d))
        .collect();
    // This projection is local to the policy snapshot. Never persist
    // membership as a tag that can be assigned via the tags API.
    let at = now();
    for dev in devices.values_mut() {
        // out of the mesh until it is renewed
        if dev.access_ended(at) {
            dev.state = ENDED.into();
        }
        dev.tags.retain(|tag| !tag.starts_with("network:"));
    }
    let mut networks: BTreeMap<Uuid, BTreeMap<String, String>> = BTreeMap::new();
    let mut adapters = crate::fabric::Adapters::new();
    for (id, network, name, pool, address) in memberships {
        if let Some(dev) = devices.get_mut(&id) {
            if let Some(addr) = address.and_then(|a| a.parse().ok())
                && let Ok(pool) = pool.parse()
                && zt_wire::update::compare_versions(&dev.client_version, "0.0.30")
                    .is_some_and(|o| !o.is_lt())
            {
                adapters
                    .entry(id)
                    .or_default()
                    .insert(network.clone(), (addr, pool));
            }
            dev.tags.push(format!("network:{network}"));
            networks.entry(id).or_default().insert(network, name);
        }
    }
    let mut snapshot = Snapshot {
        verification: Default::default(),
        control_peers: BTreeMap::new(),
        split_dns,
        devices,
        groups_of,
        rules,
        posture,
        grants,
        mfa_at: mfa_at.into_iter().collect(),
        signals,
        networks,
        appliance_routes,
        adapters,
        routing,
        health,
        members_reach,
        objects,
    };
    crate::verification::load(&mut tx, &mut snapshot).await?;
    tx.commit().await?;
    Ok(snapshot)
}

/// Records that the user has just completed MFA, so rules that need
/// recent MFA open again for the user's devices.
pub async fn record_mfa<'e, E: sqlx::PgExecutor<'e>>(db: E, user: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE users SET mfa_at = $2 WHERE id = $1")
        .bind(user)
        .bind(now())
        .execute(db)
        .await?;
    Ok(())
}

/// Picks the lowest free overlay address in `net`, skipping the network
/// address and addresses ending in .0 or .255.
pub async fn allocate_ip(db: &PgPool, net: Ipv4Net) -> anyhow::Result<Ipv4Addr> {
    let used: BTreeSet<i64> = sqlx::query_scalar("SELECT overlay_ip FROM devices")
        .fetch_all(db)
        .await?
        .into_iter()
        .collect();
    let base = u32::from(net.addr());
    let size = 1u64 << (32 - net.prefix_len());
    for off in 1..size.saturating_sub(1) {
        let ip = Ipv4Addr::from(base + off as u32);
        let last = ip.octets()[3];
        if last == 0
            || last == 255
            || ip == zt_wire::control::DNS_IP
            || used.contains(&ip_to_db(ip))
        {
            continue;
        }
        return Ok(ip);
    }
    anyhow::bail!("the overlay network {net} is full")
}

pub async fn touch_device(db: &PgPool, id: Uuid) {
    let _ = sqlx::query("UPDATE devices SET last_seen = $2 WHERE id = $1")
        .bind(id)
        .bind(now())
        .execute(db)
        .await;
}

use crate::auth as auth_defaults;

/// Settings with defaults.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Devices that users enrol wait for an administrator.
    pub require_device_approval: bool,
    /// Days until a device a user enrolls has to be renewed; 0: never.
    /// Devices without a user, such as servers, have no end.
    pub device_access_days: u32,
    /// Users must have TOTP before they can enrol a device.
    pub require_mfa_for_enrolment: bool,
    /// Console sign-in needs a second factor (authenticator code, passkey
    /// or MFA at the identity provider). When off, a user who has no
    /// authenticator signs in with the password alone; a user who has one
    /// still enters its code. On by default, so an upgrade changes nothing.
    pub require_mfa_for_console: bool,
    /// Shortest console password accepted (8 to 128).
    pub min_password_length: usize,
    /// Network map lifetime. Devices that lose the controller keep working
    /// this long, then fail closed.
    pub map_ttl_secs: u64,
    /// Admin console sessions end after this much inactivity.
    pub session_idle_secs: i64,
    /// And after this long regardless.
    pub session_max_secs: i64,
    /// How often devices run posture checks.
    pub posture_interval_secs: u64,
    /// Answer DNS for device names inside the mesh.
    pub dns_enabled: bool,
    /// Domain for device names, such as `zt.internal`.
    pub dns_domain: String,
    /// Longest just-in-time grant anyone may approve, in minutes.
    pub max_request_minutes: i32,
    /// Forward the audit log to a SIEM.
    pub siem: Option<crate::siem::SiemConfig>,
    /// Single sign-on to the console.
    pub oidc: Option<crate::oidc::OidcConfig>,
    /// Directory sync from LDAP or Active Directory (ADR 0011).
    pub ldap: Option<crate::ldap::LdapConfig>,
    /// SAML 2.0 single sign-on to the console (ADR 0012).
    pub saml: Option<crate::saml::SamlConfig>,
    /// The console's address as browsers use it, such as
    /// `https://zentrust.example.com:9443`. Passkeys are bound to its host
    /// name. Empty: the host each browser connects to.
    pub console_url: String,
    /// Changes to rules and posture checks wait for a second administrator.
    pub two_person_approval: bool,
    /// Devices that must block their local network while connected
    /// (selectors: `*`, `group:`, `tag:`, `user:`, `device:`).
    pub lockdown_lan: Vec<String>,
    /// Devices that must block traffic outside the mesh when the tunnel
    /// is down (same selectors).
    pub lockdown_kill_switch: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            require_device_approval: false,
            device_access_days: 180,
            require_mfa_for_enrolment: true,
            require_mfa_for_console: true,
            min_password_length: auth_defaults::MIN_PASSWORD_LEN,
            map_ttl_secs: 12 * 3600,
            session_idle_secs: 30 * 60,
            session_max_secs: 12 * 3600,
            posture_interval_secs: 300,
            dns_enabled: true,
            dns_domain: "zt.internal".into(),
            max_request_minutes: 8 * 60,
            siem: None,
            oidc: None,
            ldap: None,
            saml: None,
            console_url: String::new(),
            two_person_approval: false,
            lockdown_lan: Vec::new(),
            lockdown_kill_switch: Vec::new(),
        }
    }
}

pub async fn settings(db: &PgPool) -> sqlx::Result<Settings> {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'general'")
            .fetch_optional(db)
            .await?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default())
}

pub async fn save_settings(db: &PgPool, s: &Settings) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('general', $1)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(serde_json::to_value(s).expect("settings serialise"))
    .execute(db)
    .await?;
    Ok(())
}
