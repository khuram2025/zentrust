//! Logical networks on the controller's shared, globally unique overlay.
use crate::{
    App,
    admin_api::{Perm, Session},
    audit::{self, Actor},
    db,
    error::{ApiError, ApiResult},
    server::PeerIdentity,
    util::{now, valid_display_name},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/networks", get(list).post(create))
        .route("/networks/suggest-pool", get(crate::fabric::suggest))
        .route("/networks/{id}/dns", put(save_dns))
        .route("/networks/{id}", get(detail).put(update).delete(remove))
        .route(
            "/networks/{id}/members/{device}",
            put(approve).delete(detach),
        )
        .route(
            "/networks/{id}/fabric",
            get(crate::fabric::read).put(crate::fabric::configure),
        )
        .route(
            "/networks/{id}/invitations",
            axum::routing::post(crate::fabric::invite).delete(crate::fabric::cancel),
        )
        .route("/devices/{id}/inventory", get(read_inventory))
}

#[derive(Serialize, sqlx::FromRow)]
struct Network {
    id: String,
    name: String,
    description: String,
    created_at: i64,
    pool: String,
    /// The "members can reach each other" default (see `firewall_api`).
    members_can_reach: bool,
}
#[derive(Deserialize)]
struct Input {
    name: String,
    #[serde(default)]
    pool: Option<String>,
    #[serde(default)]
    description: String,
}
impl Input {
    fn validate(&self) -> ApiResult<()> {
        if !valid_display_name(self.name.trim())
            || self.description.len() > 512
            || self.description.chars().any(char::is_control)
        {
            return Err(ApiError::bad(
                "Use a name of 1–64 characters and a short description.",
            ));
        }
        Ok(())
    }
}

/// A network in the list, with what its members come to now.
#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    net: Network,
    /// Approved members that are approved devices.
    members: usize,
    online: usize,
    /// Devices asking to join.
    waiting: usize,
    /// Members in quarantine or limited by a failing health check.
    attention: usize,
}

async fn list(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<Vec<Listed>>> {
    s.require(Perm::View)?;
    let nets: Vec<Network> = sqlx::query_as(
        "SELECT id,name,description,created_at,pool,members_reach AS members_can_reach FROM mesh_networks ORDER BY lower(name),id",
    )
    .fetch_all(&app.db)
    .await?;
    let rows: Vec<(String, Uuid, bool)> =
        sqlx::query_as("SELECT network_id,device_id,approved FROM mesh_members")
            .fetch_all(&app.db)
            .await?;
    // (online, needs attention) of every approved device
    let devices: std::collections::BTreeMap<Uuid, (bool, bool)> = if rows.is_empty() {
        Default::default()
    } else {
        crate::admin_api::device_views(&app, db::devices(&app.db).await?)
            .await?
            .iter()
            .filter_map(|d| d.member_state())
            .collect()
    };
    Ok(Json(
        nets.into_iter()
            .map(|net| {
                let mut l = Listed {
                    net,
                    members: 0,
                    online: 0,
                    waiting: 0,
                    attention: 0,
                };
                for (_, device, approved) in rows.iter().filter(|(n, _, _)| *n == l.net.id) {
                    if !approved {
                        l.waiting += 1;
                    } else if let Some((online, attention)) = devices.get(device) {
                        l.members += 1;
                        l.online += usize::from(*online);
                        l.attention += usize::from(*attention);
                    }
                }
                l
            })
            .collect(),
    ))
}

async fn detail(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    s.require(Perm::View)?;
    let net: Network =
        sqlx::query_as("SELECT id,name,description,created_at,pool,members_reach AS members_can_reach FROM mesh_networks WHERE id=$1")
            .bind(&id)
            .fetch_optional(&app.db)
            .await?
            .ok_or_else(ApiError::not_found)?;
    let members:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('device_id',device_id,'approved',approved,'requested_at',requested_at) FROM mesh_members WHERE network_id=$1 ORDER BY requested_at").bind(&id).fetch_all(&app.db).await?;
    let dns: Option<Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key=$1")
        .bind(format!("network_dns:{id}"))
        .fetch_optional(&app.db)
        .await?;
    Ok(Json(
        json!({"network":net,"members":members,"dns":dns.unwrap_or_else(||json!({}))}),
    ))
}

pub(crate) type Resolvers = std::collections::BTreeMap<String, std::net::Ipv4Addr>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsRule {
    domain: String,
    server: std::net::Ipv4Addr,
}

fn validate_dns(rows: Vec<DnsRule>) -> ApiResult<Resolvers> {
    if rows.len() > 16 {
        return Err(ApiError::bad("Use up to 16 DNS rules per network."));
    }
    let mut rules = Resolvers::new();
    for row in rows {
        let name = row.domain.trim().to_ascii_lowercase();
        let name = name.strip_suffix('.').unwrap_or(&name);
        let ip = row.server;
        if !crate::util::valid_domain(name)
            || !name.contains('.')
            || !name
                .rsplit('.')
                .next()
                .is_some_and(|t| t.bytes().any(|b| b.is_ascii_alphabetic()))
            || ["zentryc.com", "localhost", "local", "arpa"]
                .iter()
                .any(|d| name == *d || name.ends_with(&format!(".{d}")))
        {
            return Err(ApiError::bad(
                "Use a domain such as corp.example without wildcards. Local and Zentryc domains are reserved.",
            ));
        }
        if ip.octets()[0] == 0
            || ip.octets()[0] >= 224
            || ip.is_loopback()
            || ip.is_link_local()
            || ip == zt_wire::control::DNS_IP
        {
            return Err(ApiError::bad("Enter a reachable unicast IPv4 DNS server."));
        }
        if rules.insert(name.to_string(), ip).is_some() {
            return Err(ApiError::bad("Each domain can appear only once."));
        }
    }
    Ok(rules)
}

async fn save_dns(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(rows): Json<Vec<DnsRule>>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Rules)?;
    s.require(Perm::Groups)?;
    let rules = validate_dns(rows)?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT id FROM mesh_networks WHERE id=$1 FOR UPDATE")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let key = format!("network_dns:{id}");
    if rules.is_empty() {
        sqlx::query("DELETE FROM settings WHERE key=$1")
            .bind(&key)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value")
            .bind(&key).bind(json!(rules)).execute(&mut *tx).await?;
    }
    audit::append(
        &mut tx,
        &s.actor(),
        "network.dns",
        &id,
        json!({"rules":rules}),
    )
    .await?;
    tx.commit().await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

#[test]
fn dns_rules_require_specific_unique_domains_and_unicast_servers() {
    let row = |s: &str, ip: &str| DnsRule {
        domain: s.into(),
        server: ip.parse().unwrap(),
    };
    let valid = |s: &str| row(s, "10.2.3.4");
    assert!(
        validate_dns(vec![valid("Corp.Example.")])
            .unwrap()
            .contains_key("corp.example")
    );
    assert!(validate_dns(vec![valid("corp.example"), valid("CORP.EXAMPLE.")]).is_err());
    for s in [
        ".",
        "*",
        "com",
        "*.corp.example",
        "a..b",
        "bad'.test",
        "zentryc.com",
        "x.zentryc.com",
        "corp.local",
        "12.34.56.78",
    ] {
        assert!(validate_dns(vec![valid(s)]).is_err(), "{s}");
    }
    for ip in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        assert!(validate_dns(vec![row("corp.example", ip)]).is_err());
    }
    assert!(validate_dns(vec![]).unwrap().is_empty());
}

async fn create(
    State(app): State<Arc<App>>,
    s: Session,
    Json(input): Json<Input>,
) -> ApiResult<Json<Network>> {
    s.require(Perm::Groups)?;
    if input.pool.is_some() {
        s.require(Perm::Rules)?;
    }
    let net = create_network(&app.db, &s.actor(), input, Some(app.cfg.overlay_net)).await?;
    network_changed(&app, &net.id, "created");
    Ok(Json(net))
}

/// Tells live update streams that the list of networks changed.
fn network_changed(app: &App, id: &str, change: &'static str) {
    app.hub
        .events
        .publish(crate::events::Event::NetworkChanged {
            network: id.to_string(),
            change,
        });
}

async fn create_network(
    db: &sqlx::PgPool,
    actor: &Actor,
    input: Input,
    overlay: Option<zt_policy::Ipv4Net>,
) -> ApiResult<Network> {
    input.validate()?;
    let id = format!("{:016x}", rand::random::<u64>());
    let mut tx = db.begin().await?;
    let pool = input.pool.as_deref().map(str::trim).unwrap_or_default();
    if input.pool.is_some() {
        sqlx::query("LOCK TABLE mesh_networks IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        let overlay = overlay.ok_or_else(|| ApiError::bad("Missing transport range"))?;
        crate::fabric::check_pool(&mut tx, "", pool, overlay).await?;
    }
    // A network made here starts with "members can reach each other" on, as in
    // ZeroTier, unless two-person approval is on: approving members is a
    // one-person action, so with the default on one account could open access
    // between devices alone. Turning it on later is a change a second
    // administrator approves. The setting is read under a share lock so a
    // concurrent save waits for this network. Networks that existed before
    // migration 0019 keep it off.
    let two_person: bool = sqlx::query_scalar(
        "SELECT coalesce((SELECT (value->>'two_person_approval')::boolean FROM settings
                           WHERE key = 'general' FOR SHARE), false)",
    )
    .fetch_one(&mut *tx)
    .await?;
    let reach = !two_person;
    let net: Network = sqlx::query_as("INSERT INTO mesh_networks(id,name,description,created_at,pool,members_reach) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,name,description,created_at,pool,members_reach AS members_can_reach")
        .bind(&id).bind(input.name.trim()).bind(input.description.trim()).bind(now()).bind(pool).bind(reach).fetch_one(&mut *tx).await?;
    audit::append(
        &mut tx,
        actor,
        "network.create",
        &id,
        json!({"name":input.name,"pool":pool,"members_can_reach":net.members_can_reach}),
    )
    .await?;
    tx.commit().await?;
    Ok(net)
}

async fn update(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Json(input): Json<Input>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    input.validate()?;
    let mut tx = app.db.begin().await?;
    if sqlx::query("UPDATE mesh_networks SET name=$2,description=$3 WHERE id=$1")
        .bind(&id)
        .bind(input.name.trim())
        .bind(input.description.trim())
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 0
    {
        return Err(ApiError::not_found());
    }
    audit::append(
        &mut tx,
        &s.actor(),
        "network.update",
        &id,
        json!({"name":input.name}),
    )
    .await?;
    tx.commit().await?;
    app.hub.mark_dirty();
    network_changed(&app, &id, "updated");
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    let mut tx = app.db.begin().await?;
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM rules WHERE $1=ANY(src) OR $1=ANY(dst))",
    )
    .bind(format!("network:{id}"))
    .fetch_one(&mut *tx)
    .await?
    {
        return Err(ApiError::conflict(
            "Remove this network from its access rules first.",
        ));
    }
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM policy_objects WHERE $1 = ANY(members))",
    )
    .bind(format!("network:{id}"))
    .fetch_one(&mut *tx)
    .await?
    {
        return Err(ApiError::conflict(
            "Remove this network from its reusable objects first.",
        ));
    }
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM posture_checks WHERE network_id=$1)",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?
    {
        return Err(ApiError::conflict(
            "Remove the network health checks first.",
        ));
    }
    crate::fabric::ensure_unbound(&mut tx, &id).await?;
    // a key for this network must not go on enrolling devices into no network
    sqlx::query("UPDATE setup_keys SET revoked=TRUE WHERE network_id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    if sqlx::query("DELETE FROM mesh_networks WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 0
    {
        return Err(ApiError::not_found());
    }
    sqlx::query("DELETE FROM settings WHERE key=$1 OR key=$2")
        .bind(format!("network_dns:{id}"))
        .bind(format!("network_path:{id}"))
        .execute(&mut *tx)
        .await?;
    audit::append(&mut tx, &s.actor(), "network.delete", &id, json!({})).await?;
    tx.commit().await?;
    app.hub.mark_dirty();
    network_changed(&app, &id, "deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn approve(
    State(app): State<Arc<App>>,
    s: Session,
    Path((id, dev)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    approve_member(&app.db, &s.actor(), id, dev).await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn approve_member(db: &sqlx::PgPool, actor: &Actor, id: String, dev: Uuid) -> ApiResult<()> {
    let mut tx = db.begin().await?;
    crate::fabric::lock(&mut tx, &id).await?;
    let rows=sqlx::query("INSERT INTO mesh_members(network_id,device_id,approved,requested_at)
      SELECT n.id,d.id,true,$3 FROM mesh_networks n,devices d WHERE n.id=$1 AND d.id=$2 AND d.state='approved'
      ON CONFLICT(network_id,device_id) DO UPDATE SET approved=true").bind(&id).bind(dev).bind(now()).execute(&mut *tx).await?.rows_affected();
    if rows == 0 {
        return Err(ApiError::bad(
            "Select an existing network and an approved device.",
        ));
    }
    crate::fabric::allocate(&mut tx, &id).await?;
    audit::append(
        &mut tx,
        actor,
        "network.approve",
        &id,
        json!({"device":dev}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Puts a device that enrolled with a network's setup key into that network.
/// The device stays enrolled when it cannot be admitted, such as with a full
/// address pool: it then waits in the network's join requests.
pub(crate) async fn join_by_key(db: &sqlx::PgPool, network: &str, dev: Uuid) -> ApiResult<()> {
    let Err(e) = approve_member(db, &Actor::Device(dev), network.to_string(), dev).await else {
        return Ok(());
    };
    tracing::warn!(device = %dev, network, error = %e.message, "setup key: not admitted to its network");
    sqlx::query(
        "INSERT INTO mesh_members(network_id,device_id,approved,requested_at)
         SELECT id,$2,false,$3 FROM mesh_networks WHERE id=$1 ON CONFLICT DO NOTHING",
    )
    .bind(network)
    .bind(dev)
    .bind(now())
    .execute(db)
    .await?;
    Ok(())
}

/// Local provisioning uses the same validation and audit trail as the console.
pub async fn cli_create(url: &str, name: String, description: String) -> anyhow::Result<String> {
    let db = db::connect(url).await?;
    create_network(
        &db,
        &Actor::System,
        Input {
            name,
            description,
            pool: None,
        },
        None,
    )
    .await
    .map(|n| n.id)
    .map_err(|e| anyhow::anyhow!(e.message))
}

pub async fn cli_approve(url: &str, network: String, device: Uuid) -> anyhow::Result<()> {
    let db = db::connect(url).await?;
    approve_member(&db, &Actor::System, network, device)
        .await
        .map_err(|e| anyhow::anyhow!(e.message))
}

async fn detach(
    State(app): State<Arc<App>>,
    s: Session,
    Path((id, dev)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    s.require(Perm::Groups)?;
    let mut tx = app.db.begin().await?;
    if sqlx::query("DELETE FROM mesh_members WHERE network_id=$1 AND device_id=$2")
        .bind(&id)
        .bind(dev)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 0
    {
        return Err(ApiError::not_found());
    }
    audit::append(
        &mut tx,
        &s.actor(),
        "network.detach",
        &id,
        json!({"device":dev}),
    )
    .await?;
    tx.commit().await?;
    app.hub.mark_dirty();
    Ok(StatusCode::NO_CONTENT)
}

async fn device(app: &App, peer: PeerIdentity) -> ApiResult<Uuid> {
    let identity = peer
        .0
        .ok_or_else(|| ApiError::unauthorized("device certificate required"))?;
    let d = db::device_by_identity(&app.db, &identity)
        .await?
        .filter(|d| d.state == "approved")
        .ok_or_else(|| ApiError::forbidden("approved device required"))?;
    Ok(d.id)
}

#[derive(Deserialize)]
pub(crate) struct Join {
    pub network_id: String,
    pub invitation: Option<String>,
}
pub(crate) async fn join(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<PeerIdentity>,
    Json(input): Json<Join>,
) -> ApiResult<Json<Value>> {
    let dev = device(&app, peer).await?;
    let id = input.network_id.trim().to_ascii_lowercase();
    if id.len() != 16 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad("Expected a 16-digit hexadecimal network ID."));
    }
    let approved =
        crate::fabric::request(&app, &id, dev, input.invitation.as_deref(), false).await?;
    Ok(Json(json!({"approved":approved})))
}

#[derive(Deserialize, Serialize)]
struct Software {
    name: String,
    version: String,
    #[serde(default)]
    publisher: String,
    #[serde(default)]
    installed_on: String,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Profile {
    hostname: String,
    caption: String,
    architecture: String,
    model: String,
    manufacturer: String,
    processor: String,
    build: Option<u64>,
    revision: Option<u64>,
    processors: Option<u64>,
    memory_total: Option<u64>,
    memory_free: Option<u64>,
    disk_total: Option<u64>,
    disk_free: Option<u64>,
    last_boot: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct Inventory {
    #[serde(default)]
    profile: Profile,
    os: String,
    software: Vec<Software>,
}
pub(crate) async fn inventory(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<PeerIdentity>,
    Json(body): Json<Inventory>,
) -> ApiResult<StatusCode> {
    let id = device(&app, peer).await?;
    let valid = |s: &str| s.len() <= 512 && !s.chars().any(char::is_control);
    let p = &body.profile;
    if !valid(&body.os)
        || [
            &p.hostname,
            &p.caption,
            &p.architecture,
            &p.model,
            &p.manufacturer,
            &p.processor,
        ]
        .into_iter()
        .any(|v| !valid(v))
        || [
            p.build,
            p.revision,
            p.processors,
            p.memory_total,
            p.memory_free,
            p.disk_total,
            p.disk_free,
            p.last_boot,
        ]
        .into_iter()
        .flatten()
        .any(|v| v > 9_007_199_254_740_991)
        || body.software.len() > 4096
        || body.software.iter().any(|p| {
            !valid(&p.name) || !valid(&p.version) || !valid(&p.publisher) || !valid(&p.installed_on)
        })
    {
        return Err(ApiError::bad("invalid inventory"));
    }
    sqlx::query("INSERT INTO device_inventory(device_id,collected_at,os,software,profile) VALUES($1,$2,$3,$4,$5)
      ON CONFLICT(device_id) DO UPDATE SET collected_at=excluded.collected_at,os=excluded.os,software=excluded.software, profile=excluded.profile")
      .bind(id).bind(now()).bind(body.os).bind(json!(body.software)).bind(json!(body.profile)).execute(&app.db).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn read_inventory(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Option<Value>>> {
    s.require(Perm::View)?;
    Ok(Json(sqlx::query_scalar("SELECT jsonb_build_object('os',os,'software',software,'profile',profile,'collected_at',collected_at) FROM device_inventory WHERE device_id=$1")
      .bind(id).fetch_optional(&app.db).await?))
}
