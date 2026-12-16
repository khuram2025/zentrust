//! One-way sync of users and groups from LDAP or Active Directory
//! (ADR 0011).
//!
//! The controller binds with a read-only service account over LDAPS or
//! StartTLS (never plaintext), reads users and groups with paged searches,
//! and makes ZenTrust match: it creates users and groups, follows renames by
//! the directory's stable id, sets group membership, and disables users who
//! left the directory or are disabled there. It only touches users and
//! groups it created (`ldap_id` set); local and SCIM ones are left alone,
//! and a directory user whose name is taken is skipped and reported. Admin
//! roles never come from the directory.
//!
//! A run that finds no users, or would disable more than 20% (and more than
//! 10) of the users it manages, stops before changing anything, unless an
//! administrator applies it after looking at the preview.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::audit::{self, Actor};
use crate::error::{ApiError, ApiResult};
use crate::util::now;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use uuid::Uuid;

const PAGE: i32 = 500;
const TIMEOUT: Duration = Duration::from_secs(30);
/// Skipped entries listed in a report; the count is always complete.
const MAX_LISTED: usize = 50;
/// Members of one group read in total, across range retrieval.
const MAX_MEMBERS: usize = 100_000;

fn d_user_filter() -> String {
    "(&(objectClass=user)(objectCategory=person))".into()
}
fn d_username_attr() -> String {
    "sAMAccountName".into()
}
fn d_display_attr() -> String {
    "displayName".into()
}
fn d_id_attr() -> String {
    "objectGUID".into()
}
fn d_group_filter() -> String {
    "(objectClass=group)".into()
}
fn d_group_name_attr() -> String {
    "cn".into()
}
fn d_member_attr() -> String {
    "member".into()
}
fn d_interval() -> u32 {
    15
}

/// LDAP settings, kept with the other settings. Defaults suit Active
/// Directory; the console has an OpenLDAP preset too.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LdapConfig {
    #[serde(default)]
    pub enabled: bool,
    /// `ldaps://host[:port]`, or `ldap://host[:port]` with `starttls`.
    pub url: String,
    /// Required with `ldap://`; never falls back to plaintext.
    #[serde(default)]
    pub starttls: bool,
    pub bind_dn: String,
    /// Kept in the database; the API never returns it.
    #[serde(default)]
    pub bind_password: String,
    /// PEM of a private CA that issued the server's certificate.
    #[serde(default)]
    pub ca_pem: Option<String>,
    pub user_base: String,
    #[serde(default = "d_user_filter")]
    pub user_filter: String,
    #[serde(default = "d_username_attr")]
    pub username_attr: String,
    #[serde(default = "d_display_attr")]
    pub display_name_attr: String,
    /// Stable id: `objectGUID` (Active Directory) or `entryUUID`.
    #[serde(default = "d_id_attr")]
    pub id_attr: String,
    pub group_base: String,
    #[serde(default = "d_group_filter")]
    pub group_filter: String,
    #[serde(default = "d_group_name_attr")]
    pub group_name_attr: String,
    #[serde(default = "d_member_attr")]
    pub member_attr: String,
    #[serde(default = "d_interval")]
    pub interval_minutes: u32,
}

fn valid_attr(a: &str) -> bool {
    (1..=64).contains(&a.len())
        && a.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn valid_filter(f: &str) -> bool {
    f.len() <= 1024 && f.starts_with('(') && f.ends_with(')') && ldap3::parse_filter(f).is_ok()
}

impl LdapConfig {
    pub fn validate(&self) -> Result<(), String> {
        let url = url::Url::parse(&self.url).map_err(|_| "the LDAP URL is not valid")?;
        match url.scheme() {
            "ldaps" => {
                if self.starttls {
                    return Err("StartTLS is for ldap:// URLs; ldaps:// is TLS already".into());
                }
            }
            "ldap" => {
                if !self.starttls {
                    return Err(
                        "plain ldap:// needs StartTLS; use ldaps:// or turn StartTLS on".into(),
                    );
                }
            }
            _ => return Err("the LDAP URL must start with ldaps:// or ldap://".into()),
        }
        if url.host_str().is_none_or(str::is_empty) || url.path().len() > 1 || url.query().is_some()
        {
            return Err("the LDAP URL is scheme, host and port only".into());
        }
        for (what, v) in [
            ("bind DN", &self.bind_dn),
            ("user base DN", &self.user_base),
            ("group base DN", &self.group_base),
        ] {
            if v.trim().is_empty() || v.len() > 512 {
                return Err(format!("the {what} is required"));
            }
        }
        for (what, f) in [
            ("user filter", &self.user_filter),
            ("group filter", &self.group_filter),
        ] {
            if !valid_filter(f) {
                return Err(format!("the {what} is not a valid LDAP filter"));
            }
        }
        for a in [
            &self.username_attr,
            &self.display_name_attr,
            &self.id_attr,
            &self.group_name_attr,
            &self.member_attr,
        ] {
            if !valid_attr(a) {
                return Err(format!("{a:?} is not an attribute name"));
            }
        }
        if !(5..=1440).contains(&self.interval_minutes) {
            return Err("sync runs every 5 to 1440 minutes".into());
        }
        if let Some(pem) = &self.ca_pem
            && crate::httpc::roots(Some(pem)).is_empty()
        {
            return Err("the CA certificate is not valid PEM".into());
        }
        if self.enabled && self.bind_password.is_empty() {
            return Err("the bind password is required".into());
        }
        Ok(())
    }
}

/// A user as the directory has it.
#[derive(Clone, Debug, PartialEq)]
pub struct DirUser {
    pub id: String,
    pub dn: String,
    pub username: String,
    pub display_name: String,
    pub disabled: bool,
}

/// A group as the directory has it, with member DNs.
#[derive(Clone, Debug, PartialEq)]
pub struct DirGroup {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Directory {
    pub users: Vec<DirUser>,
    pub groups: Vec<DirGroup>,
    /// Entries left out (no id or username, bad username), with why.
    pub skipped: Vec<String>,
}

/// DNs compare case-insensitively and without spaces around separators.
pub fn norm_dn(dn: &str) -> String {
    let mut out = String::with_capacity(dn.len());
    let mut chars = dn.trim().chars().peekable();
    while let Some(c) = chars.next() {
        if c == ',' || c == '=' {
            while out.ends_with(' ') {
                out.pop();
            }
            out.push(c);
            while chars.peek() == Some(&' ') {
                chars.next();
            }
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// objectGUID as Active Directory shows it (mixed-endian).
fn guid_text(b: &[u8]) -> String {
    if b.len() != 16 {
        return b.iter().map(|x| format!("{x:02x}")).collect();
    }
    let h = |r: &[u8]| r.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let rev = |r: &[u8]| {
        r.iter()
            .rev()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    format!(
        "{}-{}-{}-{}-{}",
        rev(&b[0..4]),
        rev(&b[4..6]),
        rev(&b[6..8]),
        h(&b[8..10]),
        h(&b[10..16])
    )
}

fn first(e: &SearchEntry, attr: &str) -> Option<String> {
    let find = |m: &HashMap<String, Vec<String>>| {
        m.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(attr))
            .and_then(|(_, v)| v.first().cloned())
    };
    find(&e.attrs).or_else(|| {
        e.bin_attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(attr))
            .and_then(|(_, v)| v.first())
            .map(|b| guid_text(b))
    })
}

fn valid_username(u: &str) -> bool {
    (1..=64).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

fn tls_config(cfg: &LdapConfig) -> Arc<rustls::ClientConfig> {
    let roots = crate::httpc::roots(cfg.ca_pem.as_deref());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(zt_tls::provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Reads users and groups. Fails on any connection, TLS, bind or search
/// error, so a partial read never reaches [`plan`].
pub async fn read(cfg: &LdapConfig) -> anyhow::Result<Directory> {
    use anyhow::Context as _;
    let settings = LdapConnSettings::new()
        .set_conn_timeout(TIMEOUT)
        .set_starttls(cfg.starttls)
        .set_config(tls_config(cfg));
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .context("connecting (TLS)")?;
    ldap3::drive!(conn);
    ldap.with_timeout(TIMEOUT)
        .simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await?
        .success()
        .context("binding")?;
    let mut dir = Directory::default();

    let uattrs = vec![
        cfg.username_attr.as_str(),
        cfg.display_name_attr.as_str(),
        cfg.id_attr.as_str(),
        "userAccountControl",
    ];
    for e in search(&mut ldap, &cfg.user_base, &cfg.user_filter, &uattrs)
        .await
        .context("searching users")?
    {
        let (Some(id), Some(username)) = (first(&e, &cfg.id_attr), first(&e, &cfg.username_attr))
        else {
            dir.skipped.push(format!(
                "{}: no {} or {}",
                e.dn, cfg.id_attr, cfg.username_attr
            ));
            continue;
        };
        if !valid_username(&username) {
            dir.skipped
                .push(format!("{}: {username:?} is not a valid username", e.dn));
            continue;
        }
        let disabled = first(&e, "userAccountControl")
            .and_then(|v| v.parse::<i64>().ok())
            .is_some_and(|v| v & 2 != 0);
        dir.users.push(DirUser {
            display_name: first(&e, &cfg.display_name_attr).unwrap_or_default(),
            dn: norm_dn(&e.dn),
            id,
            username,
            disabled,
        });
    }

    let gattrs = vec![
        cfg.group_name_attr.as_str(),
        cfg.id_attr.as_str(),
        cfg.member_attr.as_str(),
    ];
    for e in search(&mut ldap, &cfg.group_base, &cfg.group_filter, &gattrs)
        .await
        .context("searching groups")?
    {
        let (Some(id), Some(name)) = (first(&e, &cfg.id_attr), first(&e, &cfg.group_name_attr))
        else {
            dir.skipped.push(format!(
                "{}: no {} or {}",
                e.dn, cfg.id_attr, cfg.group_name_attr
            ));
            continue;
        };
        let members = members_of(&mut ldap, &e, &cfg.member_attr)
            .await
            .context("reading group members")?;
        dir.groups.push(DirGroup {
            id,
            name,
            members: members.iter().map(|m| norm_dn(m)).collect(),
        });
    }
    let _ = ldap.unbind().await;
    Ok(dir)
}

async fn search(
    ldap: &mut ldap3::Ldap,
    base: &str,
    filter: &str,
    attrs: &[&str],
) -> anyhow::Result<Vec<SearchEntry>> {
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![
        Box::new(EntriesOnly::new()),
        Box::new(PagedResults::new(PAGE)),
    ];
    let mut s = ldap
        .streaming_search_with(adapters, base, Scope::Subtree, filter, attrs.to_vec())
        .await?;
    let mut out = Vec::new();
    while let Some(e) = s.next().await? {
        out.push(SearchEntry::construct(e));
    }
    s.finish().await.success()?;
    Ok(out)
}

/// Members, following Active Directory's range retrieval
/// (`member;range=0-1499`) for large groups.
async fn members_of(
    ldap: &mut ldap3::Ldap,
    e: &SearchEntry,
    attr: &str,
) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    let mut next = None;
    for (k, v) in &e.attrs {
        let k = k.to_ascii_lowercase();
        if k == attr.to_ascii_lowercase() {
            out.extend(v.iter().cloned());
        } else if let Some(r) =
            k.strip_prefix(&format!("{}{}", attr.to_ascii_lowercase(), ";range="))
        {
            out.extend(v.iter().cloned());
            next = range_next(r);
        }
    }
    while let Some(start) = next.take() {
        if out.len() > MAX_MEMBERS {
            anyhow::bail!("{}: more than {MAX_MEMBERS} members", e.dn);
        }
        let want = format!("{attr};range={start}-*");
        let (rs, _) = ldap
            .search(&e.dn, Scope::Base, "(objectClass=*)", vec![want.as_str()])
            .await?
            .success()?;
        for r in rs {
            let r = SearchEntry::construct(r);
            for (k, v) in r.attrs {
                if let Some(range) = k
                    .to_ascii_lowercase()
                    .strip_prefix(&format!("{};range=", attr.to_ascii_lowercase()))
                {
                    out.extend(v);
                    next = range_next(range);
                }
            }
        }
    }
    Ok(out)
}

/// `0-1499` continues at 1500; `1500-*` is the last part.
fn range_next(r: &str) -> Option<u64> {
    let (_, end) = r.split_once('-')?;
    end.parse::<u64>().ok().map(|e| e + 1)
}

/// A ZenTrust user as the sync sees it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct DbUser {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub ldap_id: Option<String>,
    pub disabled: bool,
    pub ldap_disabled: bool,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct DbGroup {
    pub name: String,
    pub display_name: Option<String>,
    pub ldap_id: Option<String>,
}

/// What a run changes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    /// New users: (new id, directory user).
    pub create: Vec<(Uuid, DirUser)>,
    /// (id, new username if renamed, new display name if changed).
    pub update: Vec<(Uuid, Option<String>, Option<String>)>,
    pub disable: Vec<Uuid>,
    pub enable: Vec<Uuid>,
    /// New groups: directory id and name (the rule name is chosen on apply).
    pub create_groups: Vec<DirGroup>,
    /// (group name, new directory name).
    pub rename_groups: Vec<(String, String)>,
    /// Wanted members of every LDAP group, by directory group id.
    pub members: BTreeMap<String, BTreeSet<Uuid>>,
    pub skipped: Vec<String>,
    /// Why the run should not be applied without an administrator.
    pub stop: Option<String>,
}

/// Works out the changes. Pure, so it is tested without a directory.
pub fn plan(dir: &Directory, users: &[DbUser], groups: &[DbGroup]) -> Plan {
    let mut p = Plan {
        skipped: dir.skipped.clone(),
        ..Plan::default()
    };
    let by_ldap: HashMap<&str, &DbUser> = users
        .iter()
        .filter_map(|u| u.ldap_id.as_deref().map(|l| (l, u)))
        .collect();
    let mut names: HashMap<String, Uuid> = users
        .iter()
        .map(|u| (u.username.to_lowercase(), u.id))
        .collect();
    let mut seen = BTreeSet::new();
    let mut by_dn: HashMap<&str, Uuid> = HashMap::new();
    for d in &dir.users {
        if !seen.insert(d.id.as_str()) {
            p.skipped.push(format!("{}: duplicate id {}", d.dn, d.id));
            continue;
        }
        let lname = d.username.to_lowercase();
        match by_ldap.get(d.id.as_str()) {
            Some(u) => {
                by_dn.insert(&d.dn, u.id);
                let rename = if u.username == d.username {
                    None
                } else if names.get(&lname).is_some_and(|other| *other != u.id) {
                    p.skipped.push(format!(
                        "{}: cannot rename to {:?}, the name is taken",
                        d.dn, d.username
                    ));
                    None
                } else {
                    names.remove(&u.username.to_lowercase());
                    names.insert(lname, u.id);
                    Some(d.username.clone())
                };
                let display = (u.display_name != d.display_name).then(|| d.display_name.clone());
                if rename.is_some() || display.is_some() {
                    p.update.push((u.id, rename, display));
                }
                if d.disabled && !u.disabled {
                    p.disable.push(u.id);
                } else if !d.disabled && u.disabled && u.ldap_disabled {
                    p.enable.push(u.id);
                }
            }
            None => {
                if names.contains_key(&lname) {
                    p.skipped.push(format!(
                        "{}: the username {:?} is taken by another user",
                        d.dn, d.username
                    ));
                    continue;
                }
                let id = Uuid::new_v4();
                names.insert(lname, id);
                by_dn.insert(&d.dn, id);
                p.create.push((id, d.clone()));
            }
        }
    }
    // gone from the directory
    let present: BTreeSet<&str> = dir.users.iter().map(|u| u.id.as_str()).collect();
    for u in users {
        if let Some(l) = &u.ldap_id
            && !present.contains(l.as_str())
            && !u.disabled
        {
            p.disable.push(u.id);
        }
    }

    let by_gid: HashMap<&str, &DbGroup> = groups
        .iter()
        .filter_map(|g| g.ldap_id.as_deref().map(|l| (l, g)))
        .collect();
    let mut gseen = BTreeSet::new();
    for g in &dir.groups {
        if !gseen.insert(g.id.as_str()) {
            continue;
        }
        match by_gid.get(g.id.as_str()) {
            Some(db) if db.display_name.as_deref() != Some(g.name.as_str()) => {
                p.rename_groups.push((db.name.clone(), g.name.clone()));
            }
            Some(_) => {}
            None => p.create_groups.push(g.clone()),
        }
        let want: BTreeSet<Uuid> = g
            .members
            .iter()
            .filter_map(|m| by_dn.get(m.as_str()).copied())
            .collect();
        p.members.insert(g.id.clone(), want);
    }
    // groups gone from the directory keep their name for rules, but no one
    for g in groups {
        if let Some(l) = &g.ldap_id
            && !gseen.contains(l.as_str())
        {
            p.members.insert(l.clone(), BTreeSet::new());
        }
    }

    let managed = users
        .iter()
        .filter(|u| u.ldap_id.is_some() && !u.disabled)
        .count();
    if dir.users.is_empty() && managed > 0 {
        p.stop = Some(format!(
            "the directory returned no users while {managed} are synced; check the base DN and filter"
        ));
    } else if p.disable.len() > 10 && p.disable.len() * 5 > managed {
        p.stop = Some(format!(
            "this run would disable {} of {managed} synced users",
            p.disable.len()
        ));
    }
    p
}

/// The outcome of a run, shown in the console.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    pub at: i64,
    pub ok: bool,
    pub applied: bool,
    pub dry_run: bool,
    pub error: Option<String>,
    pub stopped: Option<String>,
    pub users_seen: usize,
    pub groups_seen: usize,
    pub created: usize,
    pub updated: usize,
    pub disabled: usize,
    pub enabled: usize,
    pub groups_created: usize,
    pub memberships_added: usize,
    pub memberships_removed: usize,
    pub skipped: usize,
    /// The first skipped entries, with why.
    pub skipped_list: Vec<String>,
}

/// Sync state kept while the controller runs.
#[derive(Default)]
pub struct SyncState {
    last: std::sync::Mutex<Option<Report>>,
    last_ok_at: std::sync::atomic::AtomicI64,
    running: tokio::sync::Mutex<()>,
}

impl SyncState {
    pub fn last(&self) -> Option<Report> {
        self.last.lock().ok().and_then(|l| l.clone())
    }
    /// When a run last succeeded (Unix seconds, 0 if never).
    pub fn last_ok_at(&self) -> i64 {
        self.last_ok_at.load(std::sync::atomic::Ordering::Relaxed)
    }
}

fn actor() -> Actor {
    Actor::User("ldap sync".into())
}

/// Reads the directory and applies (or with `dry_run`, only works out) the
/// changes. `force` applies a run the guard stopped.
pub async fn run(app: &App, cfg: &LdapConfig, dry_run: bool, force: bool) -> Report {
    let _one = app.ldap.running.lock().await;
    let mut r = Report {
        at: now(),
        dry_run,
        ..Report::default()
    };
    match run_inner(app, cfg, dry_run, force, &mut r).await {
        Ok(()) => r.ok = true,
        Err(e) => {
            warn!(error = %format!("{e:#}"), "LDAP sync failed");
            r.error = Some(format!("{e:#}"));
        }
    }
    if r.ok && !dry_run && r.stopped.is_none() {
        app.ldap
            .last_ok_at
            .store(r.at, std::sync::atomic::Ordering::Relaxed);
    }
    if !dry_run && let Ok(mut l) = app.ldap.last.lock() {
        *l = Some(r.clone());
    }
    r
}

async fn run_inner(
    app: &App,
    cfg: &LdapConfig,
    dry_run: bool,
    force: bool,
    r: &mut Report,
) -> anyhow::Result<()> {
    let dir = read(cfg).await?;
    r.users_seen = dir.users.len();
    r.groups_seen = dir.groups.len();
    let users: Vec<DbUser> = sqlx::query_as(
        "SELECT id, username, display_name, ldap_id, disabled, ldap_disabled FROM users",
    )
    .fetch_all(&app.db)
    .await?;
    let groups: Vec<DbGroup> = sqlx::query_as("SELECT name, display_name, ldap_id FROM groups")
        .fetch_all(&app.db)
        .await?;
    let p = plan(&dir, &users, &groups);
    r.created = p.create.len();
    r.updated = p.update.len();
    r.disabled = p.disable.len();
    r.enabled = p.enable.len();
    r.groups_created = p.create_groups.len();
    r.skipped = p.skipped.len();
    r.skipped_list = p.skipped.iter().take(MAX_LISTED).cloned().collect();
    r.stopped = p.stop.clone();
    let (added, removed) = membership_delta(app, &p).await?;
    r.memberships_added = added;
    r.memberships_removed = removed;
    if dry_run || (p.stop.is_some() && !force) {
        return Ok(());
    }
    apply(app, &p).await?;
    r.applied = true;
    if p.stop.is_some() {
        r.stopped = None;
    }
    info!(
        created = r.created,
        disabled = r.disabled,
        enabled = r.enabled,
        "LDAP sync applied"
    );
    Ok(())
}

async fn current_members(app: &App) -> sqlx::Result<BTreeMap<String, BTreeSet<Uuid>>> {
    let rows: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT g.ldap_id, m.user_id FROM group_members m JOIN groups g ON g.name = m.group_name
         WHERE g.ldap_id IS NOT NULL",
    )
    .fetch_all(&app.db)
    .await?;
    let mut out: BTreeMap<String, BTreeSet<Uuid>> = BTreeMap::new();
    for (g, u) in rows {
        out.entry(g).or_default().insert(u);
    }
    Ok(out)
}

async fn membership_delta(app: &App, p: &Plan) -> sqlx::Result<(usize, usize)> {
    let cur = current_members(app).await?;
    let empty = BTreeSet::new();
    let (mut a, mut d) = (0, 0);
    for (g, want) in &p.members {
        let have = cur.get(g).unwrap_or(&empty);
        a += want.difference(have).count();
        d += have.difference(want).count();
    }
    Ok((a, d))
}

async fn apply(app: &App, p: &Plan) -> anyhow::Result<()> {
    let t = now();
    let mut tx = app.db.begin().await?;
    let mut log: Vec<(&'static str, String, serde_json::Value)> = Vec::new();
    for (id, d) in &p.create {
        sqlx::query(
            "INSERT INTO users (id, username, display_name, password_hash, disabled, ldap_disabled, ldap_id, created_at)
             VALUES ($1, $2, $3, NULL, $4, $4, $5, $6)",
        )
        .bind(id)
        .bind(&d.username)
        .bind(&d.display_name)
        .bind(d.disabled)
        .bind(&d.id)
        .bind(t)
        .execute(&mut *tx)
        .await?;
        log.push(("ldap.user.create", d.username.clone(), json!({ "id": id })));
    }
    for (id, name, display) in &p.update {
        let old: String = sqlx::query_scalar(
            "UPDATE users u SET username = COALESCE($2, u.username), display_name = COALESCE($3, u.display_name)
             FROM users o WHERE u.id = $1 AND o.id = u.id RETURNING o.username",
        )
        .bind(id)
        .bind(name)
        .bind(display)
        .fetch_one(&mut *tx)
        .await?;
        log.push((
            "ldap.user.update",
            name.clone().unwrap_or(old.clone()),
            json!({ "id": id, "renamed_from": name.as_ref().map(|_| old) }),
        ));
    }
    for id in &p.disable {
        let name: String = sqlx::query_scalar(
            "UPDATE users SET disabled = TRUE, ldap_disabled = TRUE WHERE id = $1 RETURNING username",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        log.push(("ldap.user.disable", name, json!({ "id": id })));
    }
    for id in &p.enable {
        let name: String = sqlx::query_scalar(
            "UPDATE users SET disabled = FALSE, ldap_disabled = FALSE WHERE id = $1 RETURNING username",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        log.push(("ldap.user.enable", name, json!({ "id": id })));
    }
    for g in &p.create_groups {
        let name = crate::scim::rule_name_for(&mut *tx, &g.name).await?;
        sqlx::query(
            "INSERT INTO groups (name, description, display_name, ldap_id, created_at)
             VALUES ($1, '', $2, $3, $4)",
        )
        .bind(&name)
        .bind(&g.name)
        .bind(&g.id)
        .bind(t)
        .execute(&mut *tx)
        .await?;
        log.push(("ldap.group.create", name, json!({ "display_name": g.name })));
    }
    for (name, display) in &p.rename_groups {
        sqlx::query("UPDATE groups SET display_name = $2 WHERE name = $1")
            .bind(name)
            .bind(display)
            .execute(&mut *tx)
            .await?;
        log.push((
            "ldap.group.update",
            name.clone(),
            json!({ "display_name": display }),
        ));
    }
    for (gid, want) in &p.members {
        let want: Vec<Uuid> = want.iter().copied().collect();
        let name: Option<String> = sqlx::query_scalar("SELECT name FROM groups WHERE ldap_id = $1")
            .bind(gid)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(name) = name else { continue };
        let gone = sqlx::query(
            "DELETE FROM group_members WHERE group_name = $1 AND NOT (user_id = ANY($2))",
        )
        .bind(&name)
        .bind(&want)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let added = sqlx::query(
            "INSERT INTO group_members (group_name, user_id) SELECT $1, u FROM unnest($2::uuid[]) u
             ON CONFLICT DO NOTHING",
        )
        .bind(&name)
        .bind(&want)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if gone + added > 0 {
            log.push((
                "ldap.group.members",
                name,
                json!({ "added": added, "removed": gone }),
            ));
        }
    }
    tx.commit().await?;
    for (action, target, detail) in log {
        audit::record(&app.db, &actor(), action, &target, detail).await?;
    }
    app.hub.mark_dirty();
    Ok(())
}

/// Runs the sync on its interval while it is turned on.
pub async fn run_loop(app: Arc<App>) {
    let mut last = 0i64;
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let Ok(settings) = crate::db::settings(&app.db).await else {
            continue;
        };
        let Some(cfg) = settings.ldap.filter(|c| c.enabled) else {
            continue;
        };
        if now() - last < i64::from(cfg.interval_minutes) * 60 {
            continue;
        }
        last = now();
        run(&app, &cfg, false, false).await;
    }
}

// ---- API --------------------------------------------------------------------

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/ldap/status", get(status))
        .route("/ldap/sync", post(sync_now))
}

#[derive(Serialize)]
struct StatusResp {
    configured: bool,
    enabled: bool,
    last: Option<Report>,
    users: i64,
    groups: i64,
}

async fn status(State(app): State<Arc<App>>, s: Session) -> ApiResult<Json<StatusResp>> {
    s.require(Perm::View)?;
    let settings = crate::db::settings(&app.db).await?;
    let (users, groups): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users WHERE ldap_id IS NOT NULL),
                (SELECT count(*) FROM groups WHERE ldap_id IS NOT NULL)",
    )
    .fetch_one(&app.db)
    .await?;
    Ok(Json(StatusResp {
        configured: settings.ldap.is_some(),
        enabled: settings.ldap.as_ref().is_some_and(|c| c.enabled),
        last: app.ldap.last(),
        users,
        groups,
    }))
}

#[derive(Deserialize)]
struct SyncReq {
    #[serde(default)]
    dry_run: bool,
    /// Apply a run the guard stopped.
    #[serde(default)]
    force: bool,
}

async fn sync_now(
    State(app): State<Arc<App>>,
    s: Session,
    Json(req): Json<SyncReq>,
) -> ApiResult<Json<Report>> {
    s.require(Perm::Users)?;
    let settings = crate::db::settings(&app.db).await?;
    let cfg = settings
        .ldap
        .ok_or_else(|| ApiError::bad("set up LDAP in the settings first"))?;
    if cfg.bind_password.is_empty() {
        return Err(ApiError::bad("the bind password is not set"));
    }
    let r = run(&app, &cfg, req.dry_run, req.force).await;
    if !req.dry_run {
        audit::record(
            &app.db,
            &s.actor(),
            "ldap.sync",
            "ldap",
            json!({ "force": req.force, "ok": r.ok, "applied": r.applied, "stopped": r.stopped }),
        )
        .await?;
    }
    Ok(Json(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn du(id: &str, name: &str) -> DirUser {
        DirUser {
            id: id.into(),
            dn: format!("cn={name},ou=people,dc=corp"),
            username: name.into(),
            display_name: name.to_uppercase(),
            disabled: false,
        }
    }
    fn db(name: &str, ldap: Option<&str>) -> DbUser {
        DbUser {
            id: Uuid::new_v4(),
            username: name.into(),
            display_name: name.to_uppercase(),
            ldap_id: ldap.map(String::from),
            disabled: false,
            ldap_disabled: false,
        }
    }

    #[test]
    fn dns_and_guids() {
        assert_eq!(
            norm_dn(" CN=Ann Lee , OU=People,DC=Corp "),
            "cn=ann lee,ou=people,dc=corp"
        );
        let g = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(guid_text(&g), "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(range_next("0-1499"), Some(1500));
        assert_eq!(range_next("1500-*"), None);
    }

    #[test]
    fn config_rules() {
        let mut c = LdapConfig {
            enabled: true,
            url: "ldaps://dc1.corp.example".into(),
            starttls: false,
            bind_dn: "cn=svc,dc=corp".into(),
            bind_password: "x".into(),
            ca_pem: None,
            user_base: "dc=corp".into(),
            user_filter: d_user_filter(),
            username_attr: d_username_attr(),
            display_name_attr: d_display_attr(),
            id_attr: d_id_attr(),
            group_base: "dc=corp".into(),
            group_filter: d_group_filter(),
            group_name_attr: d_group_name_attr(),
            member_attr: d_member_attr(),
            interval_minutes: 15,
        };
        assert_eq!(c.validate(), Ok(()));
        c.url = "ldap://dc1.corp.example".into();
        assert!(c.validate().unwrap_err().contains("StartTLS"));
        c.starttls = true;
        assert_eq!(c.validate(), Ok(()));
        c.url = "http://dc1".into();
        assert!(c.validate().is_err());
        c.url = "ldap://dc1/dc=corp".into();
        assert!(c.validate().is_err());
        c.url = "ldap://dc1:389".into();
        c.user_filter = "objectClass=user".into();
        assert!(c.validate().is_err());
        c.user_filter = d_user_filter();
        c.username_attr = "uid)(x".into();
        assert!(c.validate().is_err());
        c.username_attr = "uid".into();
        c.bind_password.clear();
        assert!(c.validate().is_err());
    }

    #[test]
    fn creates_renames_and_skips_taken_names() {
        let local = db("root", None);
        let synced = db("ann", Some("g-ann"));
        let dir = Directory {
            users: vec![
                du("g-ann", "ann.lee"),
                du("g-bob", "bob"),
                du("g-root", "ROOT"),
            ],
            groups: vec![],
            skipped: vec![],
        };
        let p = plan(&dir, &[local, synced.clone()], &[]);
        assert_eq!(p.create.len(), 1);
        assert_eq!(p.create[0].1.username, "bob");
        assert_eq!(
            p.update,
            vec![(synced.id, Some("ann.lee".into()), Some("ANN.LEE".into()))]
        );
        assert_eq!(p.skipped.len(), 1, "{:?}", p.skipped);
        assert!(p.skipped[0].contains("taken by another user"));
        assert!(p.stop.is_none());
    }

    #[test]
    fn leavers_are_disabled_and_come_back_only_if_the_sync_disabled_them() {
        let gone = db("gone", Some("g-gone"));
        let mut back = db("back", Some("g-back"));
        back.disabled = true;
        back.ldap_disabled = true;
        let mut admin_off = db("held", Some("g-held"));
        admin_off.disabled = true;
        let mut ad_off = du("g-ad", "adoff");
        ad_off.disabled = true;
        let ad_user = db("adoff", Some("g-ad"));
        let dir = Directory {
            users: vec![du("g-back", "back"), du("g-held", "held"), ad_off],
            groups: vec![],
            skipped: vec![],
        };
        let p = plan(
            &dir,
            &[gone.clone(), back.clone(), admin_off, ad_user.clone()],
            &[],
        );
        let mut dis = p.disable.clone();
        dis.sort();
        let mut want = vec![gone.id, ad_user.id];
        want.sort();
        assert_eq!(dis, want);
        assert_eq!(p.enable, vec![back.id]);
    }

    #[test]
    fn guard_stops_mass_disable_and_empty_reads() {
        let users: Vec<DbUser> = (0..40)
            .map(|i| db(&format!("u{i}"), Some(&format!("g{i}"))))
            .collect();
        let empty = Directory::default();
        assert!(plan(&empty, &users, &[]).stop.unwrap().contains("no users"));
        let some = Directory {
            users: (0..25)
                .map(|i| du(&format!("g{i}"), &format!("u{i}")))
                .collect(),
            ..Directory::default()
        };
        let p = plan(&some, &users, &[]);
        assert_eq!(p.disable.len(), 15);
        assert!(p.stop.unwrap().contains("15 of 40"));
        let most = Directory {
            users: (0..35)
                .map(|i| du(&format!("g{i}"), &format!("u{i}")))
                .collect(),
            ..Directory::default()
        };
        assert!(plan(&most, &users, &[]).stop.is_none());
    }

    #[test]
    fn groups_follow_member_dns() {
        let ann = db("ann", Some("g-ann"));
        let dir = Directory {
            users: vec![du("g-ann", "ann"), du("g-bob", "bob")],
            groups: vec![
                DirGroup {
                    id: "grp-1".into(),
                    name: "Finance Team".into(),
                    members: vec![
                        norm_dn("CN=ann, OU=people, DC=corp"),
                        norm_dn("cn=bob,ou=people,dc=corp"),
                        "cn=stranger,dc=corp".into(),
                    ],
                },
                DirGroup {
                    id: "grp-2".into(),
                    name: "Ops".into(),
                    members: vec![],
                },
            ],
            skipped: vec![],
        };
        let groups = vec![
            DbGroup {
                name: "ops".into(),
                display_name: Some("Operations".into()),
                ldap_id: Some("grp-2".into()),
            },
            DbGroup {
                name: "old".into(),
                display_name: Some("Old".into()),
                ldap_id: Some("grp-old".into()),
            },
        ];
        let p = plan(&dir, std::slice::from_ref(&ann), &groups);
        assert_eq!(p.create_groups.len(), 1);
        assert_eq!(p.rename_groups, vec![("ops".into(), "Ops".into())]);
        let bob = p.create[0].0;
        assert_eq!(
            p.members["grp-1"],
            [ann.id, bob].into_iter().collect::<BTreeSet<_>>()
        );
        assert!(p.members["grp-old"].is_empty());
    }
}
