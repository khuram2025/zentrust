//! What the appliance itself needs: backups, free storage, the license and
//! signed updates.
//!
//! The controller cannot look for itself. Services that run as root publish
//! what they found in [`DIR`]; this module reads it and says what it means:
//! as a list for the console ([`Item`]) and as what administrators are told
//! ([`Matter`]). Something that could not be read is unknown. It is shown as
//! unknown, and what was open about it stays open ([`Look::unknown`]):
//! silence is not a recovery.
//!
//! The files hold no secrets, and only values with a fixed meaning are
//! repeated: the output of a failed backup stays in the appliance's journal.

use crate::App;
use crate::notices::{DAY, Kind, Matter, date, matter, stage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Where the appliance's services publish their state.
pub const DIR: &str = "/etc/zentrust";
/// Largest file that is read.
const LARGEST: u64 = 65_536;
/// Seconds after which a report no longer says how things are. The appliance
/// writes one each minute.
const STALE: i64 = 600;
/// Seconds a clock may differ before a time in the future is not believed.
const AHEAD: i64 = 300;
/// A backup runs each day; seconds after which the newest is too old.
const BACKUP_EVERY: i64 = 26 * 3600;
/// Seconds after a start in which a missed backup is caught up.
const CATCH_UP: i64 = 3600;
/// The license is announced this long before it ends, and again three days
/// before.
const LICENSE_SOON: i64 = 14 * DAY;
/// A signed update that waits is announced this long before it expires, and
/// again a day before.
const UPDATE_SOON: i64 = 7 * DAY;
/// Seconds for which a check for updates says what is on offer.
const CHECK_HOLDS: i64 = 7 * DAY;

const BACKUPS: &str = "/system?tab=appliance";
const UPDATES: &str = "/system?tab=updates";
const LICENSE: &str = "/system?tab=cloud";

// ---- what is published ---------------------------------------------------------

/// `health.json`, written each minute.
#[derive(Clone, Debug, Default, Deserialize)]
struct Health {
    time: i64,
    #[serde(default)]
    version: String,
    #[serde(default)]
    boot: Option<i64>,
    #[serde(default)]
    backups: Option<Backups>,
    #[serde(default)]
    volumes: Option<Vec<Volume>>,
}

#[derive(Clone, Debug, Deserialize)]
struct Backups {
    /// Whether this machine makes backups; a standby does not.
    expected: bool,
    /// Whether there is a passphrase to encrypt them with.
    configured: bool,
    /// Since when.
    since: Option<i64>,
    timer: bool,
    /// When the newest file was written, 0 when there is none.
    newest: Option<i64>,
    last: Option<LastRun>,
}

#[derive(Clone, Debug, Deserialize)]
struct LastRun {
    at: i64,
    ok: bool,
    #[serde(default)]
    result: String,
}

#[derive(Clone, Debug, Deserialize)]
struct Volume {
    name: String,
    free: u64,
    total: u64,
    /// Below this many free bytes, storage is low, or critical.
    low: u64,
    critical: u64,
}

/// `maintenance.json`: what the latest check for updates found.
#[derive(Clone, Debug, Default, Deserialize)]
struct Jobs {
    #[serde(default)]
    checked: Option<i64>,
    #[serde(default)]
    core: Option<Offer>,
}

#[derive(Clone, Debug, Deserialize)]
struct Offer {
    version: String,
    available: bool,
    expires: i64,
}

/// `directory-state.json`: what the cloud last said about the license.
#[derive(Clone, Debug, Default, Deserialize)]
struct Cloud {
    #[serde(default)]
    until: Option<i64>,
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    seen: Option<i64>,
}

/// One published file.
#[derive(Clone, Debug, Default)]
enum Published<T> {
    /// There is none: not an appliance, or a service that never ran.
    #[default]
    Missing,
    /// It cannot be read or makes no sense.
    Broken,
    Read(T),
}

impl<T> Published<T> {
    fn read(&self) -> Option<&T> {
        match self {
            Published::Read(t) => Some(t),
            _ => None,
        }
    }
    fn missing(&self) -> bool {
        matches!(self, Published::Missing)
    }
}

fn parse<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Published<T> {
    serde_json::from_slice(raw).map_or(Published::Broken, Published::Read)
}

async fn load<T: serde::de::DeserializeOwned>(file: &Path) -> Published<T> {
    match tokio::fs::metadata(file).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Published::Missing,
        Ok(m) if m.len() <= LARGEST => {}
        _ => return Published::Broken,
    }
    match tokio::fs::read(file).await {
        Ok(raw) => parse(&raw),
        Err(_) => Published::Broken,
    }
}

/// Everything the appliance published.
#[derive(Clone, Debug, Default)]
pub struct Sources {
    health: Published<Health>,
    jobs: Published<Jobs>,
    cloud: Published<Cloud>,
}

pub async fn sources(app: &App) -> Sources {
    let dir = &app.cfg.appliance_dir;
    let (health, jobs, cloud) = (
        dir.join("health.json"),
        dir.join("maintenance.json"),
        dir.join("directory-state.json"),
    );
    let (health, jobs, cloud) = tokio::join!(load(&health), load(&jobs), load(&cloud));
    Sources {
        health,
        jobs,
        cloud,
    }
}

impl Sources {
    /// The report, if it says how things are at `now`.
    fn fresh(&self, now: i64) -> Option<&Health> {
        self.health
            .read()
            .filter(|h| (-AHEAD..=STALE).contains(&(now - h.time)))
    }

    /// Whether an appliance's report is missing, broken or old. A
    /// controller that does not run on an appliance has nothing to report.
    pub fn silent(&self, now: i64) -> bool {
        let appliance = !(self.health.missing() && self.jobs.missing() && self.cloud.missing());
        appliance && self.fresh(now).is_none()
    }
}

// ---- what it means -------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ok,
    Warning,
    Critical,
    /// The appliance could not tell, or has not said for a while.
    Unknown,
}

/// One thing the appliance needs, for the console.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Item {
    pub id: &'static str,
    pub name: String,
    pub state: State,
    pub text: String,
    /// What to do about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    pub link: &'static str,
}

/// What one look at the appliance found.
#[derive(Clone, Debug, Default)]
pub struct Look {
    pub items: Vec<Item>,
    pub matters: Vec<Matter>,
    /// Kinds about which nothing is known now. What is open stays open.
    pub unknown: BTreeSet<Kind>,
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / f64::from(1 << 30))
}

/// Why a run failed, in words. systemd's results are a fixed set.
fn reason(result: &str) -> &'static str {
    match result {
        "exit-code" => "it reported an error",
        "timeout" => "it took too long",
        "signal" | "core-dump" => "it was stopped",
        "oom-kill" => "memory ran out",
        "resources" => "the system could not start it",
        _ => "the reason is in the appliance's journal",
    }
}

impl Look {
    fn say(
        &mut self,
        id: &'static str,
        name: &str,
        state: State,
        text: String,
        fix: Option<&str>,
        link: &'static str,
    ) {
        self.items.push(Item {
            id,
            name: name.into(),
            state,
            text,
            fix: fix.map(Into::into),
            link,
        });
    }

    fn report(&mut self, src: &Sources, now: i64) {
        let text = match &src.health {
            Published::Missing => "The appliance has not reported its state.".to_string(),
            Published::Broken => "The appliance's report cannot be read.".to_string(),
            Published::Read(h) if h.time > now => format!(
                "The appliance's report is dated {}, which is in the future.",
                date(h.time)
            ),
            Published::Read(h) => {
                format!(
                    "The appliance has not reported its state since {}.",
                    date(h.time)
                )
            }
        };
        self.matters.push(matter(
            Kind::ApplianceSilent,
            "report".into(),
            format!("{text} Whether backups run and storage is free is unknown."),
            BACKUPS.into(),
        ));
        self.say(
            "report",
            "Appliance report",
            State::Unknown,
            text,
            Some(
                "Run “sudo zt health” on the appliance, and check its clock and zentrust-health.timer.",
            ),
            BACKUPS,
        );
    }

    fn backups(&mut self, h: Option<&Health>, now: i64) {
        let Some((h, b)) = h.and_then(|h| Some((h, h.backups.as_ref()?))) else {
            self.unknown
                .extend([Kind::BackupFailed, Kind::BackupMissed]);
            self.say(
                "backup",
                "Daily backup",
                State::Unknown,
                "Whether backups run is not known.".into(),
                None,
                BACKUPS,
            );
            return;
        };
        if !b.expected {
            return;
        }
        // a time in the future says nothing about age
        let newest = b.newest.filter(|t| *t <= now + AHEAD);
        let had = match newest {
            Some(0) => "There is no backup yet.".to_string(),
            Some(t) => format!("The newest backup is from {}.", date(t)),
            None => "When the newest backup was made is not known.".to_string(),
        };
        // a newer backup than the failed run is a recovery too
        let failed = b
            .last
            .as_ref()
            .filter(|r| !r.ok && newest.is_none_or(|t| t <= r.at));
        if b.last.is_none() && b.configured {
            self.unknown.insert(Kind::BackupFailed);
        }
        if let Some(r) = failed {
            let text = format!(
                "The backup of {} failed: {}. {had}",
                date(r.at),
                reason(&r.result)
            );
            self.matters.push(matter(
                Kind::BackupFailed,
                "daily".into(),
                text.clone(),
                BACKUPS.into(),
            ));
            self.say(
                "backup_run",
                "Latest backup run",
                State::Critical,
                text,
                Some(
                    "Check free storage and “journalctl -u zentrust-backup” on the appliance, then create a backup under System, Updates.",
                ),
                UPDATES,
            );
        }
        // before the first one is due, what counts is since when it is set up
        let due = newest.map(|t| t.max(b.since.unwrap_or(t)) + BACKUP_EVERY);
        // a machine that was off catches up soon after it starts
        let starting = b.configured && b.timer && h.boot.is_some_and(|t| now - t < CATCH_UP);
        let late = !b.configured || due.is_some_and(|t| now > t);
        if b.configured && newest.is_none() || late && starting {
            self.unknown.insert(Kind::BackupMissed);
        } else if late {
            let why = if !b.configured {
                " There is no passphrase to encrypt backups with."
            } else if !b.timer {
                " The daily backup is switched off."
            } else {
                ""
            };
            let text = format!("No backup was made in the last 26 hours. {had}{why}");
            self.matters.push(matter(
                Kind::BackupMissed,
                "daily".into(),
                text.clone(),
                BACKUPS.into(),
            ));
            let fix = if !b.configured {
                "Restore /etc/zentrust/backup.passphrase on the appliance from where you keep it."
            } else if !b.timer {
                "Run “sudo systemctl enable --now zentrust-backup.timer” on the appliance, then create a backup under System, Updates."
            } else {
                "Create a backup under System, Updates, and check zentrust-backup.timer on the appliance."
            };
            self.say(
                "backup",
                "Daily backup",
                State::Critical,
                text,
                Some(fix),
                UPDATES,
            );
            return;
        }
        let (state, text, fix) = match newest {
            None => (
                State::Unknown,
                had,
                Some("Check the appliance's clock and /var/backups/zentrust."),
            ),
            Some(_) if late => (
                State::Unknown,
                format!("{had} The appliance has just started and catches up within an hour."),
                None,
            ),
            Some(_) if !b.timer => (
                State::Warning,
                format!("{had} The daily backup is switched off."),
                Some("Run “sudo systemctl enable --now zentrust-backup.timer” on the appliance."),
            ),
            Some(0) => (
                State::Ok,
                "The first backup is made tonight.".to_string(),
                None,
            ),
            Some(_) => (State::Ok, had, None),
        };
        self.say("backup", "Daily backup", state, text, fix, BACKUPS);
    }

    /// `open`: keys of the matters that are open now.
    fn storage(&mut self, h: Option<&Health>, open: &BTreeSet<String>) {
        let volumes = h.and_then(|h| h.volumes.as_deref()).unwrap_or_default();
        if volumes.is_empty() {
            self.unknown.insert(Kind::StorageLow);
            self.say(
                "storage",
                "Free storage",
                State::Unknown,
                "How much storage is free is not known.".into(),
                None,
                BACKUPS,
            );
            return;
        }
        for v in volumes {
            // only names this controller knows are repeated
            let what = match v.name.as_str() {
                "system" => "system",
                "database" => "database",
                "backup" => "backup",
                _ => continue,
            };
            let was =
                |stage: &str| open.contains(&format!("{}:{what}:{stage}", Kind::StorageLow.name()));
            // Free space moves around a limit. Once told, it takes a fifth
            // more than the limit to be over, and it does not get less
            // urgent before that.
            let enough = v.free >= v.low + v.low / 5;
            let stage = if v.free < v.critical || !enough && was("critical") {
                Some("critical")
            } else if v.free < v.low || !enough && was("low") {
                Some("low")
            } else {
                None
            };
            let left = format!("{} of {} is free", gib(v.free), gib(v.total));
            let (state, text) = match stage {
                None => (
                    State::Ok,
                    format!("{left} on the appliance's {what} volume."),
                ),
                Some("low") => (
                    State::Warning,
                    format!("Storage is low: {left} on the appliance's {what} volume."),
                ),
                Some(_) => (
                    State::Critical,
                    format!(
                        "Storage is almost full: {left} on the appliance's {what} volume. Backups, updates and the database can fail."
                    ),
                ),
            };
            if let Some(stage) = stage {
                self.matters.push(matter(
                    Kind::StorageLow,
                    format!("{what}:{stage}"),
                    text.clone(),
                    BACKUPS.into(),
                ));
            }
            self.say(
                "storage",
                "Free storage",
                state,
                text,
                stage.map(|_| {
                    "Move old backups off the appliance, shorten how long the flow log is kept, or give the appliance a larger disk."
                }),
                BACKUPS,
            );
        }
    }

    fn license(&mut self, cloud: &Published<Cloud>, now: i64) {
        let Some(c) = cloud.read() else {
            self.unknown.insert(Kind::LicenseEnding);
            if !cloud.missing() {
                self.say(
                    "license",
                    "License",
                    State::Unknown,
                    "What the cloud said about the license cannot be read.".into(),
                    Some("Check the connection under System, Cloud and license."),
                    LICENSE,
                );
            }
            return;
        };
        let Some(end) = c.until else {
            self.unknown.insert(Kind::LicenseEnding);
            self.say(
                "license",
                "License",
                State::Unknown,
                "When the license ends is not known: the cloud has not said.".into(),
                Some("Check the connection under System, Cloud and license."),
                LICENSE,
            );
            return;
        };
        let what = match c.plan.as_deref() {
            Some("Trial") => "The trial license",
            _ => "The license",
        };
        let stage = stage(end, now, LICENSE_SOON, 3 * DAY);
        let mut text = match stage {
            Some("over") => format!(
                "{what} ended on {}. Cloud discovery, remote connections and update checks are paused.",
                date(end)
            ),
            Some(_) => format!(
                "{what} ends on {}. Cloud discovery, remote connections and update checks then pause.",
                date(end)
            ),
            None => format!("{what} ends on {}.", date(end)),
        };
        if let Some(stage) = stage {
            self.matters.push(matter(
                Kind::LicenseEnding,
                format!("{end}:{stage}"),
                text.clone(),
                LICENSE.into(),
            ));
        }
        if let Some(seen) = c.seen.filter(|t| now - t > DAY) {
            text.push_str(&format!(
                " The cloud last confirmed this on {}.",
                date(seen)
            ));
        }
        let state = match stage {
            None => State::Ok,
            Some("soon") => State::Warning,
            Some(_) => State::Critical,
        };
        self.say(
            "license",
            "License",
            state,
            text,
            stage.map(|_| "Renew it, then refresh under System, Cloud and license."),
            LICENSE,
        );
    }

    fn update(&mut self, src: &Sources, now: i64) {
        const CHECK: &str = "Check for updates under System, Updates.";
        let jobs = match &src.jobs {
            Published::Read(j) => Some(j),
            _ => None,
        };
        let core = jobs.and_then(|j| j.core.as_ref());
        // installed since, for example at the appliance's own console
        let installed = |o: &Offer| {
            src.health
                .read()
                .is_some_and(|h| !h.version.is_empty() && h.version == o.version)
        };
        if let Some(o) = core.filter(|o| o.available && !installed(o)) {
            // a version is text from a signed release, checked by the appliance
            let version: String = o.version.chars().take(40).collect();
            let stage = stage(o.expires, now, UPDATE_SOON, DAY);
            let text = if stage == Some("over") {
                format!(
                    "The signed update {version} expired on {} and can no longer be installed.",
                    date(o.expires)
                )
            } else {
                format!(
                    "The signed update {version} waits to be installed. It expires on {}.",
                    date(o.expires)
                )
            };
            if let Some(stage) = stage {
                self.matters.push(matter(
                    Kind::UpdateExpiring,
                    format!("{version}:{}:{stage}", o.expires),
                    text.clone(),
                    UPDATES.into(),
                ));
            }
            let (state, fix) = match stage {
                None => (State::Ok, "Install it under System, Updates."),
                Some("over") => (State::Critical, CHECK),
                Some("last") => (State::Critical, "Install it under System, Updates."),
                Some(_) => (State::Warning, "Install it under System, Updates."),
            };
            self.say("update", "Signed update", state, text, Some(fix), UPDATES);
            return;
        }
        if jobs.is_none() {
            self.unknown.insert(Kind::UpdateExpiring);
        }
        let checked = jobs.and_then(|j| j.checked);
        let (state, text) = match checked {
            Some(t) if now - t <= CHECK_HOLDS => (
                State::Ok,
                if core.is_some() {
                    format!("The release offered on {} is installed.", date(t))
                } else {
                    format!("No release was offered on {}.", date(t))
                },
            ),
            Some(t) => (
                State::Unknown,
                format!(
                    "Whether an update waits is not known: the last check was on {}.",
                    date(t)
                ),
            ),
            None => (
                State::Unknown,
                "Whether an update waits is not known until the appliance checks.".into(),
            ),
        };
        let fix = (state == State::Unknown).then_some(CHECK);
        self.say("update", "Signed update", state, text, fix, UPDATES);
    }
}

/// What the published files mean at `now`. `open`: keys of the matters that
/// are open.
pub fn judge(src: &Sources, open: &BTreeSet<String>, now: i64) -> Look {
    let mut look = Look::default();
    if src.health.missing() && src.jobs.missing() && src.cloud.missing() {
        // not an appliance, or one whose files are gone: nothing is known
        look.unknown = Kind::APPLIANCE.into();
        return look;
    }
    let fresh = src.fresh(now);
    if fresh.is_none() {
        look.report(src, now);
    }
    look.backups(fresh, now);
    look.storage(fresh, open);
    look.license(&src.cloud, now);
    look.update(src, now);
    look
}

/// Looks at the appliance.
pub async fn look(app: &App, now: i64) -> sqlx::Result<Look> {
    let open: Vec<String> = sqlx::query_scalar(
        "SELECT key FROM notices WHERE NOT settled AND ended_at IS NULL AND kind = $1",
    )
    .bind(Kind::StorageLow.name())
    .fetch_all(&app.db)
    .await?;
    Ok(judge(&sources(app).await, &open.into_iter().collect(), now))
}

// ---- for monitoring ------------------------------------------------------------

/// What is known now, for [`crate::metrics`]. Unknown values are `None`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub reported: Option<i64>,
    pub backup_newest: Option<i64>,
    pub backup_ok: Option<bool>,
    /// Name, free and total bytes.
    pub volumes: Vec<(String, u64, u64)>,
    pub license_ends: Option<i64>,
    pub update_expires: Option<i64>,
}

impl Sources {
    pub fn facts(&self, now: i64) -> Facts {
        let fresh = self.fresh(now);
        let backups = fresh
            .and_then(|h| h.backups.as_ref())
            .filter(|b| b.expected);
        Facts {
            reported: self.health.read().map(|h| h.time),
            backup_newest: backups.and_then(|b| b.newest),
            backup_ok: backups.and_then(|b| b.last.as_ref()).map(|r| r.ok),
            volumes: fresh
                .and_then(|h| h.volumes.as_ref())
                .into_iter()
                .flatten()
                .map(|v| (v.name.clone(), v.free, v.total))
                .collect(),
            license_ends: self.cloud.read().and_then(|c| c.until),
            update_expires: self
                .jobs
                .read()
                .and_then(|j| j.core.as_ref())
                .filter(|o| o.available)
                .map(|o| o.expires),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const NOW: i64 = 1_800_000_000;
    const GIB: u64 = 1 << 30;

    fn health() -> Value {
        json!({
            "schema": 1, "time": NOW - 30, "version": "0.0.60-1", "boot": NOW - 9 * DAY,
            "backups": {"expected": true, "configured": true, "since": NOW - 90 * DAY, "timer": true,
                "newest": NOW - 7200, "last": {"at": NOW - 7199, "ok": true, "result": "success"}},
            "volumes": [{"name": "system", "free": 20 * GIB, "total": 40 * GIB, "low": 6 * GIB, "critical": 2 * GIB}],
        })
    }

    fn jobs() -> Value {
        json!({"state": "ready", "checked": NOW - DAY, "core": {"package": "zentrust-controller",
            "version": "0.0.61-1", "available": true, "expires": NOW + 20 * DAY}})
    }

    fn cloud() -> Value {
        json!({"cloud": true, "until": NOW + 90 * DAY, "plan": "Trial", "seen": NOW - 60})
    }

    fn src(health: &Value, jobs: &Value, cloud: &Value) -> Sources {
        // as the files arrive: null stands for one that is not there
        fn file<T: serde::de::DeserializeOwned>(v: &Value) -> Published<T> {
            match v {
                Value::Null => Published::Missing,
                v => parse(v.to_string().as_bytes()),
            }
        }
        Sources {
            health: file(health),
            jobs: file(jobs),
            cloud: file(cloud),
        }
    }

    fn at(health: &Value, jobs: &Value, cloud: &Value, now: i64) -> Look {
        judge(&src(health, jobs, cloud), &BTreeSet::new(), now)
    }

    fn sick(health: &Value) -> Look {
        at(health, &jobs(), &cloud(), NOW)
    }

    fn state(l: &Look, id: &str) -> Option<State> {
        l.items.iter().find(|i| i.id == id).map(|i| i.state)
    }

    fn keys(l: &Look) -> Vec<&str> {
        l.matters.iter().map(|m| m.key.as_str()).collect()
    }

    #[test]
    fn a_healthy_appliance_needs_nothing() {
        let l = sick(&health());
        assert!(l.matters.is_empty() && l.unknown.is_empty(), "{l:?}");
        assert!(l.items.iter().all(|i| i.state == State::Ok), "{l:?}");
        assert_eq!(l.items.len(), 4);
    }

    #[test]
    fn off_an_appliance_nothing_is_said() {
        let none = Value::Null;
        let l = at(&none, &none, &none, NOW);
        assert!(l.items.is_empty() && l.matters.is_empty(), "{l:?}");
        assert_eq!(l.unknown, Kind::APPLIANCE.into());
    }

    #[test]
    fn a_failed_backup_is_over_with_a_newer_one() {
        let mut h = health();
        h["backups"]["last"] = json!({"at": NOW - 600, "ok": false, "result": "exit-code"});
        let l = sick(&h);
        assert_eq!(keys(&l), ["backup_failed:daily"]);
        assert_eq!(state(&l, "backup_run"), Some(State::Critical));
        // the older backup is still recent enough
        assert_eq!(state(&l, "backup"), Some(State::Ok));
        assert!(l.matters[0].title.contains("it reported an error"));
        // made by hand since
        h["backups"]["newest"] = json!(NOW - 60);
        assert!(sick(&h).matters.is_empty());
        // only results with a fixed meaning are repeated
        h["backups"]["newest"] = json!(NOW - 7200);
        h["backups"]["last"]["result"] = json!("passphrase hunter2");
        let l = sick(&h);
        assert!(!format!("{l:?}").contains("hunter2"), "{l:?}");
    }

    #[test]
    fn a_missed_backup() {
        let mut h = health();
        h["backups"]["newest"] = json!(NOW - 26 * 3600);
        assert!(sick(&h).matters.is_empty());
        h["backups"]["newest"] = json!(NOW - 26 * 3600 - 1);
        assert_eq!(keys(&sick(&h)), ["backup_missed:daily"]);
        h["backups"]["timer"] = json!(false);
        assert!(sick(&h).matters[0].title.contains("switched off"));
        // off for days and back for half an hour: it catches up by itself
        h["backups"]["timer"] = json!(true);
        h["boot"] = json!(NOW - 1800);
        let l = sick(&h);
        assert!(l.matters.is_empty(), "{l:?}");
        assert!(l.unknown.contains(&Kind::BackupMissed));
        assert_eq!(state(&l, "backup"), Some(State::Unknown));
        h["boot"] = json!(NOW - 3600);
        assert_eq!(keys(&sick(&h)), ["backup_missed:daily"]);

        // a new appliance has until its first backup is due
        let mut h = health();
        h["backups"]["newest"] = json!(0);
        h["backups"]["last"] = Value::Null;
        h["backups"]["since"] = json!(NOW - 3600);
        let l = sick(&h);
        assert_eq!(
            (keys(&l).len(), state(&l, "backup")),
            (0, Some(State::Ok)),
            "{l:?}"
        );
        h["backups"]["since"] = json!(NOW - 27 * 3600);
        assert!(sick(&h).matters[0].title.contains("There is no backup yet"));
        // without a passphrase there will never be one
        h["backups"]["configured"] = json!(false);
        h["backups"]["since"] = Value::Null;
        assert!(sick(&h).matters[0].title.contains("no passphrase"));
        // a standby saves nothing
        h["backups"]["expected"] = json!(false);
        let l = sick(&h);
        assert_eq!((keys(&l).len(), state(&l, "backup")), (0, None));
    }

    #[test]
    fn storage_does_not_flap() {
        let mut h = health();
        let mut look = |free: u64, open: &[&str]| {
            h["volumes"][0]["free"] = json!(free);
            let open = open.iter().map(|k| k.to_string()).collect();
            let l = judge(&src(&h, &jobs(), &cloud()), &open, NOW);
            keys(&l).first().map(|k| k.to_string())
        };
        let (low, critical) = ("storage_low:system:low", "storage_low:system:critical");
        assert_eq!(look(6 * GIB, &[]), None);
        assert_eq!(look(6 * GIB - 1, &[]).as_deref(), Some(low));
        assert_eq!(look(7 * GIB, &[low]).as_deref(), Some(low));
        assert_eq!(look(7 * GIB, &[]), None);
        assert_eq!(look(2 * GIB - 1, &[low]).as_deref(), Some(critical));
        // more room is not less urgent until there is enough
        assert_eq!(look(5 * GIB, &[critical]).as_deref(), Some(critical));
        assert_eq!(look(8 * GIB, &[critical]), None);
        // a volume with a name nobody knows is not repeated
        h["volumes"][0]["name"] = json!("/secret/path");
        assert!(!format!("{:?}", sick(&h)).contains("secret"));
    }

    #[test]
    fn the_license_ends_in_stages() {
        let look = |until: i64| {
            let mut c = cloud();
            c["until"] = json!(until);
            at(&health(), &jobs(), &c, NOW)
        };
        assert!(look(NOW + 14 * DAY + 1).matters.is_empty());
        for (left, stage, says) in [
            (14 * DAY, "soon", State::Warning),
            (3 * DAY, "last", State::Critical),
            (0, "over", State::Critical),
        ] {
            let l = look(NOW + left);
            assert_eq!(keys(&l), [format!("license_ending:{}:{stage}", NOW + left)]);
            assert_eq!(state(&l, "license"), Some(says));
            assert!(l.matters[0].title.starts_with("The trial license end"));
        }
        // the cloud has not said, or not for a while
        let l = at(&health(), &jobs(), &json!({"connected": false}), NOW);
        assert_eq!(state(&l, "license"), Some(State::Unknown));
        assert!(l.matters.is_empty() && l.unknown.contains(&Kind::LicenseEnding));
        let mut c = cloud();
        c["seen"] = json!(NOW - 2 * DAY);
        let l = at(&health(), &jobs(), &c, NOW);
        assert!(l.items.iter().any(|i| i.text.contains("last confirmed")));
        // without the cloud there is no license to speak of
        let l = at(&health(), &jobs(), &Value::Null, NOW);
        assert_eq!(state(&l, "license"), None);
    }

    #[test]
    fn a_signed_update_expires() {
        let look = |j: &Value, now: i64| at(&health(), j, &cloud(), now);
        let mut j = jobs();
        assert!(look(&j, NOW).matters.is_empty());
        for (left, stage) in [(7 * DAY, "soon"), (DAY, "last"), (0, "over")] {
            j["core"]["expires"] = json!(NOW + left);
            let l = look(&j, NOW);
            assert_eq!(
                keys(&l),
                [format!("update_expiring:0.0.61-1:{}:{stage}", NOW + left)]
            );
        }
        // installed at the appliance's console: the check does not know yet
        let mut h = health();
        h["version"] = json!("0.0.61-1");
        let l = at(&h, &j, &cloud(), NOW);
        assert_eq!((keys(&l).len(), state(&l, "update")), (0, Some(State::Ok)));
        // current
        j["core"]["available"] = json!(false);
        assert_eq!(state(&look(&j, NOW), "update"), Some(State::Ok));
        // what an old check found says nothing about today
        j["checked"] = json!(NOW - 8 * DAY);
        assert_eq!(state(&look(&j, NOW), "update"), Some(State::Unknown));
        // never checked
        let l = look(&json!({"state": "idle"}), NOW);
        assert_eq!(state(&l, "update"), Some(State::Unknown));
        assert!(l.matters.is_empty());
    }

    #[test]
    fn unknown_is_not_well() {
        let old = {
            let mut h = health();
            h["time"] = json!(NOW - STALE - 1);
            h
        };
        let ahead = {
            let mut h = health();
            h["time"] = json!(NOW + AHEAD + 1);
            h
        };
        for h in [
            old,
            ahead,
            json!("damaged"),
            json!({"time": "now"}),
            Value::Null,
        ] {
            let l = sick(&h);
            assert_eq!(keys(&l), ["appliance_silent:report"], "{h}");
            for id in ["report", "backup", "storage"] {
                assert_eq!(state(&l, id), Some(State::Unknown), "{id} with {h}");
            }
            for k in [Kind::BackupFailed, Kind::BackupMissed, Kind::StorageLow] {
                assert!(l.unknown.contains(&k), "{k:?} with {h}");
            }
            let f = src(&h, &jobs(), &cloud()).facts(NOW);
            assert_eq!((f.backup_newest, f.backup_ok), (None, None), "{h}");
            assert!(f.volumes.is_empty(), "{h}");
        }
        // a report from before these values existed
        let l = sick(&json!({"schema": 1, "time": NOW, "free": 1, "backup": NOW}));
        assert!(l.matters.is_empty(), "{l:?}");
        assert_eq!(state(&l, "storage"), Some(State::Unknown));
        // how the last run ended is not known, and the newest file is dated ahead
        let mut h = health();
        h["backups"]["last"] = Value::Null;
        h["backups"]["newest"] = json!(NOW + DAY);
        let l = sick(&h);
        assert!(l.matters.is_empty(), "{l:?}");
        assert_eq!(state(&l, "backup"), Some(State::Unknown));
        assert!(l.unknown.contains(&Kind::BackupFailed) && l.unknown.contains(&Kind::BackupMissed));
    }
}
