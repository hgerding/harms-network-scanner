//! SQLite history. The only module that knows SQL.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::db::{Connection, Row, values};
use crate::json::Json;
use crate::plan::Prepared;
use crate::time::Time;
use crate::{Error, HostReport, PortRun, Result, ScanRecord, ScanStatus, ScanSummary, Snapshot, invalid, object};

/// Applied in order, once each. Append only: a released entry never changes.
const MIGRATIONS: &[&str] = &[
    "
    CREATE TABLE targets (
        id          INTEGER PRIMARY KEY,
        name        TEXT NOT NULL,              -- display label, not unique
        site        TEXT NOT NULL DEFAULT '',   -- private ranges repeat between sites
        spec        TEXT NOT NULL,              -- canonical addresses: the identity, with site
        created_at  TEXT NOT NULL,
        UNIQUE (spec, site)
    );
    CREATE TABLE scans (
        id                INTEGER PRIMARY KEY,
        target_id         INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
        name              TEXT NOT NULL,
        started_at        TEXT NOT NULL,
        heartbeat_at      TEXT NOT NULL,
        finished_at       TEXT,
        status            TEXT NOT NULL,
        started_by        TEXT NOT NULL,
        settings_snapshot TEXT NOT NULL         -- JSON
    );
    CREATE INDEX scans_by_target ON scans(target_id, id);
    CREATE TABLE host_results (
        id          INTEGER PRIMARY KEY,
        scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        ip          TEXT NOT NULL,
        ip_sort     TEXT NOT NULL,              -- fixed-width hex, so text order is address order
        hostname    TEXT,
        liveness    TEXT NOT NULL,
        reason      TEXT NOT NULL,
        latency_ms  REAL,
        mac         TEXT,
        complete    INTEGER NOT NULL,
        UNIQUE (scan_id, ip)
    );
    CREATE TABLE port_results (
        host_id     INTEGER NOT NULL REFERENCES host_results(id) ON DELETE CASCADE,
        proto       TEXT NOT NULL,
        port_start  INTEGER NOT NULL,           -- neighbours in the same state share a row
        port_end    INTEGER NOT NULL,
        state       TEXT NOT NULL,
        service     TEXT,
        banner      TEXT,
        PRIMARY KEY (host_id, proto, port_start)
    ) WITHOUT ROWID;
    CREATE TABLE schedules (
        id            INTEGER PRIMARY KEY,
        profile       TEXT NOT NULL,
        every_minutes INTEGER NOT NULL,
        enabled       INTEGER NOT NULL DEFAULT 1,
        next_due_at   TEXT NOT NULL,
        last_scan_id  INTEGER REFERENCES scans(id) ON DELETE SET NULL,
        last_error    TEXT
    );
",
    "
    -- The scan that later ones of the same target are measured against, chosen by the person.
    ALTER TABLE targets ADD COLUMN original_scan INTEGER REFERENCES scans(id) ON DELETE SET NULL;
",
];

const EMPTY: &str = "DELETE FROM main.schedules; DELETE FROM main.scans; DELETE FROM main.targets";

/// A running scan writes at least this often, so an older heartbeat means its program is gone.
const HEARTBEAT_LIMIT_MS: i64 = 90_000;

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Schedule {
    pub id: i64,
    pub profile: String,
    pub every_minutes: u32,
    pub enabled: bool,
    pub next_due_at: Time,
    pub last_scan_id: Option<i64>,
    pub last_error: Option<String>,
}

impl From<&Schedule> for Json {
    fn from(s: &Schedule) -> Self {
        object! {
            "id" => s.id,
            "profile" => s.profile.as_str(),
            "every_minutes" => s.every_minutes,
            "enabled" => s.enabled,
            "next_due_at" => s.next_due_at.stored(),
            "last_scan_id" => s.last_scan_id,
            "last_error" => s.last_error.clone(),
        }
    }
}

fn sort_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("4{:032x}", u32::from(ip)),
        IpAddr::V6(ip) => format!("6{:032x}", u128::from(ip)),
    }
}

fn text_of(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| invalid("the folder of the backups has a name that cannot be used"))
}

fn damaged(what: &str) -> Error {
    Error::Database(format!("a stored {what} cannot be read"))
}

/// Reads a text column into any type that parses.
fn parsed<T: std::str::FromStr>(row: &Row, at: i32, what: &str) -> Result<T> {
    row.text(at).parse().map_err(|_| damaged(what))
}

fn time(row: &Row, at: i32) -> Result<Time> {
    Time::read(&row.text(at)).ok_or_else(|| damaged("time"))
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        Self::setup(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self> {
        Self::setup(Connection::open(Path::new(":memory:"))?)
    }

    fn setup(db: Connection) -> Result<Self> {
        db.batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON")?;
        db.transaction(|| {
            db.batch(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
            )?;
            let done = db.rows("SELECT COUNT(*) FROM schema_migrations", &[], |r| r.small::<usize>(0))?[0];
            if done > MIGRATIONS.len() {
                return Err(Error::Database("this history was written by a newer version of the program".into()));
            }
            for (version, sql) in (1u32..).zip(MIGRATIONS).skip(done) {
                db.batch(sql)?;
                db.run("INSERT INTO schema_migrations VALUES (?1, ?2)", values![version, &Time::now().stored()])?;
            }
            Ok(())
        })?;
        Ok(Self { connection: Arc::new(Mutex::new(db)) })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.connection.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn begin_scan(&self, prepared: &Prepared, name: Option<&str>, started_by: &str) -> Result<i64> {
        let site = prepared.settings.site.trim();
        let spec = &prepared.canonical;
        let now = &Time::now().stored();
        let name = name.map(str::trim).filter(|n| !n.is_empty());
        let db = self.lock();
        db.transaction(|| {
            db.run(
                "INSERT INTO targets (name, site, spec, created_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (spec, site) DO UPDATE SET name = COALESCE(?5, name)",
                values![name.unwrap_or(spec), site, spec, now, name],
            )?;
            let targets =
                db.rows("SELECT id, name FROM targets WHERE spec = ?1 AND site = ?2", values![spec, site], |r| {
                    Ok((r.whole(0), r.text(1)))
                })?;
            let (target, label) = targets.first().ok_or_else(|| damaged("target"))?;
            db.run(
                "INSERT INTO scans (target_id, name, started_at, heartbeat_at, status, started_by, settings_snapshot)
                 VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6)",
                values![
                    *target,
                    label,
                    now,
                    ScanStatus::Running.as_str(),
                    started_by,
                    &prepared.snapshot.to_json().pretty()
                ],
            )?;
            Ok(db.last_id())
        })
    }

    /// Adds finished hosts and shows that the scan is still going. The list may be empty.
    pub fn save_hosts(&self, scan: i64, hosts: &[HostReport]) -> Result<()> {
        let db = self.lock();
        db.transaction(|| {
            db.run("UPDATE scans SET heartbeat_at = ?2 WHERE id = ?1", values![scan, &Time::now().stored()])?;
            let mut add_host = db.prepare(
                "INSERT INTO host_results
                 (scan_id, ip, ip_sort, hostname, liveness, reason, latency_ms, mac, complete)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            let mut add_port = db.prepare(
                "INSERT INTO port_results (host_id, proto, port_start, port_end, state, service, banner)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for host in hosts {
                add_host.run(values![
                    scan,
                    &host.ip.to_string(),
                    &sort_key(host.ip),
                    host.hostname.as_ref(),
                    host.liveness.as_str(),
                    &host.reason,
                    host.latency_ms,
                    host.mac.as_ref(),
                    host.complete
                ])?;
                let id = db.last_id();
                for run in &host.ports {
                    add_port.run(values![
                        id,
                        run.proto.as_str(),
                        run.start,
                        run.end,
                        run.state.as_str(),
                        run.service.as_ref(),
                        run.banner.as_ref()
                    ])?;
                }
            }
            Ok(())
        })
    }

    pub fn finish_scan(&self, scan: i64, status: ScanStatus) -> Result<()> {
        self.lock().run(
            "UPDATE scans SET status = ?2, finished_at = ?3, heartbeat_at = ?3 WHERE id = ?1",
            values![scan, status.as_str(), &Time::now().stored()],
        )?;
        Ok(())
    }

    /// Newest first.
    pub fn scans(&self, limit: usize) -> Result<Vec<ScanSummary>> {
        self.summaries("1 = 1 ORDER BY scans.id DESC LIMIT ?1", limit as i64)
    }

    /// `filter` is always a fixed text from this file; the value is bound.
    fn summaries(&self, filter: &'static str, value: i64) -> Result<Vec<ScanSummary>> {
        let sql = format!(
            "SELECT scans.id, scans.name, targets.site, targets.spec, started_at, finished_at, heartbeat_at,
                status, started_by,
                (SELECT COUNT(*) FROM host_results h WHERE h.scan_id = scans.id),
                (SELECT COUNT(*) FROM host_results h WHERE h.scan_id = scans.id AND h.liveness = 'alive'),
                (SELECT COUNT(*) FROM host_results h JOIN port_results p ON p.host_id = h.id
                 WHERE h.scan_id = scans.id AND p.state = 'open'),
                targets.original_scan IS scans.id
             FROM scans JOIN targets ON targets.id = scans.target_id WHERE {filter}"
        );
        self.lock().rows(&sql, values![value], |row| {
            let mut status: ScanStatus = parsed(row, 7, "status")?;
            if status == ScanStatus::Running && Time::now().0 - time(row, 6)?.0 > HEARTBEAT_LIMIT_MS {
                status = ScanStatus::Interrupted;
            }
            Ok(ScanSummary {
                id: row.whole(0),
                name: row.text(1),
                site: row.text(2),
                targets: row.text(3),
                started_at: time(row, 4)?,
                finished_at: row.maybe_text(5).map(|_| time(row, 5)).transpose()?,
                status,
                trigger: row.text(8),
                hosts: row.small(9)?,
                alive: row.small(10)?,
                open: row.small(11)?,
                original: row.whole(12) != 0,
            })
        })
    }

    pub fn scan(&self, id: i64) -> Result<ScanRecord> {
        let missing = || Error::NotFound(format!("scan {id}"));
        let summary = self.summaries("scans.id = ?1", id)?.pop().ok_or_else(missing)?;
        let db = self.lock();
        let snapshot = db
            .rows("SELECT settings_snapshot FROM scans WHERE id = ?1", values![id], |r| Ok(r.text(0)))?
            .pop()
            .ok_or_else(missing)?;
        let snapshot = Json::parse(&snapshot)
            .and_then(|json| Snapshot::from_json(&json))
            .map_err(|e| Error::Database(format!("the settings of scan {id} cannot be read: {e}")))?;
        let mut hosts = db.rows(
            "SELECT id, ip, hostname, liveness, reason, latency_ms, mac, complete
             FROM host_results WHERE scan_id = ?1 ORDER BY ip_sort",
            values![id],
            |row| {
                Ok((
                    row.whole(0),
                    HostReport {
                        ip: parsed(row, 1, "address")?,
                        hostname: row.maybe_text(2),
                        liveness: parsed(row, 3, "liveness")?,
                        reason: row.text(4),
                        latency_ms: row.maybe_real(5),
                        mac: row.maybe_text(6),
                        complete: row.whole(7) != 0,
                        ports: Vec::new(),
                    },
                ))
            },
        )?;
        let mut ports = db.prepare(
            "SELECT proto, port_start, port_end, state, service, banner
             FROM port_results WHERE host_id = ?1 ORDER BY proto, port_start",
        )?;
        for (host_id, host) in &mut hosts {
            host.ports = ports.rows(values![*host_id], |row| {
                let run = PortRun {
                    proto: parsed(row, 0, "protocol")?,
                    start: row.small(1)?,
                    end: row.small(2)?,
                    state: parsed(row, 3, "port state")?,
                    service: row.maybe_text(4),
                    banner: row.maybe_text(5),
                };
                if run.start <= run.end { Ok(run) } else { Err(damaged("port range")) }
            })?;
        }
        Ok(ScanRecord { summary, snapshot, results: hosts.into_iter().map(|(_, host)| host).collect() })
    }

    /// The last complete scan of the same target before this one.
    pub fn previous_scan(&self, id: i64) -> Result<Option<i64>> {
        let found = self.lock().rows(
            "SELECT older.id FROM scans newer JOIN scans older ON older.target_id = newer.target_id
             WHERE newer.id = ?1 AND older.id < newer.id AND older.status = 'complete'
             ORDER BY older.id DESC LIMIT 1",
            values![id],
            |r| Ok(r.whole(0)),
        )?;
        Ok(found.first().copied())
    }

    /// The scan chosen as the original of the same target, unless it is this one.
    pub fn original_scan(&self, id: i64) -> Result<Option<i64>> {
        let found = self.lock().rows(
            "SELECT original_scan FROM targets JOIN scans ON targets.id = target_id
             WHERE scans.id = ?1 AND original_scan IS NOT NULL AND original_scan <> ?1",
            values![id],
            |r| Ok(r.whole(0)),
        )?;
        Ok(found.first().copied())
    }

    /// Makes this scan the original of its target, or takes that away.
    pub fn set_original(&self, id: i64, original: bool) -> Result<()> {
        let chosen = original.then_some(id);
        let changed = self.lock().run(
            "UPDATE targets SET original_scan = ?2 WHERE id = (SELECT target_id FROM scans WHERE id = ?1)",
            values![id, chosen],
        )?;
        if changed == 0 { Err(Error::NotFound(format!("scan {id}"))) } else { Ok(()) }
    }

    pub fn delete_scan(&self, id: i64) -> Result<()> {
        if self.summaries("scans.id = ?1", id)?.iter().any(|s| s.status == ScanStatus::Running) {
            return Err(invalid(format!("scan {id} is still running; stop it first")));
        }
        let db = self.lock();
        db.transaction(|| {
            if db.run("DELETE FROM scans WHERE id = ?1", values![id])? == 0 {
                return Err(Error::NotFound(format!("scan {id}")));
            }
            db.run("DELETE FROM targets WHERE id NOT IN (SELECT target_id FROM scans)", &[])?;
            Ok(())
        })
    }

    /// How many scans and schedules there are.
    pub fn counts(&self) -> Result<(usize, usize)> {
        let both = "SELECT (SELECT COUNT(*) FROM scans), (SELECT COUNT(*) FROM schedules)";
        Ok(self.lock().rows(both, &[], |r| Ok((r.small(0)?, r.small(1)?)))?[0])
    }

    fn none_running(&self) -> Result<()> {
        if self.scans(usize::MAX >> 1)?.iter().any(|s| s.status == ScanStatus::Running) {
            return Err(invalid("a scan is still running; stop it first"));
        }
        Ok(())
    }

    /// Empties the history, schedules included, after writing all of it to a new file at `backup`.
    pub fn erase_all(&self, backup: &Path) -> Result<()> {
        self.none_running()?;
        let db = self.lock();
        db.run("VACUUM INTO ?1", values![text_of(backup)?])?;
        db.transaction(|| db.batch(EMPTY))?;
        // Until this the old text would still be in the file, ready to be overwritten.
        db.batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE)")
    }

    /// Puts a backup in the place of the whole history, after writing that to a new file at `current`.
    pub fn restore(&self, backup: &Path, current: &Path) -> Result<()> {
        self.none_running()?;
        // Opening brings the tables up to date, which must not change the backup itself.
        let copy = current.with_extension("restoring");
        std::fs::copy(backup, &copy)?;
        let result = Self::open(&copy).map(drop).and_then(|()| {
            let db = self.lock();
            db.run("VACUUM INTO ?1", values![text_of(current)?])?;
            db.run("ATTACH ?1 AS old", values![text_of(&copy)?])?;
            let done = db.transaction(|| {
                // The tables refer to each other in both directions.
                db.batch("PRAGMA defer_foreign_keys = ON")?;
                db.batch(EMPTY)?;
                for table in ["targets", "scans", "host_results", "port_results", "schedules"] {
                    db.batch(&format!("INSERT INTO main.{table} SELECT * FROM old.{table}"))?;
                }
                Ok(())
            });
            db.batch("DETACH old")?;
            done
        });
        for end in ["restoring", "restoring-wal", "restoring-shm"] {
            let _ = std::fs::remove_file(current.with_extension(end));
        }
        result
    }

    pub fn add_schedule(&self, profile: &str, every_minutes: u32) -> Result<i64> {
        if every_minutes == 0 {
            return Err(invalid("a schedule must wait at least one minute between scans"));
        }
        let db = self.lock();
        db.run(
            "INSERT INTO schedules (profile, every_minutes, next_due_at) VALUES (?1, ?2, ?3)",
            values![profile, every_minutes, &Time::now().stored()],
        )?;
        Ok(db.last_id())
    }

    pub fn schedules(&self) -> Result<Vec<Schedule>> {
        self.lock().rows(
            "SELECT id, profile, every_minutes, enabled, next_due_at, last_scan_id, last_error
             FROM schedules ORDER BY id",
            &[],
            |row| {
                Ok(Schedule {
                    id: row.whole(0),
                    profile: row.text(1),
                    every_minutes: row.small(2)?,
                    enabled: row.whole(3) != 0,
                    next_due_at: time(row, 4)?,
                    last_scan_id: row.maybe_whole(5),
                    last_error: row.maybe_text(6),
                })
            },
        )
    }

    pub fn remove_schedule(&self, id: i64) -> Result<()> {
        match self.lock().run("DELETE FROM schedules WHERE id = ?1", values![id])? {
            0 => Err(Error::NotFound(format!("schedule {id}"))),
            _ => Ok(()),
        }
    }

    pub fn enable_schedule(&self, id: i64, enabled: bool) -> Result<()> {
        match self.lock().run("UPDATE schedules SET enabled = ?2 WHERE id = ?1", values![id, enabled])? {
            0 => Err(Error::NotFound(format!("schedule {id}"))),
            _ => Ok(()),
        }
    }

    pub fn has_due_schedule(&self, now: Time) -> Result<bool> {
        Ok(self.schedules()?.iter().any(|s| s.enabled && s.next_due_at <= now))
    }

    /// Takes one due schedule and moves it to its next turn in a single step, so two copies of
    /// the program never run the same one. Turns missed while nothing was running are skipped.
    pub fn claim_due_schedule(&self, now: Time) -> Result<Option<Schedule>> {
        for schedule in self.schedules()? {
            if !schedule.enabled || schedule.next_due_at > now {
                continue;
            }
            let next = now.plus_minutes(schedule.every_minutes);
            let changed = self.lock().run(
                "UPDATE schedules SET next_due_at = ?3 WHERE id = ?1 AND next_due_at = ?2 AND enabled",
                values![schedule.id, &schedule.next_due_at.stored(), &next.stored()],
            )?;
            if changed == 1 {
                return Ok(Some(schedule));
            }
        }
        Ok(None)
    }

    pub fn note_schedule_result(&self, id: i64, scan: Option<i64>, error: Option<&str>) -> Result<()> {
        self.lock().run(
            "UPDATE schedules SET last_scan_id = COALESCE(?2, last_scan_id), last_error = ?3 WHERE id = ?1",
            values![id, scan, error],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Liveness, PortState, Proto, ScanSettings};

    fn host(ip: &str) -> HostReport {
        HostReport {
            ip: ip.parse().unwrap(),
            hostname: Some("nas".into()),
            liveness: Liveness::Alive,
            reason: "tcp 22 open".into(),
            latency_ms: Some(1.25),
            mac: None,
            complete: true,
            ports: vec![PortRun {
                proto: Proto::Tcp,
                start: 22,
                end: 22,
                state: PortState::Open,
                service: Some("ssh".into()),
                banner: Some("SSH-2.0-x".into()),
            }],
        }
    }

    fn begin(store: &Store, targets: &str, site: &str) -> i64 {
        let settings = ScanSettings { targets: targets.into(), site: site.into(), ..Default::default() };
        let prepared = crate::plan::prepare(&settings, &Default::default()).unwrap();
        store.begin_scan(&prepared, None, "test").unwrap()
    }

    #[test]
    fn scans_come_back_as_saved_and_in_address_order() {
        let store = Store::in_memory().unwrap();
        let id = begin(&store, "192.168.1.0/24", "");
        let hosts = ["192.168.1.100", "192.168.1.9", "::1"].map(host);
        store.save_hosts(id, &hosts).unwrap();
        assert_eq!(store.scan(id).unwrap().summary.status, ScanStatus::Running);
        store.finish_scan(id, ScanStatus::Complete).unwrap();
        let record = store.scan(id).unwrap();
        assert_eq!(record.results, [hosts[1].clone(), hosts[0].clone(), hosts[2].clone()]);
        assert_eq!((record.summary.hosts, record.summary.open), (3, 3));
        assert_eq!(record.snapshot.settings.targets, "192.168.1.0/24");
    }

    #[test]
    fn previous_scan_needs_the_same_target_and_site() {
        let store = Store::in_memory().unwrap();
        let first = begin(&store, "10.0.0.0/24", "home");
        let other_site = begin(&store, "10.0.0.0/24", "client");
        let same = begin(&store, "10.0.0.*", "home");
        assert_eq!(store.previous_scan(same).unwrap(), None, "the first one has not finished");
        store.finish_scan(first, ScanStatus::Complete).unwrap();
        assert_eq!(store.previous_scan(same).unwrap(), Some(first));
        assert_eq!(store.previous_scan(other_site).unwrap(), None);
    }

    #[test]
    fn an_original_belongs_to_its_target() {
        let store = Store::in_memory().unwrap();
        let first = begin(&store, "10.0.0.0/24", "");
        let other = begin(&store, "10.0.1.0/24", "");
        let later = begin(&store, "10.0.0.0/24", "");
        store.set_original(first, true).unwrap();
        assert_eq!(store.original_scan(later).unwrap(), Some(first));
        assert_eq!((store.original_scan(first).unwrap(), store.original_scan(other).unwrap()), (None, None));
        assert_eq!(store.scans(9).unwrap().iter().map(|s| s.original).collect::<Vec<_>>(), [false, false, true]);
        store.finish_scan(first, ScanStatus::Complete).unwrap();
        store.delete_scan(first).unwrap();
        assert_eq!(store.original_scan(later).unwrap(), None);
        assert!(store.set_original(99, true).is_err());
    }

    #[test]
    fn deleting_removes_everything_but_never_a_running_scan() {
        let store = Store::in_memory().unwrap();
        let id = begin(&store, "10.0.0.1", "");
        store.save_hosts(id, &[host("10.0.0.1")]).unwrap();
        assert!(store.delete_scan(id).is_err());
        store.finish_scan(id, ScanStatus::Cancelled).unwrap();
        store.delete_scan(id).unwrap();
        for table in ["scans", "targets", "host_results", "port_results"] {
            let left: i64 =
                store.lock().rows(&format!("SELECT COUNT(*) FROM {table}"), &[], |r| Ok(r.whole(0))).unwrap()[0];
            assert_eq!(left, 0, "{table}");
        }
        assert!(matches!(store.delete_scan(id), Err(Error::NotFound(_))));
    }

    #[test]
    fn a_dead_programs_scan_shows_as_interrupted() {
        let store = Store::in_memory().unwrap();
        let id = begin(&store, "10.0.0.1", "");
        let long_ago = Time(Time::now().0 - 3_600_000).stored();
        store.lock().run("UPDATE scans SET heartbeat_at = ?1", values![&long_ago]).unwrap();
        assert_eq!(store.scans(5).unwrap()[0].status, ScanStatus::Interrupted);
        store.delete_scan(id).unwrap();
    }

    #[test]
    fn erasing_everything_leaves_a_backup() {
        let folder = std::env::temp_dir().join(format!("{}-erase-{}", crate::APP_NAME, std::process::id()));
        let path = folder.join("scans.db");
        let store = Store::open(&path).unwrap();
        let id = begin(&store, "10.0.0.1", "secret office");
        store.add_schedule("home", 60).unwrap();
        let backup = crate::backups::new_name(&path);
        assert!(store.erase_all(&backup).is_err() && !backup.exists(), "a scan is running");
        store.finish_scan(id, ScanStatus::Complete).unwrap();
        store.erase_all(&backup).unwrap();
        assert_eq!(store.counts().unwrap(), (0, 0));
        assert_eq!(Store::open(&backup).unwrap().counts().unwrap(), (1, 1));
        let left = std::fs::read(&path).unwrap();
        assert!(!left.windows(13).any(|part| part == b"secret office"));
        assert!(store.erase_all(&backup).is_err(), "never over an older backup");
        let new = begin(&store, "10.0.0.2", "");
        store.finish_scan(new, ScanStatus::Complete).unwrap();
        let current = crate::backups::new_name(&path);
        store.restore(&backup, &current).unwrap();
        assert_eq!(store.scan(id).unwrap().summary.site, "secret office");
        assert_eq!(store.counts().unwrap(), (1, 1));
        assert_eq!(Store::open(&current).unwrap().counts().unwrap(), (1, 0));
        std::fs::write(&backup, "not a database").unwrap();
        assert!(store.restore(&backup, &crate::backups::new_name(&path)).is_err());
        assert_eq!(store.counts().unwrap(), (1, 1));
        drop(store);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_due_schedule_is_claimed_once() {
        let store = Store::in_memory().unwrap();
        let id = store.add_schedule("home", 60).unwrap();
        let now = Time(Time::now().0 + 1000);
        assert_eq!(store.claim_due_schedule(now).unwrap().unwrap().id, id);
        assert_eq!(store.claim_due_schedule(now).unwrap(), None);
        assert!(store.claim_due_schedule(now.plus_minutes(61)).unwrap().is_some());
        store.enable_schedule(id, false).unwrap();
        assert_eq!(store.claim_due_schedule(now.plus_minutes(1440)).unwrap(), None);
    }

    #[test]
    fn reopening_keeps_data_and_does_not_migrate_twice() {
        let folder =
            std::env::temp_dir().join(format!("harms-network-scanner-windows-gui-only-store-{}", std::process::id()));
        let path = folder.join("test.db");
        Store::open(&path).unwrap().add_schedule("home", 5).unwrap();
        assert_eq!(Store::open(&path).unwrap().schedules().unwrap().len(), 1);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
