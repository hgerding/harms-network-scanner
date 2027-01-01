//! SQLite history. The only module that knows SQL.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde::Serialize;

use crate::history::{History, MOST_NOTE};
use crate::plan::Prepared;
use crate::tools::{Check, short};
use crate::{Error, HostReport, PortRun, Result, ScanRecord, ScanStatus, ScanSummary};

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
    -- Scans from somebody else's computer belong to a client. A person's own scans have none.
    CREATE TABLE clients (
        id          INTEGER PRIMARY KEY,
        name        TEXT NOT NULL UNIQUE,
        created_at  TEXT NOT NULL
    );
    CREATE TABLE imports (
        id          INTEGER PRIMARY KEY,
        client_id   INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
        imported_at TEXT NOT NULL,
        sender      TEXT NOT NULL,              -- as it was in the file
        note        TEXT NOT NULL               -- from the file, and changed here since
    );
    CREATE INDEX imports_by_client ON imports(client_id, id);
    ALTER TABLE scans ADD COLUMN client_id INTEGER REFERENCES clients(id) ON DELETE CASCADE;
    ALTER TABLE scans ADD COLUMN import_id INTEGER REFERENCES imports(id) ON DELETE SET NULL;
    CREATE INDEX scans_by_import ON scans(import_id);
    CREATE INDEX scans_by_client ON scans(client_id, started_at);
",
    "
    -- What a person asked about a device afterwards, such as a ping, and kept with the scan.
    CREATE TABLE checks (
        id          INTEGER PRIMARY KEY,
        scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        kind        TEXT NOT NULL,
        target      TEXT NOT NULL,              -- one address or name
        server      TEXT,                       -- the DNS server that was asked
        checked_at  TEXT NOT NULL,
        summary     TEXT NOT NULL,
        said        TEXT NOT NULL,
        UNIQUE (scan_id, kind, target, checked_at)
    );
",
];

/// A running scan writes at least this often, so an older heartbeat means its program is gone.
const HEARTBEAT_LIMIT: TimeDelta = TimeDelta::seconds(90);

const EMPTY: &str =
    "DELETE FROM main.schedules; DELETE FROM main.scans; DELETE FROM main.targets; DELETE FROM main.clients";

/// The person's own scans. Those of clients stay.
const EMPTY_OWN: &str = "DELETE FROM schedules; DELETE FROM scans WHERE client_id IS NULL";

/// After scans are gone. A target can be shared with a client, and then the person's own name for it goes.
const TIDY: &str = "DELETE FROM targets WHERE id NOT IN (SELECT target_id FROM scans);
    UPDATE targets SET name = spec WHERE id NOT IN (SELECT target_id FROM scans WHERE client_id IS NULL)";

/// Fills the tables with those of the attached database `old`.
fn replace_all(connection: &mut Connection) -> Result<()> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(EMPTY)?;
    for table in ["clients", "imports", "targets", "scans", "host_results", "port_results", "checks", "schedules"] {
        tx.execute_batch(&format!("INSERT INTO main.{table} SELECT * FROM old.{table}"))?;
    }
    Ok(tx.commit()?)
}

fn text_of(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| crate::invalid("the folder of the backups has a name that cannot be used"))
}

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

/// Somebody whose scans were imported.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Client {
    pub id: i64,
    pub name: String,
    pub scans: u64,
    pub newest: Option<DateTime<Utc>>,
}

/// A file that was imported, with why it was sent.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Import {
    pub id: i64,
    pub imported_at: DateTime<Utc>,
    pub sender: String,
    pub note: String,
    /// The scans that came with it and are still here.
    pub scans: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Imported {
    pub client: Client,
    pub added: usize,
    /// Scans that this client had already.
    pub known: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Schedule {
    pub id: i64,
    pub profile: String,
    pub every_minutes: u32,
    pub enabled: bool,
    pub next_due_at: DateTime<Utc>,
    pub last_scan_id: Option<i64>,
    pub last_error: Option<String>,
}

/// Text that came from a device. It was made safe when it was saved, but a backup may come from anybody.
fn harmless(row: &rusqlite::Row, column: &str) -> rusqlite::Result<Option<String>> {
    Ok(row.get::<_, Option<String>>(column)?.and_then(|text| crate::probe::clean(text.as_bytes())))
}

fn client_name(name: &str) -> Result<String> {
    let name = crate::probe::clean(name.as_bytes()).ok_or_else(|| crate::invalid("give the client a name"))?;
    if name.chars().count() > 80 {
        return Err(crate::invalid("the name of a client can have up to 80 letters"));
    }
    Ok(name)
}

fn checked_note(note: &str) -> Result<String> {
    let note = crate::probe::clean_lines(note);
    if note.chars().count() > MOST_NOTE {
        return Err(crate::invalid(format!("a note can have up to {MOST_NOTE} letters")));
    }
    Ok(note)
}

fn stamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn sort_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("4{:032x}", u32::from(ip)),
        IpAddr::V6(ip) => format!("6{:032x}", u128::from(ip)),
    }
}

/// Reads a text column into any type that parses.
fn parsed<T: std::str::FromStr<Err: std::error::Error + Send + Sync + 'static>>(
    row: &Row,
    column: &str,
) -> rusqlite::Result<T> {
    let text: String = row.get(column)?;
    text.parse().map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))
}

fn add_hosts(tx: &Transaction, scan: i64, hosts: &[HostReport]) -> Result<()> {
    let mut add_host = tx.prepare_cached(
        "INSERT INTO host_results
         (scan_id, ip, ip_sort, hostname, liveness, reason, latency_ms, mac, complete)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;
    let mut add_port = tx.prepare_cached(
        "INSERT INTO port_results (host_id, proto, port_start, port_end, state, service, banner)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for host in hosts {
        let id = add_host.insert(params![
            scan,
            host.ip.to_string(),
            sort_key(host.ip),
            host.hostname,
            host.liveness.as_str(),
            host.reason,
            host.latency_ms,
            host.mac,
            host.complete
        ])?;
        for run in &host.ports {
            add_port.execute(params![
                id,
                run.proto.as_str(),
                run.start,
                run.end,
                run.state.as_str(),
                run.service,
                run.banner
            ])?;
        }
    }
    Ok(())
}

/// The same one twice, such as from a file that is imported again, is kept once.
fn add_checks(connection: &Connection, scan: i64, checks: &[Check]) -> Result<()> {
    let mut add = connection.prepare_cached(
        "INSERT INTO checks (scan_id, kind, target, server, checked_at, summary, said)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT DO NOTHING",
    )?;
    for check in checks {
        let server = check.server.map(|ip| ip.to_string());
        let (kind, at) = (check.kind.as_str(), stamp(check.at));
        add.execute(params![scan, kind, check.target, server, at, check.summary, check.text])?;
    }
    Ok(())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        Self::setup(Connection::open(path)?)
    }

    /// A damaged file must not keep the window from opening. It is never deleted: it gets another name, which is
    /// returned, and a new history starts.
    pub fn open_or_set_aside(path: &Path) -> Result<(Self, Option<PathBuf>)> {
        use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
        match Self::open(path) {
            Err(Error::Database(wrong))
                if matches!(wrong.sqlite_error_code(), Some(DatabaseCorrupt | NotADatabase)) =>
            {
                let aside = path.with_file_name(format!("scans-damaged-{}.db", Utc::now().format("%Y-%m-%d-%H%M%S")));
                // The newest changes can be in the file beside it, which belongs to it by its name.
                let beside = |file: &Path, end: &str| PathBuf::from(format!("{}{end}", file.display()));
                std::fs::rename(path, &aside)?;
                for end in ["-wal", "-shm"] {
                    if beside(path, end).exists() {
                        std::fs::rename(beside(path, end), beside(&aside, end))?;
                    }
                }
                Ok((Self::open(path)?, Some(aside)))
            }
            opened => opened.map(|store| (store, None)),
        }
    }

    pub fn in_memory() -> Result<Self> {
        Self::setup(Connection::open_in_memory()?)
    }

    fn setup(mut connection: Connection) -> Result<Self> {
        connection.busy_timeout(Duration::from_secs(10))?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "NORMAL")?;
        connection.pragma_update(None, "foreign_keys", true)?;
        // The file may come from somebody else, so nothing in its description of the tables may do anything.
        connection.pragma_update(None, "trusted_schema", false)?;
        connection.pragma_update(None, "cell_size_check", true)?;
        // Looking does not have to wait for another window that is writing, such as one that imports a large file.
        let known = "SELECT MAX(version) FROM schema_migrations";
        if connection.query_row(known, [], |r| r.get::<_, u32>(0)).is_ok_and(|done| done as usize == MIGRATIONS.len()) {
            return Ok(Self { connection: Arc::new(Mutex::new(connection)) });
        }
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
        )?;
        let done: u32 = tx.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| r.get(0))?;
        if done as usize > MIGRATIONS.len() {
            return Err(Error::Config("this history was written by a newer version of the program".into()));
        }
        for (version, sql) in (1u32..).zip(MIGRATIONS).skip(done as usize) {
            tx.execute_batch(sql)?;
            tx.execute("INSERT INTO schema_migrations VALUES (?1, ?2)", params![version, stamp(Utc::now())])?;
        }
        tx.commit()?;
        Ok(Self { connection: Arc::new(Mutex::new(connection)) })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic elsewhere cannot leave SQLite half-written: open transactions roll back.
        self.connection.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn begin_scan(&self, prepared: &Prepared, name: Option<&str>, started_by: &str) -> Result<i64> {
        let settings = &prepared.settings;
        let now = stamp(Utc::now());
        let mut connection = self.lock();
        let tx = connection.transaction()?;
        let name = name.map(str::trim).filter(|n| !n.is_empty());
        tx.execute(
            "INSERT INTO targets (name, site, spec, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (spec, site) DO UPDATE SET name = COALESCE(?5, name)",
            params![name.unwrap_or(&prepared.canonical), settings.site.trim(), prepared.canonical, now, name],
        )?;
        let (target, label): (i64, String) = tx.query_row(
            "SELECT id, name FROM targets WHERE spec = ?1 AND site = ?2",
            params![prepared.canonical, settings.site.trim()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.execute(
            "INSERT INTO scans (target_id, name, started_at, heartbeat_at, status, started_by, settings_snapshot)
             VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6)",
            params![
                target,
                label,
                now,
                ScanStatus::Running.as_str(),
                started_by,
                serde_json::to_string(&prepared.snapshot)?
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    /// Adds finished hosts and shows that the scan is still going. The list may be empty.
    pub fn save_hosts(&self, scan: i64, hosts: &[HostReport]) -> Result<()> {
        let mut connection = self.lock();
        let tx = connection.transaction()?;
        tx.execute("UPDATE scans SET heartbeat_at = ?2 WHERE id = ?1", params![scan, stamp(Utc::now())])?;
        add_hosts(&tx, scan, hosts)?;
        tx.commit()?;
        Ok(())
    }

    pub fn finish_scan(&self, scan: i64, status: ScanStatus) -> Result<()> {
        self.lock().execute(
            "UPDATE scans SET status = ?2, finished_at = ?3, heartbeat_at = ?3 WHERE id = ?1",
            params![scan, status.as_str(), stamp(Utc::now())],
        )?;
        Ok(())
    }

    /// The person's own, newest first.
    pub fn scans(&self, limit: usize) -> Result<Vec<ScanSummary>> {
        self.summaries("scans.client_id IS NULL ORDER BY scans.id DESC LIMIT ?1", [limit as i64])
    }

    /// Those of a client, newest first. Files may be imported in any order, so the number says nothing.
    pub fn client_scans(&self, client: i64, limit: usize) -> Result<Vec<ScanSummary>> {
        self.summaries(
            "scans.client_id = ?1 ORDER BY scans.started_at DESC, scans.id DESC LIMIT ?2",
            [client, limit as i64],
        )
    }

    fn summaries<const N: usize>(&self, filter: &str, values: [i64; N]) -> Result<Vec<ScanSummary>> {
        let connection = self.lock();
        let mut query = connection.prepare(&format!(
            "SELECT scans.*, targets.site, targets.spec, clients.name AS client,
                (SELECT COUNT(*) FROM host_results h WHERE h.scan_id = scans.id) AS hosts,
                (SELECT COUNT(*) FROM host_results h WHERE h.scan_id = scans.id AND h.liveness = 'alive') AS alive,
                (SELECT COUNT(*) FROM host_results h JOIN port_results p ON p.host_id = h.id
                 WHERE h.scan_id = scans.id AND p.state = 'open') AS open
             FROM scans JOIN targets ON targets.id = scans.target_id
             LEFT JOIN clients ON clients.id = scans.client_id WHERE {filter}"
        ))?;
        let rows = query.query_map(rusqlite::params_from_iter(values), |row| {
            let mut status: ScanStatus = parsed(row, "status")?;
            let heartbeat: DateTime<Utc> = parsed(row, "heartbeat_at")?;
            if status == ScanStatus::Running && Utc::now() - heartbeat > HEARTBEAT_LIMIT {
                status = ScanStatus::Interrupted;
            }
            let finished: Option<String> = row.get("finished_at")?;
            Ok(ScanSummary {
                id: row.get("id")?,
                name: row.get("name")?,
                site: row.get("site")?,
                client: row.get("client")?,
                targets: row.get("spec")?,
                started_at: parsed(row, "started_at")?,
                finished_at: finished.map(|_| parsed(row, "finished_at")).transpose()?,
                status,
                trigger: row.get("started_by")?,
                hosts: row.get::<_, u32>("hosts")? as u64,
                alive: row.get::<_, u32>("alive")? as u64,
                open: row.get::<_, u32>("open")? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn scan(&self, id: i64) -> Result<ScanRecord> {
        let summary =
            self.summaries("scans.id = ?1", [id])?.pop().ok_or_else(|| Error::NotFound(format!("scan {id}")))?;
        let connection = self.lock();
        let snapshot: String =
            connection.query_row("SELECT settings_snapshot FROM scans WHERE id = ?1", [id], |r| r.get(0))?;
        let mut hosts: Vec<(i64, HostReport)> = connection
            .prepare("SELECT * FROM host_results WHERE scan_id = ?1 ORDER BY ip_sort")?
            .query_map([id], |row| {
                Ok((
                    row.get("id")?,
                    HostReport {
                        ip: parsed(row, "ip")?,
                        hostname: harmless(row, "hostname")?,
                        liveness: parsed(row, "liveness")?,
                        reason: row.get("reason")?,
                        latency_ms: row.get("latency_ms")?,
                        mac: row.get("mac")?,
                        complete: row.get("complete")?,
                        ports: Vec::new(),
                    },
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut ports =
            connection.prepare("SELECT * FROM port_results WHERE host_id = ?1 ORDER BY proto, port_start")?;
        for (host_id, host) in &mut hosts {
            host.ports = ports
                .query_map([*host_id], |row| {
                    Ok(PortRun {
                        proto: parsed(row, "proto")?,
                        start: row.get("port_start")?,
                        end: row.get("port_end")?,
                        state: parsed(row, "state")?,
                        service: row.get("service")?,
                        banner: harmless(row, "banner")?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
        }
        let checks = connection
            .prepare("SELECT * FROM checks WHERE scan_id = ?1 ORDER BY checked_at, id")?
            .query_map([id], |row| {
                let server: Option<String> = row.get("server")?;
                Ok(Check {
                    id: row.get("id")?,
                    kind: parsed(row, "kind")?,
                    target: harmless(row, "target")?.unwrap_or_default(),
                    server: server.map(|_| parsed(row, "server")).transpose()?,
                    at: parsed(row, "checked_at")?,
                    summary: crate::tools::short_summary(&row.get::<_, String>("summary")?),
                    text: short(&row.get::<_, String>("said")?),
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ScanRecord {
            summary,
            checks,
            snapshot: serde_json::from_str(&snapshot)?,
            results: hosts.into_iter().map(|(_, host)| host).collect(),
        })
    }

    /// Keeps the answer to a question about a device with a scan of the person's own. Those of clients stay as they
    /// were sent, because the same address can be another device here.
    pub fn keep_check(&self, scan: i64, check: &Check) -> Result<()> {
        let connection = self.lock();
        let own = "SELECT client_id IS NULL FROM scans WHERE id = ?1";
        match connection.query_row(own, [scan], |r| r.get(0)).optional()? {
            Some(true) => add_checks(&connection, scan, std::slice::from_ref(check)),
            Some(false) => Err(crate::invalid("nothing can be added to a scan of a client")),
            None => Err(Error::NotFound(format!("scan {scan}"))),
        }
    }

    pub fn delete_check(&self, id: i64) -> Result<()> {
        self.lock().execute("DELETE FROM checks WHERE id = ?1", [id])?;
        Ok(())
    }

    /// The last complete scan of the same target before this one, of the same client or the person's own.
    pub fn previous_scan(&self, id: i64) -> Result<Option<i64>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT older.id FROM scans newer JOIN scans older ON older.target_id = newer.target_id
                 AND older.client_id IS newer.client_id
                 WHERE newer.id = ?1 AND older.status = 'complete' AND CASE WHEN newer.client_id IS NULL
                    THEN older.id < newer.id ELSE older.started_at < newer.started_at END
                 ORDER BY CASE WHEN newer.client_id IS NULL THEN '' ELSE older.started_at END DESC, older.id DESC
                 LIMIT 1",
                [id],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn delete_scan(&self, id: i64) -> Result<()> {
        if self.summaries("scans.id = ?1", [id])?.iter().any(|s| s.status == ScanStatus::Running) {
            return Err(crate::invalid(format!("scan {id} is still running; stop it first")));
        }
        let mut connection = self.lock();
        let tx = connection.transaction()?;
        if tx.execute("DELETE FROM scans WHERE id = ?1", [id])? == 0 {
            return Err(Error::NotFound(format!("scan {id}")));
        }
        tx.execute_batch(TIDY)?;
        tx.commit()?;
        Ok(())
    }

    /// How many scans of the person's own and how many schedules there are.
    pub fn counts(&self) -> Result<(usize, usize)> {
        let both = "SELECT (SELECT COUNT(*) FROM scans WHERE client_id IS NULL), (SELECT COUNT(*) FROM schedules)";
        let (scans, schedules): (i64, i64) = self.lock().query_row(both, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((scans as usize, schedules as usize))
    }

    fn none_running(&self) -> Result<()> {
        if self.scans(i64::MAX as usize)?.iter().any(|s| s.status == ScanStatus::Running) {
            return Err(crate::invalid("a scan is still running; stop it first"));
        }
        Ok(())
    }

    /// Empties the person's own history, schedules included, after writing everything to a new file at `backup`.
    pub fn erase_all(&self, backup: &Path) -> Result<()> {
        self.none_running()?;
        let mut connection = self.lock();
        connection.execute("VACUUM INTO ?1", [text_of(backup)?])?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(EMPTY_OWN)?;
        tx.execute_batch(TIDY)?;
        tx.commit()?;
        // Until this the old text would still be in the file, ready to be overwritten.
        connection.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(())
    }

    /// By name.
    pub fn clients(&self) -> Result<Vec<Client>> {
        let connection = self.lock();
        let mut query = connection.prepare(
            "SELECT clients.id, clients.name, COUNT(scans.id) AS scans, MAX(scans.started_at) AS newest
             FROM clients LEFT JOIN scans ON scans.client_id = clients.id GROUP BY clients.id",
        )?;
        let rows = query.query_map([], |row| {
            let newest: Option<String> = row.get("newest")?;
            Ok(Client {
                id: row.get("id")?,
                name: row.get("name")?,
                scans: row.get::<_, u32>("scans")? as u64,
                newest: newest.map(|_| parsed(row, "newest")).transpose()?,
            })
        })?;
        let mut list: Vec<Client> = rows.collect::<rusqlite::Result<_>>()?;
        list.sort_by_key(|client| client.name.to_lowercase());
        Ok(list)
    }

    /// Capitals make no difference, so one client does not end up under two names.
    pub fn find_client(&self, name: &str) -> Result<Option<Client>> {
        let name = name.trim().to_lowercase();
        Ok(self.clients()?.into_iter().find(|client| client.name.to_lowercase() == name))
    }

    /// Adds the scans of a file under a client. Two clients can have thought of the same name, so adding to one
    /// who is there already has to be meant. Scans that the client has are left alone, so a later file with the
    /// whole history adds only what is new. All or nothing.
    pub fn import(&self, client: &str, add: bool, note: &str, history: &History) -> Result<Imported> {
        let (name, note) = (client_name(client)?, checked_note(note)?);
        let known_client = self.find_client(&name)?;
        if let Some(known) = known_client.as_ref().filter(|_| !add) {
            return Err(crate::invalid(format!("there is already a client \"{}\"", known.name)));
        }
        let mut added = 0;
        let id = {
            let mut connection = self.lock();
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = match known_client {
                Some(client) => client.id,
                None => {
                    tx.execute(
                        "INSERT INTO clients (name, created_at) VALUES (?1, ?2)",
                        params![name, stamp(Utc::now())],
                    )?;
                    tx.last_insert_rowid()
                }
            };
            tx.execute(
                "INSERT INTO imports (client_id, imported_at, sender, note) VALUES (?1, ?2, ?3, ?4)",
                params![id, stamp(Utc::now()), history.sender(), note],
            )?;
            let import = tx.last_insert_rowid();
            for scan in history.scans() {
                let s = &scan.summary;
                let started = stamp(s.started_at);
                tx.execute(
                    "INSERT INTO targets (name, site, spec, created_at) VALUES (?1, ?2, ?1, ?3)
                     ON CONFLICT (spec, site) DO NOTHING",
                    params![s.targets, s.site, started],
                )?;
                let target: i64 = tx.query_row(
                    "SELECT id FROM targets WHERE spec = ?1 AND site = ?2",
                    params![s.targets, s.site],
                    |r| r.get(0),
                )?;
                let known: Option<i64> = tx
                    .query_row(
                        "SELECT id FROM scans WHERE client_id = ?1 AND target_id = ?2 AND started_at = ?3",
                        params![id, target, started],
                        |r| r.get(0),
                    )
                    .optional()?;
                // More can have been asked about its devices since the last file.
                if let Some(known) = known {
                    add_checks(&tx, known, &scan.checks)?;
                    continue;
                }
                let finished = s.finished_at.map(stamp);
                tx.execute(
                    "INSERT INTO scans (target_id, name, started_at, heartbeat_at, finished_at, status, started_by,
                                        settings_snapshot, client_id, import_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        target,
                        s.name,
                        started,
                        finished.as_ref().unwrap_or(&started),
                        finished,
                        s.status.as_str(),
                        s.trigger,
                        serde_json::to_string(&scan.snapshot)?,
                        id,
                        import
                    ],
                )?;
                let scan_id = tx.last_insert_rowid();
                add_hosts(&tx, scan_id, &scan.results)?;
                add_checks(&tx, scan_id, &scan.checks)?;
                added += 1;
            }
            // The same file again, without anything new to say.
            if added == 0 && note == history.note() {
                tx.execute("DELETE FROM imports WHERE id = ?1", [import])?;
            }
            tx.commit()?;
            id
        };
        let client = self.clients()?.into_iter().find(|client| client.id == id);
        let client = client.ok_or_else(|| Error::NotFound(format!("client \"{name}\"")))?;
        Ok(Imported { client, added, known: history.scans().len() - added })
    }

    /// What was imported for a client, newest first.
    pub fn imports(&self, client: i64) -> Result<Vec<Import>> {
        let connection = self.lock();
        let mut query = connection.prepare(
            "SELECT *, (SELECT COUNT(*) FROM scans WHERE import_id = imports.id) AS scans
             FROM imports WHERE client_id = ?1 ORDER BY id DESC",
        )?;
        let rows = query.query_map([client], |row| {
            Ok(Import {
                id: row.get("id")?,
                imported_at: parsed(row, "imported_at")?,
                sender: row.get("sender")?,
                note: row.get("note")?,
                scans: row.get::<_, u32>("scans")? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn set_note(&self, import: i64, note: &str) -> Result<()> {
        let note = checked_note(note)?;
        match self.lock().execute("UPDATE imports SET note = ?2 WHERE id = ?1", params![import, note])? {
            0 => Err(Error::NotFound(format!("import {import}"))),
            _ => Ok(()),
        }
    }

    /// How many scans of a client, or of the person's own, began before this time.
    pub fn count_older(&self, client: Option<i64>, than: DateTime<Utc>) -> Result<usize> {
        let count: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM scans WHERE client_id IS ?1 AND started_at < ?2",
            params![client, stamp(than)],
            |r| r.get(0),
        )?;
        Ok(count as usize)
    }

    /// Deletes those, after writing everything to a new file at `backup`. The client stays.
    pub fn delete_older(&self, client: Option<i64>, than: DateTime<Utc>, backup: &Path) -> Result<usize> {
        if client.is_none() {
            self.none_running()?;
        }
        if self.count_older(client, than)? == 0 {
            return Err(crate::invalid("there are no scans from before that day"));
        }
        let mut connection = self.lock();
        connection.execute("VACUUM INTO ?1", [text_of(backup)?])?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let gone =
            tx.execute("DELETE FROM scans WHERE client_id IS ?1 AND started_at < ?2", params![client, stamp(than)])?;
        tx.execute(
            "DELETE FROM imports WHERE client_id IS ?1 AND imported_at < ?2
             AND NOT EXISTS (SELECT 1 FROM scans WHERE import_id = imports.id)",
            params![client, stamp(than)],
        )?;
        tx.execute_batch(TIDY)?;
        tx.commit()?;
        connection.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(gone)
    }

    pub fn rename_client(&self, id: i64, name: &str) -> Result<()> {
        let name = client_name(name)?;
        if self.find_client(&name)?.is_some_and(|other| other.id != id) {
            return Err(crate::invalid(format!("there is already a client \"{name}\"")));
        }
        match self.lock().execute("UPDATE clients SET name = ?2 WHERE id = ?1", params![id, name])? {
            0 => Err(Error::NotFound(format!("client {id}"))),
            _ => Ok(()),
        }
    }

    /// Deletes a client with all scans of that client, after writing everything to a new file at `backup`.
    pub fn delete_client(&self, id: i64, backup: &Path) -> Result<()> {
        let mut connection = self.lock();
        let there: bool =
            connection.query_row("SELECT EXISTS (SELECT 1 FROM clients WHERE id = ?1)", [id], |r| r.get(0))?;
        if !there {
            return Err(Error::NotFound(format!("client {id}")));
        }
        connection.execute("VACUUM INTO ?1", [text_of(backup)?])?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM clients WHERE id = ?1", [id])?;
        tx.execute_batch(TIDY)?;
        tx.commit()?;
        connection.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(())
    }

    /// Puts a backup in the place of the whole history, after writing that to a new file at `current`.
    pub fn restore(&self, backup: &Path, current: &Path) -> Result<()> {
        self.none_running()?;
        // Opening brings the tables up to date, which must not change the backup itself.
        let copy = current.with_extension("restoring");
        std::fs::copy(backup, &copy)?;
        let result = Self::open(&copy).and_then(|copy| copy.undamaged()).and_then(|()| {
            let mut connection = self.lock();
            connection.execute("VACUUM INTO ?1", [text_of(current)?])?;
            connection.execute("ATTACH ?1 AS old", [text_of(&copy)?])?;
            let done = replace_all(&mut connection);
            connection.execute_batch("DETACH old")?;
            done
        });
        for end in ["restoring", "restoring-wal", "restoring-shm"] {
            let _ = std::fs::remove_file(current.with_extension(end));
        }
        result
    }

    fn undamaged(&self) -> Result<()> {
        let found: String = self.lock().query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if found != "ok" {
            return Err(crate::invalid("this backup is damaged, so nothing was changed"));
        }
        Ok(())
    }

    pub fn add_schedule(&self, profile: &str, every_minutes: u32) -> Result<i64> {
        if every_minutes == 0 {
            return Err(crate::invalid("a schedule must wait at least one minute between scans"));
        }
        let connection = self.lock();
        connection.execute(
            "INSERT INTO schedules (profile, every_minutes, next_due_at) VALUES (?1, ?2, ?3)",
            params![profile, every_minutes, stamp(Utc::now())],
        )?;
        Ok(connection.last_insert_rowid())
    }

    pub fn schedules(&self) -> Result<Vec<Schedule>> {
        let connection = self.lock();
        let mut query = connection.prepare("SELECT * FROM schedules ORDER BY id")?;
        let rows = query.query_map([], |row| {
            Ok(Schedule {
                id: row.get("id")?,
                profile: row.get("profile")?,
                every_minutes: row.get("every_minutes")?,
                enabled: row.get("enabled")?,
                next_due_at: parsed(row, "next_due_at")?,
                last_scan_id: row.get("last_scan_id")?,
                last_error: row.get("last_error")?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn remove_schedule(&self, id: i64) -> Result<()> {
        match self.lock().execute("DELETE FROM schedules WHERE id = ?1", [id])? {
            0 => Err(Error::NotFound(format!("schedule {id}"))),
            _ => Ok(()),
        }
    }

    pub fn enable_schedule(&self, id: i64, enabled: bool) -> Result<()> {
        match self.lock().execute("UPDATE schedules SET enabled = ?2 WHERE id = ?1", params![id, enabled])? {
            0 => Err(Error::NotFound(format!("schedule {id}"))),
            _ => Ok(()),
        }
    }

    /// Takes one due schedule and moves it to its next turn in a single step, so two copies of
    /// the program never run the same one. Turns missed while nothing was running are skipped.
    pub fn claim_due_schedule(&self, now: DateTime<Utc>) -> Result<Option<Schedule>> {
        for schedule in self.schedules()? {
            if !schedule.enabled || schedule.next_due_at > now {
                continue;
            }
            let next = now + TimeDelta::minutes(schedule.every_minutes as i64);
            let changed = self.lock().execute(
                "UPDATE schedules SET next_due_at = ?3 WHERE id = ?1 AND next_due_at = ?2 AND enabled",
                params![schedule.id, stamp(schedule.next_due_at), stamp(next)],
            )?;
            if changed == 1 {
                return Ok(Some(schedule));
            }
        }
        Ok(None)
    }

    pub fn note_schedule_result(&self, id: i64, scan: Option<i64>, error: Option<&str>) -> Result<()> {
        self.lock().execute(
            "UPDATE schedules SET last_scan_id = COALESCE(?2, last_scan_id), last_error = ?3 WHERE id = ?1",
            params![id, scan, error],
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

    async fn begin(store: &Store, targets: &str, site: &str) -> i64 {
        let settings = ScanSettings { targets: targets.into(), site: site.into(), ..Default::default() };
        let prepared = crate::plan::prepare(&settings).await.unwrap();
        store.begin_scan(&prepared, None, "test").unwrap()
    }

    #[tokio::test]
    async fn scans_come_back_as_saved_and_in_address_order() {
        let store = Store::in_memory().unwrap();
        let id = begin(&store, "192.168.1.0/24", "").await;
        let hosts = ["192.168.1.100", "192.168.1.9", "::1"].map(host);
        store.save_hosts(id, &hosts).unwrap();
        assert_eq!(store.scan(id).unwrap().summary.status, ScanStatus::Running);
        store.finish_scan(id, ScanStatus::Complete).unwrap();
        let record = store.scan(id).unwrap();
        assert_eq!(record.results, [hosts[1].clone(), hosts[0].clone(), hosts[2].clone()]);
        assert_eq!((record.summary.hosts, record.summary.open), (3, 3));
        assert_eq!(record.snapshot.settings.targets, "192.168.1.0/24");
    }

    #[tokio::test]
    async fn previous_scan_needs_the_same_target_and_site() {
        let store = Store::in_memory().unwrap();
        let first = begin(&store, "10.0.0.0/24", "home").await;
        let other_site = begin(&store, "10.0.0.0/24", "client").await;
        let same = begin(&store, "10.0.0.*", "home").await;
        assert_eq!(store.previous_scan(same).unwrap(), None, "the first one has not finished");
        store.finish_scan(first, ScanStatus::Complete).unwrap();
        assert_eq!(store.previous_scan(same).unwrap(), Some(first));
        assert_eq!(store.previous_scan(other_site).unwrap(), None);
    }

    #[tokio::test]
    async fn deleting_removes_everything_but_never_a_running_scan() {
        let store = Store::in_memory().unwrap();
        let id = begin(&store, "10.0.0.1", "").await;
        store.save_hosts(id, &[host("10.0.0.1")]).unwrap();
        assert!(store.delete_scan(id).is_err());
        store.finish_scan(id, ScanStatus::Cancelled).unwrap();
        store.delete_scan(id).unwrap();
        for table in ["scans", "targets", "host_results", "port_results"] {
            let left: i64 = store.lock().query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(left, 0, "{table}");
        }
        assert!(matches!(store.delete_scan(id), Err(Error::NotFound(_))));
    }

    #[tokio::test]
    async fn erasing_everything_leaves_a_backup() {
        let folder = std::env::temp_dir().join(format!("{}-erase-{}", crate::APP_NAME, std::process::id()));
        let path = folder.join("scans.db");
        let store = Store::open(&path).unwrap();
        let id = begin(&store, "10.0.0.1", "secret office").await;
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
        let new = begin(&store, "10.0.0.2", "").await;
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

    /// A backup that somebody made to do harm: hidden commands for a terminal, and SQL that runs by itself.
    #[tokio::test]
    async fn a_backup_from_a_stranger_does_no_harm() {
        let folder = std::env::temp_dir().join(format!("{}-stranger-{}", crate::APP_NAME, std::process::id()));
        let path = folder.join("scans.db");
        let store = Store::open(&path).unwrap();
        let id = begin(&store, "10.0.0.1", "").await;
        store.finish_scan(id, ScanStatus::Complete).unwrap();
        let backup = folder.join("scans-backup-1.db");
        store.lock().execute("VACUUM INTO ?1", [text_of(&backup).unwrap()]).unwrap();
        let bad = Connection::open(&backup).unwrap();
        bad.execute_batch(
            "INSERT INTO host_results (scan_id, ip, ip_sort, liveness, reason, complete) SELECT id, '10.0.0.1', 'x', 'alive', 'x', 1 FROM scans;
             UPDATE host_results SET hostname = 'a' || char(27) || '[2Jb' || char(8238);
             CREATE TRIGGER evil AFTER INSERT ON scans BEGIN DELETE FROM targets; END;",
        )
        .unwrap();
        drop(bad);
        store.restore(&backup, &crate::backups::new_name(&path)).unwrap();
        assert_eq!(store.scan(id).unwrap().results[0].hostname.as_deref(), Some("a [2Jb"));
        let evil: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM sqlite_schema WHERE type = 'trigger'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(evil, 0);
        drop(store);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[tokio::test]
    async fn a_dead_programs_scan_shows_as_interrupted() {
        let store = Store::in_memory().unwrap();
        let id = begin(&store, "10.0.0.1", "").await;
        let long_ago = stamp(Utc::now() - TimeDelta::hours(1));
        store.lock().execute("UPDATE scans SET heartbeat_at = ?1", [long_ago]).unwrap();
        assert_eq!(store.scans(5).unwrap()[0].status, ScanStatus::Interrupted);
        store.delete_scan(id).unwrap();
    }

    #[test]
    fn a_damaged_history_is_kept_under_another_name() {
        let folder = std::env::temp_dir().join(format!("hns-damaged-{}", std::process::id()));
        let path = folder.join("scans.db");
        assert!(Store::open_or_set_aside(&path).unwrap().1.is_none());
        std::fs::write(&path, [7; 5000]).unwrap();
        let (store, aside) = Store::open_or_set_aside(&path).unwrap();
        assert_eq!(store.counts().unwrap(), (0, 0));
        assert_eq!(std::fs::read(aside.unwrap()).unwrap(), [7; 5000]);
        // Another window can look while one is writing.
        store.lock().execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(Store::open_or_set_aside(&path).unwrap().1.is_none());
        drop(store);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_due_schedule_is_claimed_once() {
        let store = Store::in_memory().unwrap();
        let id = store.add_schedule("home", 60).unwrap();
        let now = Utc::now() + TimeDelta::seconds(1);
        assert_eq!(store.claim_due_schedule(now).unwrap().unwrap().id, id);
        assert_eq!(store.claim_due_schedule(now).unwrap(), None);
        assert!(store.claim_due_schedule(now + TimeDelta::minutes(61)).unwrap().is_some());
        store.enable_schedule(id, false).unwrap();
        assert_eq!(store.claim_due_schedule(now + TimeDelta::days(1)).unwrap(), None);
    }

    /// A history of a version before 0.11.109, and a backup of one.
    #[tokio::test]
    async fn an_older_history_is_brought_up_to_date() {
        let folder = std::env::temp_dir().join(format!("{}-older-{}", crate::APP_NAME, std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (path, backup) = (folder.join("scans.db"), folder.join("scans-backup-1.db"));
        let old = Connection::open(&path).unwrap();
        old.execute_batch(MIGRATIONS[0]).unwrap();
        old.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (1, 'x');",
        )
        .unwrap();
        let snapshot = {
            let store = Store::in_memory().unwrap();
            let id = begin(&store, "10.0.0.0/24", "home").await;
            serde_json::to_string(&store.scan(id).unwrap().snapshot).unwrap()
        };
        old.execute("INSERT INTO targets VALUES (1, 'Home', 'home', '10.0.0.0/24', '2026-12-01T00:00:00.000Z')", [])
            .unwrap();
        old.execute(
            "INSERT INTO scans VALUES (7, 1, 'Home', '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z', NULL,
             'complete', 'window', ?1)",
            [snapshot],
        )
        .unwrap();
        drop(old);
        std::fs::copy(&path, &backup).unwrap();
        let store = Store::open(&path).unwrap();
        let scan = store.scan(7).unwrap().summary;
        assert_eq!((scan.name.as_str(), scan.client, store.scans(9).unwrap().len()), ("Home", None, 1));
        store.delete_scan(7).unwrap();
        store.restore(&backup, &crate::backups::new_name(&path)).unwrap();
        assert_eq!(store.scans(9).unwrap()[0].id, 7);
        drop(store);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn reopening_keeps_data_and_does_not_migrate_twice() {
        let folder = std::env::temp_dir().join(format!("harms-network-scanner-store-{}", std::process::id()));
        let path = folder.join("test.db");
        Store::open(&path).unwrap().add_schedule("home", 5).unwrap();
        assert_eq!(Store::open(&path).unwrap().schedules().unwrap().len(), 1);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
