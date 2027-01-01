//! Saved scans as a file for another copy of this program, where they are kept under the name of a client.
//!
//! Such a file comes from somebody else, so everything in it is checked before any of it is saved: each text
//! is cleaned like one from a scanned device, and anything that cannot be from this program refuses the file.

use std::borrow::Cow;
use std::collections::HashSet;

use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::locked::{self, Locked};
use crate::probe::{clean_lines, invisible};
use crate::store::Store;
use crate::target::TargetSpec;
use crate::tools::{self, Check, Kind};
use crate::{
    APP_NAME, Error, HostReport, PortState, Result, ScanRecord, ScanSettings, ScanStatus, ScanSummary, Snapshot,
    VERSION, invalid, zip,
};

/// Far more than years of scans need.
pub const MOST_BYTES: u64 = 100_000_000;
/// For the note that goes along.
pub const MOST_NOTE: usize = 1000;
const KIND: &str = "harms-network-scanner-history";
/// The number of the format, apart from the version of the program. Goes up when an older program could not
/// read the file any more. New facts that an older program can do without do not need a new number.
/// The kind and this number always stay readable, also in a file with a password.
const FORMAT: u32 = 1;
/// The kind of an item that holds a scan. Others, such as a traceroute, a DNS lookup or a ping, can come later under
/// the same format: a program that does not know a kind leaves those items out, says so, and imports the rest.
const SCAN: &str = "scan";
/// The oldest format that this program still reads.
const OLDEST_FORMAT: u32 = 1;
/// A long list of targets or ports. Cutting one would change what it says, so a longer one is refused.
const MOST_TEXT: usize = 200_000;
/// Nobody asks this often about the devices of one scan.
const MOST_CHECKS: usize = 10_000;

#[derive(Serialize)]
struct Written<'a> {
    kind: &'a str,
    format: u32,
    program: &'a str,
    exported_at: DateTime<Utc>,
    sender: String,
    note: String,
    items: Vec<Item>,
}

/// Around the whole file when it has a password. Who sent it and why is inside.
#[derive(Serialize)]
struct Envelope<'a> {
    kind: &'a str,
    format: u32,
    program: &'a str,
    encrypted: Locked,
}

#[derive(Serialize)]
struct Item {
    kind: &'static str,
    #[serde(flatten)]
    scan: ScanRecord,
}

#[derive(Deserialize)]
struct Head {
    kind: String,
    format: u32,
}

#[derive(Deserialize)]
struct Sealed {
    encrypted: Locked,
}

#[derive(Deserialize)]
struct ItemHead {
    kind: String,
    target: Option<String>,
}

impl ItemHead {
    /// One that stands beside the scans and not in one. Nothing makes those yet, but the rule holds for every version.
    fn fits(&self) -> bool {
        let Ok(kind) = self.kind.parse::<Kind>() else { return true };
        self.target.as_deref().and_then(|target| whole(target).ok()).is_some_and(|target| kind.suits(&target))
    }
}

#[derive(Deserialize)]
struct Body<'a> {
    #[serde(default)]
    sender: String,
    #[serde(default)]
    note: String,
    /// Not read yet, because only the kind says what is in one.
    #[serde(borrow)]
    items: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct Scan {
    name: String,
    site: String,
    targets: String,
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
    status: ScanStatus,
    trigger: String,
    snapshot: Settings,
    results: Vec<HostReport>,
    #[serde(default)]
    checks: Vec<Check>,
}

#[derive(Deserialize)]
struct Settings {
    settings: serde_json::Map<String, serde_json::Value>,
    tcp_ports: String,
    udp_ports: String,
    outbound: Option<String>,
    elevated: bool,
    version: String,
}

/// The scans of a file, checked and oldest first.
#[derive(Debug, Clone)]
pub struct History {
    sender: String,
    note: String,
    scans: Vec<ScanRecord>,
    skipped: usize,
}

/// Writes these scans, with who sends them and why, both of which can stay empty. A scan that is still running is refused, because the rest of it would be missed. With a password, nobody can read the file without it.
pub fn export(store: &Store, scans: &[i64], sender: &str, note: &str, password: Option<&str>) -> Result<Vec<u8>> {
    if scans.is_empty() {
        return Err(invalid("there are no finished scans to export"));
    }
    let note = clean_lines(note);
    if note.chars().count() > MOST_NOTE {
        return Err(invalid(format!("a note can have up to {MOST_NOTE} letters")));
    }
    let scans = scans.iter().map(|id| {
        let mut scan = store.scan(*id)?;
        if scan.summary.status == ScanStatus::Running {
            return Err(invalid(format!("scan {id} is still running; export it when it is done")));
        }
        // Whose scan it was here is nobody else's business.
        scan.summary.client = None;
        Ok(Item { kind: SCAN, scan })
    });
    let items = scans.collect::<Result<_>>()?;
    let file = Written {
        kind: KIND,
        format: FORMAT,
        program: VERSION,
        exported_at: Utc::now(),
        sender: short(sender),
        note,
        items,
    };
    let name = format!("{APP_NAME}-history.json");
    let packed = zip::pack(&name, &serde_json::to_vec(&file)?)?;
    let Some(password) = password else { return Ok(packed) };
    let encrypted = locked::lock(&packed, password)?;
    let file = Envelope { kind: KIND, format: FORMAT, program: VERSION, encrypted };
    zip::pack(&name, &serde_json::to_vec(&file)?)
}

/// The finished scans of a client, or the person's own.
pub fn finished(store: &Store, client: Option<i64>) -> Result<Vec<i64>> {
    let most = i64::MAX as usize;
    let all = client.map_or_else(|| store.scans(most), |client| store.client_scans(client, most))?;
    Ok(all.into_iter().filter(|scan| scan.status != ScanStatus::Running).map(|scan| scan.id).collect())
}

/// The settings of a scan for a profile. From somebody else's computer the adapter stays behind, because this one
/// has its own, and the client's name keeps what is found here apart.
pub fn profile_from(scan: &ScanRecord) -> ScanSettings {
    let mut settings = scan.snapshot.settings.clone();
    if let Some(client) = &scan.summary.client {
        settings.interface.clear();
        if settings.site.is_empty() {
            settings.site.clone_from(client);
        }
    }
    settings
}

/// A name for the file with one scan, or with all of them.
pub fn file_name(scan: Option<i64>) -> String {
    match scan {
        Some(id) => format!("{APP_NAME}-history-scan-{id}.zip"),
        None => format!("{APP_NAME}-history-{}.zip", chrono::Local::now().format("%Y-%m-%d")),
    }
}

impl History {
    /// Reads a file that may have been made by anybody. `Error::Locked` asks for the password.
    pub fn read(bytes: &[u8], password: Option<&str>) -> Result<Self> {
        let unpacked = unpacked(bytes)?;
        if let Ok(Sealed { encrypted }) = serde_json::from_slice(&unpacked) {
            let inside = locked::unlock(&encrypted, password.ok_or(Error::Locked)?)?;
            drop((encrypted, unpacked));
            return Self::read_plain(&self::unpacked(&inside)?);
        }
        Self::read_plain(&unpacked)
    }

    fn read_plain(bytes: &[u8]) -> Result<Self> {
        let body: Body = serde_json::from_slice(bytes).map_err(|_| damaged())?;
        let (mut scans, mut skipped) = (Vec::new(), 0);
        for item in body.items {
            let head: ItemHead = serde_json::from_str(item.get()).map_err(|_| damaged())?;
            if head.kind == SCAN {
                scans.push(checked(serde_json::from_str(item.get()).map_err(|_| damaged())?)?);
            } else if head.fits() {
                skipped += 1;
            } else {
                return Err(damaged());
            }
        }
        if scans.is_empty() && skipped > 0 {
            return Err(invalid("this version cannot show anything in this file; update the program here first"));
        }
        if scans.is_empty() {
            return Err(invalid("there are no scans in this file"));
        }
        scans.sort_by_key(|scan| scan.summary.started_at);
        let note: String = clean_lines(&body.note).chars().take(MOST_NOTE).collect();
        Ok(Self { sender: short(&body.sender), note: note.trim_end().to_string(), scans, skipped })
    }

    pub fn scans(&self) -> &[ScanRecord] {
        &self.scans
    }

    /// How many things are in the file that only a newer version knows.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    /// Who sent it, as they wrote it themselves.
    pub fn sender(&self) -> &str {
        &self.sender
    }

    /// Why it was sent.
    pub fn note(&self) -> &str {
        &self.note
    }

    /// What the client can be called: the sender, or else the label that all scans share.
    pub fn suggested_name(&self) -> &str {
        if self.sender.is_empty() { self.site() } else { &self.sender }
    }

    fn site(&self) -> &str {
        let first = self.scans.first().map_or("", |scan| &scan.summary.site);
        if self.scans.iter().all(|scan| scan.summary.site == first) { first } else { "" }
    }
}

/// The JSON in a file, when it is from this program and has a format that can be read here.
fn unpacked(bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
    if bytes.len() as u64 > MOST_BYTES {
        return Err(too_large());
    }
    // Somebody may have unpacked it first, so the file inside is as good.
    let unpacked = if zip::is_zip(bytes) {
        Some(
            zip::unpack(bytes, ".json", MOST_BYTES)
                .ok_or_else(|| invalid("this ZIP file is damaged or too large, or there is no history in it"))?,
        )
    } else {
        None
    };
    let bytes = unpacked.map_or(Cow::Borrowed(bytes), Cow::Owned);
    // Some editors put a mark at the start.
    let bytes = if bytes.starts_with(b"\xef\xbb\xbf") { Cow::Owned(bytes[3..].to_vec()) } else { bytes };
    let head = serde_json::from_slice::<Head>(&bytes).ok().filter(|head| head.kind == KIND);
    let head = head
        .ok_or_else(|| invalid("this is not a history from this program; make one with \"Send scans…\" in History"))?;
    if head.format > FORMAT {
        return Err(invalid("this file was made by a newer version of the program; update the program here first"));
    }
    if head.format < OLDEST_FORMAT {
        return Err(invalid(
            "this file was made by a version that is too old; update the program there and export again",
        ));
    }
    Ok(bytes)
}

pub fn too_large() -> Error {
    invalid("this file is too large to be a history")
}

fn damaged() -> Error {
    invalid("this history is damaged, so nothing was imported")
}

fn short(text: &str) -> String {
    maybe(text).unwrap_or_default()
}

fn maybe(text: &str) -> Option<String> {
    crate::probe::clean(text.as_bytes())
}

/// Like `short`, for a list that has to stay whole.
fn whole(text: &str) -> Result<String> {
    if text.len() > MOST_TEXT {
        return Err(damaged());
    }
    Ok(text.chars().filter(|c| !invisible(*c)).map(|c| if c.is_control() { ' ' } else { c }).collect())
}

fn checked(scan: Scan) -> Result<ScanRecord> {
    let targets = whole(&scan.targets)?;
    targets.parse::<TargetSpec>().map_err(|_| damaged())?;
    // Times far away would not come back from the history the way they went in.
    let sane = |time: &DateTime<Utc>| (2000..3000).contains(&time.year());
    if !sane(&scan.started_at) || !scan.finished_at.iter().all(sane) {
        return Err(damaged());
    }
    if scan.checks.len() > MOST_CHECKS {
        return Err(damaged());
    }
    let checks = scan.checks.into_iter().map(|mut check| {
        check.target = whole(&check.target)?;
        if !check.kind.suits(&check.target) || !sane(&check.at) {
            return Err(damaged());
        }
        (check.summary, check.text) = (tools::short_summary(&check.summary), tools::short(&check.text));
        Ok(check)
    });
    let checks = checks.collect::<Result<_>>()?;
    let mut seen = HashSet::new();
    let results = scan.results.into_iter().map(|host| {
        if !seen.insert(host.ip) {
            return Err(damaged());
        }
        checked_host(host)
    });
    Ok(ScanRecord {
        summary: ScanSummary {
            id: 0,
            name: short(&scan.name),
            site: short(&scan.site),
            client: None,
            targets,
            started_at: scan.started_at,
            finished_at: scan.finished_at,
            // Nothing runs here that could still finish it.
            status: if scan.status == ScanStatus::Running { ScanStatus::Interrupted } else { scan.status },
            trigger: short(&scan.trigger),
            hosts: 0,
            alive: 0,
            open: 0,
        },
        results: results.collect::<Result<_>>()?,
        snapshot: checked_snapshot(scan.snapshot)?,
        checks,
    })
}

fn checked_host(mut host: HostReport) -> Result<HostReport> {
    host.hostname = host.hostname.as_deref().and_then(maybe);
    host.reason = short(&host.reason);
    host.latency_ms = host.latency_ms.filter(|ms| ms.is_finite() && *ms >= 0.0);
    host.mac = host.mac.filter(|mac| mac.len() == 17 && mac.bytes().all(|b| b.is_ascii_hexdigit() || b == b':'));
    host.ports.sort_by_key(|run| (run.proto, run.start));
    for run in &mut host.ports {
        // An open port always stands alone.
        if run.start > run.end || run.state == PortState::Open && run.start != run.end {
            return Err(damaged());
        }
        run.service = run.service.as_deref().and_then(maybe);
        run.banner = run.banner.as_deref().and_then(maybe);
    }
    if host.ports.windows(2).any(|two| two[0].proto == two[1].proto && two[0].end >= two[1].start) {
        return Err(damaged());
    }
    Ok(host)
}

fn checked_snapshot(from: Settings) -> Result<Snapshot> {
    // A newer version may have settings that this one does not know. Empty ones are not written, so fill them.
    let filled = || "x".to_string();
    let every = ScanSettings { exclude: filled(), interface: filled(), site: filled(), ..ScanSettings::default() };
    let every = serde_json::to_value(every)?;
    let mut settings = from.settings;
    settings.retain(|name, _| every.get(name).is_some());
    let mut settings: ScanSettings = serde_json::from_value(settings.into()).map_err(|_| damaged())?;
    for text in [&mut settings.targets, &mut settings.exclude, &mut settings.tcp, &mut settings.udp] {
        *text = whole(text)?;
    }
    settings.interface = short(&settings.interface);
    settings.site = short(&settings.site);
    Ok(Snapshot {
        settings,
        tcp_ports: whole(&from.tcp_ports)?,
        udp_ports: whole(&from.udp_ports)?,
        outbound: from.outbound.as_deref().and_then(maybe),
        elevated: from.elevated,
        version: short(&from.version),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{Liveness, PortRun, Proto};

    async fn scan(store: &Store, site: &str, port: u16) -> i64 {
        let settings = ScanSettings { targets: "192.168.1.0/24".into(), site: site.into(), ..Default::default() };
        let prepared = crate::plan::prepare(&settings).await.unwrap();
        let id = store.begin_scan(&prepared, Some("Office"), "window").unwrap();
        let open = PortRun {
            proto: Proto::Tcp,
            start: port,
            end: port,
            state: PortState::Open,
            service: Some("http".into()),
            banner: Some("nginx".into()),
        };
        let closed = PortRun { start: 1000, end: 2000, state: PortState::Closed, service: None, banner: None, ..open };
        let host = HostReport {
            ip: "192.168.1.5".parse().unwrap(),
            hostname: Some("nas".into()),
            liveness: Liveness::Alive,
            reason: "ARP reply".into(),
            latency_ms: Some(1.5),
            mac: Some("00:11:22:aa:bb:cc".into()),
            complete: true,
            ports: vec![open, closed],
        };
        store.save_hosts(id, &[host]).unwrap();
        store.finish_scan(id, ScanStatus::Complete).unwrap();
        // The time of a scan is what tells it from the next one.
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        id
    }

    fn all(store: &Store) -> History {
        History::read(
            &export(
                store,
                &finished(store, None).unwrap(),
                " Branch\u{202e} 1 ",
                "Slow Wi-Fi\r\nsince\u{1b} Monday\n",
                None,
            )
            .unwrap(),
            None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_history_moves_to_another_computer_and_stays_apart() {
        let (theirs, mine) = (Store::in_memory().unwrap(), Store::in_memory().unwrap());
        let (first, second) = (scan(&theirs, "", 80).await, scan(&theirs, "", 443).await);
        let own = scan(&mine, "", 22).await;
        let done = mine.import(" Client X ", false, "Why?\n", &all(&theirs)).unwrap();
        assert_eq!((done.added, done.known, done.client.name.as_str(), done.client.scans), (2, 0, "Client X", 2));

        // The same addresses here and there, but never in one list or compared with each other.
        assert_eq!(mine.scans(9).unwrap().iter().map(|s| s.id).collect::<Vec<_>>(), [own]);
        assert_eq!(mine.counts().unwrap().0, 1);
        let there = mine.client_scans(done.client.id, 9).unwrap();
        assert_eq!(there[0].client.as_deref(), Some("Client X"));
        assert_eq!(mine.previous_scan(there[0].id).unwrap(), Some(there[1].id));
        assert_eq!(mine.previous_scan(there[1].id).unwrap(), None);
        for (here, original) in [(there[1].id, first), (there[0].id, second)] {
            let (here, original) = (mine.scan(here).unwrap(), theirs.scan(original).unwrap());
            assert_eq!((&here.results, &here.snapshot), (&original.results, &original.snapshot));
            let facts = |s: &ScanSummary| (s.name.clone(), s.started_at, s.finished_at, s.status, s.open);
            assert_eq!(facts(&here.summary), facts(&original.summary));
        }
        let next = scan(&mine, "", 22).await;
        assert_eq!(mine.previous_scan(next).unwrap(), Some(own));

        // A later file with everything adds only what is new, whatever capitals the name has.
        scan(&theirs, "", 8080).await;
        assert!(mine.import("client x", false, "", &all(&theirs)).is_err(), "only when that is meant");
        let again = mine.import("client x", true, "", &all(&theirs)).unwrap();
        assert_eq!((again.added, again.known, again.client.id, again.client.scans), (1, 2, done.client.id, 3));
        assert_eq!(mine.import("Client Y", false, "", &all(&theirs)).unwrap().added, 3);
    }

    #[tokio::test]
    async fn what_was_asked_about_a_device_goes_along() {
        let (theirs, mine) = (Store::in_memory().unwrap(), Store::in_memory().unwrap());
        let id = scan(&theirs, "", 80).await;
        let check = |kind, target: &str, server: Option<&str>| Check {
            id: 0,
            kind,
            target: target.into(),
            server: server.map(|ip| ip.parse().unwrap()),
            at: "2027-01-01T09:00:00Z".parse().unwrap(),
            summary: "It works.\nReally.".into(),
            text: "one\n  two".into(),
        };
        theirs.keep_check(id, &check(Kind::Ping, "192.168.1.5", None)).unwrap();
        let client = mine.import("X", false, "", &all(&theirs)).unwrap().client.id;
        theirs.keep_check(id, &check(Kind::Dns, "google.com", Some("192.168.1.5"))).unwrap();
        mine.import("X", true, "", &all(&theirs)).unwrap();
        mine.import("X", true, "", &all(&theirs)).unwrap();
        let there = mine.client_scans(client, 9).unwrap();
        let plain = |store: &Store, id| {
            store.scan(id).unwrap().checks.into_iter().map(|c| Check { id: 0, ..c }).collect::<Vec<_>>()
        };
        assert_eq!((there.len(), plain(&mine, there[0].id)), (1, plain(&theirs, id)));
        assert_eq!(plain(&mine, there[0].id).len(), 2);
        assert!(mine.keep_check(there[0].id, &check(Kind::Ping, "192.168.1.5", None)).is_err());
        assert!(mine.keep_check(99, &check(Kind::Ping, "192.168.1.5", None)).is_err());
        theirs.delete_check(theirs.scan(id).unwrap().checks[0].id).unwrap();
        assert_eq!(plain(&theirs, id).len(), 1);

        let file = export(&theirs, &[id], "", "", None).unwrap();
        let good: Value = serde_json::from_slice(&zip::unpack(&file, ".json", MOST_BYTES).unwrap()).unwrap();
        let read = |place: &str, value: Value| {
            let mut file = good.clone();
            *file.pointer_mut(place).unwrap() = value;
            History::read(&serde_json::to_vec(&file).unwrap(), None)
        };
        let evil = read("/items/0/checks/0/text", "a\u{1b}[2J\u{202e}\nb".into()).unwrap();
        assert_eq!(evil.scans()[0].checks[0].text, "a [2J\nb");
        for (place, value) in [
            ("/items/0/checks/0/target", json!("10.0.0.0/24")),
            ("/items/0/checks/0/kind", json!("whois2")),
            ("/items/0/checks/0/server", json!("; rm")),
            ("/items/0/checks/0/at", json!("+99999-01-01T00:00:00Z")),
        ] {
            assert!(read(place, value).is_err(), "{place}");
        }
        theirs.delete_scan(id).unwrap();
    }

    #[tokio::test]
    async fn an_older_file_that_comes_later_is_compared_by_time() {
        let (theirs, mine) = (Store::in_memory().unwrap(), Store::in_memory().unwrap());
        let (old, new) = (scan(&theirs, "", 80).await, scan(&theirs, "", 443).await);
        for id in [new, old] {
            mine.import("X", true, "", &History::read(&export(&theirs, &[id], "", "", None).unwrap(), None).unwrap())
                .unwrap();
        }
        let list = mine.client_scans(1, 9).unwrap();
        assert!(list[0].id < list[1].id && list[0].started_at > list[1].started_at);
        assert_eq!(mine.previous_scan(list[0].id).unwrap(), Some(list[1].id));
        assert_eq!(mine.previous_scan(list[1].id).unwrap(), None);
    }

    #[tokio::test]
    async fn clients_are_renamed_and_deleted_without_touching_anything_else() {
        let folder = std::env::temp_dir().join(format!("{APP_NAME}-clients-{}", std::process::id()));
        let path = folder.join("scans.db");
        let (theirs, mine) = (Store::in_memory().unwrap(), Store::open(&path).unwrap());
        scan(&theirs, "secret branch", 80).await;
        let own = scan(&mine, "", 22).await;
        let x = mine.import("X", false, "", &all(&theirs)).unwrap().client.id;
        let y = mine.import("Y", false, "", &all(&theirs)).unwrap().client.id;
        assert!(mine.rename_client(x, " y ").is_err() && mine.rename_client(x, " \u{202e} ").is_err());
        mine.rename_client(x, "x").unwrap();
        let first = crate::backups::new_name(&path);
        mine.delete_client(y, &first).unwrap();
        assert_eq!(Store::open(&first).unwrap().clients().unwrap().len(), 2);
        assert_eq!(mine.clients().unwrap().iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["x"]);

        // Erasing the person's own scans leaves those of clients, and a backup has both.
        let backup = crate::backups::new_name(&path);
        mine.erase_all(&backup).unwrap();
        assert_eq!((mine.scans(9).unwrap().len(), mine.client_scans(x, 9).unwrap().len()), (0, 1));
        mine.delete_client(x, &crate::backups::new_name(&path)).unwrap();
        let left = std::fs::read(&path).unwrap();
        assert!(!left.windows(13).any(|part| part == b"secret branch"));
        let unused = crate::backups::new_name(&path);
        assert!(mine.delete_client(x, &unused).is_err() && !unused.exists());
        mine.restore(&backup, &crate::backups::new_name(&path)).unwrap();
        assert_eq!((mine.scans(9).unwrap()[0].id, mine.clients().unwrap()[0].scans), (own, 1));
        drop(mine);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[tokio::test]
    async fn the_note_comes_along_and_can_be_changed() {
        let (theirs, mine) = (Store::in_memory().unwrap(), Store::in_memory().unwrap());
        scan(&theirs, "Main office", 80).await;
        let file = all(&theirs);
        assert_eq!((file.suggested_name(), file.note()), ("Branch 1", "Slow Wi-Fi\nsince  Monday"));
        let client = mine.import("Client X", false, file.note(), &file).unwrap().client.id;
        // Once more without anything new leaves no trace, and with another note it does.
        mine.import("Client X", true, file.note(), &file).unwrap();
        mine.import("Client X", true, "Asked by phone", &file).unwrap();
        let list = mine.imports(client).unwrap();
        let facts: Vec<_> = list.iter().map(|i| (i.sender.as_str(), i.note.as_str(), i.scans)).collect();
        assert_eq!(facts, [("Branch 1", "Asked by phone", 0), ("Branch 1", "Slow Wi-Fi\nsince  Monday", 1)]);
        mine.set_note(list[1].id, "Solved").unwrap();
        assert_eq!(mine.imports(client).unwrap()[1].note, "Solved");
        assert!(mine.set_note(list[1].id, &"x".repeat(MOST_NOTE + 1)).is_err() && mine.set_note(99, "").is_err());
        let mut own = theirs.scan(1).unwrap();
        own.snapshot.settings.interface = "Wi-Fi".into();
        assert_eq!(profile_from(&own), own.snapshot.settings);
        (own.summary.client, own.snapshot.settings.site) = (Some("Client X".into()), String::new());
        let made = profile_from(&own);
        assert_eq!(
            (made.interface.as_str(), made.site.as_str(), made.targets.as_str()),
            ("", "Client X", "192.168.1.0/24")
        );
        let unnamed = export(&theirs, &[1], "", "", None).unwrap();
        assert_eq!(History::read(&unnamed, None).unwrap().suggested_name(), "Main office");
    }

    #[tokio::test]
    async fn old_scans_go_and_newer_ones_stay() {
        let folder = std::env::temp_dir().join(format!("{APP_NAME}-older-scans-{}", std::process::id()));
        let path = folder.join("scans.db");
        let (theirs, mine) = (Store::in_memory().unwrap(), Store::open(&path).unwrap());
        scan(&theirs, "", 80).await;
        let new = scan(&theirs, "", 443).await;
        let own = scan(&mine, "", 22).await;
        let client = mine.import("X", false, "", &all(&theirs)).unwrap().client.id;
        let day = theirs.scan(new).unwrap().summary.started_at;
        let backup = crate::backups::new_name(&path);
        assert!(mine.delete_older(None, day, &backup).is_err() && !backup.exists(), "nothing is that old");
        assert_eq!(mine.count_older(Some(client), day).unwrap(), 1);
        assert_eq!(mine.delete_older(Some(client), day, &backup).unwrap(), 1);
        assert_eq!(mine.client_scans(client, 9).unwrap()[0].started_at, day);
        assert_eq!(Store::open(&backup).unwrap().client_scans(client, 9).unwrap().len(), 2);
        let later = Utc::now() + chrono::TimeDelta::days(1);
        mine.delete_older(None, later, &crate::backups::new_name(&path)).unwrap();
        assert_eq!((mine.scan(own).is_err(), mine.clients().unwrap()[0].scans), (true, 1));
        drop(mine);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// The person's own name for a network must not go along, or come from a client.
    #[tokio::test]
    async fn names_of_targets_are_not_shared() {
        let (theirs, mine) = (Store::in_memory().unwrap(), Store::in_memory().unwrap());
        scan(&theirs, "", 80).await;
        mine.import("X", false, "", &all(&theirs)).unwrap();
        let settings = ScanSettings { targets: "192.168.1.0/24".into(), ..Default::default() };
        let prepared = crate::plan::prepare(&settings).await.unwrap();
        let id = mine.begin_scan(&prepared, None, "window").unwrap();
        assert_eq!(mine.scan(id).unwrap().summary.name, "192.168.1.0/24");
        assert!(
            export(&mine, &[id], "", "", None).is_err() && finished(&mine, None).unwrap().is_empty(),
            "it is still running"
        );
        let sent = export(&mine, &finished(&mine, Some(1)).unwrap(), "", "", None).unwrap();
        let sent = String::from_utf8(zip::unpack(&sent, ".json", MOST_BYTES).unwrap()).unwrap();
        assert!(sent.contains("192.168.1.5") && !sent.contains("\"client\""));
    }

    #[tokio::test]
    async fn a_password_hides_everything() {
        let store = Store::in_memory().unwrap();
        scan(&store, "Main office", 80).await;
        let file = export(&store, &[1], "Baker", "Wi-Fi is slow", Some("long password")).unwrap();
        let outside = String::from_utf8(zip::unpack(&file, ".json", MOST_BYTES).unwrap()).unwrap();
        assert!(!["Baker", "Wi-Fi", "192.168", "Main", "password"].iter().any(|word| outside.contains(word)));
        assert!(matches!(History::read(&file, None), Err(Error::Locked)));
        assert!(History::read(&file, Some("wrong password")).unwrap_err().to_string().contains("not right"));
        for file in [file.as_slice(), outside.as_bytes()] {
            let history = History::read(file, Some("long password")).unwrap();
            assert_eq!((history.sender(), history.note(), history.scans().len()), ("Baker", "Wi-Fi is slow", 1));
        }
        assert!(export(&store, &[1], "", "", Some("short")).is_err());
        // Somebody who knows the password can still put anything inside.
        for inside in [&b"text"[..], &file] {
            let encrypted = locked::lock(inside, "long password").unwrap();
            let file = Envelope { kind: KIND, format: FORMAT, program: VERSION, encrypted };
            assert!(History::read(&serde_json::to_vec(&file).unwrap(), Some("long password")).is_err());
        }
    }

    #[tokio::test]
    async fn a_file_made_to_do_harm_is_cleaned_or_refused() {
        let store = Store::in_memory().unwrap();
        scan(&store, "", 80).await;
        let good: Value = {
            let file = export(&store, &[1], "me", "", None).unwrap();
            serde_json::from_slice(&zip::unpack(&file, ".json", MOST_BYTES).unwrap()).unwrap()
        };
        let read = |value: &Value| History::read(&serde_json::to_vec(value).unwrap(), None);
        let mut bad = good.clone();
        let evil = "a\u{1b}[2J\u{202e}b\n<script>";
        for place in [
            "/sender",
            "/items/0/name",
            "/items/0/site",
            "/items/0/trigger",
            "/items/0/snapshot/version",
            "/items/0/snapshot/tcp_ports",
            "/items/0/snapshot/settings/targets",
            "/items/0/results/0/hostname",
            "/items/0/results/0/reason",
            "/items/0/results/0/mac",
            "/items/0/results/0/ports/0/banner",
            "/items/0/results/0/ports/0/service",
        ] {
            *bad.pointer_mut(place).unwrap() = evil.into();
        }
        bad["items"][0]["snapshot"]["settings"]["from_the_future"] = json!(true);
        bad["items"][0]["status"] = "running".into();
        bad["items"][0]["client"] = "Somebody else".into();
        let text = format!("{:?}", read(&bad).unwrap());
        assert!(!text.contains("\\u{1b}") && !text.contains("\\u{202e}") && !text.contains("\\n"), "{text}");
        let done = store.import("X", false, "", &read(&bad).unwrap()).unwrap();
        let scan = store.client_scans(done.client.id, 9).unwrap().remove(0);
        assert_eq!((scan.status, scan.client.as_deref()), (ScanStatus::Interrupted, Some("X")));
        assert_eq!(store.scan(scan.id).unwrap().results[0].mac, None);

        let host = good["items"][0]["results"][0].clone();
        for (place, value) in [
            ("/kind", json!("something")),
            ("/format", json!(2)),
            ("/items", json!([])),
            ("/items/0/targets", json!("999.1.1.1/99")),
            ("/items/0/targets", json!("1.1.1.1,".repeat(30_000))),
            ("/items/0/started_at", json!("+99999-01-01T00:00:00Z")),
            ("/items/0/status", json!("'; DROP TABLE scans; --")),
            ("/items/0/results", json!([host, host])),
            ("/items/0/results/0/ip", json!("localhost")),
            ("/items/0/results/0/ports/0/end", json!(9000)),
            ("/items/0/results/0/ports/1/end", json!(70000)),
            ("/items/0/results/0/ports/1/start", json!(80)),
            ("/items/0/results/0/ports/1/start", json!(3000)),
            ("/items/0/snapshot/settings/retries", json!(-1)),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(place).unwrap() = value;
            assert!(read(&bad).is_err(), "{place}");
        }
        for (format, where_to_update) in [(0, "there"), (2, "here")] {
            let mut other = good.clone();
            other["format"] = json!(format);
            // Whatever else such a file may look like.
            other["items"] = json!("something new");
            assert!(read(&other).unwrap_err().to_string().contains(&format!("the program {where_to_update}")));
        }
        for bad in ["", "{}", "[]", "null", "\0", "{\"kind\":\"harms-network-scanner-history\",\"format\":1}"] {
            assert!(History::read(bad.as_bytes(), None).is_err(), "{bad}");
        }
        // Kinds of a later version are left out, but a broken item is not taken for one of those.
        let mut later = good.clone();
        let items = later["items"].as_array_mut().unwrap();
        items.insert(0, json!({"kind": "traceroute", "target": "10.0.0.9", "hops": [{"ip": ["10.0.0.1"]}, null]}));
        items.push(json!({"kind": "dns", "target": "example.com", "results": "text"}));
        let file = read(&later).unwrap();
        assert_eq!((file.scans().len(), file.skipped()), (1, 2));
        later["items"] = json!([good["items"][0], {"kind": "whois", "target": "example.com"}, {"kind": "new"}]);
        assert_eq!(read(&later).unwrap().skipped(), 2);
        later["items"] = json!([{"kind": "ping", "target": "fe80::1"}]);
        assert!(read(&later).unwrap_err().to_string().contains("update the program here"));
        for broken in [
            json!({}),
            json!(1),
            json!({"kind": 1}),
            json!({"kind": "scan"}),
            json!({"kind": "ping"}),
            json!({"kind": "ping", "target": "10.0.0.0/24"}),
            json!({"kind": "traceroute", "target": ["10.0.0.1", "10.0.0.2"]}),
            json!({"kind": "dns", "target": "a.example, b.example"}),
            json!({"kind": "whois", "target": "10.0.0.1"}),
            json!({"kind": "whois", "target": "nas"}),
        ] {
            later["items"] = json!([good["items"][0], broken]);
            assert!(read(&later).is_err(), "{broken}");
        }
        let deep = format!("{{\"kind\":\"{KIND}\",\"format\":1,\"items\":{}", "[".repeat(100_000));
        assert!(History::read(deep.as_bytes(), None).is_err());
        assert!(store.import(" ", false, "", &read(&good).unwrap()).is_err());
        assert!(store.import(&"x".repeat(81), false, "", &read(&good).unwrap()).is_err());
    }
}
