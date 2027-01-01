//! Reads a settings file that a person may have changed by hand. What is right is used, in any order.
//! What is wrong is named with its line, and it never takes the rest of the file along.
//!
//! A mistake in something that decides what is scanned must not lead to a wider scan, so such a profile
//! or port list is kept aside until it is corrected. It stays in the file as it was typed.

use std::path::Path;

use crate::connector;
use crate::makers;
use crate::ports::PortSet;
use crate::target::TargetSpec;
use crate::{Error, Proto, Result, ScanSettings};

use crate::config::{Config, Ports};

/// Under this name a line that could not be read is kept in a profile or port list that is set aside.
const UNREADABLE: &str = "unreadable";
/// Written into every file. A file without it, or with a lower number, is older than this program, so it is
/// normal that newer settings are missing there. Count up when a setting is added.
pub(crate) const VERSION_FIELD: &str = "file_version";
pub(crate) const VERSION: u32 = 2;

/// A value as it was typed, whatever the kind of file.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Raw {
    YesNo(bool),
    Number(f64),
    Text(String),
    Table(Vec<Entry>),
    /// Something no setting uses, such as a list.
    Other(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Entry {
    pub name: String,
    pub line: usize,
    pub value: Raw,
}

/// A line that could not be read, with the names of the tables it stands in.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Broken {
    pub line: usize,
    pub text: String,
    pub inside: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Document {
    pub entries: Vec<Entry>,
    pub broken: Vec<Broken>,
}

/// A profile or port list that is not used until it is corrected.
#[derive(Debug, Clone, PartialEq)]
pub struct Aside {
    /// `profiles` or `port_lists`
    pub(crate) kind: &'static str,
    pub name: String,
    pub reason: String,
    pub(crate) value: Raw,
}

impl Aside {
    pub(crate) fn error(&self) -> Error {
        Error::Config(format!(
            "the {} \"{}\" is not used until it is corrected: {}",
            self.title(),
            self.name,
            self.reason
        ))
    }

    pub fn title(&self) -> &'static str {
        if self.kind == PROFILES { "profile" } else { "port list" }
    }
}

const OWN_ADDRESSES: &str = "own_addresses";
pub(crate) const PROFILES: &str = "profiles";
pub(crate) const PORT_LISTS: &str = "port_lists";

#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub line: usize,
    pub text: String,
    /// Belongs to something that stays in the file as it is.
    kept: bool,
}

/// What is wrong with a settings file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub problems: Vec<Problem>,
    /// The settings that are not in the file, one text for each place, so their defaults are used.
    pub missing: Vec<String>,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty() && self.missing.is_empty()
    }

    /// Whether writing the file anew would change what the person typed or left out.
    pub fn can_correct(&self) -> bool {
        self.loses_something() || !self.missing.is_empty()
    }

    pub(crate) fn loses_something(&self) -> bool {
        self.problems.iter().any(|p| !p.kept)
    }

    /// One line for each problem, and one for the missing settings.
    pub fn lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self.problems.iter().map(|p| format!("line {}: {}", p.line, p.text)).collect();
        lines.extend(self.missing.iter().map(|names| format!("missing, so the default is used: {names}")));
        lines
    }

    fn add(&mut self, line: usize, kept: bool, text: String) {
        self.problems.push(Problem { line, text, kept });
    }
}

/// Reads the text of a file, also as Notepad or PowerShell may have saved it.
pub fn text_of(path: &Path, bytes: Vec<u8>) -> Result<String> {
    let wrong = || Error::Config(format!("{}: this is not a text file", path.display()));
    let wide = |of: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|pair| of(*pair)).collect();
        String::from_utf16(&units).map_err(|_| wrong())
    };
    match bytes.get(..2) {
        Some([0xFF, 0xFE]) => wide(u16::from_le_bytes),
        Some([0xFE, 0xFF]) => wide(u16::from_be_bytes),
        _ => {
            let text = String::from_utf8(bytes).map_err(|_| wrong())?;
            Ok(text.trim_start_matches('\u{feff}').to_string())
        }
    }
}

type Wanted = std::result::Result<(), String>;

fn yes_no(value: &Raw, into: &mut bool) -> Wanted {
    let Raw::YesNo(value) = value else { return Err("true or false".into()) };
    *into = *value;
    Ok(())
}

fn text(value: &Raw, into: &mut String) -> Wanted {
    let Raw::Text(value) = value else { return Err("text in quotes".into()) };
    into.clone_from(value);
    Ok(())
}

fn number(value: &Raw, low: u32, high: u32) -> std::result::Result<u32, String> {
    match value {
        Raw::Number(n) if n.fract() == 0.0 && (low as f64..=high as f64).contains(n) => Ok(*n as u32),
        _ if high == u32::MAX => Err(format!("a whole number from {low}")),
        _ => Err(format!("a whole number from {low} to {high}")),
    }
}

/// Text that has to mean something, such as addresses.
fn meaning(value: &Raw, into: &mut String, wanted: &str, check: impl Fn(&str) -> Result<()>) -> Wanted {
    let typed = if let Raw::Text(typed) = value { typed } else { return Err(format!("{wanted}, in quotes")) };
    if !typed.trim().is_empty() {
        check(typed).map_err(|error| format!("{wanted} ({error})"))?;
    }
    into.clone_from(typed);
    Ok(())
}

fn ports(value: &Raw, into: &mut String, proto: Proto) -> Wanted {
    meaning(value, into, "ports such as 80,443,8000-8100 or none", |text| PortSet::parse(text, proto).map(|_| ()))
}

const SCAN_FIELDS: &[&str] = &[
    "targets",
    "exclude",
    "tcp",
    "udp",
    "technique",
    "discovery",
    "scan_unknown",
    "concurrency",
    "timeout_ms",
    "retries",
    "rate",
    "banners",
    "resolve_names",
    "interface",
    "site",
];
/// A mistake in one of these cannot make a scan reach further or push harder than the person meant.
const HARMLESS: &[&str] = &["technique", "timeout_ms", "retries", "banners", "resolve_names", "site"];
/// These are empty by default, so nobody misses them.
const OPTIONAL: &[&str] = &["exclude", "interface", "site"];

/// `None` for a name that is not a scan setting.
fn set_scan_field(s: &mut ScanSettings, name: &str, value: &Raw) -> Option<Wanted> {
    let word = |ok: bool, words: Vec<&str>| if ok { Ok(()) } else { Err(format!("one of: {}", words.join(", "))) };
    let typed = if let Raw::Text(typed) = value { typed.as_str() } else { "" };
    Some(match name {
        "targets" => meaning(value, &mut s.targets, "addresses such as 192.168.1.0/24", |text| {
            text.parse::<TargetSpec>().map(|_| ())
        }),
        "exclude" => meaning(value, &mut s.exclude, "addresses such as 192.168.1.1", |text| {
            let spec: TargetSpec = text.parse()?;
            spec.hostnames().next().map_or(Ok(()), |name| Err(crate::invalid(format!("\"{name}\" is a name"))))
        }),
        "tcp" => ports(value, &mut s.tcp, Proto::Tcp),
        "udp" => ports(value, &mut s.udp, Proto::Udp),
        "technique" => word(
            typed.parse().map(|t| s.technique = t).is_ok(),
            crate::Technique::ALL.iter().map(|t| t.as_str()).collect(),
        ),
        "discovery" => word(
            typed.parse().map(|d| s.discovery = d).is_ok(),
            crate::Discovery::ALL.iter().map(|d| d.as_str()).collect(),
        ),
        "scan_unknown" => yes_no(value, &mut s.scan_unknown),
        "concurrency" => number(value, 1, 10_000).map(|n| s.concurrency = n as usize),
        "timeout_ms" => number(value, 20, 60_000).map(|n| s.timeout_ms = n.into()),
        "retries" => number(value, 0, 10).map(|n| s.retries = n),
        "rate" => number(value, 0, u32::MAX).map(|n| s.rate = n),
        "banners" => yes_no(value, &mut s.banners),
        "resolve_names" => yes_no(value, &mut s.resolve_names),
        "interface" => text(value, &mut s.interface),
        "site" => text(value, &mut s.site),
        _ => return None,
    })
}

fn default_of(name: &str) -> &'static str {
    match name {
        "technique" => "connect",
        "timeout_ms" => "1000",
        "retries" => "1",
        "banners" | "resolve_names" => "true",
        _ => "nothing",
    }
}

fn shown(value: &Raw) -> String {
    match value {
        Raw::YesNo(value) => value.to_string(),
        Raw::Number(value) => value.to_string(),
        Raw::Text(value) if value.chars().count() > 40 => {
            format!("\"{}...\"", value.chars().take(40).collect::<String>())
        }
        Raw::Text(value) => format!("\"{value}\""),
        Raw::Table(_) => "a group of settings".into(),
        Raw::Other(what) => what.clone(),
    }
}

/// Says that a name means nothing, and which one was probably meant.
fn unknown(name: &str, known: &[&str]) -> String {
    let near = known.iter().map(|k| (distance(name, k), k)).min().filter(|(far, k)| *far <= 2.min(k.len() / 2));
    let hint = near.map_or(String::new(), |(_, k)| format!(" (did you mean \"{k}\"?)"));
    format!("\"{name}\" is not a setting{hint}")
}

/// How many letters to add, remove or change to get from one word to the other.
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut corner = std::mem::replace(&mut row[0], i + 1);
        for (j, y) in b.iter().enumerate() {
            let changed = corner + usize::from(x != *y);
            corner = row[j + 1];
            row[j + 1] = changed.min(row[j] + 1).min(corner + 1);
        }
    }
    row[b.len()]
}

/// A group of scan settings. An error names everything that keeps it from being used.
struct Scan {
    settings: ScanSettings,
    reasons: Vec<String>,
}

fn read_scan(entry: &Entry, place: &str, broken: &[Broken], complete: bool, report: &mut Report) -> Scan {
    let mut scan = Scan { settings: ScanSettings::default(), reasons: Vec::new() };
    let Raw::Table(fields) = &entry.value else {
        let text = format!("{place} should be a group of settings, not {}", shown(&entry.value));
        report.add(entry.line, true, text.clone());
        scan.reasons.push(text);
        return scan;
    };
    let mut serious = |report: &mut Report, line: usize, kept: bool, text: String| {
        report.add(line, kept, format!("in {place}, {text}. It is not used until this is corrected"));
        scan.reasons.push(text);
    };
    for line in broken {
        serious(report, line.line, false, format!("this cannot be read: {}", line.text));
    }
    for (index, field) in fields.iter().enumerate() {
        let name = field.name.as_str();
        if fields[..index].iter().any(|f| f.name == name) {
            serious(report, field.line, true, format!("\"{name}\" appears twice"));
        } else if name == UNREADABLE {
            let what = if let Raw::Text(what) = &field.value { what.clone() } else { shown(&field.value) };
            serious(
                report,
                field.line,
                true,
                format!("this could not be read: {what}. Correct it and remove \"{name}\""),
            );
        } else {
            match set_scan_field(&mut scan.settings, name, &field.value) {
                Some(Ok(())) => {}
                Some(Err(wanted)) if HARMLESS.contains(&name) => {
                    let value = shown(&field.value);
                    let text = format!(
                        "in {place}, \"{name}\" is {value}, but must be {wanted}. The default is used: {}",
                        default_of(name)
                    );
                    report.add(field.line, false, text);
                }
                Some(Err(wanted)) => {
                    serious(
                        report,
                        field.line,
                        true,
                        format!("\"{name}\" is {}, but must be {wanted}", shown(&field.value)),
                    );
                }
                None => serious(report, field.line, true, unknown(name, SCAN_FIELDS)),
            }
        }
    }
    // What is set aside stays as it is, so nothing is filled in there.
    if complete && scan.reasons.is_empty() {
        let absent = |name: &&&str| !OPTIONAL.contains(name) && !fields.iter().any(|f| f.name == ***name);
        let absent: Vec<&str> = SCAN_FIELDS.iter().filter(absent).copied().collect();
        if !absent.is_empty() {
            report.missing.push(format!("in {place}: {}", absent.join(", ")));
        }
    }
    scan
}

fn read_ports(entry: &Entry, broken: &[Broken], report: &mut Report) -> std::result::Result<Ports, String> {
    let place = format!("the port list \"{}\"", entry.name);
    let mut list = Ports { tcp: "none".into(), udp: "none".into() };
    let mut reasons: Vec<(usize, bool, String)> =
        broken.iter().map(|b| (b.line, false, format!("this cannot be read: {}", b.text))).collect();
    let fields = if let Raw::Table(fields) = &entry.value { fields.as_slice() } else { &[] };
    if !matches!(entry.value, Raw::Table(_)) {
        reasons.push((
            entry.line,
            true,
            format!("there should be a group with tcp and udp, not {}", shown(&entry.value)),
        ));
    }
    for (index, field) in fields.iter().enumerate() {
        let name = field.name.as_str();
        let result = match name {
            _ if fields[..index].iter().any(|f| f.name == name) => Err(format!("\"{name}\" appears twice")),
            "tcp" | "udp" => {
                let (into, proto) =
                    if name == "tcp" { (&mut list.tcp, Proto::Tcp) } else { (&mut list.udp, Proto::Udp) };
                ports(&field.value, into, proto)
                    .map_err(|wanted| format!("\"{name}\" is {}, but must be {wanted}", shown(&field.value)))
            }
            _ => Err(unknown(name, &["tcp", "udp"])),
        };
        if let Err(text) = result {
            reasons.push((field.line, true, text));
        }
    }
    for (line, kept, text) in &reasons {
        report.add(*line, *kept, format!("in {place}, {text}. It is not used until this is corrected"));
    }
    if reasons.is_empty() { Ok(list) } else { Err(join(reasons.into_iter().map(|r| r.2))) }
}

fn join(reasons: impl IntoIterator<Item = String>) -> String {
    reasons.into_iter().collect::<Vec<_>>().join("; ")
}

/// The value as it goes back into the file, with the lines that could not be read as a setting of their
/// own. Without them a lost "exclude" would go unnoticed the next time.
fn with_broken(value: &Raw, broken: &[Broken]) -> Raw {
    let mut value = value.clone();
    if let (Raw::Table(fields), false) = (&mut value, broken.is_empty()) {
        let mut lines: Vec<String> = broken.iter().map(|b| b.text.clone()).collect();
        if let Some(old) = fields.iter().position(|f| f.name == UNREADABLE)
            && let Raw::Text(old) = fields.remove(old).value
        {
            lines.insert(0, old);
        }
        let line = broken[0].line;
        fields.push(Entry { name: UNREADABLE.into(), line, value: Raw::Text(lines.join(" | ")) });
    }
    value
}

/// Settings of the program itself, with what is used when they are missing.
const OWN: &[&str] = &[
    VERSION_FIELD,
    "notice_dismissed",
    "language",
    "language_notes_closed",
    "only_open",
    "text_changes",
    "hide_makers",
    "maker_addresses",
    "start_fresh",
    "include_gateway",
    "ai_connector",
    "ai_any_network",
    "ai_networks",
    "last_profile",
    "last",
    "last_gateway",
    "sender_name",
    "sender_note",
    OWN_ADDRESSES,
    PORT_LISTS,
    PROFILES,
];

pub(crate) fn settings_from(document: &Document) -> (Config, Report) {
    let (mut s, mut report) = (Config::default(), Report::default());
    // Only a file of this version is expected to be complete.
    let complete =
        document.entries.iter().any(|e| e.name == VERSION_FIELD && number(&e.value, VERSION, u32::MAX).is_ok());
    let inside = |path: &[&str]| -> Vec<Broken> {
        let begins = |b: &&Broken| b.inside.len() >= path.len() && b.inside.iter().zip(path).all(|(a, b)| a == b);
        document.broken.iter().filter(begins).cloned().collect()
    };
    let grouped = |b: &Broken| b.inside.first().is_some_and(|f| f == "last") || b.inside.len() > 1;
    for line in document.broken.iter().filter(|b| !grouped(b)) {
        report.add(line.line, false, format!("this cannot be read, so it is ignored: {}", line.text));
    }
    for (index, entry) in document.entries.iter().enumerate() {
        let name = entry.name.as_str();
        let value = &entry.value;
        if document.entries[..index].iter().any(|e| e.name == name) {
            report.add(entry.line, false, format!("\"{name}\" appears twice; the first one is used"));
            continue;
        }
        let result = match name {
            VERSION_FIELD => number(value, 1, u32::MAX).map(|_| ()),
            "notice_dismissed" => yes_no(value, &mut s.notice_dismissed),
            "language" => text(value, &mut s.language),
            "language_notes_closed" => text(value, &mut s.language_notes_closed),
            "only_open" => yes_no(value, &mut s.only_open),
            "text_changes" => yes_no(value, &mut s.text_changes),
            "hide_makers" => yes_no(value, &mut s.hide_makers),
            "maker_addresses" => meaning(value, &mut s.maker_addresses, "addresses that begin with https://", |text| {
                makers::addresses(text).map(|_| ())
            }),
            "start_fresh" => yes_no(value, &mut s.start_fresh),
            "include_gateway" => yes_no(value, &mut s.include_gateway),
            "ai_connector" => yes_no(value, &mut s.ai_connector),
            "ai_any_network" => yes_no(value, &mut s.ai_any_network),
            "ai_networks" => meaning(value, &mut s.ai_networks, "networks such as 192.168.1.0/24", |text| {
                connector::networks(text).map(|_| ())
            }),
            "last_profile" => text(value, &mut s.last_profile),
            "last_gateway" => text(value, &mut s.last_gateway),
            "sender_name" => text(value, &mut s.sender_name),
            "sender_note" => text(value, &mut s.sender_note),
            OWN_ADDRESSES => match value {
                Raw::Table(items) => {
                    for item in items {
                        if let Err(reason) = read_address(&mut s, item) {
                            let text = format!("the address for port \"{}\" is not used: {reason}", item.name);
                            report.add(item.line, false, text);
                        }
                    }
                    Ok(())
                }
                _ => Err("a group".into()),
            },
            "last" => {
                read_last(&mut s, entry, &inside(&["last"]), &mut report);
                Ok(())
            }
            PORT_LISTS | PROFILES => match value {
                Raw::Table(items) => {
                    let kind = if name == PROFILES { PROFILES } else { PORT_LISTS };
                    for item in items {
                        read_item(&mut s, kind, item, &inside(&[kind, &item.name]), complete, &mut report);
                    }
                    Ok(())
                }
                _ => Err("a group".into()),
            },
            _ => {
                report.add(entry.line, false, format!("{}. It is ignored", unknown(name, OWN)));
                Ok(())
            }
        };
        if let Err(wanted) = result {
            let value = shown(value);
            report.add(entry.line, false, format!("\"{name}\" is {value}, but must be {wanted}. The default is used"));
        }
    }
    if complete {
        let absent = |name: &&str| !document.entries.iter().any(|e| e.name == *name);
        let absent: Vec<&str> =
            ["notice_dismissed", "only_open", "hide_makers", "start_fresh", "include_gateway", "last_profile"]
                .into_iter()
                .filter(absent)
                .collect();
        if !absent.is_empty() {
            report.missing.insert(0, absent.join(", "));
        }
    }
    report.problems.sort_by_key(|p| p.line);
    (s, report)
}

fn read_address(s: &mut Config, item: &Entry) -> Wanted {
    let port = crate::config::checked_port(&item.name).map_err(|error| error.to_string())?.to_string();
    if s.own_addresses.contains_key(&port) {
        return Err("there are two of them, and the first one is used".into());
    }
    let Raw::Text(address) = &item.value else { return Err("it must be text in quotes".into()) };
    s.set_own_address(&port, address).map_err(|error| error.to_string())
}

fn read_item(s: &mut Config, kind: &'static str, item: &Entry, broken: &[Broken], complete: bool, report: &mut Report) {
    let known = |name: &str| {
        if kind == PROFILES { s.profiles.contains_key(name) } else { s.port_lists.contains_key(name) }
    };
    if known(&item.name) || s.aside.iter().any(|a| a.kind == kind && a.name == item.name) {
        let what = if kind == PROFILES { "profile" } else { "port list" };
        report.add(item.line, false, format!("there are two {what}s \"{}\"; the first one is used", item.name));
        return;
    }
    let reason = if kind == PROFILES {
        let place = format!("the profile \"{}\"", item.name);
        let scan = read_scan(item, &place, broken, complete, report);
        if scan.reasons.is_empty() {
            s.profiles.insert(item.name.clone(), scan.settings);
            return;
        }
        join(scan.reasons)
    } else {
        match read_ports(item, broken, report) {
            Ok(list) => {
                s.port_lists.insert(item.name.clone(), list);
                return;
            }
            Err(reason) => reason,
        }
    };
    let value = with_broken(&item.value, broken);
    s.aside.push(Aside { kind, name: item.name.clone(), reason, value });
}

fn is_wrong(name: &str, value: &Raw) -> bool {
    matches!(set_scan_field(&mut ScanSettings::default(), name, value), Some(Err(_)))
}

/// The settings that somebody types, so they can be unfinished.
fn typed(s: &ScanSettings) -> [(&'static str, Raw); 8] {
    let text = |text: &String| Raw::Text(text.clone());
    [
        ("targets", text(&s.targets)),
        ("exclude", text(&s.exclude)),
        ("tcp", text(&s.tcp)),
        ("udp", text(&s.udp)),
        ("concurrency", Raw::Number(s.concurrency as f64)),
        ("timeout_ms", Raw::Number(s.timeout_ms as f64)),
        ("retries", Raw::Number(s.retries.into())),
        ("rate", Raw::Number(s.rate.into())),
    ]
}

/// The setup to remember while somebody types: what is unfinished stays as it was before. Nothing when
/// there is no setup from before.
pub(crate) fn finished(setup: ScanSettings, before: Option<&ScanSettings>) -> Option<ScanSettings> {
    let mut kept = setup.clone();
    for (index, (name, value)) in typed(&setup).iter().enumerate() {
        if is_wrong(name, value) {
            let _ = set_scan_field(&mut kept, name, &typed(before?)[index].1);
        }
    }
    Some(kept)
}

/// Earlier versions also saved what was unfinished in the window. Nobody wrote that into the file by
/// hand, so it is left out without a word.
fn read_last(s: &mut Config, entry: &Entry, broken: &[Broken], report: &mut Report) {
    let mut entry = entry.clone();
    let mut reaches_further = false;
    if let Raw::Table(fields) = &mut entry.value {
        fields.retain(|f| {
            let wrong = is_wrong(&f.name, &f.value);
            reaches_further |= wrong && f.name == "exclude";
            !wrong
        });
    }
    let scan = read_scan(&entry, "the last setup", broken, false, report);
    s.last = (scan.reasons.is_empty() && !reaches_further).then_some(scan.settings);
    drop_last(report);
}

/// The window writes the last setup anew all the time, so a mistake in it is not kept.
fn drop_last(report: &mut Report) {
    for problem in report
        .problems
        .iter_mut()
        .filter(|p| p.text.starts_with("in the last setup") || p.text.starts_with("the last setup"))
    {
        problem.kept = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> (Config, Report) {
        settings_from(&crate::config::document(text))
    }

    #[test]
    fn mistakes_cost_nothing_but_themselves() {
        let (config, report) = read(
            "start_fresh = true\nonly_opem = true\ninclude_gateway = \"yes\"\nwhat is this\n\n[profiles.home]\n\
             timeout_ms = \"fast\"\nsite = \"Home\"\ntargets = \"10.0.0.0/24\"\n\n[port_lists.mine]\nudp = \"53\"",
        );
        assert!(config.start_fresh && !config.only_open && !config.include_gateway);
        let home = &config.profiles["home"];
        assert_eq!((home.targets.as_str(), home.site.as_str(), home.timeout_ms), ("10.0.0.0/24", "Home", 1000));
        assert_eq!(config.port_lists["mine"], Ports { tcp: "none".into(), udp: "53".into() });
        assert!(config.aside.is_empty(), "{:?}", config.aside);
        let lines = report.lines();
        assert_eq!(report.problems.iter().map(|p| p.line).collect::<Vec<_>>(), [2, 3, 4, 7], "{lines:?}");
        assert!(lines[0].contains("did you mean \"only_open\"?"), "{lines:?}");
        assert!(lines[1].contains("true or false") && lines[2].contains("what is this"), "{lines:?}");
        assert!(lines[3].contains("from 20 to 60000") && report.can_correct(), "{lines:?}");
    }

    #[test]
    fn a_profile_that_could_scan_too_much_is_set_aside_and_kept() {
        let text = "[profiles.a]\ntargets = \"10.0.0.0/24\"\nexlude = \"10.0.0.1\"\n\n[profiles.\"b c\"]\n\
                    targets = \"10.1.0.0/24\"\nexclude = 10.1.0.1\n\n[port_lists.x]\ntcp = \"80-\"\n\n[profiles.d]\ntargets = \"10.2.0.1\"";
        let (config, report) = read(text);
        assert_eq!(config.profiles.keys().collect::<Vec<_>>(), ["d"]);
        let aside = |config: &Config, kind| {
            config.aside.iter().filter(|a| a.kind == kind).map(|a| a.name.clone()).collect::<Vec<_>>()
        };
        assert_eq!(
            (aside(&config, PROFILES), aside(&config, PORT_LISTS)),
            (vec!["a".to_string(), "b c".to_string()], vec!["x".to_string()])
        );
        let error = config.profile("a").unwrap_err().to_string();
        assert!(error.contains("did you mean \"exclude\""), "{error}");
        assert!(config.port_list("x").is_err() && report.loses_something());
        // Written and read again, everything is still aside, and nothing more would be lost.
        let (mut config, report) = read(&config.to_text().unwrap());
        assert_eq!(
            (aside(&config, PROFILES), aside(&config, PORT_LISTS)),
            (vec!["a".to_string(), "b c".to_string()], vec!["x".to_string()])
        );
        let error = config.profile("b c").unwrap_err().to_string();
        assert!(error.contains("10.1.0.1") && error.contains(UNREADABLE), "{error}");
        assert!(!report.can_correct(), "{report:?}");
        config.set_profile("a", ScanSettings::default()).unwrap();
        config.remove_profile("b c").unwrap();
        assert!(config.profile("a").is_ok() && aside(&config, PROFILES).is_empty());
    }

    #[test]
    fn a_file_from_an_earlier_version_may_miss_newer_settings() {
        let (config, report) = read("file_version = 1\nonly_open = true\n");
        assert!(report.is_clean() && config.only_open && !config.hide_makers, "{report:?}");
    }

    #[test]
    fn missing_settings_are_named_only_in_a_complete_file() {
        let old = "only_open = true\n[profiles.home]\ntargets = \"10.0.0.1\"";
        let new = format!("file_version = {VERSION}\n{old}");
        assert!(read(old).1.is_clean());
        let (config, report) = read(&new);
        assert!(config.only_open && report.can_correct() && report.problems.is_empty());
        assert!(report.missing[0].contains("start_fresh, ") && !report.missing[0].contains("only_open"), "{report:?}");
        assert!(report.missing[1].starts_with("in the profile \"home\": tcp, udp, "), "{report:?}");
        assert!(read(&config.to_text().unwrap()).1.is_clean(), "{:?}", read(&config.to_text().unwrap()).1);
    }

    #[test]
    fn what_was_unfinished_in_the_window_is_no_mistake_in_the_file() {
        let (config, report) = read("[last]\ntargets = \"10.0.0.0/24\"\nudp = \"q\"\nconcurrency = 0");
        assert!(report.is_clean(), "{report:?}");
        let default = ScanSettings::default();
        let last = config.last.unwrap();
        assert_eq!(
            (last.targets.as_str(), last.udp, last.concurrency),
            ("10.0.0.0/24", default.udp, default.concurrency)
        );
        // Without what was left out, the setup would reach further than before.
        let (config, report) = read("[last]\ntargets = \"10.0.0.0/24\"\nexclude = \"10.0.0.\"");
        assert!(report.is_clean() && config.last.is_none(), "{report:?}");
        assert!(read("[last]\nudpp = \"53\"").1.can_correct());
    }

    #[test]
    fn other_ways_to_save_text_are_understood() {
        let wide: Vec<u8> = [0xFF, 0xFE].into_iter().chain("é = 1".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        for bytes in [wide, "\u{feff}é = 1".into(), "é = 1".into()] {
            assert_eq!(text_of(Path::new("x"), bytes).unwrap(), "é = 1");
        }
        assert!(text_of(Path::new("x"), vec![0x80, 0x81]).is_err());
    }
}
