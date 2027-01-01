//! Preferences and profiles, in a TOML file people can edit. Scan results live elsewhere.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use toml::de::{DeTable, DeValue};

use crate::check::{self, Aside, Broken, Document, Entry, PORT_LISTS, PROFILES, Raw, Report, VERSION, VERSION_FIELD};
use crate::ports::{LISTS, PortSet};
use crate::report::count;
use crate::{APP_NAME, Error, Proto, Result, ScanSettings, backups, connector, invalid, makers, ways};

/// Overrides both folders below, for portable use and for tests.
pub const FOLDER_VARIABLE: &str = "HARMS_NETWORK_SCANNER_DIR";

#[derive(Debug, Clone)]
pub struct Paths {
    pub config: PathBuf,
    pub database: PathBuf,
}

impl Paths {
    /// Where the scans are, and the list of adapter makers if the person fetched a newer one.
    pub fn data_folder(&self) -> &Path {
        self.database.parent().unwrap_or(Path::new("."))
    }

    /// Emails with scans on their way to the email program. They are deleted at the next start.
    pub fn emails(&self) -> PathBuf {
        self.data_folder().join("emails")
    }

    pub fn find(folder: Option<&Path>) -> Result<Self> {
        let folder = folder.map(Path::to_path_buf).or_else(|| std::env::var_os(FOLDER_VARIABLE).map(PathBuf::from));
        if let Some(folder) = folder {
            return Ok(Self { config: folder.join("config.toml"), database: folder.join("scans.db") });
        }
        let dirs = ProjectDirs::from("", "", APP_NAME)
            .ok_or_else(|| Error::Config("could not find your home folder; use --data-dir".into()))?;
        Ok(Self { config: dirs.config_dir().join("config.toml"), database: dirs.data_local_dir().join("scans.db") })
    }
}

/// A port list the person made, in the same words as the scan settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ports {
    pub tcp: String,
    pub udp: String,
}

impl Ports {
    /// The ports for TCP or for UDP. A list with ports for only one of them offers those for the other too.
    pub fn of(&self, proto: Proto) -> &str {
        let (own, other) = if proto == Proto::Udp { (&self.udp, &self.tcp) } else { (&self.tcp, &self.udp) };
        if ["", "none"].contains(&own.trim()) { other } else { own }
    }
}

impl Default for Ports {
    fn default() -> Self {
        Self { tcp: "none".into(), udp: "none".into() }
    }
}

/// A file with port lists. Version 2 of the program reads and writes the same form.
#[derive(Serialize, Deserialize)]
struct ListFile {
    port_lists: BTreeMap<String, Ports>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub notice_dismissed: bool,
    /// The language of the window, such as "de". Nothing means English.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub language: String,
    /// The languages whose note about the translation was closed, with spaces between.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub language_notes_closed: String,
    /// Hide devices without an open port in the results.
    pub only_open: bool,
    /// When comparing, also show where a service only answered with another text.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub text_changes: bool,
    /// Leave out the MAC addresses and who made the adapter.
    pub hide_makers: bool,
    /// Where the list of adapter makers is fetched, or nothing for the addresses of IEEE.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub maker_addresses: String,
    /// Open the window with the defaults instead of the last setup.
    pub start_fresh: bool,
    /// Leave the "Leave out" field empty in a new setup, instead of filling in the gateway.
    pub include_gateway: bool,
    /// Lets an AI program use the scanner. Only a person turns it on, and a restored backup never does.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ai_connector: bool,
    /// Lets it scan every network instead of only the approved ones.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ai_any_network: bool,
    /// The approved networks, with commas between.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ai_networks: String,
    /// The profile that was chosen when the window was last used, or nothing.
    pub last_profile: String,
    /// The setup when the window was last used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<ScanSettings>,
    /// The gateway that the program filled in under "Leave out" in that setup, to tell it from a typed one
    /// after this computer has moved to another network.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_gateway: String,
    /// Who sends scans, as the person typed it last.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sender_name: String,
    /// Why, for when the scans go out once more. The password of a file is never kept.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sender_note: String,
    /// The web address to open for a TCP port instead of the usual one, by the number of the port.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub own_addresses: BTreeMap<String, String>,
    pub port_lists: BTreeMap<String, Ports>,
    pub profiles: BTreeMap<String, ScanSettings>,
    /// Profiles and port lists with a mistake in them that could change what is scanned.
    #[serde(skip)]
    pub aside: Vec<Aside>,
}

/// Thousands of profiles fit in this.
const MOST_BYTES: usize = 10_000_000;

impl Config {
    /// What can be used of the file, and what is wrong with it.
    pub fn read(path: &Path) -> Result<(Self, Report)> {
        match std::fs::read(path) {
            Ok(bytes) if bytes.len() > MOST_BYTES => {
                Err(Error::Config(format!("{}: this file is too large for settings", path.display())))
            }
            Ok(bytes) => Ok(check::settings_from(&document(&check::text_of(path, bytes)?))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((Self::default(), Report::default())),
            Err(e) => Err(Error::Config(format!("{}: {e}", path.display()))),
        }
    }

    /// The same for who has no use for the mistakes.
    pub fn load(path: &Path) -> Result<Self> {
        Self::read(path).map(|(settings, _)| settings)
    }

    /// The file as it is written, with what is set aside in it.
    pub(crate) fn to_text(&self) -> Result<String> {
        let wrong = |e: toml::ser::Error| Error::Config(e.to_string());
        let mut all = toml::Table::try_from(self).map_err(wrong)?;
        all.insert(VERSION_FIELD.into(), i64::from(VERSION).into());
        for aside in &self.aside {
            let group = all.entry(aside.kind).or_insert_with(|| toml::Table::new().into());
            if let toml::Value::Table(group) = group {
                group.insert(aside.name.clone(), to_toml(&aside.value));
            }
        }
        toml::to_string_pretty(&all).map_err(wrong)
    }

    fn save(&self, path: &Path) -> Result<()> {
        swap_in(path, self.to_text()?.as_bytes())
    }

    /// Reads the file again before changing it, so edits made elsewhere meanwhile survive. A file with
    /// mistakes in it is copied first, because writing it anew drops them.
    pub fn update(path: &Path, change: impl FnOnce(&mut Self) -> Result<()>) -> Result<Self> {
        let _lock = lock(path);
        let (mut config, report) = Self::read(path)?;
        change(&mut config)?;
        if report.loses_something() {
            Self::back_up(path)?;
        }
        config.save(path)?;
        Ok(config)
    }

    /// Copies the file as it is, also when it cannot be read as settings. Nothing without a file.
    fn back_up(path: &Path) -> Result<Option<PathBuf>> {
        if !std::fs::exists(path)? {
            return Ok(None);
        }
        let copy = backups::new_name(path);
        // Written anew instead of copied, because its date should be the date of the backup.
        std::fs::write(&copy, std::fs::read(path)?)?;
        Ok(Some(copy))
    }

    /// For what the program saves by itself: leaves a file alone that the person still has to look at.
    fn remember(path: &Path, change: impl FnOnce(&mut Self)) -> Result<()> {
        let _lock = lock(path);
        let (mut settings, report) = Self::read(path)?;
        if report.can_correct() {
            return Ok(());
        }
        change(&mut settings);
        settings.save(path)
    }

    /// Remembers the setup of the window for the next time, without what is still unfinished in it.
    pub fn remember_setup(path: &Path, profile: String, setup: ScanSettings, gateway: String) -> Result<()> {
        Self::remember(path, |c| {
            if let Some(setup) = check::finished(setup, c.last.as_ref()) {
                (c.last_profile, c.last, c.last_gateway) = (profile, Some(setup), gateway);
            }
        })
    }

    /// Writes the file anew: with defaults for what is wrong or missing, and with the profiles and port
    /// lists that are set aside as they are. Returns the copy of the old file.
    pub fn correct(path: &Path) -> Result<Option<PathBuf>> {
        let _lock = lock(path);
        let settings = Self::load(path)?;
        let copy = Self::back_up(path)?;
        settings.save(path)?;
        Ok(copy)
    }

    /// Back to an empty file, after making a backup, which is returned.
    pub fn clear(path: &Path) -> Result<Option<PathBuf>> {
        let _lock = lock(path);
        let copy = Self::back_up(path)?;
        Self::default().save(path)?;
        Ok(copy)
    }

    /// Puts a backup in the place of the settings, after making a backup of those too. What an AI may do
    /// stays as it is now, because an old file must not turn that on.
    pub fn restore(path: &Path, backup: &Path) -> Result<Option<PathBuf>> {
        let mut settings = Self::load(backup)?;
        let _lock = lock(path);
        let now = Self::load(path).unwrap_or_default();
        let copy = Self::back_up(path)?;
        let for_ai = |c: &Self| (c.ai_connector, c.ai_any_network, c.ai_networks.clone());
        if for_ai(&settings) == for_ai(&now) {
            swap_in(path, &std::fs::read(backup)?)?;
        } else {
            (settings.ai_connector, settings.ai_any_network, settings.ai_networks) = for_ai(&now);
            settings.save(path)?;
        }
        Ok(copy)
    }

    /// Adds networks to those that an AI program may scan.
    pub fn approve(&mut self, typed: &str) -> Result<()> {
        let new = connector::networks(typed)?;
        if new.spans().is_empty() {
            return Err(invalid("type a network, such as 192.168.1.0/24"));
        }
        let all = connector::networks(&self.ai_networks).unwrap_or_default().union(&new);
        self.ai_networks = all.describe_spans().join(", ");
        Ok(())
    }

    /// Takes one of the approved networks away, as it stands in the list.
    pub fn disapprove(&mut self, network: &str) -> Result<()> {
        let gone = connector::networks(network)?;
        let all = connector::networks(&self.ai_networks)?;
        let left = all.without(&gone);
        if left == all {
            return Err(Error::NotFound(format!("approved network \"{network}\"")));
        }
        self.ai_networks = left.describe_spans().join(", ");
        Ok(())
    }

    /// Names what clearing takes away.
    pub fn contents(&self) -> String {
        format!(
            "{}, {} and your preferences",
            count(self.profiles.len(), "profile", "profiles"),
            count(self.port_lists.len(), "port list of your own", "port lists of your own")
        )
    }

    /// Nothing, or the addresses of IEEE, goes back to the default.
    pub fn set_maker_addresses(&mut self, typed: &str) -> Result<()> {
        let addresses = makers::addresses(typed)?;
        self.maker_addresses = if addresses == makers::SOURCES { String::new() } else { addresses.join(" ") };
        Ok(())
    }

    /// The person's own web address for a TCP port.
    pub fn own_address(&self, port: u16) -> Option<&str> {
        self.own_addresses.get(&port.to_string()).map(String::as_str)
    }

    pub fn set_own_address(&mut self, port: &str, address: &str) -> Result<()> {
        let port = checked_port(port)?;
        checked_address(port, address)?;
        self.own_addresses.insert(port.to_string(), address.trim().to_string());
        Ok(())
    }

    pub fn remove_own_address(&mut self, port: u16) -> Result<()> {
        let gone = self.own_addresses.remove(&port.to_string());
        gone.map(drop).ok_or_else(|| Error::NotFound(format!("address for port {port}")))
    }

    pub fn profile(&self, name: &str) -> Result<&ScanSettings> {
        self.profiles.get(name).ok_or_else(|| {
            self.set_aside(PROFILES, name).unwrap_or_else(|| Error::NotFound(format!("profile \"{name}\"")))
        })
    }

    pub fn set_profile(&mut self, name: &str, settings: ScanSettings) -> Result<()> {
        let name = checked_name(name, "a profile")?;
        self.aside.retain(|a| a.kind != PROFILES || a.name != name);
        self.profiles.insert(name, settings);
        Ok(())
    }

    /// The ports of a list that came with the program or that the person made.
    pub fn port_list(&self, name: &str) -> Result<Ports> {
        let own = || self.port_lists.get(name).cloned();
        let built_in = LISTS.iter().find(|l| l.word == name || l.title == name);
        built_in.map(|l| Ports { tcp: l.tcp.into(), udp: l.udp.into() }).or_else(own).ok_or_else(|| {
            self.set_aside(PORT_LISTS, name).unwrap_or_else(|| Error::NotFound(format!("port list \"{name}\"")))
        })
    }

    /// What was typed for one kind of ports, where the name of a list of the person's own stands for its ports.
    pub fn ports_or_list(&self, text: &str, proto: Proto) -> String {
        let own = self.port_lists.get(text.trim()).filter(|_| PortSet::parse(text, proto).is_err());
        own.map_or(text, |own| own.of(proto)).to_string()
    }

    pub fn set_port_list(&mut self, name: &str, tcp: &str, udp: &str) -> Result<()> {
        let name = checked_name(name, "a port list")?;
        if LISTS.iter().any(|l| l.word == name || l.title == name) {
            return Err(invalid(format!("\"{name}\" comes with the program; choose another name")));
        }
        let or_none = |text: &str| if text.trim().is_empty() { "none".to_string() } else { text.trim().to_string() };
        let ports = Ports { tcp: or_none(tcp), udp: or_none(udp) };
        PortSet::parse(&ports.tcp, Proto::Tcp)?;
        PortSet::parse(&ports.udp, Proto::Udp)?;
        self.aside.retain(|a| a.kind != PORT_LISTS || a.name != name);
        self.port_lists.insert(name, ports);
        Ok(())
    }

    pub fn remove_port_list(&mut self, name: &str) -> Result<()> {
        let known = self.port_lists.remove(name).is_some() || self.forget_aside(PORT_LISTS, name);
        if known { Ok(()) } else { Err(Error::NotFound(format!("port list \"{name}\""))) }
    }

    /// The person's own port lists as a file for another computer or another version.
    pub fn exported_lists(&self) -> Result<String> {
        let file = ListFile { port_lists: self.port_lists.clone() };
        serde_json::to_string_pretty(&file).map_err(|e| Error::Config(e.to_string()))
    }

    /// Adds the lists from such a file. A list with the same name is replaced. Returns their names.
    pub fn import_lists(&mut self, text: &str) -> Result<Vec<String>> {
        let file: ListFile = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| invalid(format!("this file holds no port lists: {e}")))?;
        for (name, ports) in &file.port_lists {
            self.set_port_list(name, &ports.tcp, &ports.udp)?;
        }
        Ok(file.port_lists.into_keys().collect())
    }

    pub fn remove_profile(&mut self, name: &str) -> Result<()> {
        let known = self.profiles.remove(name).is_some() || self.forget_aside(PROFILES, name);
        if known { Ok(()) } else { Err(Error::NotFound(format!("profile \"{name}\""))) }
    }

    fn set_aside(&self, kind: &str, name: &str) -> Option<Error> {
        self.aside.iter().find(|a| a.kind == kind && a.name == name).map(Aside::error)
    }

    fn forget_aside(&mut self, kind: &str, name: &str) -> bool {
        let before = self.aside.len();
        self.aside.retain(|a| a.kind != kind || a.name != name);
        self.aside.len() < before
    }
}

/// Writes beside the old file and swaps, so a crash cannot leave half a file.
/// Makes another copy of this program wait until the change is written, so that neither loses the change of
/// the other. Where the system cannot lock files, everything works as without it.
fn lock(path: &Path) -> Option<File> {
    std::fs::create_dir_all(path.parent()?).ok()?;
    let file = File::options().create(true).truncate(false).write(true).open(path.with_extension("toml.lock")).ok()?;
    file.lock().ok()?;
    Some(file)
}

fn swap_in(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let draft = path.with_extension(format!("toml.{}.tmp", std::process::id()));
    std::fs::write(&draft, bytes)?;
    std::fs::rename(&draft, path)?;
    Ok(())
}

pub(crate) fn checked_port(typed: &str) -> Result<u16> {
    let port = typed.trim().parse().ok().filter(|port| *port > 0);
    port.ok_or_else(|| invalid("type the number of one port, from 1 to 65535"))
}

/// The address has to work, whatever the device.
pub(crate) fn checked_address(port: u16, typed: &str) -> Result<()> {
    ways::own_address(typed, std::net::Ipv4Addr::LOCALHOST.into(), port).map(drop)
}

fn checked_name(name: &str, what: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(invalid(format!("{what} needs a name")));
    }
    Ok(name.to_string())
}

/// Reads the file line by line where it has to: a line that is not TOML is noted and taken out.
pub(crate) fn document(text: &str) -> Document {
    let original: Vec<&str> = text.lines().collect();
    let mut lines = original.clone();
    let mut broken = Vec::new();
    let is_heading = |line: &str| line.trim_start().starts_with('[');
    loop {
        let joined = lines.join("\n");
        let error = match DeTable::parse(&joined) {
            Ok(table) => return Document { entries: entries(table.get_ref(), &joined), broken },
            Err(error) => error,
        };
        let at = error.span().map_or(0, |span| span.start.min(joined.len()));
        let mut line = joined.as_bytes()[..at].iter().filter(|b| **b == b'\n').count();
        // Text that never ends is noticed after its last line.
        while line > 0 && lines.get(line).is_none_or(|l| l.trim().is_empty()) {
            line -= 1;
        }
        if lines.get(line).is_none_or(|l| l.trim().is_empty()) {
            return Document { entries: Vec::new(), broken };
        }
        let heading = (0..=line).rev().find(|n| is_heading(original[*n]));
        let inside = heading.map_or(Vec::new(), |n| names(original[n]));
        // Without its heading, what follows would end up in the group above.
        let group =
            if is_heading(lines[line]) { lines[line + 1..].iter().take_while(|l| !is_heading(l)).count() } else { 0 };
        let mut text = lines[line].trim().to_string();
        if group > 0 {
            text += " and everything below it up to the next heading";
        }
        broken.push(Broken { line: line + 1, text, inside });
        lines[line..=line + group].fill("");
    }
}

/// The names in a heading such as `[profiles."head office"]`.
fn names(heading: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(table) = DeTable::parse(heading.trim()) {
        let mut inner = table.get_ref();
        while let Some((name, value)) = inner.iter().next() {
            names.push(name.get_ref().to_string());
            let DeValue::Table(next) = value.get_ref() else { break };
            inner = next;
        }
    }
    names
}

fn entries(table: &DeTable<'_>, text: &str) -> Vec<Entry> {
    let mut entries: Vec<(usize, Entry)> = table
        .iter()
        .map(|(name, value)| {
            let start = name.span().start;
            let line = text.as_bytes()[..start].iter().filter(|b| **b == b'\n').count() + 1;
            let number =
                |digits: &str| digits.replace('_', "").parse().map_or_else(|_| Raw::Other(digits.into()), Raw::Number);
            let raw = match value.get_ref() {
                DeValue::String(text) => Raw::Text(text.to_string()),
                DeValue::Boolean(value) => Raw::YesNo(*value),
                DeValue::Integer(value) => number(&value.to_string()),
                DeValue::Float(value) => number(&value.to_string()),
                DeValue::Table(inner) => Raw::Table(self::entries(inner, text)),
                _ => Raw::Other(text[value.span()].to_string()),
            };
            (start, Entry { name: name.get_ref().to_string(), line, value: raw })
        })
        .collect();
    entries.sort_by_key(|(start, _)| *start);
    entries.into_iter().map(|(_, entry)| entry).collect()
}

fn to_toml(value: &Raw) -> toml::Value {
    match value {
        Raw::YesNo(value) => (*value).into(),
        Raw::Number(value) if value.fract() == 0.0 && value.abs() < 9e15 => (*value as i64).into(),
        Raw::Number(value) => (*value).into(),
        Raw::Text(value) | Raw::Other(value) => value.as_str().into(),
        Raw::Table(fields) => {
            fields.iter().map(|f| (f.name.clone(), to_toml(&f.value))).collect::<toml::Table>().into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_made_at_the_same_time_all_stay() {
        let folder = std::env::temp_dir().join(format!("harms-network-scanner-lock-{}", std::process::id()));
        let path = folder.join("config.toml");
        std::thread::scope(|scope| {
            for part in 0..4 {
                let path = &path;
                scope.spawn(move || {
                    for number in 0..10 {
                        let name = format!("{part}-{number}");
                        Config::update(path, |c| c.set_profile(&name, ScanSettings::default())).unwrap();
                    }
                });
            }
        });
        assert_eq!(Config::load(&path).unwrap().profiles.len(), 40);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn profiles_survive_a_round_trip() {
        let folder = std::env::temp_dir().join(format!("harms-network-scanner-config-{}", std::process::id()));
        let path = folder.join("config.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        let settings =
            ScanSettings { targets: "10.0.0.0/24".into(), site: "Client \"A\"".into(), ..Default::default() };
        Config::update(&path, |c| c.set_profile(" office lan ", settings.clone())).unwrap();
        let config = Config::update(&path, |c| {
            c.notice_dismissed = true;
            c.last_profile = "office lan".into();
            c.sender_note = "slow \"Wi-Fi\"\nsince Monday".into();
            c.last = Some(settings.clone());
            c.set_port_list("mine", "80,9000-9010", "")
        })
        .unwrap();
        assert_eq!(config.profile("office lan").unwrap(), &settings);
        assert_eq!(config.port_list("mine").unwrap(), Ports { tcp: "80,9000-9010".into(), udp: "none".into() });
        assert_eq!(config.port_list("rdp").unwrap().tcp, "3389");
        assert_eq!(config.ports_or_list("mine", Proto::Udp), "80,9000-9010");
        assert_eq!(config.ports_or_list("53", Proto::Udp), "53");
        let both = Ports { tcp: "80".into(), udp: "53".into() };
        let old = Ports { tcp: "none".into(), udp: "161".into() };
        assert_eq!((both.of(Proto::Tcp), both.of(Proto::Udp), old.of(Proto::Tcp)), ("80", "53", "161"));
        let mut other = config.clone();
        assert!(other.set_port_list("web", "80", "").is_err() && other.set_port_list("x", "99999", "").is_err());
        let mut elsewhere = Config::default();
        assert_eq!(elsewhere.import_lists(&config.exported_lists().unwrap()).unwrap(), ["mine"]);
        assert_eq!(elsewhere.port_lists, config.port_lists);
        assert!(elsewhere.import_lists("{}").is_err() && elsewhere.import_lists("no").is_err());
        assert_eq!(Config::load(&path).unwrap(), config);
        let copy = Config::clear(&path).unwrap().unwrap();
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        let second = Config::restore(&path, &copy).unwrap().unwrap();
        assert!(second != copy && Config::load(&second).unwrap() == Config::default());
        assert_eq!(Config::load(&path).unwrap(), config);
        let list = backups::list(&Paths::find(Some(&folder)).unwrap()).unwrap();
        assert_eq!(list.len(), 2, "{list:?}");
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn own_addresses_for_the_makers_are_kept_until_the_default_is_back() {
        let mut config = Config::default();
        config.set_maker_addresses("https://example.org/a.csv\nhttps://example.org/b.csv").unwrap();
        assert!(config.set_maker_addresses("ftp://example.org").is_err());
        let (read, report) = check::settings_from(&document(&config.to_text().unwrap()));
        assert!(report.is_clean() && read == config, "{report:?}");
        assert_eq!(makers::addresses(&read.maker_addresses).unwrap().len(), 2);
        config.set_maker_addresses(&makers::SOURCES.join("\n")).unwrap();
        assert!(config == Config::default() && !config.to_text().unwrap().contains("maker_addresses"));
        let (read, report) = check::settings_from(&document("maker_addresses = \"example\""));
        assert!(read.maker_addresses.is_empty() && report.lines()[0].contains("https://"), "{report:?}");
    }

    #[test]
    fn own_addresses_survive_the_file_and_mistakes_do_not() {
        let mut config = Config::default();
        config.set_own_address(" 8006 ", "https://{address}:{port}/").unwrap();
        for (port, address) in [("0", "http://x/"), ("70000", "http://x/"), ("80,81", "http://x/"), ("80", "calc.exe")]
        {
            assert!(config.set_own_address(port, address).is_err(), "{port} {address}");
        }
        let (read, report) = check::settings_from(&document(&config.to_text().unwrap()));
        assert!(report.is_clean() && read == config, "{report:?}");
        assert_eq!((read.own_address(8006), read.own_address(80)), (Some("https://{address}:{port}/"), None));
        let text = "[own_addresses]\n80 = \"file:///c:/x.exe\"\nabc = \"http://x/\"\n443 = 5\n081 = \"http://x/\"\n81 = \"https://y/\"";
        let (read, report) = check::settings_from(&document(text));
        assert_eq!(read.own_addresses.into_iter().collect::<Vec<_>>(), [("81".to_string(), "http://x/".to_string())]);
        assert_eq!(report.problems.len(), 4, "{report:?}");
        config.remove_own_address(8006).unwrap();
        assert!(config == Config::default() && config.remove_own_address(8006).is_err());
    }

    #[test]
    fn a_typing_slip_is_not_remembered() {
        let folder = std::env::temp_dir().join(format!("harms-network-scanner-slip-{}", std::process::id()));
        let path = folder.join("config.toml");
        let good = ScanSettings { targets: "10.0.0.0/24".into(), udp: "53".into(), ..Default::default() };
        let slip = |udp: &str| ScanSettings { udp: udp.into(), ..good.clone() };
        let remembered = |setup: ScanSettings| {
            Config::remember_setup(&path, String::new(), setup, String::new()).unwrap();
            let (config, report) = Config::read(&path).unwrap();
            assert!(report.is_clean(), "{report:?}");
            config.last
        };
        assert_eq!(remembered(slip("q")), None);
        assert_eq!(remembered(good.clone()).as_ref(), Some(&good));
        let wrong = ScanSettings {
            targets: "10.0.0.0/99".into(),
            exclude: "10.0.0.300".into(),
            tcp: "80,x".into(),
            concurrency: 0,
            timeout_ms: u64::MAX,
            retries: 99,
            site: "Office".into(),
            ..slip("q")
        };
        let expected = ScanSettings { site: "Office".into(), ..good.clone() };
        assert_eq!(remembered(wrong), Some(expected));
        assert_eq!(remembered(slip("161")).unwrap().udp, "161");
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn short_profiles_use_defaults_and_typos_are_reported() {
        let read = |text: &str| check::settings_from(&document(text));
        let (config, report) = read("[profiles.home]\ntargets = \"10.0.0.0/24\"");
        assert_eq!(config.profiles["home"].timeout_ms, ScanSettings::default().timeout_ms);
        assert!(report.is_clean() && read("[profiles.home]\ntimeout = 5").0.profile("home").is_err());
    }
}
