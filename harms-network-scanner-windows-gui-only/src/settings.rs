//! Preferences and profiles, in a JSON file people can edit. Scan results live elsewhere.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::check::{self, Aside, Document, PORT_LISTS, PROFILES, Raw, Report, VERSION};
use crate::json::Json;
use crate::ports::{LISTS, PortSet};
use crate::report::count;
use crate::{APP_NAME, Error, Proto, Result, ScanSettings, backups, invalid, object};

/// Overrides both folders below, for portable use and for tests.
pub const FOLDER_VARIABLE: &str = "HARMS_NETWORK_SCANNER_WINDOWS_GUI_ONLY_DIR";

#[derive(Debug, Clone)]
pub struct Paths {
    pub settings: PathBuf,
    pub database: PathBuf,
}

impl Paths {
    /// Where the scans are, and the list of adapter makers if the person fetched a newer one.
    pub fn data_folder(&self) -> &Path {
        self.database.parent().unwrap_or(Path::new("."))
    }

    /// The folder that holds both files, if the person chose one.
    pub fn chosen_folder(&self) -> Option<&Path> {
        self.settings.parent().filter(|folder| Some(*folder) == self.database.parent())
    }

    pub fn find(folder: Option<&Path>) -> Result<Self> {
        let variable = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
        let (settings, data) = if let Some(folder) = folder {
            (folder.to_path_buf(), folder.to_path_buf())
        } else if let Some(folder) = std::env::var_os(FOLDER_VARIABLE).filter(|f| !f.is_empty()) {
            (PathBuf::from(&folder), PathBuf::from(folder))
        } else {
            let folders = if cfg!(windows) {
                (variable("APPDATA"), variable("LOCALAPPDATA"))
            } else {
                let home = |rest: &str| variable("HOME").map(|home| home.join(rest));
                (
                    variable("XDG_CONFIG_HOME").or_else(|| home(".config")),
                    variable("XDG_DATA_HOME").or_else(|| home(".local/share")),
                )
            };
            match folders {
                (Some(settings), Some(data)) => (settings.join(APP_NAME), data.join(APP_NAME)),
                _ => return Err(Error::Settings("could not find your home folder; use --data-dir".into())),
            }
        };
        Ok(Self { settings: settings.join("settings.json"), database: data.join("scans.db") })
    }
}

/// A port list the person made, in the same words as the scan settings.
#[derive(Debug, Clone, PartialEq)]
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

    fn from_json(json: &Json) -> Self {
        let text = |key| json.get(key).and_then(Json::as_str).unwrap_or("none").to_string();
        Self { tcp: text("tcp"), udp: text("udp") }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub notice_dismissed: bool,
    /// Leave devices without open ports out of lists in the window.
    pub only_open: bool,
    /// Leaves out the MAC addresses and who made the adapter.
    pub hide_makers: bool,
    /// The menu runs along the top of the window unless the person wants it at the side.
    pub menu_at_side: bool,
    /// Open the window with an empty setup instead of the last one.
    pub start_fresh: bool,
    /// Leave the "Leave out" field empty in a new setup, instead of filling in the gateway.
    pub include_gateway: bool,
    /// The setup and the chosen profile when the window was last used.
    pub last: Option<(String, ScanSettings)>,
    pub profiles: BTreeMap<String, ScanSettings>,
    pub port_lists: BTreeMap<String, Ports>,
    /// Profiles and port lists with a mistake in them that could change what is scanned.
    pub aside: Vec<Aside>,
}

impl Settings {
    /// The file as it is written, with what is set aside in it.
    pub(crate) fn to_json(&self) -> Json {
        let aside =
            |kind| self.aside.iter().filter(move |a| a.kind == kind).map(|a| (a.name.clone(), to_json(&a.value)));
        let profiles =
            self.profiles.iter().map(|(name, s)| (name.clone(), s.to_json())).chain(aside(PROFILES)).collect();
        let Json::Object(mut port_lists) = self.lists_to_json() else { unreachable!("made as an object") };
        port_lists.extend(aside(PORT_LISTS));
        let last = self.last.as_ref().map_or(Json::Null, |(profile, settings)| {
            object! { "profile" => profile.as_str(), "settings" => settings.to_json() }
        });
        object! {
            "file_version" => VERSION,
            "notice_dismissed" => self.notice_dismissed,
            "only_open" => self.only_open,
            "hide_makers" => self.hide_makers,
            "menu_at_side" => self.menu_at_side,
            "start_fresh" => self.start_fresh,
            "include_gateway" => self.include_gateway,
            "last" => last,
            "profiles" => Json::Object(profiles),
            "port_lists" => Json::Object(port_lists),
        }
    }

    /// What can be used of the file, and what is wrong with it.
    pub fn read(path: &Path) -> Result<(Self, Report)> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(check::settings_from(&document(&check::text_of(path, bytes)?))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((Self::default(), Report::default())),
            Err(e) => Err(Error::Settings(format!("{}: {e}", path.display()))),
        }
    }

    /// The same for who has no use for the mistakes.
    pub fn load(path: &Path) -> Result<Self> {
        Self::read(path).map(|(settings, _)| settings)
    }

    fn save(&self, path: &Path) -> Result<()> {
        swap_in(path, self.to_json().pretty().as_bytes())
    }

    /// Reads the file again before changing it, so edits made elsewhere meanwhile survive. A file with
    /// mistakes in it is copied first, because writing it anew drops them.
    pub fn update(path: &Path, change: impl FnOnce(&mut Self) -> Result<()>) -> Result<Self> {
        let (mut settings, report) = Self::read(path)?;
        change(&mut settings)?;
        if report.loses_something() {
            Self::back_up(path)?;
        }
        settings.save(path)?;
        Ok(settings)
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
    pub fn remember(path: &Path, change: impl FnOnce(&mut Self)) -> Result<()> {
        let (mut settings, report) = Self::read(path)?;
        if report.can_correct() {
            return Ok(());
        }
        change(&mut settings);
        settings.save(path)
    }

    /// Writes the file anew: with defaults for what is wrong or missing, and with the profiles and port
    /// lists that are set aside as they are. Returns the copy of the old file.
    pub fn correct(path: &Path) -> Result<Option<PathBuf>> {
        let settings = Self::load(path)?;
        let copy = Self::back_up(path)?;
        settings.save(path)?;
        Ok(copy)
    }

    /// Back to an empty file, after making a backup, which is returned.
    pub fn clear(path: &Path) -> Result<Option<PathBuf>> {
        let copy = Self::back_up(path)?;
        Self::default().save(path)?;
        Ok(copy)
    }

    /// Puts a backup in the place of the settings, after making a backup of those too.
    pub fn restore(path: &Path, backup: &Path) -> Result<Option<PathBuf>> {
        Self::load(backup)?;
        let copy = Self::back_up(path)?;
        swap_in(path, &std::fs::read(backup)?)?;
        Ok(copy)
    }

    /// Names what clearing takes away.
    pub fn contents(&self) -> String {
        format!(
            "{}, {} and your preferences",
            count(self.profiles.len(), "profile", "profiles"),
            count(self.port_lists.len(), "port list of your own", "port lists of your own")
        )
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

    fn lists_to_json(&self) -> Json {
        let one = |p: &Ports| object! { "tcp" => p.tcp.as_str(), "udp" => p.udp.as_str() };
        Json::Object(self.port_lists.iter().map(|(name, p)| (name.clone(), one(p))).collect())
    }

    /// The person's own port lists as a file for another computer or another version.
    pub fn exported_lists(&self) -> String {
        object! { "port_lists" => self.lists_to_json() }.pretty()
    }

    /// Adds the lists from such a file. A list with the same name is replaced. Returns their names.
    pub fn import_lists(&mut self, text: &str) -> Result<Vec<String>> {
        let json = Json::parse(text.trim_start_matches('\u{feff}')).map_err(|e| invalid(format!("this file: {e}")))?;
        let Some(Json::Object(lists)) = json.get("port_lists") else {
            return Err(invalid("this file holds no port lists"));
        };
        let mut names = Vec::new();
        for (name, list) in lists {
            let ports = Ports::from_json(list);
            self.set_port_list(name, &ports.tcp, &ports.udp)?;
            names.push(name.clone());
        }
        Ok(names)
    }

    pub fn remove_port_list(&mut self, name: &str) -> Result<()> {
        let known = self.port_lists.remove(name).is_some() || self.forget_aside(PORT_LISTS, name);
        if known { Ok(()) } else { Err(Error::NotFound(format!("port list \"{name}\""))) }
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
fn swap_in(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let draft = path.with_extension(format!("json.{}.tmp", std::process::id()));
    std::fs::write(&draft, bytes)?;
    std::fs::rename(&draft, path)?;
    Ok(())
}

fn checked_name(name: &str, what: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(invalid(format!("{what} needs a name")));
    }
    Ok(name.to_string())
}

pub(crate) fn document(text: &str) -> Document {
    Json::parse_loosely(text)
}

fn to_json(value: &Raw) -> Json {
    match value {
        Raw::YesNo(value) => (*value).into(),
        Raw::Number(value) => (*value).into(),
        Raw::Text(value) | Raw::Other(value) => value.as_str().into(),
        Raw::Table(fields) => Json::Object(fields.iter().map(|f| (f.name.clone(), to_json(&f.value))).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_survive_a_round_trip() {
        let folder = std::env::temp_dir().join(format!("{APP_NAME}-settings-{}", std::process::id()));
        let path = folder.join("settings.json");
        assert_eq!(Settings::load(&path).unwrap(), Settings::default());
        let lan = ScanSettings { targets: "10.0.0.0/24".into(), site: "Client \"A\"".into(), ..Default::default() };
        Settings::update(&path, |s| s.set_profile(" office lan ", lan.clone())).unwrap();
        let settings = Settings::update(&path, |s| {
            s.notice_dismissed = true;
            s.menu_at_side = true;
            s.include_gateway = true;
            s.last = Some(("office lan".into(), lan.clone()));
            s.set_port_list("mine", "80,9000-9010", "")
        })
        .unwrap();
        assert_eq!(settings.profile("office lan").unwrap(), &lan);
        assert_eq!(settings.port_list("mine").unwrap(), Ports { tcp: "80,9000-9010".into(), udp: "none".into() });
        assert_eq!(settings.port_list("rdp").unwrap().tcp, "3389");
        assert_eq!(settings.ports_or_list("mine", Proto::Udp), "80,9000-9010");
        assert_eq!(settings.ports_or_list("53", Proto::Udp), "53");
        let both = Ports { tcp: "80".into(), udp: "53".into() };
        let old = Ports { tcp: "none".into(), udp: "161".into() };
        assert_eq!((both.of(Proto::Tcp), both.of(Proto::Udp), old.of(Proto::Tcp)), ("80", "53", "161"));
        let mut other = settings.clone();
        assert!(other.set_port_list("web", "80", "").is_err() && other.set_port_list("x", "99999", "").is_err());
        assert_eq!(Settings::load(&path).unwrap(), settings);
        let mut elsewhere = Settings::default();
        assert_eq!(elsewhere.import_lists(&settings.exported_lists()).unwrap(), ["mine"]);
        assert_eq!(elsewhere.port_lists, settings.port_lists);
        assert!(elsewhere.import_lists("{}").is_err() && elsewhere.import_lists("no").is_err());
        let copy = Settings::clear(&path).unwrap().unwrap();
        assert_eq!(Settings::load(&path).unwrap(), Settings::default());
        let second = Settings::restore(&path, &copy).unwrap().unwrap();
        assert!(second != copy && Settings::load(&second).unwrap() == Settings::default());
        assert_eq!(Settings::load(&path).unwrap(), settings);
        let list = backups::list(&Paths::find(Some(&folder)).unwrap()).unwrap();
        assert_eq!(list.len(), 2, "{list:?}");
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn short_profiles_use_defaults_and_typos_are_reported() {
        let read = |text: &str| check::settings_from(&document(text));
        let (settings, report) = read("{\"profiles\": {\"home\": {\"targets\": \"10.0.0.0/24\"}}}");
        assert_eq!(settings.profiles["home"].timeout_ms, ScanSettings::default().timeout_ms);
        assert!(report.is_clean());
        assert!(read("{\"profiles\": {\"home\": {\"timeout\": 5}}}").0.profile("home").is_err());
        assert!(!read("{\"profile\": {}}").1.is_clean());
    }
}
