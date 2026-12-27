//! Preferences and profiles, in a JSON file people can edit. Scan results live elsewhere.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::json::Json;
use crate::ports::{LISTS, PortSet};
use crate::report::count;
use crate::time::Time;
use crate::{APP_NAME, Error, Proto, Result, ScanSettings, invalid, object};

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
    /// Shows MAC addresses and who made the adapter.
    pub show_makers: bool,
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
}

impl Settings {
    fn to_json(&self) -> Json {
        let profiles = self.profiles.iter().map(|(name, s)| (name.clone(), s.to_json())).collect();
        let last = self.last.as_ref().map_or(Json::Null, |(profile, settings)| {
            object! { "profile" => profile.as_str(), "settings" => settings.to_json() }
        });
        object! {
            "notice_dismissed" => self.notice_dismissed,
            "only_open" => self.only_open,
            "show_makers" => self.show_makers,
            "menu_at_side" => self.menu_at_side,
            "start_fresh" => self.start_fresh,
            "include_gateway" => self.include_gateway,
            "last" => last,
            "profiles" => Json::Object(profiles),
            "port_lists" => self.lists_to_json(),
        }
    }

    fn from_json(json: &Json) -> std::result::Result<Self, String> {
        let Json::Object(fields) = json else { return Err("expected { }".into()) };
        let mut settings = Self::default();
        for (name, value) in fields {
            match (name.as_str(), value) {
                ("notice_dismissed", Json::Bool(value)) => settings.notice_dismissed = *value,
                ("only_open", Json::Bool(value)) => settings.only_open = *value,
                ("show_makers", Json::Bool(value)) => settings.show_makers = *value,
                ("menu_at_side", Json::Bool(value)) => settings.menu_at_side = *value,
                ("start_fresh", Json::Bool(value)) => settings.start_fresh = *value,
                ("include_gateway", Json::Bool(value)) => settings.include_gateway = *value,
                ("last", Json::Null) => {}
                ("last", last @ Json::Object(_)) => {
                    let profile = last.get("profile").and_then(Json::as_str).unwrap_or_default().to_string();
                    // Not worth refusing to start for.
                    let found = last.get("settings").and_then(|s| ScanSettings::from_json(s).ok());
                    settings.last = found.map(|s| (profile, s));
                }
                ("port_lists", Json::Object(lists)) => {
                    settings.port_lists.extend(lists.iter().map(|(name, list)| (name.clone(), Ports::from_json(list))));
                }
                ("profiles", Json::Object(profiles)) => {
                    for (name, profile) in profiles {
                        let profile =
                            ScanSettings::from_json(profile).map_err(|e| format!("profile \"{name}\": {e}"))?;
                        settings.profiles.insert(name.clone(), profile);
                    }
                }
                (
                    "notice_dismissed" | "only_open" | "show_makers" | "menu_at_side" | "start_fresh"
                    | "include_gateway" | "last" | "profiles" | "port_lists",
                    _,
                ) => return Err(format!("\"{name}\" has the wrong kind of value")),
                _ => return Err(format!("\"{name}\" is not a setting")),
            }
        }
        Ok(settings)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let wrong = |e: &dyn std::fmt::Display| Error::Settings(format!("{}: {e}", path.display()));
        match std::fs::read_to_string(path) {
            // Some Windows editors put an invisible mark at the start.
            Ok(text) => Json::parse(text.trim_start_matches('\u{feff}'))
                .and_then(|json| Self::from_json(&json))
                .map_err(|e| wrong(&e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(wrong(&e)),
        }
    }

    /// Writes beside the old file and swaps, so a crash cannot leave half a file.
    fn save(&self, path: &Path) -> Result<()> {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let draft = path.with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::write(&draft, self.to_json().pretty())?;
        std::fs::rename(&draft, path)?;
        Ok(())
    }

    /// Reads the file again before changing it, so edits made elsewhere meanwhile survive.
    pub fn update(path: &Path, change: impl FnOnce(&mut Self) -> Result<()>) -> Result<Self> {
        let mut settings = Self::load(path)?;
        change(&mut settings)?;
        settings.save(path)?;
        Ok(settings)
    }

    /// Back to an empty file, after putting a copy of the old one beside it. Also works when the file
    /// cannot be read. Returns the copy, or nothing when there was no file.
    pub fn clear(path: &Path) -> Result<Option<PathBuf>> {
        let copy = match std::fs::exists(path)? {
            true => {
                let copy = backup_name(path);
                std::fs::copy(path, &copy)?;
                Some(copy)
            }
            false => None,
        };
        Self::default().save(path)?;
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
        self.profiles.get(name).ok_or_else(|| Error::NotFound(format!("profile \"{name}\"")))
    }

    pub fn set_profile(&mut self, name: &str, settings: ScanSettings) -> Result<()> {
        self.profiles.insert(checked_name(name, "a profile")?, settings);
        Ok(())
    }

    /// The ports of a list that came with the program or that the person made.
    pub fn port_list(&self, name: &str) -> Result<Ports> {
        let own = || self.port_lists.get(name).cloned();
        let built_in = LISTS.iter().find(|l| l.word == name || l.title == name);
        built_in
            .map(|l| Ports { tcp: l.tcp.into(), udp: l.udp.into() })
            .or_else(own)
            .ok_or_else(|| Error::NotFound(format!("port list \"{name}\"")))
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
        self.port_lists.remove(name).map(|_| ()).ok_or_else(|| Error::NotFound(format!("port list \"{name}\"")))
    }

    pub fn remove_profile(&mut self, name: &str) -> Result<()> {
        self.profiles.remove(name).map(|_| ()).ok_or_else(|| Error::NotFound(format!("profile \"{name}\"")))
    }
}

/// A free name beside the file, such as `scans-backup-2026-12-27.db`.
pub fn backup_name(path: &Path) -> PathBuf {
    let part = |part: Option<&std::ffi::OsStr>| part.unwrap_or_default().to_string_lossy().into_owned();
    let (stem, extension) = (part(path.file_stem()), part(path.extension()));
    let day: String = Time::now().local().chars().take(10).collect();
    let name = |number: u32| {
        let number = if number == 1 { String::new() } else { format!("-{number}") };
        path.with_file_name(format!("{stem}-backup-{day}{number}.{extension}"))
    };
    (1..).map(name).find(|name| !name.exists()).expect("numbers do not run out")
}

fn checked_name(name: &str, what: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(invalid(format!("{what} needs a name")));
    }
    Ok(name.to_string())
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
        let mut other = settings.clone();
        assert!(other.set_port_list("web", "80", "").is_err() && other.set_port_list("x", "99999", "").is_err());
        assert_eq!(Settings::load(&path).unwrap(), settings);
        let mut elsewhere = Settings::default();
        assert_eq!(elsewhere.import_lists(&settings.exported_lists()).unwrap(), ["mine"]);
        assert_eq!(elsewhere.port_lists, settings.port_lists);
        assert!(elsewhere.import_lists("{}").is_err() && elsewhere.import_lists("no").is_err());
        for (number, end) in [(1, ".json"), (2, "-2.json")] {
            Settings::update(&path, |s| s.set_profile("lan", lan.clone())).unwrap();
            let copy = Settings::clear(&path).unwrap().unwrap();
            assert!(
                copy.to_string_lossy().ends_with(end) && Settings::load(&copy).unwrap().profiles.contains_key("lan")
            );
            assert_eq!(Settings::load(&path).unwrap(), Settings::default(), "{number}");
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn short_profiles_use_defaults_and_typos_are_reported() {
        let read = |text: &str| Settings::from_json(&Json::parse(text).unwrap());
        let settings = read("{\"profiles\": {\"home\": {\"targets\": \"10.0.0.0/24\"}}}").unwrap();
        assert_eq!(settings.profiles["home"].timeout_ms, ScanSettings::default().timeout_ms);
        assert!(read("{\"profiles\": {\"home\": {\"timeout\": 5}}}").unwrap_err().contains("home"));
        assert!(read("{\"profile\": {}}").is_err());
    }
}
