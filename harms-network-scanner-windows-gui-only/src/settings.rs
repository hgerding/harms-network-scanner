//! Preferences and profiles, in a JSON file people can edit. Scan results live elsewhere.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::json::Json;
use crate::ports::{LISTS, PortSet};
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

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub notice_dismissed: bool,
    /// Leave devices without open ports out of lists in the window.
    pub only_open: bool,
    /// Shows MAC addresses and who made the adapter.
    pub show_makers: bool,
    /// The menu runs along the top of the window unless the person wants it at the side.
    pub menu_at_side: bool,
    pub profiles: BTreeMap<String, ScanSettings>,
    pub port_lists: BTreeMap<String, Ports>,
}

impl Settings {
    fn to_json(&self) -> Json {
        let profiles = self.profiles.iter().map(|(name, s)| (name.clone(), s.to_json())).collect();
        let port_list = |p: &Ports| object! { "tcp" => p.tcp.as_str(), "udp" => p.udp.as_str() };
        let port_lists = self.port_lists.iter().map(|(name, p)| (name.clone(), port_list(p))).collect();
        object! {
            "notice_dismissed" => self.notice_dismissed,
            "only_open" => self.only_open,
            "show_makers" => self.show_makers,
            "menu_at_side" => self.menu_at_side,
            "profiles" => Json::Object(profiles),
            "port_lists" => Json::Object(port_lists),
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
                ("port_lists", Json::Object(lists)) => {
                    for (name, list) in lists {
                        let text = |key| list.get(key).and_then(Json::as_str).unwrap_or("none").to_string();
                        settings.port_lists.insert(name.clone(), Ports { tcp: text("tcp"), udp: text("udp") });
                    }
                }
                ("profiles", Json::Object(profiles)) => {
                    for (name, profile) in profiles {
                        let profile =
                            ScanSettings::from_json(profile).map_err(|e| format!("profile \"{name}\": {e}"))?;
                        settings.profiles.insert(name.clone(), profile);
                    }
                }
                ("notice_dismissed" | "only_open" | "show_makers" | "menu_at_side" | "profiles" | "port_lists", _) => {
                    return Err(format!("\"{name}\" has the wrong kind of value"));
                }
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

    pub fn remove_port_list(&mut self, name: &str) -> Result<()> {
        self.port_lists.remove(name).map(|_| ()).ok_or_else(|| Error::NotFound(format!("port list \"{name}\"")))
    }

    pub fn remove_profile(&mut self, name: &str) -> Result<()> {
        self.profiles.remove(name).map(|_| ()).ok_or_else(|| Error::NotFound(format!("profile \"{name}\"")))
    }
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
            s.set_port_list("mine", "80,9000-9010", "")
        })
        .unwrap();
        assert_eq!(settings.profile("office lan").unwrap(), &lan);
        assert_eq!(settings.port_list("mine").unwrap(), Ports { tcp: "80,9000-9010".into(), udp: "none".into() });
        assert_eq!(settings.port_list("rdp").unwrap().tcp, "3389");
        let mut other = settings.clone();
        assert!(other.set_port_list("web", "80", "").is_err() && other.set_port_list("x", "99999", "").is_err());
        assert_eq!(Settings::load(&path).unwrap(), settings);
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
