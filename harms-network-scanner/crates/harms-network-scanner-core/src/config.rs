//! Preferences and profiles, in a TOML file people can edit. Scan results live elsewhere.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::ports::{LISTS, PortSet};
use crate::report::count;
use crate::{APP_NAME, Error, Proto, Result, ScanSettings, backups, invalid};

/// Overrides both folders below, for portable use and for tests.
pub const FOLDER_VARIABLE: &str = "HARMS_NETWORK_SCANNER_DIR";

#[derive(Debug, Clone)]
pub struct Paths {
    pub config: PathBuf,
    pub database: PathBuf,
}

impl Paths {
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
    /// Hide devices without an open port in the results.
    pub only_open: bool,
    /// Open the window with the defaults instead of the last setup.
    pub start_fresh: bool,
    /// Leave the "Leave out" field empty in a new setup, instead of filling in the gateway.
    pub include_gateway: bool,
    /// The profile that was chosen when the window was last used, or nothing.
    pub last_profile: String,
    /// The setup when the window was last used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<ScanSettings>,
    pub port_lists: BTreeMap<String, Ports>,
    pub profiles: BTreeMap<String, ScanSettings>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::Config(format!("{}: {e}", path.display()))),
        }
    }

    /// Writes beside the old file and swaps, so a crash cannot leave half a file.
    fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))?;
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let draft = path.with_extension(format!("toml.{}.tmp", std::process::id()));
        std::fs::write(&draft, text)?;
        std::fs::rename(&draft, path)?;
        Ok(())
    }

    /// Reads the file again before changing it, so edits made elsewhere meanwhile survive.
    pub fn update(path: &Path, change: impl FnOnce(&mut Self) -> Result<()>) -> Result<Self> {
        let mut config = Self::load(path)?;
        change(&mut config)?;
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

    /// Back to an empty file, after making a backup, which is returned.
    pub fn clear(path: &Path) -> Result<Option<PathBuf>> {
        let copy = Self::back_up(path)?;
        Self::default().save(path)?;
        Ok(copy)
    }

    /// Puts a backup in the place of the settings, after making a backup of those too.
    pub fn restore(path: &Path, backup: &Path) -> Result<Option<PathBuf>> {
        let old = Self::load(backup)?;
        let copy = Self::back_up(path)?;
        old.save(path)?;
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

    pub fn remove_port_list(&mut self, name: &str) -> Result<()> {
        self.port_lists.remove(name).map(|_| ()).ok_or_else(|| Error::NotFound(format!("port list \"{name}\"")))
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
        let folder =
            std::env::temp_dir().join(format!("harms-network-scanner-config-{}", std::process::id()));
        let path = folder.join("config.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        let settings =
            ScanSettings { targets: "10.0.0.0/24".into(), site: "Client \"A\"".into(), ..Default::default() };
        Config::update(&path, |c| c.set_profile(" office lan ", settings.clone())).unwrap();
        let config = Config::update(&path, |c| {
            c.notice_dismissed = true;
            c.last_profile = "office lan".into();
            c.last = Some(settings.clone());
            c.set_port_list("mine", "80,9000-9010", "")
        })
        .unwrap();
        assert_eq!(config.profile("office lan").unwrap(), &settings);
        assert_eq!(config.port_list("mine").unwrap(), Ports { tcp: "80,9000-9010".into(), udp: "none".into() });
        assert_eq!(config.port_list("rdp").unwrap().tcp, "3389");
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
    fn short_profiles_use_defaults_and_typos_are_reported() {
        let config: Config = toml::from_str("[profiles.home]\ntargets = \"10.0.0.0/24\"").unwrap();
        assert_eq!(config.profiles["home"].timeout_ms, ScanSettings::default().timeout_ms);
        assert!(toml::from_str::<Config>("[profiles.home]\ntimeout = 5").is_err());
    }
}
