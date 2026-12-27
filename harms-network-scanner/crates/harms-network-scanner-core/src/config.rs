//! Preferences and profiles, in a TOML file people can edit. Scan results live elsewhere.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::{APP_NAME, Error, Result, ScanSettings, invalid};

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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub notice_dismissed: bool,
    /// Hide devices without an open port in the results.
    pub only_open: bool,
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

    pub fn profile(&self, name: &str) -> Result<&ScanSettings> {
        self.profiles.get(name).ok_or_else(|| Error::NotFound(format!("profile \"{name}\"")))
    }

    pub fn set_profile(&mut self, name: &str, settings: ScanSettings) -> Result<()> {
        let name = name.trim();
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(invalid("a profile needs a name"));
        }
        self.profiles.insert(name.to_string(), settings);
        Ok(())
    }

    pub fn remove_profile(&mut self, name: &str) -> Result<()> {
        self.profiles.remove(name).map(|_| ()).ok_or_else(|| Error::NotFound(format!("profile \"{name}\"")))
    }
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
            Ok(())
        })
        .unwrap();
        assert_eq!(config.profile("office lan").unwrap(), &settings);
        assert_eq!(Config::load(&path).unwrap(), config);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn short_profiles_use_defaults_and_typos_are_reported() {
        let config: Config = toml::from_str("[profiles.home]\ntargets = \"10.0.0.0/24\"").unwrap();
        assert_eq!(config.profiles["home"].timeout_ms, ScanSettings::default().timeout_ms);
        assert!(toml::from_str::<Config>("[profiles.home]\ntimeout = 5").is_err());
    }
}
