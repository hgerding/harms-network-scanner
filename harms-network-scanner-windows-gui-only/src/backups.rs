//! Copies that are made before something is cleared, erased or replaced. They stand beside the file
//! they came from, such as `scans-backup-2026-12-27.db`.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::settings::Paths;
use crate::time::Time;
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Scans,
    Settings,
}

impl Kind {
    pub fn title(self) -> &'static str {
        match self {
            Self::Scans => "saved scans",
            Self::Settings => "settings",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Backup {
    pub kind: Kind,
    pub path: PathBuf,
    pub made: SystemTime,
    pub bytes: u64,
}

impl Backup {
    pub fn name(&self) -> String {
        self.path.file_name().unwrap_or_default().to_string_lossy().into_owned()
    }

    pub fn size(&self) -> String {
        if self.bytes < 1_000_000 {
            format!("{} KB", self.bytes.div_ceil(1000))
        } else {
            format!("{:.1} MB", self.bytes as f64 / 1e6)
        }
    }

    pub fn delete(&self) -> Result<()> {
        Ok(std::fs::remove_file(&self.path)?)
    }
}

fn parts(path: &Path) -> (String, String) {
    let text = |part: Option<&std::ffi::OsStr>| part.unwrap_or_default().to_string_lossy().into_owned();
    (format!("{}-backup-", text(path.file_stem())), format!(".{}", text(path.extension())))
}

/// A free name for a new backup of this file.
pub fn new_name(path: &Path) -> PathBuf {
    let (start, end) = parts(path);
    let day: String = Time::now().local().chars().take(10).collect();
    let name = |number: u32| {
        let number = if number == 1 { String::new() } else { format!("-{number}") };
        path.with_file_name(format!("{start}{day}{number}{end}"))
    };
    (1..).map(name).find(|name| !name.exists()).expect("numbers do not run out")
}

/// The backups in the folders of the program, newest first.
pub fn list(paths: &Paths) -> Result<Vec<Backup>> {
    let mut found = Vec::new();
    for (kind, path) in [(Kind::Scans, &paths.database), (Kind::Settings, &paths.settings)] {
        let (start, end) = parts(path);
        let files = match std::fs::read_dir(path.parent().unwrap_or(Path::new("."))) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            files => files?,
        };
        for file in files {
            let file = file?;
            let name = file.file_name().to_string_lossy().into_owned();
            let about = file.metadata()?;
            if name.starts_with(&start) && name.ends_with(&end) && about.is_file() {
                found.push(Backup { kind, path: file.path(), made: about.modified()?, bytes: about.len() });
            }
        }
    }
    found.sort_by(|a, b| b.made.cmp(&a.made).then_with(|| b.path.cmp(&a.path)));
    Ok(found)
}

pub fn find(paths: &Paths, name: &str) -> Result<Backup> {
    let found = list(paths)?.into_iter().find(|b| b.name() == name);
    found.ok_or_else(|| Error::NotFound(format!("backup \"{name}\"")))
}
