//! The folder in which the browser behind the window keeps its own files. Nothing of a person is in it.
//!
//! On Windows the browser is a program of its own (WebView2), which can stay behind or get stuck. Whoever asks for
//! the same folder then waits for it without end, and the window never appears. So each window gets a folder that
//! nobody uses, and one in which the window did not open the last time starts empty.

use std::fs::{File, TryLockError};
use std::io::Result;
use std::path::{Path, PathBuf};

const MOST: u32 = 50;
/// Only in a folder in which the window did open the last time.
const WORKED: &str = "worked";
/// WebView2 has this file to itself for as long as it runs.
const IN_USE: &str = "EBWebView/lockfile";

pub struct Folder {
    pub path: PathBuf,
    /// Held for as long as this program runs.
    _taken: Option<File>,
}

impl Folder {
    /// The first one that is free, in the folder with the data.
    pub fn find(data: &Path) -> Result<Self> {
        let mut last = None;
        for number in 1..=MOST {
            let name = if number == 1 { "window".into() } else { format!("window-{number}") };
            match Self::take(data, &name) {
                Ok(Some(folder)) => return Ok(folder),
                Ok(None) => {}
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("too many windows are open")))
    }

    /// `None` when another window has it, or a browser that stayed behind.
    fn take(data: &Path, name: &str) -> Result<Option<Self>> {
        let path = data.join(name);
        // Windows does not lock a file that is only open to add to it.
        let lock = data.join(format!("{name}.lock"));
        let taken = File::options().read(true).write(true).create(true).truncate(false).open(lock)?;
        let taken = match taken.try_lock() {
            Ok(()) => Some(taken),
            Err(TryLockError::WouldBlock) => return Ok(None),
            // Some network drives cannot lock. The next look is enough there.
            Err(TryLockError::Error(_)) => None,
        };
        if path.exists() {
            let browser = path.join(IN_USE);
            if browser.exists() && std::fs::remove_file(browser).is_err() {
                return Ok(None);
            }
            // Windows renames no folder in which a file is in use.
            let aside = data.join(format!("{name}.old"));
            let _ = std::fs::remove_dir_all(&aside);
            if aside.exists() || std::fs::rename(&path, &aside).is_err() {
                return Ok(None);
            }
            if std::fs::remove_file(aside.join(WORKED)).is_ok() {
                std::fs::rename(&aside, &path)?;
            } else {
                // What cannot be deleted now is deleted the next time.
                let _ = std::fs::remove_dir_all(&aside);
            }
        }
        std::fs::create_dir_all(&path)?;
        Ok(Some(Self { path, _taken: taken }))
    }

    pub fn works(&self) -> Works {
        Works(self.path.join(WORKED))
    }
}

#[derive(Clone)]
pub struct Works(PathBuf);

impl Works {
    /// The window is there, so this folder is good for the next time too.
    pub fn remember(&self) {
        let _ = std::fs::write(&self.0, "");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_never_gets_a_folder_that_is_in_use_or_did_not_work() {
        let data = std::env::temp_dir().join(format!("hns-browser-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&data).unwrap();
        let first = Folder::find(&data).unwrap();
        std::fs::write(first.path.join("kept"), "").unwrap();
        let second = Folder::find(&data).unwrap();
        assert_eq!((first.path.clone(), second.path.clone()), (data.join("window"), data.join("window-2")));
        first.works().remember();
        drop(first);
        let again = Folder::find(&data).unwrap();
        assert!(again.path == data.join("window") && again.path.join("kept").exists());
        // This time the window did not open.
        drop(again);
        let fresh = Folder::find(&data).unwrap();
        assert!(fresh.path == data.join("window") && !fresh.path.join("kept").exists());
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // A browser that stayed behind has its file to itself.
            std::fs::create_dir_all(fresh.path.join("EBWebView")).unwrap();
            let open = File::options()
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(fresh.path.join(IN_USE))
                .unwrap();
            fresh.works().remember();
            drop(fresh);
            // The second window is still there.
            assert_eq!(Folder::find(&data).unwrap().path, data.join("window-3"));
            drop(open);
        }
        #[cfg(not(windows))]
        drop(fresh);
        drop(second);
        std::fs::remove_dir_all(data).unwrap();
    }
}
