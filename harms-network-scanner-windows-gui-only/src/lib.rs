//! Scanning, storage and comparison. This library knows nothing about any user interface.

pub mod backups;
pub mod check;
pub mod compare;
mod db;
mod discover;
pub mod engine;
pub mod ipv6;
pub mod json;
pub mod kind;
pub mod makers;
pub mod net;
pub mod plan;
pub mod ports;
mod probe;
mod raw;
pub mod report;
pub mod runner;
pub mod services;
pub mod settings;
pub mod store;
pub mod sys;
pub mod target;
pub mod time;
pub mod types;
pub mod ways;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

pub use types::*;

pub const APP_NAME: &str = "harms-network-scanner-windows-gui-only";
pub const DISPLAY_NAME: &str = "Harms Network Scanner Windows GUI Only";
pub const NOTICE: &str = "Scan only networks you own or have written permission to test.";
/// The terms in short, for places where the whole license does not fit.
pub const TERMS: &str = "Copyright (C) 2026 hgerding. Free software under the GNU Affero General Public \
    License, version 3 or later. It comes without any warranty. See the file LICENSE.";
/// Where to donate. With a link here the window shows a button for it. The README and the guide say
/// "A link for them will follow here", so put it there too.
pub const DONATE: Option<&str> = None;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Invalid(String),
    Lookup { name: String, reason: String },
    Io(std::io::Error),
    Database(String),
    Settings(String),
    NotFound(String),
    Update(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(text) => f.write_str(text),
            Self::Lookup { name, reason } => write!(f, "could not look up \"{name}\": {reason}"),
            Self::Io(error) => write!(f, "system error: {error}"),
            Self::Database(text) => write!(f, "history error: {text}"),
            Self::Settings(text) => write!(f, "settings file error: {text}"),
            Self::Update(text) => f.write_str(text),
            Self::NotFound(what) => write!(f, "{what} not found"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

/// A stop button that can be shared between threads.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn stop(&self) {
        self.0.store(true, Relaxed);
    }

    pub fn is_stopped(&self) -> bool {
        self.0.load(Relaxed)
    }

    /// Sleeps, but wakes soon after a stop.
    pub(crate) fn sleep(&self, time: Duration) {
        let end = Instant::now() + time;
        while !self.is_stopped() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            std::thread::sleep(left.min(SLICE));
        }
    }
}

/// Waits are cut into pieces this long, so that a stop never takes longer.
pub(crate) const SLICE: Duration = Duration::from_millis(100);
