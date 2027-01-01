//! Scanning, storage and comparison logic. This crate knows nothing about any user interface.

pub mod backups;
#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "freebsd", test))]
mod bsd;
pub mod certificate;
pub mod check;
pub mod compare;
pub mod config;
pub mod connector;
mod discover;
pub mod engine;
pub mod export;
pub mod history;
pub mod ipv6;
pub mod kind;
mod link;
pub mod locked;
pub mod makers;
mod neighbours;
pub mod net;
pub mod plan;
pub mod ports;
mod probe;
pub mod report;
pub mod runner;
pub mod services;
pub mod store;
pub mod target;
pub mod tools;
pub mod types;
pub mod ways;
mod zip;

pub use types::*;

pub const APP_NAME: &str = "harms-network-scanner";
/// The number of this version. Saved scans keep it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DISPLAY_NAME: &str = "Harm's Network Scanner";
/// Who is behind the program, for the first box and the About panel. The guide says it too.
pub const AUTHOR: &str = "Harm Gerding";
pub const COMPANY: &str = "Hearthstone Consulting and Development Ltd.";
pub const COMPANY_SITE: &str = "https://www.hstone.com/";
pub const NOTICE: &str = "Scan only networks you own or have written permission to test.";
/// The terms in short, for places where the whole license does not fit.
pub const TERMS: &str = "Copyright (C) 2026 hgerding. Free software under the GNU Affero General Public \
    License, version 3 or later. It comes without any warranty. See the file LICENSE.";
/// Where to donate. With a link here the window shows a button for it. The README and the guide say
/// "A link for them will follow here", so put it there too.
pub const DONATE: Option<&str> = None;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("could not look up \"{name}\": {reason}")]
    Lookup { name: String, reason: String },
    #[error("network error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("stored data could not be read: {0}")]
    Json(#[from] serde_json::Error),
    #[error("settings file error: {0}")]
    Config(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("this file has a password; ask the sender for it")]
    Locked,
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}
