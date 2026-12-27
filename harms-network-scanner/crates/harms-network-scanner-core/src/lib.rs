//! Scanning, storage and comparison logic. This crate knows nothing about any user interface.

pub mod backups;
pub mod compare;
pub mod config;
mod discover;
pub mod engine;
pub mod net;
pub mod plan;
pub mod ports;
mod probe;
pub mod report;
pub mod runner;
pub mod services;
pub mod store;
pub mod target;
pub mod types;

pub use types::*;

pub const APP_NAME: &str = "harms-network-scanner";
pub const DISPLAY_NAME: &str = "Harms Network Scanner";
pub const NOTICE: &str = "Scan only networks you own or have written permission to test.";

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
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}
