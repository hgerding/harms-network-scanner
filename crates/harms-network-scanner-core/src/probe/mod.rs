//! One probe of one port. Each technique is a `PortScanner`; the engine does not know which it has.

pub mod connect;
pub mod syn;
pub mod udp;

use std::io;
use std::net::IpAddr;

use futures::future::BoxFuture;

use crate::PortState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub state: PortState,
    pub banner: Option<String>,
}

impl From<PortState> for Answer {
    fn from(state: PortState) -> Self {
        Self { state, banner: None }
    }
}

pub trait PortScanner: Send + Sync {
    /// An error means this computer could not send the probe, which says nothing about the port.
    fn probe(&self, ip: IpAddr, port: u16) -> BoxFuture<'_, io::Result<Answer>>;
}

/// Sorts a failed connection into an answer about the port, or a problem on this side.
pub fn classify(error: io::Error) -> io::Result<PortState> {
    use io::ErrorKind::*;
    match error.kind() {
        ConnectionRefused | ConnectionReset | ConnectionAborted => Ok(PortState::Closed),
        TimedOut | HostUnreachable | NetworkUnreachable | PermissionDenied | NetworkDown => Ok(PortState::Timeout),
        // Windows says this about a remote address it will not talk to, such as a network address.
        AddrNotAvailable if cfg!(windows) => Ok(PortState::Timeout),
        // macOS and OpenBSD say this when nobody answered ARP.
        #[cfg(unix)]
        _ if error.raw_os_error() == Some(libc::EHOSTDOWN) => Ok(PortState::Timeout),
        _ => Err(error),
    }
}

/// Characters that nobody sees, among them those that turn the direction of the text around them.
pub(crate) fn invisible(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// A note of a person, which may have lines.
pub fn clean_lines(text: &str) -> String {
    let lines = text.lines().map(|line| {
        line.chars().filter(|c| !invisible(*c)).map(|c| if c.is_control() { ' ' } else { c }).collect::<String>()
    });
    lines.collect::<Vec<_>>().join("\n").trim().to_string()
}

/// Printable, single-line and short, whatever the other side sent.
pub fn clean(raw: &[u8]) -> Option<String> {
    let text: String = String::from_utf8_lossy(raw)
        .chars()
        .filter(|c| !invisible(*c))
        .map(|c| if c.is_control() || c == '\u{fffd}' { ' ' } else { c })
        .collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (!text.is_empty()).then(|| text.chars().take(200).collect())
}
