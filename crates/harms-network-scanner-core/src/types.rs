use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Error, invalid};

/// An enum whose stored, printed and parsed forms are the same readable word.
macro_rules! word_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $word:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[non_exhaustive]
        pub enum $name { $($(#[$vmeta])* #[serde(rename = $word)] $variant),+ }

        impl $name {
            pub const ALL: &[$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $word),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.pad(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(text: &str) -> std::result::Result<Self, Error> {
                match text {
                    $($word => Ok($name::$variant),)+
                    _ => Err(invalid(format!("\"{text}\" is not one of: {}", [$($word),+].join(", ")))),
                }
            }
        }
    };
}

pub(crate) use word_enum;

word_enum!(Proto { Tcp = "tcp", Udp = "udp" });

word_enum!(
    /// `Timeout` means no usable answer. For TCP that usually means a firewall dropped the probe;
    /// for UDP it can also be an open port that stayed silent.
    PortState { Open = "open", Closed = "closed", Timeout = "timeout" }
);

word_enum!(
    /// `Unknown` is not `Down`: nothing answered, and nothing proved the host is absent.
    Liveness { Alive = "alive", Down = "down", Unknown = "unknown" }
);

word_enum!(Technique {
    /// A normal connection. Needs no special rights.
    Connect = "connect",
    /// Half-open scan with hand-made packets. Needs Npcap on Windows and root on Linux.
    Syn = "syn",
});

word_enum!(Discovery {
    /// ARP on the local segment, ping and TCP-ping, whatever works without elevation.
    Auto = "auto",
    /// ARP only. Finds devices that block everything else, on the local segment.
    Arp = "arp",
    /// TCP-ping only.
    Tcp = "tcp",
    /// Skip discovery and scan every address.
    Off = "off",
});

word_enum!(ScanStatus {
    Running = "running",
    Complete = "complete",
    Cancelled = "cancelled",
    Failed = "failed",
    /// The program went away before it could finish the record.
    Interrupted = "interrupted",
});

/// Everything the person chose. Saved in profiles, and copied into every scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanSettings {
    pub targets: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub exclude: String,
    pub tcp: String,
    pub udp: String,
    pub technique: Technique,
    pub discovery: Discovery,
    /// Port-scan hosts whose liveness is unknown. Turning it off is faster and misses silent hosts.
    pub scan_unknown: bool,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub retries: u32,
    /// Probes per second. Zero means no limit.
    pub rate: u32,
    pub banners: bool,
    pub resolve_names: bool,
    /// Name of the interface to send from. Empty lets the system route.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interface: String,
    /// The person's own label for the network, because private ranges repeat between sites.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub site: String,
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            targets: String::new(),
            exclude: String::new(),
            tcp: "quick".into(),
            udp: "none".into(),
            technique: Technique::Connect,
            discovery: Discovery::Auto,
            scan_unknown: true,
            concurrency: 256,
            timeout_ms: 1000,
            retries: 1,
            rate: 0,
            banners: true,
            resolve_names: true,
            interface: String::new(),
            site: String::new(),
        }
    }
}

/// The settings plus the facts that shaped a result, stored with each scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub settings: ScanSettings,
    /// Port lists after names such as `common` are expanded, so they stay true if the list changes.
    pub tcp_ports: String,
    pub udp_ports: String,
    /// The interface the traffic left through, as far as the system could say.
    pub outbound: Option<String>,
    pub elevated: bool,
    pub version: String,
}

/// A run of neighbouring ports that share one state. Open ports are always a run of one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRun {
    pub proto: Proto,
    pub start: u16,
    pub end: u16,
    pub state: PortState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

impl PortRun {
    pub fn label(&self) -> String {
        if self.start == self.end {
            format!("{}/{}", self.start, self.proto)
        } else {
            format!("{}-{}/{}", self.start, self.end, self.proto)
        }
    }

    pub fn len(&self) -> usize {
        (self.end - self.start) as usize + 1
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostReport {
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub liveness: Liveness,
    /// What the liveness is based on.
    pub reason: String,
    pub latency_ms: Option<f64>,
    pub mac: Option<String>,
    /// False when the scan was stopped before every port of this host was probed.
    pub complete: bool,
    pub ports: Vec<PortRun>,
}

impl HostReport {
    pub fn open(&self) -> impl Iterator<Item = &PortRun> {
        self.ports.iter().filter(|run| run.state == PortState::Open)
    }

    pub fn count(&self, state: PortState) -> usize {
        self.ports.iter().filter(|run| run.state == state).map(PortRun::len).sum()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Progress {
    pub hosts_total: u64,
    pub hosts_done: u64,
    pub alive: u64,
    pub unknown: u64,
    /// Shrinks when hosts turn out to be down, because their ports are never probed.
    pub probes_total: u64,
    pub probes_done: u64,
    pub open: u64,
}

impl Progress {
    pub fn fraction(&self) -> f64 {
        // Each host counts as one unit beside its probes, so discovery-only scans move too.
        let total = self.hosts_total + self.probes_total;
        if total == 0 { 1.0 } else { (self.hosts_done + self.probes_done) as f64 / total as f64 }
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ScanEvent {
    Open { ip: IpAddr, port: PortRun },
    Host(HostReport),
    Progress(Progress),
    Warning(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub id: i64,
    pub name: String,
    pub site: String,
    /// Whose scan it is, when it was imported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    pub targets: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: ScanStatus,
    pub trigger: String,
    pub hosts: u64,
    pub alive: u64,
    pub open: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanRecord {
    #[serde(flatten)]
    pub summary: ScanSummary,
    pub snapshot: Snapshot,
    pub results: Vec<HostReport>,
    /// What a person asked about its devices afterwards, and kept.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<crate::tools::Check>,
}
