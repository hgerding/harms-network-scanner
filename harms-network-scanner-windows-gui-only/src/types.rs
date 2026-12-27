use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::json::Json;
use crate::time::Time;
use crate::{Error, invalid, object};

/// An enum whose stored, printed and parsed forms are the same readable word.
macro_rules! word_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $word:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name { $($(#[$vmeta])* $variant),+ }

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

        impl From<$name> for Json {
            fn from(value: $name) -> Self {
                value.as_str().into()
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(text: &str) -> Result<Self, Error> {
                match text {
                    $($word => Ok($name::$variant),)+
                    _ => Err(invalid(format!("\"{text}\" is not one of: {}", [$($word),+].join(", ")))),
                }
            }
        }
    };
}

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
#[derive(Debug, Clone, PartialEq)]
pub struct ScanSettings {
    pub targets: String,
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
    pub interface: String,
    /// The person's own label for the network, because private ranges repeat between sites.
    pub site: String,
    /// Address, contact and other notes about the site, for the person only.
    pub notes: String,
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
            notes: String::new(),
        }
    }
}

/// The settings plus the facts that shaped a result, stored with each scan.
#[derive(Debug, Clone, PartialEq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRun {
    pub proto: Proto,
    pub start: u16,
    pub end: u16,
    pub state: PortState,
    pub service: Option<String>,
    pub banner: Option<String>,
}

impl PortRun {
    pub fn label(&self) -> String {
        crate::report::ports_label(self.start, self.end, self.proto)
    }

    pub fn len(&self) -> usize {
        (self.end - self.start) as usize + 1
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq)]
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

#[derive(Debug, Clone, Copy, Default, PartialEq)]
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

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub id: i64,
    pub name: String,
    pub site: String,
    pub targets: String,
    pub started_at: Time,
    pub finished_at: Option<Time>,
    pub status: ScanStatus,
    pub trigger: String,
    pub hosts: u64,
    pub alive: u64,
    pub open: u64,
    /// Chosen as the scan to compare later ones of the same target with.
    pub original: bool,
}

#[derive(Debug, Clone)]
pub struct ScanRecord {
    pub summary: ScanSummary,
    pub snapshot: Snapshot,
    pub results: Vec<HostReport>,
}

impl ScanSettings {
    pub fn to_json(&self) -> Json {
        object! {
            "targets" => self.targets.as_str(),
            "exclude" => self.exclude.as_str(),
            "tcp" => self.tcp.as_str(),
            "udp" => self.udp.as_str(),
            "technique" => self.technique,
            "discovery" => self.discovery,
            "scan_unknown" => self.scan_unknown,
            "concurrency" => self.concurrency,
            "timeout_ms" => self.timeout_ms,
            "retries" => self.retries,
            "rate" => self.rate,
            "banners" => self.banners,
            "resolve_names" => self.resolve_names,
            "interface" => self.interface.as_str(),
            "site" => self.site.as_str(),
            "notes" => self.notes.as_str(),
        }
    }

    /// Missing fields keep their defaults. Unknown ones are refused, because they are usually typos.
    pub fn from_json(json: &Json) -> Result<Self, String> {
        let Json::Object(fields) = json else { return Err("expected scan settings in { }".into()) };
        let mut s = Self::default();
        for (name, value) in fields {
            let wrong = |wanted: &str| format!("\"{name}\" must be {wanted}");
            let text = || value.as_str().map(str::to_string).ok_or_else(|| wrong("text"));
            let yes_no = || value.as_bool().ok_or_else(|| wrong("true or false"));
            let number = || value.as_u64().ok_or_else(|| wrong("a whole number"));
            let small = || number().and_then(|n| u32::try_from(n).map_err(|_| wrong("a smaller number")));
            match name.as_str() {
                "targets" => s.targets = text()?,
                "exclude" => s.exclude = text()?,
                "tcp" => s.tcp = text()?,
                "udp" => s.udp = text()?,
                "technique" => s.technique = text()?.parse().map_err(|e: Error| e.to_string())?,
                "discovery" => s.discovery = text()?.parse().map_err(|e: Error| e.to_string())?,
                "scan_unknown" => s.scan_unknown = yes_no()?,
                "concurrency" => s.concurrency = small()? as usize,
                "timeout_ms" => s.timeout_ms = number()?,
                "retries" => s.retries = small()?,
                "rate" => s.rate = small()?,
                "banners" => s.banners = yes_no()?,
                "resolve_names" => s.resolve_names = yes_no()?,
                "interface" => s.interface = text()?,
                "site" => s.site = text()?,
                "notes" => s.notes = text()?,
                _ => return Err(format!("\"{name}\" is not a scan setting")),
            }
        }
        Ok(s)
    }
}

impl Snapshot {
    pub fn to_json(&self) -> Json {
        object! {
            "settings" => self.settings.to_json(),
            "tcp_ports" => self.tcp_ports.as_str(),
            "udp_ports" => self.udp_ports.as_str(),
            "outbound" => self.outbound.clone(),
            "elevated" => self.elevated,
            "version" => self.version.as_str(),
        }
    }

    pub fn from_json(json: &Json) -> Result<Self, String> {
        let text = |name: &str| json.get(name).and_then(Json::as_str).map(str::to_string);
        Ok(Self {
            settings: ScanSettings::from_json(json.get("settings").ok_or("no settings")?)?,
            tcp_ports: text("tcp_ports").ok_or("no tcp_ports")?,
            udp_ports: text("udp_ports").ok_or("no udp_ports")?,
            outbound: text("outbound"),
            elevated: json.get("elevated").and_then(Json::as_bool).unwrap_or_default(),
            version: text("version").unwrap_or_default(),
        })
    }
}

impl From<&PortRun> for Json {
    fn from(run: &PortRun) -> Self {
        object! {
            "proto" => run.proto, "start" => run.start, "end" => run.end, "state" => run.state,
            "service" => run.service.clone(), "banner" => run.banner.clone(),
        }
    }
}

impl From<&HostReport> for Json {
    fn from(host: &HostReport) -> Self {
        object! {
            "ip" => host.ip.to_string(),
            "hostname" => host.hostname.clone(),
            "liveness" => host.liveness,
            "reason" => host.reason.as_str(),
            "latency_ms" => host.latency_ms,
            "mac" => host.mac.clone(),
            "complete" => host.complete,
            "ports" => host.ports.iter().collect::<Json>(),
        }
    }
}

impl From<&ScanSummary> for Json {
    fn from(s: &ScanSummary) -> Self {
        object! {
            "id" => s.id,
            "name" => s.name.as_str(),
            "site" => s.site.as_str(),
            "targets" => s.targets.as_str(),
            "started_at" => s.started_at.stored(),
            "finished_at" => s.finished_at.map(Time::stored),
            "status" => s.status,
            "trigger" => s.trigger.as_str(),
            "hosts" => s.hosts,
            "alive" => s.alive,
            "open" => s.open,
            "original" => s.original,
        }
    }
}

impl From<&ScanRecord> for Json {
    fn from(scan: &ScanRecord) -> Self {
        let mut json = Json::from(&scan.summary);
        if let Json::Object(fields) = &mut json {
            fields.push(("snapshot".into(), scan.snapshot.to_json()));
            fields.push(("results".into(), scan.results.iter().collect()));
        }
        json
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_survive_json_and_typos_are_reported() {
        let settings =
            ScanSettings { targets: "10.0.0.0/24\nnas".into(), rate: 7, banners: false, ..Default::default() };
        assert_eq!(ScanSettings::from_json(&settings.to_json()).as_ref(), Ok(&settings));
        let short = Json::parse("{\"targets\": \"10.0.0.1\"}").unwrap();
        assert_eq!(ScanSettings::from_json(&short).unwrap().timeout_ms, 1000);
        for bad in ["{\"timeout\": 5}", "{\"retries\": -1}", "{\"technique\": \"magic\"}", "[]"] {
            assert!(ScanSettings::from_json(&Json::parse(bad).unwrap()).is_err(), "{bad}");
        }
    }
}
