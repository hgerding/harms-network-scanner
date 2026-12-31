//! A best guess at what kind of device answered, from what the scan already knows. It sends nothing.

use std::fmt;

use crate::makers::Makers;
use crate::types::{HostReport, Liveness, Proto};

const PRINTER: &str = "Printer";
const CAMERA: &str = "Camera or video recorder";
const PHONE: &str = "Desk phone (VoIP)";
const WINDOWS: &str = "Windows computer";
const LINUX: &str = "Linux computer or device";
const APPLE: &str = "Mac computer";
const IPHONE: &str = "iPhone or iPad";
const ANDROID: &str = "Android phone or tablet";
const STORAGE: &str = "Network storage (NAS)";
const NETWORK: &str = "Router, switch or access point";
const VIRTUAL: &str = "Virtual machine";
const PLAYER: &str = "TV, speaker or streaming box";
const HOME: &str = "Smart-home device";
const CONSOLE: &str = "Game console";
const COMPUTER: &str = "Computer";
const SERVER: &str = "Server for virtual machines";

/// What devices say in their greeting. These are the surest signs, because the device itself says so.
const GREETINGS: &[(&str, &str)] = &[
    ("openssh_for_windows", WINDOWS),
    ("microsoft", WINDOWS),
    ("raspbian", "Raspberry Pi"),
    ("rosssh", NETWORK),
    ("mikrotik", NETWORK),
    ("cisco", NETWORK),
    ("synology", STORAGE),
    ("qnap", STORAGE),
    ("jetdirect", PRINTER),
    ("printer", PRINTER),
    ("ubuntu", LINUX),
    ("debian", LINUX),
    ("dropbear", "Small Linux device, such as a router or camera"),
];

/// Ports that hardly anything else uses. The first one that is open decides.
const PORTS: &[(u16, &str)] = &[
    (9100, PRINTER),
    (515, PRINTER),
    (62078, IPHONE),
    (8006, SERVER),
    (902, SERVER),
    (554, CAMERA),
    (37777, CAMERA),
    (5060, PHONE),
    (1400, PLAYER),
    (8009, PLAYER),
    (8291, NETWORK),
    (135, WINDOWS),
    (3389, WINDOWS),
    (548, "Mac computer or network storage (NAS)"),
];

/// How names begin that devices come with.
const NAMES: &[(&str, &str)] = &[
    ("desktop-", WINDOWS),
    ("laptop-", WINDOWS),
    ("win-", WINDOWS),
    ("iphone", IPHONE),
    ("ipad", IPHONE),
    ("macbook", APPLE),
    ("imac", APPLE),
    ("mac-mini", APPLE),
    ("android", ANDROID),
    ("galaxy-", ANDROID),
    ("pixel-", ANDROID),
    ("raspberrypi", "Raspberry Pi"),
    ("brn", PRINTER),
    ("brw", PRINTER),
    ("npi", PRINTER),
    ("epson", PRINTER),
    ("diskstation", STORAGE),
    ("chromecast", PLAYER),
    ("roku", PLAYER),
];

/// How the names of makers begin that make mostly one kind of thing.
const MAKERS: &[(&str, &str)] = &[
    ("brother industries", PRINTER),
    ("canon", PRINTER),
    ("seiko epson", PRINTER),
    ("lexmark", PRINTER),
    ("xerox", PRINTER),
    ("kyocera document", PRINTER),
    ("ricoh", PRINTER),
    ("konica minolta", PRINTER),
    ("zebra technologies", "Label printer or barcode scanner"),
    ("hangzhou hikvision", CAMERA),
    ("zhejiang dahua", CAMERA),
    ("axis communications", CAMERA),
    ("reolink", CAMERA),
    ("amcrest", CAMERA),
    ("hanwha vision", CAMERA),
    ("wyze", CAMERA),
    ("yealink", PHONE),
    ("polycom", PHONE),
    ("grandstream", PHONE),
    ("snom", PHONE),
    ("synology", STORAGE),
    ("qnap", STORAGE),
    ("western digital", STORAGE),
    ("ubiquiti", "Router, access point or camera"),
    ("tp-link", "Router, access point or smart plug"),
    ("routerboard", NETWORK),
    ("cisco", NETWORK),
    ("netgear", NETWORK),
    ("juniper networks", NETWORK),
    ("fortinet", NETWORK),
    ("sonicwall", NETWORK),
    ("ruckus", NETWORK),
    ("d-link", NETWORK),
    ("zyxel", NETWORK),
    ("watchguard technologies", NETWORK),
    ("palo alto networks", NETWORK),
    ("check point", NETWORK),
    ("hewlett packard enterprise", "Server, switch or access point"),
    ("espressif", HOME),
    ("tuya", HOME),
    ("shelly", HOME),
    ("signify", HOME),
    ("philips lighting", HOME),
    ("ecobee", HOME),
    ("lutron", HOME),
    ("sonos", PLAYER),
    ("roku", PLAYER),
    ("vizio", PLAYER),
    ("lg electronics", PLAYER),
    ("amazon technologies", "Amazon device, such as an Echo or Fire TV"),
    ("google", "Google device, such as a speaker, camera or phone"),
    ("nest labs", "Google device, such as a speaker, camera or phone"),
    ("apple", "Apple device"),
    ("samsung electronics", "Samsung phone, tablet or TV"),
    ("huawei device", ANDROID),
    ("oneplus", ANDROID),
    ("motorola mobility", ANDROID),
    ("vmware", VIRTUAL),
    ("proxmox", VIRTUAL),
    ("pcs systemtechnik", VIRTUAL),
    ("microsoft", "Windows computer or virtual machine"),
    ("nintendo", CONSOLE),
    ("sony interactive", CONSOLE),
    ("raspberry pi", "Raspberry Pi"),
    ("super micro", "Server"),
    ("american power", "Battery backup (UPS)"),
    ("intel", COMPUTER),
    ("dell", COMPUTER),
    ("lenovo", COMPUTER),
    ("micro-star", COMPUTER),
    ("giga-byte", COMPUTER),
    ("asrock", COMPUTER),
    ("asustek", "Computer or router"),
    ("hp inc", "Computer or printer"),
    ("hewlett packard", "Computer or printer"),
];

/// A guess, and what it is based on.
#[derive(Debug, Clone, PartialEq)]
pub struct Kind {
    pub what: &'static str,
    /// Empty when there is nothing to doubt.
    pub why: String,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.why.as_str() {
            "" => f.write_str(self.what),
            why => write!(f, "{}, probably ({why})", self.what),
        }
    }
}

/// `None` when nothing points to one kind.
pub fn kind_of(host: &HostReport, makers: &Makers) -> Option<Kind> {
    let open = |port: u16| host.open().any(|run| run.proto == Proto::Tcp && (run.start..=run.end).contains(&port));
    let guess = |what, why: String| Some(Kind { what, why });
    if host.liveness != Liveness::Alive && host.open().next().is_none() {
        return None;
    }
    if host.reason.starts_with("this computer") {
        return guess("This computer", String::new());
    }
    for run in host.open() {
        let greeting = run.banner.as_deref().unwrap_or_default().to_lowercase();
        if let Some((_, what)) = GREETINGS.iter().find(|(word, _)| greeting.contains(word)) {
            return guess(what, format!("says so on port {}", run.start));
        }
    }
    if let Some((port, what)) = PORTS.iter().find(|(port, _)| open(*port)) {
        return guess(what, format!("port {port} is open"));
    }
    let name = host.hostname.as_deref().unwrap_or_default().to_lowercase();
    if let Some((_, what)) = NAMES.iter().find(|(start, _)| name.starts_with(start)) {
        return guess(what, "by its name".into());
    }
    let maker = host.mac.as_deref().map(|mac| makers.of(mac).to_lowercase()).unwrap_or_default();
    if let Some((_, what)) = MAKERS.iter().find(|(start, _)| maker.starts_with(start)) {
        return guess(what, "by the maker of its adapter".into());
    }
    match (open(445), open(22)) {
        (true, true) => guess("Network storage or Linux computer", "ports 22 and 445 are open".into()),
        (true, false) => guess(WINDOWS, "port 445 is open".into()),
        _ if open(53) => guess("Router or name server", "port 53 is open".into()),
        _ if open(23) => guess(NETWORK, "port 23 is open".into()),
        (false, true) => guess("Linux computer or network device", "port 22 is open".into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PortRun, PortState};

    fn host(mac: &str, name: &str, ports: &[(u16, &str)]) -> HostReport {
        let run = |(port, banner): &(u16, &str)| PortRun {
            proto: Proto::Tcp,
            start: *port,
            end: *port,
            state: PortState::Open,
            service: None,
            banner: (!banner.is_empty()).then(|| banner.to_string()),
        };
        HostReport {
            ip: "10.0.0.5".parse().unwrap(),
            hostname: (!name.is_empty()).then(|| name.to_string()),
            liveness: Liveness::Alive,
            reason: "answered ARP".into(),
            latency_ms: None,
            mac: (!mac.is_empty()).then(|| mac.to_string()),
            complete: true,
            ports: ports.iter().map(run).collect(),
        }
    }

    #[test]
    fn the_surest_sign_decides() {
        let makers = Makers::load(std::path::Path::new("/nowhere"));
        let told = |mac, name, ports: &[(u16, &str)]| {
            kind_of(&host(mac, name, ports), &makers).map(|k| k.to_string()).unwrap_or_default()
        };
        assert_eq!(told("", "", &[(80, ""), (9100, "")]), "Printer, probably (port 9100 is open)");
        assert_eq!(
            told("b8:27:eb:12:34:56", "", &[(22, "SSH-2.0-OpenSSH_9.2p1 Debian-2")]),
            "Linux computer or device, probably (says so on port 22)"
        );
        assert_eq!(told("b8:27:eb:12:34:56", "", &[]), "Raspberry Pi, probably (by the maker of its adapter)");
        assert_eq!(told("00:11:32:12:34:56", "DESKTOP-A1", &[]), "Windows computer, probably (by its name)");
        assert_eq!(
            told("00:11:32:12:34:56", "", &[(445, "")]),
            "Network storage (NAS), probably (by the maker of its adapter)"
        );
        assert_eq!(told("02:00:00:00:00:01", "", &[(80, "")]), "");
        let own = HostReport { reason: "this computer".into(), ..host("", "", &[(135, "")]) };
        assert_eq!(kind_of(&own, &makers).unwrap().to_string(), "This computer");
        let silent = HostReport { liveness: Liveness::Down, ..host("b8:27:eb:12:34:56", "", &[]) };
        assert_eq!(kind_of(&silent, &makers), None);
    }

    /// A maker whose name IEEE writes differently would never match.
    #[test]
    fn every_maker_is_in_the_list() {
        let list = include_str!("../data/makers.txt").to_lowercase();
        let absent = |start: &&str| !list.lines().any(|line| line.starts_with(start));
        let absent: Vec<_> = MAKERS.iter().map(|m| m.0).filter(absent).collect();
        assert!(absent.is_empty(), "{absent:?}");
    }
}
