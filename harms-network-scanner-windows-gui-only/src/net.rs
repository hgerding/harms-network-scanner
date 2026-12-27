//! What this computer can see and do: interfaces, routes and rights.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};

use crate::json::Json;
use crate::{Result, invalid, object, sys};

#[derive(Debug, Clone, PartialEq)]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Network {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(own), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                u32::from(own) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(own), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                u128::from(own) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    pub fn is_link_local(&self) -> bool {
        match self.address {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        }
    }
}

/// One adapter. Read fresh each time: a VPN that is down now may be up in a minute.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    /// The name a person recognises, such as "Realtek USB GbE Family Controller".
    pub label: String,
    /// The system's own name, needed to capture packets.
    pub device: String,
    pub state: String,
    pub up: bool,
    pub loopback: bool,
    pub mac: Option<[u8; 6]>,
    pub networks: Vec<Network>,
    pub gateways: Vec<IpAddr>,
    /// Carries the default route.
    pub default: bool,
    /// Guesses for display. They annotate an adapter and never hide one.
    pub notes: Vec<String>,
}

pub fn mac_text(mac: [u8; 6]) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

impl Interface {
    /// The local IPv4 block worth offering as a target, if there is one.
    pub fn suggested_target(&self) -> Option<String> {
        if self.loopback || !self.up {
            return None;
        }
        self.networks
            .iter()
            .find(|net| net.address.is_ipv4() && !net.is_link_local())
            .and_then(|net| format!("{}/{}", net.address, net.prefix).parse().ok())
            .map(|spec: crate::target::TargetSpec| spec.canonical())
    }

    /// For choosing an adapter: people know their address range better than the adapter's name.
    pub fn with_range(&self) -> String {
        let own = self.networks.first().map(|n| n.address.to_string());
        let range = self.suggested_target().or(own).unwrap_or_else(|| "no address".into());
        let internet = if self.gateways.is_empty() { "" } else { ", has a gateway" };
        format!("{} ({range}{internet})", self.name)
    }

    fn first(&self, v6: bool) -> Option<IpAddr> {
        let mut own = self.networks.iter().filter(|n| n.address.is_ipv6() == v6);
        own.clone().find(|n| !n.is_link_local()).or_else(|| own.next()).map(|n| n.address)
    }

    pub fn title(&self) -> String {
        if self.label == self.name { self.name.clone() } else { format!("{} ({})", self.name, self.label) }
    }

    fn guess(&mut self) {
        let text = format!("{} {}", self.name, self.label).to_ascii_lowercase();
        let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
        if self.loopback {
            self.notes.push("loopback".into());
        } else if has(&["tap-", "openvpn", "anyconnect", "wireguard", "vpn", "tailscale", "wg0", "tun"]) {
            self.notes.push("looks like a VPN".into());
        } else if has(&["hyper-v", "vethernet", "virtualbox", "vmware", "docker", "virbr", "veth"]) {
            self.notes.push("looks virtual".into());
        }
        if self.networks.iter().any(|n| n.address.is_ipv4() && n.is_link_local()) {
            self.notes.push("self-assigned address, no real network".into());
        }
    }
}

impl From<&Interface> for Json {
    fn from(i: &Interface) -> Self {
        object! {
            "index" => i.index,
            "name" => i.name.as_str(),
            "label" => i.label.as_str(),
            "state" => i.state.as_str(),
            "up" => i.up,
            "loopback" => i.loopback,
            "mac" => i.mac.map(mac_text),
            "networks" => i.networks.iter().map(|n| format!("{}/{}", n.address, n.prefix)).collect::<Json>(),
            "gateways" => i.gateways.iter().map(ToString::to_string).collect::<Json>(),
            "default" => i.default,
            "notes" => i.notes.iter().map(String::as_str).collect::<Json>(),
        }
    }
}

pub fn interfaces() -> Result<Vec<Interface>> {
    let mut list = sys::interfaces()?;
    // An address reserved for documentation, so the answer is the default route.
    let default = source_for(Ipv4Addr::new(192, 0, 2, 1).into());
    for interface in &mut list {
        interface.default = interface.networks.iter().any(|n| Some(n.address) == default);
        interface.guess();
    }
    list.sort_by_key(|i| (!i.default, !i.up, i.loopback, i.gateways.is_empty(), i.index));
    Ok(list)
}

/// Finds an adapter by name, by its descriptive label, or by index.
pub fn find_interface(wanted: &str, list: &[Interface]) -> Result<Interface> {
    let same = |text: &str| text.eq_ignore_ascii_case(wanted);
    list.iter()
        .find(|i| same(&i.name))
        .or_else(|| list.iter().find(|i| same(&i.label)))
        .or_else(|| list.iter().find(|i| same(&i.index.to_string())))
        .cloned()
        .ok_or_else(|| {
            let names: Vec<_> = list.iter().map(|i| i.name.as_str()).collect();
            invalid(format!("no interface called \"{wanted}\"; this computer has: {}", names.join(", ")))
        })
}

/// How probes leave this computer. Without an interface the system decides.
#[derive(Debug, Clone, Default)]
pub struct Route {
    pub interface: Option<Interface>,
}

impl Route {
    pub fn new(name: &str, list: &[Interface]) -> Result<Self> {
        if name.trim().is_empty() {
            return Ok(Self::default());
        }
        let interface = find_interface(name.trim(), list)?;
        if !interface.up {
            return Err(invalid(format!("interface \"{}\" is not up", interface.name)));
        }
        Ok(Self { interface: Some(interface) })
    }

    pub fn source(&self, v6: bool) -> Option<IpAddr> {
        self.interface.as_ref().and_then(|i| i.first(v6))
    }

    /// Adds the zone that link-local IPv6 addresses need and `IpAddr` cannot carry.
    pub fn address(&self, ip: IpAddr, port: u16) -> SocketAddr {
        match (ip, &self.interface) {
            (IpAddr::V6(v6), Some(i)) if v6.is_unicast_link_local() => SocketAddrV6::new(v6, port, 0, i.index).into(),
            _ => SocketAddr::new(ip, port),
        }
    }

    /// Where to bind before sending to `ip`: nothing without a chosen interface.
    pub fn origin(&self, ip: IpAddr) -> std::io::Result<Option<SocketAddr>> {
        let Some(interface) = &self.interface else { return Ok(None) };
        let source = interface.first(ip.is_ipv6()).ok_or_else(|| {
            let family = if ip.is_ipv6() { "IPv6" } else { "IPv4" };
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("interface \"{}\" has no {family} address", interface.name),
            )
        })?;
        Ok(Some(self.address(source, 0)))
    }
}

/// The address the system would send from. Connecting a UDP socket sends nothing.
pub fn source_for(ip: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = if ip.is_ipv6() { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((ip, 9)).ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

/// The adapter that traffic to `ip` would leave through.
pub fn outbound_interface(ip: IpAddr, list: &[Interface]) -> Option<&Interface> {
    let source = source_for(ip)?;
    list.iter().find(|i| i.networks.iter().any(|n| n.address == source))
}

pub use crate::sys::syn_problem;

pub const NPCAP_SITE: &str = "https://npcap.com";
/// What the choice of a SYN scan is called, with what it needs on this system.
pub const SYN_LABEL: &str = if cfg!(windows) { "SYN scan (requires Npcap)" } else { "SYN scan (requires root)" };
/// Said instead of starting a SYN scan that cannot work.
pub const NPCAP_MISSING: &str = "A SYN scan needs Npcap, which is not installed on this computer.\n\n\
    Npcap is a separate program. It is not included because its license does not let us pass it on with this one.\n\n\
    To use SYN scans, download the Npcap installer from https://npcap.com and run it. Then start the scan again. \
    It works by itself from then on.\n\n\
    Npcap has its own license. Please review it to see whether you're allowed to use it, especially at work: \
    https://github.com/nmap/npcap/blob/master/LICENSE\n\n\
    Or choose Connect as the TCP method. It finds the same open ports in nearly every case and needs nothing extra.";

#[derive(Debug, Clone)]
pub struct Capabilities {
    pub elevated: bool,
    pub ping: bool,
    pub notes: Vec<String>,
}

/// Works out once what will and will not function, so nothing fails silently.
pub fn capabilities() -> Capabilities {
    let (elevated, ping) = (sys::is_elevated(), sys::ping_allowed());
    let mut notes = Vec::new();
    if !ping {
        notes.push("ping is not allowed here, so discovery relies on ARP and TCP".to_string());
    }
    if syn_problem().is_some() {
        let needs = if cfg!(windows) { "Npcap, which is not installed" } else { "root rights" };
        notes.push(format!("SYN scanning needs {needs}. See \"SYN scan\" in the guide"));
    }
    Capabilities { elevated, ping, notes }
}

/// What to leave out so that a scan does not touch the router or firewall that connects the network.
/// Some firewalls block a computer that scans them, and then it has no internet or network at all.
/// Looks at the named adapter, or without a name at the one that is used by default.
pub fn gateway_to_leave_out(list: &[Interface], adapter: &str) -> String {
    let chosen = list.iter().find(|i| if adapter.is_empty() { i.default } else { i.name == adapter });
    let own = |i: &Interface, ip: &IpAddr| ip.is_ipv4() && i.networks.iter().any(|n| n.contains(*ip));
    let gateways = chosen.iter().flat_map(|i| i.gateways.iter().filter(|ip| own(i, ip)));
    gateways.map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_follows_the_prefix() {
        let net = |text: &str, prefix| Network { address: text.parse().unwrap(), prefix };
        assert!(net("10.0.0.5", 23).contains("10.0.1.255".parse().unwrap()));
        assert!(!net("10.0.0.5", 24).contains("10.0.1.1".parse().unwrap()));
        assert!(net("10.0.0.5", 0).contains("8.8.8.8".parse().unwrap()));
        assert!(net("fe80::1", 64).contains("fe80::99".parse().unwrap()));
        assert!(!net("fe80::1", 64).contains("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn loopback_is_found_with_its_network() {
        let list = interfaces().unwrap();
        let own = list.iter().find(|i| i.loopback).expect("no loopback");
        assert!(own.networks.contains(&Network { address: Ipv4Addr::LOCALHOST.into(), prefix: 8 }), "{own:?}");
        assert!(find_interface("no such adapter", &list).is_err());
    }

    #[test]
    fn only_a_gateway_in_the_own_network_is_left_out() {
        let mut list = interfaces().unwrap();
        list.truncate(1);
        list[0].name = "lan".into();
        list[0].default = true;
        list[0].networks = vec![Network { address: "10.0.0.5".parse().unwrap(), prefix: 24 }];
        list[0].gateways = ["10.0.0.1", "10.9.9.9", "fe80::1"].map(|g| g.parse().unwrap()).to_vec();
        assert_eq!(gateway_to_leave_out(&list, ""), "10.0.0.1");
        assert_eq!(gateway_to_leave_out(&list, "lan"), "10.0.0.1");
        assert_eq!(gateway_to_leave_out(&list, "vpn"), "");
    }
}
