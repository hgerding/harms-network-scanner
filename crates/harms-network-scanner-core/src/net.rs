//! What this computer can see and do: interfaces, routes, elevation and the neighbour table.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

use serde::Serialize;

use crate::{Result, invalid};

#[derive(Debug, Clone, PartialEq, Serialize)]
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

    /// The first and the last address, which stand for the network and for all of its devices together, so
    /// no device has them. A /31 (RFC 3021) and a /32 have no such addresses, and neither has IPv6.
    pub fn ends(&self) -> Option<[Ipv4Addr; 2]> {
        let IpAddr::V4(own) = self.address else { return None };
        if !(1..=30).contains(&self.prefix) {
            return None;
        }
        let mask = u32::MAX << (32 - self.prefix as u32);
        let (first, last) = (u32::from(own) & mask, u32::from(own) | !mask);
        Some([first.into(), last.into()])
    }

    pub fn is_link_local(&self) -> bool {
        match self.address {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        }
    }
}

/// One adapter. Read fresh each time: a VPN that is down now may be up in a minute.
#[derive(Default, Debug, Clone, PartialEq, Serialize)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    /// The name that programs use. On Windows it is a long number in braces.
    #[serde(skip)]
    pub device: String,
    /// The name a person recognises, such as "Realtek USB GbE Family Controller".
    pub label: String,
    pub state: String,
    pub up: bool,
    pub loopback: bool,
    pub mac: Option<String>,
    pub networks: Vec<Network>,
    pub gateways: Vec<IpAddr>,
    #[serde(skip)]
    pub gateway_mac: Option<[u8; 6]>,
    /// Carries the default route.
    pub default: bool,
    /// Guesses for display. They annotate an adapter and never hide one.
    pub notes: Vec<String>,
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

    /// The block to scan when this adapter is chosen. Some VPNs give a computer one address and no
    /// network around it, and scanning only itself is not what anyone means by choosing them.
    pub fn own_network(&self) -> Option<String> {
        self.suggested_target().filter(|target| target.contains('/'))
    }

    /// What to fill in when this adapter is chosen: its network. A VPN that gives only one address gets the
    /// private block around it, which is a guess. Around a public address are other people's computers.
    pub fn target(&self) -> Option<String> {
        self.own_network().or_else(|| {
            let address = self.suggested_target()?;
            let IpAddr::V4(v4) = address.parse().ok()? else { return None };
            let [a, b, c, _] = v4.octets();
            Some(if v4.is_private() { format!("{a}.{b}.{c}.0/24") } else { address })
        })
    }

    /// For choosing an adapter: people know their address range better than the adapter's name.
    pub fn with_range(&self) -> String {
        let own = self.networks.first().map(|n| n.address.to_string());
        let range = self.suggested_target().or(own).unwrap_or_else(|| "no address".into());
        let internet = if self.gateways.is_empty() { "" } else { ", has a gateway" };
        format!("{} ({range}{internet})", self.name)
    }

    pub(crate) fn first(&self, v6: bool) -> Option<IpAddr> {
        let mut own = self.networks.iter().filter(|n| n.address.is_ipv6() == v6);
        own.clone().find(|n| !n.is_link_local()).or_else(|| own.next()).map(|n| n.address)
    }
}

pub fn interfaces() -> Vec<Interface> {
    let mut list: Vec<Interface> = netdev::get_interfaces().into_iter().map(convert).collect();
    list.sort_by_key(|i| (!i.default, !i.up, i.loopback, i.gateways.is_empty(), i.index));
    list
}

fn convert(raw: netdev::Interface) -> Interface {
    let label = raw
        .description
        .clone()
        .or_else(|| raw.friendly_name.clone())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| raw.name.clone());
    let networks: Vec<Network> = raw
        .ipv4
        .iter()
        .map(|n| Network { address: IpAddr::V4(n.addr()), prefix: n.prefix_len() })
        .chain(raw.ipv6.iter().map(|n| Network { address: IpAddr::V6(n.addr()), prefix: n.prefix_len() }))
        .collect();

    let mut notes = Vec::new();
    let text = format!("{} {label}", raw.name).to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if raw.is_loopback() {
        notes.push("loopback".to_string());
    } else if has(&["tap-", "openvpn", "anyconnect", "wireguard", "vpn", "tailscale", "wg0", "tun"]) {
        notes.push("looks like a VPN".into());
    } else if has(&["hyper-v", "vethernet", "virtualbox", "vmware", "docker", "virbr", "veth"]) {
        notes.push("looks virtual".into());
    }
    if networks.iter().any(|n| n.address.is_ipv4() && n.is_link_local()) {
        notes.push("self-assigned address, no real network".into());
    }

    let gateway = raw.gateway.as_ref();
    // macOS lists "fe80::" for each of its own tunnels, which is no address of a router.
    let is_address = |ip: &&Ipv6Addr| **ip != Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);
    Interface {
        index: raw.index,
        name: raw.friendly_name.clone().filter(|_| cfg!(windows)).unwrap_or_else(|| raw.name.clone()),
        device: raw.name.clone(),
        label,
        state: raw.oper_state().to_string().to_ascii_lowercase(),
        up: raw.is_up() && raw.is_running(),
        loopback: raw.is_loopback(),
        mac: raw.mac_addr.map(|mac| mac.to_string()).filter(|mac| mac != "00:00:00:00:00:00"),
        networks,
        gateways: gateway
            .map(|g| {
                g.ipv4
                    .iter()
                    .map(|ip| IpAddr::V4(*ip))
                    .chain(g.ipv6.iter().filter(is_address).map(|ip| IpAddr::V6(*ip)))
                    .collect()
            })
            .unwrap_or_default(),
        gateway_mac: gateway.map(|g| g.mac_addr.octets()).filter(|mac| *mac != [0; 6]),
        default: raw.default,
        notes,
    }
}

/// Finds an adapter by name, by its descriptive label, or by index.
pub fn find_interface(wanted: &str, list: &[Interface]) -> Result<Interface> {
    matching(wanted, list).cloned().ok_or_else(|| {
        let names: Vec<_> = list.iter().map(|i| i.name.as_str()).collect();
        invalid(format!("no interface called \"{wanted}\"; this computer has: {}", names.join(", ")))
    })
}

/// The one place that decides which adapter is meant, so that a scan never leaves through one adapter while
/// the gateway of another is left out.
fn matching<'a>(wanted: &str, list: &'a [Interface]) -> Option<&'a Interface> {
    let same = |text: &str| text.eq_ignore_ascii_case(wanted.trim());
    list.iter()
        .find(|i| same(&i.name))
        .or_else(|| list.iter().find(|i| same(&i.label)))
        .or_else(|| list.iter().find(|i| same(&i.index.to_string())))
}

/// The adapter that is meant, or without a name the one that is used by default.
pub fn chosen_or_default<'a>(wanted: &str, list: &'a [Interface]) -> Option<&'a Interface> {
    if wanted.trim().is_empty() { list.iter().find(|i| i.default) } else { matching(wanted, list) }
}

/// How probes leave this computer.
#[derive(Debug, Clone, Default)]
pub struct Route {
    pub interface: Option<Interface>,
}

impl Route {
    pub fn new(name: &str, list: &[Interface]) -> Result<Self> {
        if name.trim().is_empty() {
            return Ok(Self::default());
        }
        let interface = find_interface(name, list)?;
        if !interface.up {
            return Err(invalid(format!("interface \"{}\" is not up", interface.name)));
        }
        Ok(Self { interface: Some(interface) })
    }

    pub fn source(&self, v6: bool) -> Option<IpAddr> {
        self.interface.as_ref().and_then(|i| i.first(v6))
    }

    /// Zone for link-local IPv6 addresses, which `IpAddr` cannot carry.
    pub fn scope(&self) -> u32 {
        self.interface.as_ref().map_or(0, |i| i.index)
    }

    /// Applies the chosen interface to a socket that has not been used yet. What goes wrong here is a problem
    /// of this computer, so it must not look like the same error about the other side.
    pub(crate) fn apply(&self, socket: &socket2::Socket, v6: bool) -> std::io::Result<()> {
        self.bind(socket, v6).map_err(|error| match error.kind() {
            std::io::ErrorKind::AddrNotAvailable => std::io::Error::other(error.to_string()),
            _ => error,
        })
    }

    fn bind(&self, socket: &socket2::Socket, v6: bool) -> std::io::Result<()> {
        let Some(interface) = &self.interface else { return Ok(()) };
        #[cfg(target_os = "linux")]
        {
            // Refused on old kernels without rights; the source address below still helps there.
            let _ = socket.bind_device(Some(interface.name.as_bytes()));
        }
        #[cfg(target_os = "macos")]
        {
            // The source address alone does not choose the adapter there.
            let index = std::num::NonZeroU32::new(interface.index);
            if v6 { socket.bind_device_by_index_v6(index)? } else { socket.bind_device_by_index_v4(index)? }
        }
        match interface.first(v6) {
            Some(IpAddr::V6(ip)) => {
                let scope = if ip.is_unicast_link_local() { interface.index } else { 0 };
                socket.bind(&std::net::SocketAddrV6::new(ip, 0, 0, scope).into())
            }
            Some(ip) => socket.bind(&std::net::SocketAddr::new(ip, 0).into()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("interface \"{}\" has no {} address", interface.name, if v6 { "IPv6" } else { "IPv4" }),
            )),
        }
    }
}

/// The address the system would send from. Connecting a UDP socket sends nothing.
pub fn source_for(ip: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = if ip.is_ipv6() { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((ip, 9)).ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

/// Changes when this computer moves to another network, and costs next to nothing to ask.
pub fn whereabouts() -> Option<IpAddr> {
    // An address that is set aside for examples, so the answer is about the default route.
    source_for(Ipv4Addr::new(192, 0, 2, 1).into())
}

/// The adapter that traffic to `ip` would leave through.
pub fn outbound_interface(ip: IpAddr, list: &[Interface]) -> Option<&Interface> {
    let source = source_for(ip)?;
    list.iter().find(|i| i.networks.iter().any(|n| n.address == source))
}

#[cfg(unix)]
pub fn is_elevated() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    // SAFETY: IsUserAnAdmin takes no arguments.
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(any(unix, windows)))]
pub fn is_elevated() -> bool {
    false
}

pub use crate::link::syn_problem;

pub const NPCAP_SITE: &str = "https://npcap.com";
pub const NPCAP_LICENSE: &str = "https://github.com/nmap/npcap/blob/master/LICENSE";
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

#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    pub elevated: bool,
    pub ping: bool,
    /// SYN scans can work here now.
    pub syn: bool,
    pub notes: Vec<String>,
}

/// Works out once what will and will not function, so nothing fails silently.
pub async fn capabilities() -> Capabilities {
    let elevated = is_elevated();
    let ping = crate::discover::Pinger::new(&Route::default()).available();
    let syn = syn_problem().is_none();
    let mut notes = Vec::new();
    if !ping {
        notes.push("ping is not allowed here, so discovery relies on ARP and TCP".to_string());
    }
    if !syn {
        let needs = if cfg!(windows) { "Npcap, which is not installed" } else { "root rights" };
        notes.push(format!("SYN scanning needs {needs}. See \"SYN scan\" in the guide"));
    }
    Capabilities { elevated, ping, syn, notes }
}

/// macOS asks people whether an app may reach the devices on their network. Until they agree, it says
/// "no route" at once for each of them, where a device that is not there gives "host is down".
pub(crate) fn refused_by_macos(error: &std::io::Error) -> bool {
    cfg!(target_os = "macos") && error.kind() == std::io::ErrorKind::HostUnreachable
}

pub(crate) const REFUSED_BY_MACOS: &str = "macOS does not let this program reach the local network. Allow it in \
    System Settings under Privacy & Security, Local Network, and scan again";

/// Reverse DNS through the system resolver, which also knows the hosts file. May block for seconds.
#[cfg(any(unix, windows))]
pub(crate) fn reverse_name(ip: IpAddr) -> Option<String> {
    #[cfg(unix)]
    use libc::{NI_NAMEREQD, getnameinfo};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{NI_NAMEREQD, getnameinfo};

    let address = socket2::SockAddr::from(std::net::SocketAddr::new(ip, 0));
    let mut buffer = [0u8; 1025];
    // SAFETY: the address and buffer outlive the call and their real sizes are passed with them.
    let result = unsafe {
        getnameinfo(
            address.as_ptr().cast(),
            address.len() as _,
            buffer.as_mut_ptr().cast(),
            buffer.len() as _,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as _,
        )
    };
    if result != 0 {
        return None;
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&buffer).ok()?;
    crate::probe::clean(name.to_bytes())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn reverse_name(_: IpAddr) -> Option<String> {
    None
}

/// Addresses in the system's IPv4 neighbour table, with a MAC when ARP was answered.
#[cfg(target_os = "linux")]
pub(crate) fn neighbours() -> std::collections::HashMap<Ipv4Addr, Option<String>> {
    parse_proc_arp(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default())
}

#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "freebsd"))]
pub(crate) fn neighbours() -> std::collections::HashMap<Ipv4Addr, Option<String>> {
    let v4 = |ip| if let IpAddr::V4(ip) = ip { Some(ip) } else { None };
    let known = crate::bsd::table(false).into_iter();
    known.filter_map(|(ip, _, mac)| Some((v4(ip)?, mac.map(crate::neighbours::mac_text)))).collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "openbsd", target_os = "freebsd")))]
pub(crate) fn neighbours() -> std::collections::HashMap<Ipv4Addr, Option<String>> {
    Default::default()
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_arp(text: &str) -> std::collections::HashMap<Ipv4Addr, Option<String>> {
    const COMPLETE: u32 = 0x2;
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ip = fields.next()?.parse().ok()?;
            let flags = u32::from_str_radix(fields.nth(1)?.trim_start_matches("0x"), 16).ok()?;
            let mac = fields.next()?.to_string();
            Some((ip, (flags & COMPLETE != 0).then_some(mac)))
        })
        .collect()
}

/// What to leave out so that a scan does not touch the router or firewall that connects the network.
/// Some firewalls block a computer that scans them, and then it has no internet or network at all.
/// Looks at the named adapter, or without a name at the one that is used by default.
pub fn gateway_to_leave_out(list: &[Interface], adapter: &str) -> String {
    let chosen = chosen_or_default(adapter, list);
    let own = |i: &Interface, ip: &IpAddr| ip.is_ipv4() && i.networks.iter().any(|n| n.contains(*ip));
    let gateways = chosen.iter().flat_map(|i| i.gateways.iter().filter(|ip| own(i, ip)));
    gateways.map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn network_of_an_adapter() {
        let adapter = |address: &str, prefix| {
            let networks = vec![
                Network { address: "fe80::1".parse().unwrap(), prefix: 64 },
                Network { address: address.parse().unwrap(), prefix },
                Network { address: "172.16.0.1".parse().unwrap(), prefix: 24 },
            ];
            Interface { up: true, networks, ..Default::default() }
        };
        let own = |address: &str, prefix| adapter(address, prefix).own_network();
        let target = |address: &str, prefix| adapter(address, prefix).target().unwrap();
        assert_eq!(own("10.10.0.7", 16).as_deref(), Some("10.10.0.0/16"));
        assert_eq!(own("192.168.1.7", 24).as_deref(), Some("192.168.1.0/24"));
        assert_eq!(own("100.64.0.3", 32), None);
        assert_eq!(Interface { up: true, ..Default::default() }.own_network(), None);
        assert_eq!(Interface { up: true, ..Default::default() }.target(), None);
        assert_eq!(target("10.10.0.7", 16), "10.10.0.0/16");
        assert_eq!(target("10.8.0.6", 32), "10.8.0.0/24");
        assert_eq!(target("203.0.113.9", 32), "203.0.113.9");
        assert_eq!(target("100.64.0.3", 32), "100.64.0.3");
    }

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
    fn the_ends_of_a_network_follow_its_mask() {
        let ends = |address: &str, prefix| {
            let ends = Network { address: address.parse().unwrap(), prefix }.ends();
            ends.map(|ends| ends.map(|ip| ip.to_string()).join(" "))
        };
        assert_eq!(ends("192.168.1.77", 24).as_deref(), Some("192.168.1.0 192.168.1.255"));
        assert_eq!(ends("10.0.1.5", 23).as_deref(), Some("10.0.0.0 10.0.1.255"));
        assert_eq!(ends("10.0.0.130", 26).as_deref(), Some("10.0.0.128 10.0.0.191"));
        assert_eq!(ends("10.0.0.5", 30).as_deref(), Some("10.0.0.4 10.0.0.7"));
        for (address, prefix) in [("10.0.0.4", 31), ("10.0.0.5", 32), ("10.0.0.5", 0), ("fe80::1", 64)] {
            assert_eq!(ends(address, prefix), None, "{address}/{prefix}");
        }
    }

    #[test]
    fn reads_the_linux_neighbour_table() {
        let table = parse_proc_arp(
            "IP address HW type Flags HW address Mask Device\n\
             10.0.0.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n\
             10.0.0.9 0x1 0x0 00:00:00:00:00:00 * eth0\n",
        );
        assert_eq!(table[&"10.0.0.1".parse().unwrap()].as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(table[&"10.0.0.9".parse().unwrap()], None);
    }

    #[test]
    fn loopback_is_found() {
        let list = interfaces();
        assert!(list.iter().any(|i| i.loopback), "{list:?}");
        assert!(find_interface("no such adapter", &list).is_err());
    }

    /// Two adapters, each with a gateway of its own.
    pub(crate) fn two_adapters() -> Vec<Interface> {
        let adapter = |index, name: &str, label: &str, network: &str| Interface {
            index,
            name: name.into(),
            label: label.into(),
            up: true,
            default: index == 7,
            networks: vec![Network { address: format!("{network}.5").parse().unwrap(), prefix: 24 }],
            gateways: [&format!("{network}.1"), "10.99.9.9", "fe80::1"].map(|g| g.parse().unwrap()).to_vec(),
            ..Default::default()
        };
        vec![
            adapter(7, "Ethernet 3", "Example PCIe Controller", "10.0.0"),
            adapter(12, "Wi-Fi", "Example Wireless", "10.0.1"),
        ]
    }

    #[test]
    fn only_a_gateway_in_the_own_network_is_left_out() {
        let list = two_adapters();
        for name in ["", " ", "Ethernet 3"] {
            assert_eq!(gateway_to_leave_out(&list, name), "10.0.0.1", "{name:?}");
        }
        assert_eq!(gateway_to_leave_out(&list, "vpn"), "");
    }

    #[test]
    fn the_gateway_belongs_to_the_adapter_the_scan_leaves_through() {
        let list = two_adapters();
        for name in ["Wi-Fi", "WI-FI", "wi-fi", " Wi-Fi ", "Example Wireless", "EXAMPLE wireless", "12"] {
            let route = Route::new(name, &list).unwrap();
            assert_eq!(route.interface.map(|i| i.index), Some(12), "{name:?}");
            assert_eq!(gateway_to_leave_out(&list, name), "10.0.1.1", "{name:?}");
        }
    }

    #[test]
    fn a_problem_with_the_own_adapter_is_not_an_answer() {
        let socket = || socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let mut adapter = two_adapters().remove(0);
        // Nobody has this address, which is set aside for examples.
        adapter.networks = vec![Network { address: "192.0.2.123".parse().unwrap(), prefix: 24 }];
        let mut route = Route { interface: Some(adapter) };
        assert!(crate::probe::classify(route.bind(&socket(), false).unwrap_err()).is_err() || cfg!(windows));
        assert!(crate::probe::classify(route.apply(&socket(), false).unwrap_err()).is_err());
        route.interface.as_mut().unwrap().networks.clear();
        assert!(crate::probe::classify(route.apply(&socket(), false).unwrap_err()).is_err());
    }
}
