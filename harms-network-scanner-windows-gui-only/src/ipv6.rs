//! Finds the IPv6 devices on the local network. Such a network has too many addresses to try them all,
//! so this asks everybody at once and then reads which neighbours the system has learned about.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use crate::net::{Interface, mac_text};
use crate::{Cancel, Result, invalid, sys};

/// All devices on this network.
const EVERYBODY: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const MDNS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// For SSDP and for WS-Discovery, on different ports.
const DISCOVERY: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xc);

const ROUNDS: usize = 3;
const ROUND: Duration = Duration::from_millis(1200);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    pub ip: Ipv6Addr,
    pub mac: String,
}

/// The adapter to look on: the one with this name, or without a name the one that is used by default.
pub fn adapter<'a>(name: &str, list: &'a [Interface]) -> Result<&'a Interface> {
    let chosen = list.iter().find(|i| if name.is_empty() { i.default } else { i.name == name });
    let chosen = chosen.ok_or_else(|| {
        invalid(
            "choose the network adapter to look on: under \"Send from\" in the window, or with -i on the command line",
        )
    })?;
    if !chosen.up {
        return Err(invalid(format!("the network adapter \"{}\" is not connected", chosen.name)));
    }
    if own_address(chosen).is_none() {
        return Err(invalid(format!(
            "the network adapter \"{}\" has no IPv6 address, so IPv6 is probably turned off there",
            chosen.name
        )));
    }
    Ok(chosen)
}

fn own_address(interface: &Interface) -> Option<Ipv6Addr> {
    interface.networks.iter().find_map(|n| match n.address {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => Some(ip),
        _ => None,
    })
}

/// Every IPv6 address that answered on this adapter's network, sorted by device. Takes about four
/// seconds, and on Windows a few more.
pub fn find(interface: &Interface, stop: &Cancel) -> Result<Vec<Neighbour>> {
    if !sys::ping_allowed() {
        return Err(invalid("this user may not ping, which this needs; see net.ipv4.ping_group_range"));
    }
    let own = own_address(interface).ok_or_else(|| invalid("this adapter has no IPv6 address"))?;
    let to = |ip, port| SocketAddrV6::new(ip, port, 0, interface.index);
    let socket = UdpSocket::bind(to(own, 0))?;
    // An answer makes the other side ask for this computer's MAC address, and in that question it tells
    // its own. So what the answers say does not matter.
    let own: IpAddr = own.into();
    let others = interface.networks.iter().filter(|n| n.address.is_ipv6() && n.address != own && n.prefix < 128);
    // Devices answer with the same kind of address as the one that asks.
    let sources: Vec<_> = [own].into_iter().chain(others.map(|n| n.address)).collect();
    for round in 0..ROUNDS {
        if stop.is_stopped() {
            break;
        }
        let end = Instant::now() + ROUND;
        for (ip, port, question) in questions() {
            // Some networks refuse one kind of question, and the others still work.
            let _ = socket.send_to(&question, to(ip, port));
        }
        sys::ping(to(EVERYBODY, 0).into(), Some(sources[round % sources.len()]), ROUND, stop);
        stop.sleep(end.saturating_duration_since(Instant::now()));
    }
    let known = sys::neighbours6()
        .into_iter()
        .filter(|(ip, index, _)| *index == interface.index && !interface.networks.iter().any(|n| n.address == *ip));
    let known: Vec<_> = known.filter_map(|(ip, _, mac)| Some((ip, mac?))).collect();
    let mut found = still_there(known, interface.index);
    // The link-local address first: every device has one, and it seldom changes.
    found.sort_by_key(|(ip, mac)| (*mac, !ip.is_unicast_link_local(), *ip));
    Ok(found.into_iter().map(|(ip, mac)| Neighbour { ip, mac: mac_text(mac) }).collect())
}

/// Leaves out what the system only remembers. Linux has no call for this, and a scan finds out there.
fn still_there(known: Vec<(Ipv6Addr, [u8; 6])>, index: u32) -> Vec<(Ipv6Addr, [u8; 6])> {
    const AT_ONCE: usize = 32;
    if !cfg!(windows) {
        return known;
    }
    let ask = |ip: Ipv6Addr| sys::resolve(ip.into(), None, index);
    known
        .chunks(AT_ONCE)
        .flat_map(|some| {
            std::thread::scope(|scope| {
                let asked: Vec<_> = some.iter().map(|entry| (entry, scope.spawn(|| ask(entry.0)))).collect();
                let present = asked.into_iter().filter_map(|((ip, mac), answer)| match answer.join() {
                    Ok(Some(answer)) => answer.map(|mac| (*ip, mac)),
                    _ => Some((*ip, *mac)),
                });
                present.collect::<Vec<_>>()
            })
        })
        .collect()
}

/// One address for each device, for the list of targets.
pub fn one_each(found: &[Neighbour]) -> Vec<Ipv6Addr> {
    let mut devices = BTreeMap::new();
    for neighbour in found {
        devices.entry(&neighbour.mac).or_insert(neighbour.ip);
    }
    devices.into_values().collect()
}

/// Between them these are answered by most Windows and Apple computers, printers, phones and players.
fn questions() -> [(Ipv6Addr, u16, Vec<u8>); 3] {
    // Which services are there? With the wish to get the answer directly.
    let services = b"\0\0\0\0\0\x01\0\0\0\0\0\0\x09_services\x07_dns-sd\x04_udp\x05local\0\0\x0c\x80\x01".to_vec();
    let players =
        "M-SEARCH * HTTP/1.1\r\nHOST: [FF02::C]:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
    // Devices answer each number once.
    let number = RandomState::new().hash_one(0) as u128 | (RandomState::new().hash_one(1) as u128) << 64;
    let hex = format!("{number:032x}");
    let id = [&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]].join("-");
    let windows = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
         xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
         xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><s:Header>\
         <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>\
         <a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>\
         <a:MessageID>urn:uuid:{id}</a:MessageID></s:Header><s:Body><d:Probe/></s:Body></s:Envelope>"
    );
    [(MDNS, 5353, services), (DISCOVERY, 1900, players.into()), (DISCOVERY, 3702, windows.into())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_device_gives_one_address() {
        let entry = |ip: &str, mac: &str| Neighbour { ip: ip.parse().unwrap(), mac: mac.into() };
        let found = [entry("fe80::1", "02:01"), entry("2001:db8::1", "02:01"), entry("fe80::2", "02:02")];
        assert_eq!(one_each(&found), [found[0].ip, found[2].ip]);
    }

    #[test]
    fn an_adapter_without_ipv6_is_refused() {
        let mut one = Interface { name: "lan".into(), up: true, default: true, ..Default::default() };
        assert!(adapter("", std::slice::from_ref(&one)).unwrap_err().to_string().contains("no IPv6 address"));
        one.networks.push(crate::net::Network { address: "fe80::5".parse().unwrap(), prefix: 64 });
        assert_eq!(adapter("lan", &[one]).unwrap().name, "lan");
        assert!(adapter("other", &[]).is_err());
    }
}
