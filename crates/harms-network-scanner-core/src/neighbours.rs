//! The devices on the local network as the system knows them, by ARP and by its IPv6 counterpart,
//! Neighbor Discovery.

use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};
use std::time::Duration;

/// An IPv6 neighbour, the number of the adapter it is behind, and its MAC when it answered.
pub type Entry = (Ipv6Addr, u32, Option<[u8; 6]>);

pub fn mac_text(mac: [u8; 6]) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

#[cfg(target_os = "linux")]
mod system {
    use std::io::{Read, Write};

    use socket2::{Domain, Protocol, Socket, Type};

    use super::*;

    pub fn table() -> Vec<Entry> {
        // A request for the whole table (RTM_GETNEIGH, REQUEST | DUMP), then which family.
        let mut request = [0u8; 28];
        request[..4].copy_from_slice(&28u32.to_ne_bytes());
        request[4..6].copy_from_slice(&30u16.to_ne_bytes());
        request[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        request[16] = libc::AF_INET6 as u8;
        let mut list = Vec::new();
        let mut buffer = vec![0u8; 32 * 1024];
        let kind = Protocol::from(libc::NETLINK_ROUTE);
        let Ok(mut socket) = Socket::new(Domain::from(libc::AF_NETLINK), Type::RAW, Some(kind)) else { return list };
        if socket.set_read_timeout(Some(Duration::from_millis(200))).is_err() || socket.write(&request).is_err() {
            return list;
        }
        while let Ok(length) = socket.read(&mut buffer) {
            if length == 0 || !super::parse(&buffer[..length], &mut list) {
                break;
            }
        }
        list
    }
}

/// Reads one part of the table. Returns whether more is to come.
#[cfg(any(target_os = "linux", test))]
fn parse(mut bytes: &[u8], list: &mut Vec<Entry>) -> bool {
    const NEIGHBOUR: u16 = 28;
    const HEADERS: usize = 16 + 12;
    const INCOMPLETE_OR_FAILED: u16 = 0x01 | 0x20;
    fn read<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
        bytes.get(at..at + N)?.try_into().ok()
    }
    // Each message and each attribute starts with its length and is filled up to four bytes.
    while let (Some(length), Some(kind)) = (read(bytes, 0), read(bytes, 4)) {
        let length = u32::from_ne_bytes(length) as usize;
        if u16::from_ne_bytes(kind) != NEIGHBOUR || length < HEADERS || length > bytes.len() {
            return false;
        }
        let message = &bytes[..length];
        let index = i32::from_ne_bytes(read(message, 20).unwrap_or_default());
        let state = u16::from_ne_bytes(read(message, 24).unwrap_or_default());
        let (mut ip, mut mac) = (None, None);
        let mut rest = &message[HEADERS..];
        while let (Some(length), Some(kind)) = (read(rest, 0), read(rest, 2)) {
            let length = u16::from_ne_bytes(length) as usize;
            match u16::from_ne_bytes(kind) {
                1 if length == 20 => ip = read::<16>(rest, 4).map(Ipv6Addr::from),
                2 if length == 10 => mac = read::<6>(rest, 4),
                _ => {}
            }
            rest = rest.get(length.max(4).next_multiple_of(4)..).unwrap_or_default();
        }
        if let Some(ip) = ip.filter(|ip| !ip.is_multicast()) {
            list.push((ip, index as u32, mac.filter(|mac| state & INCOMPLETE_OR_FAILED == 0 && *mac != [0; 6])));
        }
        bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    true
}

#[cfg(windows)]
mod system {
    use std::net::SocketAddr;

    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, ICMPV6_ECHO_REPLY_LH, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle,
        MIB_IPNET_ROW2, MIB_IPNET_TABLE2, ResolveIpNetEntry2, SendARP,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, NlnsIncomplete, NlnsUnreachable, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_STORAGE,
    };

    use super::*;

    fn number(ip: Option<IpAddr>) -> u32 {
        match ip {
            Some(IpAddr::V4(ip)) => u32::from_ne_bytes(ip.octets()),
            _ => 0,
        }
    }

    fn native(address: SocketAddr) -> (SOCKADDR_STORAGE, i32) {
        // SAFETY: all-zero is a valid SOCKADDR_STORAGE, and it is large and aligned enough for both.
        unsafe {
            let mut storage: SOCKADDR_STORAGE = std::mem::zeroed();
            let length = match address {
                SocketAddr::V4(v4) => {
                    let out = &mut *(&raw mut storage).cast::<SOCKADDR_IN>();
                    out.sin_family = AF_INET;
                    out.sin_port = v4.port().to_be();
                    out.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
                    size_of::<SOCKADDR_IN>()
                }
                SocketAddr::V6(v6) => {
                    let out = &mut *(&raw mut storage).cast::<SOCKADDR_IN6>();
                    out.sin6_family = AF_INET6;
                    out.sin6_port = v6.port().to_be();
                    out.sin6_addr.u.Byte = v6.ip().octets();
                    out.Anonymous.sin6_scope_id = v6.scope_id();
                    size_of::<SOCKADDR_IN6>()
                }
            };
            (storage, length as i32)
        }
    }

    /// IPv6 neighbours with the number of their adapter, and a MAC when Neighbor Discovery was answered.
    pub fn table() -> Vec<Entry> {
        let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        // SAFETY: on success the table has as many rows as it says, and stays valid until it is freed. The
        // rows are IPv6 because only those were asked for.
        unsafe {
            if GetIpNetTable2(AF_INET6, &mut table) != 0 || table.is_null() {
                return Vec::new();
            }
            let rows = std::slice::from_raw_parts((&raw const (*table).Table).cast(), (*table).NumEntries as usize);
            let list = rows.iter().filter_map(|row: &MIB_IPNET_ROW2| {
                let ip = Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte);
                let mac: [u8; 6] = row.PhysicalAddress[..6].try_into().ok()?;
                let known = row.State != NlnsUnreachable && row.State != NlnsIncomplete;
                let good = known && row.PhysicalAddressLength == 6 && mac != [0; 6];
                (!ip.is_multicast()).then_some((ip, row.InterfaceIndex, good.then_some(mac)))
            });
            let list = list.collect();
            FreeMibTable(table.cast());
            list
        }
    }

    /// For a link-local target the zone says which adapter.
    pub fn ping6(target: SocketAddr, source: Option<IpAddr>, limit: Duration) -> Option<Duration> {
        const DATA: [u8; 32] = [0x61; 32];
        let mut buffer = [0u64; 32];
        let (from, _) = native(SocketAddr::new(source.unwrap_or(Ipv6Addr::UNSPECIFIED.into()), 0));
        let (to, _) = native(target);
        // SAFETY: as in `ping`. Both addresses are IPv6 and live.
        unsafe {
            let handle = Icmp6CreateFile();
            if handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let replies = Icmp6SendEcho2(
                handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                (&raw const from).cast(),
                (&raw const to).cast(),
                DATA.as_ptr().cast(),
                DATA.len() as u16,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                limit.as_millis() as u32,
            );
            let reply = (replies > 0).then(|| buffer.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>().read());
            IcmpCloseHandle(handle);
            reply.filter(|r| r.Status == 0).map(|r| Duration::from_millis(r.RoundTripTime as u64))
        }
    }

    /// Asks who has this address: by ARP for IPv4, by Neighbor Discovery for IPv6. `Ok(None)` when nobody
    /// answered, and the number of the error when Windows could not ask. Blocks for a few seconds.
    pub fn resolve(ip: IpAddr, source: Option<IpAddr>, interface: u32) -> Result<Option<[u8; 6]>, u32> {
        const NO_ERROR: u32 = 0;
        const ERROR_GEN_FAILURE: u32 = 31;
        const ERROR_BAD_NET_NAME: u32 = 67;
        // SendARP may answer from the system's table, where a host that has just gone stays for a while.
        // This call drops that entry and asks again.
        // SAFETY: all-zero is a valid row, and the row outlives the call. No source address is given.
        let (code, row) = unsafe {
            let mut row: MIB_IPNET_ROW2 = std::mem::zeroed();
            match ip {
                IpAddr::V4(_) => {
                    row.Address.Ipv4.sin_family = AF_INET;
                    row.Address.Ipv4.sin_addr.S_un.S_addr = number(Some(ip));
                }
                IpAddr::V6(v6) => {
                    row.Address.Ipv6.sin6_family = AF_INET6;
                    row.Address.Ipv6.sin6_addr.u.Byte = v6.octets();
                }
            }
            row.InterfaceIndex = interface;
            (ResolveIpNetEntry2(&mut row, std::ptr::null()), row)
        };
        match code {
            NO_ERROR if row.PhysicalAddressLength == 6 && row.PhysicalAddress[..6] != [0; 6] => {
                return Ok(row.PhysicalAddress[..6].try_into().ok());
            }
            ERROR_GEN_FAILURE | ERROR_BAD_NET_NAME => return Ok(None),
            _ if ip.is_ipv6() => return Err(code),
            _ => {}
        }
        let mut mac = [0u8; 6];
        let mut length = 6u32;
        // SAFETY: the buffer has the length passed, and both outlive the call.
        match unsafe { SendARP(number(Some(ip)), number(source), mac.as_mut_ptr().cast(), &mut length) } {
            NO_ERROR if length == 6 && mac != [0; 6] => Ok(Some(mac)),
            ERROR_GEN_FAILURE | ERROR_BAD_NET_NAME => Ok(None),
            error => Err(error),
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "freebsd"))]
mod system {
    use super::*;

    pub fn table() -> Vec<Entry> {
        let v6 = |ip| if let IpAddr::V6(ip) = ip { Some(ip) } else { None };
        crate::bsd::table(true).into_iter().filter_map(|(ip, index, mac)| Some((v6(ip)?, index, mac))).collect()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "openbsd", target_os = "freebsd", windows)))]
mod system {
    pub fn table() -> Vec<super::Entry> {
        Vec::new()
    }
}

pub use system::*;

/// Only Windows has a call for this. The table answers the same question afterwards.
#[cfg(not(windows))]
pub fn resolve(_: IpAddr, _: Option<IpAddr>, _: u32) -> Result<Option<[u8; 6]>, u32> {
    Err(0)
}

/// Sends a ping to a group of devices. Who answers shows in the table.
#[cfg(windows)]
pub fn ping_all(source: IpAddr, group: SocketAddrV6, limit: Duration) -> crate::Result<()> {
    ping6(group.into(), Some(source), limit);
    Ok(())
}

/// Sends a ping to a group of devices. Who answers shows in the table.
#[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
pub fn ping_all(_: IpAddr, group: SocketAddrV6, limit: Duration) -> crate::Result<()> {
    // Only this program may ping without root rights. It waits for all answers.
    let (program, limit_is) = if cfg!(target_os = "openbsd") { ("/sbin/ping6", "-w") } else { ("/sbin/ping", "-t") };
    let mut ping = std::process::Command::new(program);
    ping.args(["-n", "-q", "-c", "1", limit_is, &limit.as_secs().max(1).to_string()]);
    ping.arg(format!("{}%{}", group.ip(), group.scope_id())).stdin(std::process::Stdio::null()).output()?;
    Ok(())
}

/// Sends a ping to a group of devices. Who answers shows in the table.
#[cfg(not(any(windows, target_os = "openbsd", target_os = "freebsd")))]
pub fn ping_all(source: IpAddr, group: SocketAddrV6, _: Duration) -> crate::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    let IpAddr::V6(source) = source else { return Ok(()) };
    // The system fills in the identifier and checksum.
    let mut request = [0x61u8; 40];
    request[..8].copy_from_slice(&[128, 0, 0, 0, 0, 0, 0, 1]);
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6))
        .map_err(|_| crate::invalid("this user may not ping, which this needs; see net.ipv4.ping_group_range"))?;
    socket.bind(&SocketAddrV6::new(source, 0, 0, group.scope_id()).into())?;
    socket.send_to(&request, &group.into()).map_err(|error| match crate::net::refused_by_macos(&error) {
        true => crate::invalid(crate::net::REFUSED_BY_MACOS),
        false => error.into(),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_ipv6_neighbours() {
        let entry = |state: u8, last: u8| {
            let mut m = vec![0u8; 28];
            m[..4].copy_from_slice(&60u32.to_ne_bytes());
            m[4..6].copy_from_slice(&28u16.to_ne_bytes());
            m[20..24].copy_from_slice(&3i32.to_ne_bytes());
            m[24..26].copy_from_slice(&(state as u16).to_ne_bytes());
            m.extend([20u16.to_ne_bytes(), 1u16.to_ne_bytes()].concat());
            m.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]);
            m.extend([10u16.to_ne_bytes(), 2u16.to_ne_bytes()].concat());
            m.extend([2, 0, 0, 0, 0, last, 0, 0]);
            m
        };
        let done = [20u32.to_ne_bytes().as_slice(), &3u16.to_ne_bytes(), &[0; 14]].concat();
        let all = [entry(0x02, 1), entry(0x20, 2), done].concat();
        let mut list = Vec::new();
        assert!(!parse(&all, &mut list), "the end was reached");
        let ip = |last| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last);
        assert_eq!(list, [(ip(1), 3, Some([2, 0, 0, 0, 0, 1])), (ip(2), 3, None)]);
        for length in 0..all.len() {
            parse(&all[..length], &mut Vec::new());
        }
    }
}
