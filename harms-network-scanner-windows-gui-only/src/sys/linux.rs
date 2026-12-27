use std::collections::HashMap;
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::{Duration, Instant};

use crate::net::{Interface, Network};
use crate::time::Time;
use crate::{Cancel, Result, SLICE, invalid};

fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

fn socket(family: i32, kind: i32, protocol: i32) -> io::Result<OwnedFd> {
    // SAFETY: a new descriptor that nothing else owns goes straight into its owner.
    unsafe { Ok(OwnedFd::from_raw_fd(checked(libc::socket(family, kind | libc::SOCK_CLOEXEC, protocol))?)) }
}

/// Room for either family, with the length that is really used.
fn native(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: all-zero is a valid sockaddr_storage, and it is large and aligned enough for both.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let length = match address {
            SocketAddr::V4(v4) => {
                let out = &mut *(&raw mut storage).cast::<libc::sockaddr_in>();
                out.sin_family = libc::AF_INET as _;
                out.sin_port = v4.port().to_be();
                out.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v6) => {
                let out = &mut *(&raw mut storage).cast::<libc::sockaddr_in6>();
                out.sin6_family = libc::AF_INET6 as _;
                out.sin6_port = v6.port().to_be();
                out.sin6_addr.s6_addr = v6.ip().octets();
                out.sin6_scope_id = v6.scope_id();
                size_of::<libc::sockaddr_in6>()
            }
        };
        (storage, length as _)
    }
}

/// Waits for the socket in short steps. `None` when stopped.
fn wait(fd: RawFd, events: i16, limit: Duration, stop: &Cancel) -> io::Result<Option<bool>> {
    let end = Instant::now() + limit;
    loop {
        if stop.is_stopped() {
            return Ok(None);
        }
        let left = end.saturating_duration_since(Instant::now()).min(SLICE);
        let mut poll = libc::pollfd { fd, events, revents: 0 };
        // SAFETY: one valid pollfd that outlives the call.
        let ready = unsafe { libc::poll(&mut poll, 1, left.as_millis().max(1) as i32) };
        if ready > 0 {
            return Ok(Some(true));
        }
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
        if Instant::now() >= end {
            return Ok(Some(false));
        }
    }
}

/// `Ok(None)` when stopped, `Err(TimedOut)` when nothing came back.
pub fn tcp_connect(
    target: SocketAddr,
    source: Option<(SocketAddr, &str)>,
    limit: Duration,
    stop: &Cancel,
) -> io::Result<Option<TcpStream>> {
    let family = if target.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
    let socket = socket(family, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0)?;
    let fd = socket.as_raw_fd();
    // SAFETY: every pointer is to a live value and is passed with its real size.
    unsafe {
        if let Some((source, device)) = source {
            // Needs rights on old kernels. The source address below still helps there.
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, device.as_ptr().cast(), device.len() as _);
            let (address, length) = native(source);
            checked(libc::bind(fd, (&raw const address).cast(), length))?;
        }
        let (address, length) = native(target);
        if let Err(error) = checked(libc::connect(fd, (&raw const address).cast(), length))
            && error.raw_os_error() != Some(libc::EINPROGRESS)
        {
            return Err(error);
        }
    }
    let stream = TcpStream::from(socket);
    match wait(fd, libc::POLLOUT, limit, stop)? {
        None => return Ok(None),
        Some(false) => return Err(io::ErrorKind::TimedOut.into()),
        Some(true) => {}
    }
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    stream.set_nonblocking(false)?;
    Ok(Some(stream))
}

fn ping_socket(v6: bool) -> io::Result<OwnedFd> {
    let (family, protocol) =
        if v6 { (libc::AF_INET6, libc::IPPROTO_ICMPV6) } else { (libc::AF_INET, libc::IPPROTO_ICMP) };
    socket(family, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, protocol)
}

/// Whether the system lets this user ping (`net.ipv4.ping_group_range`).
pub fn ping_allowed() -> bool {
    ping_socket(false).is_ok()
}

pub fn ping(target: SocketAddr, source: Option<IpAddr>, limit: Duration, stop: &Cancel) -> Option<Duration> {
    const REPLY: [u8; 2] = [0, 129];
    let v6 = target.is_ipv6();
    let socket = ping_socket(v6).ok()?;
    let fd = socket.as_raw_fd();
    // The kernel fills in the identifier and checksum, and only delivers replies to this socket.
    let mut request = [0x61u8; 40];
    request[..8].copy_from_slice(&[if v6 { 128 } else { 8 }, 0, 0, 0, 0, 0, 0, 1]);
    let started = Instant::now();
    // SAFETY: every pointer is to a live value and is passed with its real size.
    unsafe {
        if let Some(source) = source {
            let mut source = SocketAddr::new(source, 0);
            if let (SocketAddr::V6(source), SocketAddr::V6(target)) = (&mut source, target) {
                // A link-local address only means something together with its adapter.
                source.set_scope_id(target.scope_id());
            }
            let (address, length) = native(source);
            checked(libc::bind(fd, (&raw const address).cast(), length)).ok()?;
        }
        let (address, length) = native(target);
        checked(libc::connect(fd, (&raw const address).cast(), length)).ok()?;
        if libc::send(fd, request.as_ptr().cast(), request.len(), 0) < 0 {
            return None;
        }
    }
    if !wait(fd, libc::POLLIN, limit, stop).ok()?? {
        return None;
    }
    let mut reply = [0u8; 128];
    // SAFETY: the buffer is live and its real size is given.
    let length = unsafe { libc::recv(fd, reply.as_mut_ptr().cast(), reply.len(), 0) };
    (length >= 8 && reply[0] == REPLY[v6 as usize]).then(|| started.elapsed())
}

/// Linux has no call for this. Its neighbour table answers the same question afterwards.
pub fn resolve(_: IpAddr, _: Option<IpAddr>, _: u32) -> std::result::Result<Option<[u8; 6]>, u32> {
    Err(0)
}

/// IPv4 neighbours, with a MAC when ARP was answered.
pub fn neighbours() -> HashMap<Ipv4Addr, Option<[u8; 6]>> {
    parse_arp(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default())
}

/// IPv6 neighbours with the number of their adapter, and a MAC when Neighbor Discovery was answered.
pub fn neighbours6() -> Vec<(Ipv6Addr, u32, Option<[u8; 6]>)> {
    // A request for the whole table (RTM_GETNEIGH, REQUEST | DUMP), then which family.
    let mut request = [0u8; 28];
    request[..4].copy_from_slice(&28u32.to_ne_bytes());
    request[4..6].copy_from_slice(&30u16.to_ne_bytes());
    request[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
    request[16] = libc::AF_INET6 as u8;
    let mut list = Vec::new();
    let Ok(socket) = socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) else { return list };
    let fd = socket.as_raw_fd();
    // SAFETY: the request is live and passed with its real size.
    if unsafe { libc::send(fd, request.as_ptr().cast(), request.len(), 0) } < 0 {
        return list;
    }
    let mut buffer = vec![0u8; 32 * 1024];
    while let Ok(Some(true)) = wait(fd, libc::POLLIN, SLICE, &Cancel::default()) {
        // SAFETY: the buffer is live and passed with its real size.
        let length = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if length <= 0 || !parse_neighbours(&buffer[..length as usize], &mut list) {
            break;
        }
    }
    list
}

/// Reads one part of the table. Returns whether more is to come.
fn parse_neighbours(mut bytes: &[u8], list: &mut Vec<(Ipv6Addr, u32, Option<[u8; 6]>)>) -> bool {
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

fn parse_arp(text: &str) -> HashMap<Ipv4Addr, Option<[u8; 6]>> {
    const COMPLETE: u32 = 0x2;
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ip = fields.next()?.parse().ok()?;
            let flags = u32::from_str_radix(fields.nth(1)?.trim_start_matches("0x"), 16).ok()?;
            let mut mac = [0u8; 6];
            let mut parts = fields.next()?.split(':');
            for byte in &mut mac {
                *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
            }
            Some((ip, (flags & COMPLETE != 0).then_some(mac)))
        })
        .collect()
}

pub fn interfaces() -> io::Result<Vec<Interface>> {
    let gateways = parse_routes(&std::fs::read_to_string("/proc/net/route").unwrap_or_default());
    let mut list: Vec<Interface> = Vec::new();
    let mut first = std::ptr::null_mut();
    // SAFETY: getifaddrs hands out a linked list that stays valid until freeifaddrs. Addresses may be
    // null, which is checked, and are only read as the type that their family names.
    unsafe {
        checked(libc::getifaddrs(&mut first))?;
        let mut next = first;
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            let name = CStr::from_ptr(entry.ifa_name).to_string_lossy().into_owned();
            let flags = entry.ifa_flags as i32;
            let place = list.iter().position(|i| i.name == name).unwrap_or_else(|| {
                list.push(Interface {
                    index: libc::if_nametoindex(entry.ifa_name),
                    label: name.clone(),
                    device: name.clone(),
                    state: if flags & libc::IFF_RUNNING != 0 { "up" } else { "down" }.into(),
                    up: flags & libc::IFF_UP != 0 && flags & libc::IFF_RUNNING != 0,
                    loopback: flags & libc::IFF_LOOPBACK != 0,
                    gateways: gateways.iter().filter(|(n, _)| *n == name).map(|(_, ip)| (*ip).into()).collect(),
                    name,
                    ..Default::default()
                });
                list.len() - 1
            });
            let interface = &mut list[place];
            let Some(address) = entry.ifa_addr.as_ref() else { continue };
            match address.sa_family as i32 {
                libc::AF_PACKET => {
                    let link = &*entry.ifa_addr.cast::<libc::sockaddr_ll>();
                    let mac: [u8; 6] = link.sll_addr[..6].try_into().expect("six of eight");
                    interface.mac = (link.sll_halen == 6 && mac != [0; 6]).then_some(mac);
                }
                family @ (libc::AF_INET | libc::AF_INET6) => {
                    let Some(address) = read_ip(entry.ifa_addr, family) else { continue };
                    // A netmask can come with its family left empty, so use the address's.
                    let prefix = match read_ip(entry.ifa_netmask, family) {
                        Some(IpAddr::V4(mask)) => u32::from(mask).leading_ones(),
                        Some(IpAddr::V6(mask)) => u128::from(mask).leading_ones(),
                        None => {
                            if family == libc::AF_INET {
                                32
                            } else {
                                128
                            }
                        }
                    };
                    interface.networks.push(Network { address, prefix: prefix as u8 });
                }
                _ => {}
            }
        }
        libc::freeifaddrs(first);
    }
    Ok(list)
}

/// # Safety
/// `address` must be null or point to a socket address of this family.
unsafe fn read_ip(address: *const libc::sockaddr, family: i32) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // SAFETY: promised by the caller.
    unsafe {
        Some(if family == libc::AF_INET {
            Ipv4Addr::from((*address.cast::<libc::sockaddr_in>()).sin_addr.s_addr.to_ne_bytes()).into()
        } else {
            Ipv6Addr::from((*address.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr).into()
        })
    }
}

/// Default gateways from `/proc/net/route`, whose addresses are native-endian hex.
fn parse_routes(text: &str) -> Vec<(String, Ipv4Addr)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let hex = |i: usize| u32::from_str_radix(fields.get(i)?, 16).ok();
            (hex(1)? == 0 && hex(7)? == 0 && hex(2)? != 0)
                .then_some((fields[0].to_string(), Ipv4Addr::from(hex(2)?.to_ne_bytes())))
        })
        .collect()
}

/// Reverse DNS through the system resolver, which also knows the hosts file. May block for seconds.
pub fn reverse_name(ip: IpAddr) -> Option<Vec<u8>> {
    let (address, length) = native(SocketAddr::new(ip, 0));
    let mut buffer = [0u8; 1025];
    // SAFETY: address and buffer outlive the call and are passed with their real sizes.
    let result = unsafe {
        libc::getnameinfo(
            (&raw const address).cast(),
            length,
            buffer.as_mut_ptr().cast(),
            buffer.len() as _,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    };
    (result == 0).then(|| buffer.split(|b| *b == 0).next().unwrap_or_default().to_vec())
}

pub fn is_elevated() -> bool {
    // SAFETY: takes nothing and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Why a SYN scan cannot work here now, if so.
pub fn syn_problem() -> Option<&'static str> {
    (!is_elevated()).then_some("a SYN scan needs root rights; start the program with sudo, or use connect instead")
}

/// Year, month, day, hour and minute here.
pub fn local_time(time: Time) -> Option<[i64; 5]> {
    let seconds: libc::time_t = time.0.div_euclid(1000);
    // SAFETY: all-zero is a valid tm, and both pointers are to live values.
    unsafe {
        let mut out: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&seconds, &mut out).is_null() {
            return None;
        }
        Some([out.tm_year + 1900, out.tm_mon + 1, out.tm_mday, out.tm_hour, out.tm_min].map(i64::from))
    }
}

/// Every probe is an open file. Running out would make open ports look closed, so this raises the
/// limit where it can and returns how many probes fit.
pub fn room_for_probes(wanted: usize) -> usize {
    const SPARE: libc::rlim_t = 64;
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls only read or write the struct passed to them.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return wanted;
        }
        let needed = wanted as libc::rlim_t + SPARE;
        if limit.rlim_cur < needed {
            let raised = libc::rlimit { rlim_cur: needed.min(limit.rlim_max), ..limit };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit = raised;
            }
        }
    }
    wanted.min(limit.rlim_cur.saturating_sub(SPARE).max(1) as usize)
}

static PRESSED: AtomicU8 = AtomicU8::new(0);
static STOP: OnceLock<Cancel> = OnceLock::new();

/// The first Ctrl-C stops the scan, the second ends the program. Call once.
pub fn stop_on_ctrl_c(stop: &Cancel) {
    extern "C" fn pressed(_: libc::c_int) {
        // Only atomics and _exit, which are allowed inside a signal handler.
        if PRESSED.fetch_add(1, Relaxed) > 0 {
            // SAFETY: ends the process without running anything else.
            unsafe { libc::_exit(130) };
        }
        if let Some(stop) = STOP.get() {
            stop.stop();
        }
    }
    if STOP.set(stop.clone()).is_ok() {
        let handler: extern "C" fn(libc::c_int) = pressed;
        // SAFETY: the handler has the right signature and only does what handlers may do.
        unsafe { libc::signal(libc::SIGINT, handler as libc::sighandler_t) };
    }
}

/// Sends and receives whole Ethernet frames.
pub struct RawLink {
    socket: OwnedFd,
}

impl RawLink {
    pub fn open(interface: &Interface) -> Result<Self> {
        let all = (libc::ETH_P_ALL as u16).to_be();
        let socket = socket(libc::AF_PACKET, libc::SOCK_RAW, all as i32)?;
        // SAFETY: all-zero is a valid sockaddr_ll, and it is passed with its real size.
        unsafe {
            let mut address: libc::sockaddr_ll = std::mem::zeroed();
            address.sll_family = libc::AF_PACKET as _;
            address.sll_protocol = all;
            address.sll_ifindex =
                i32::try_from(interface.index).map_err(|_| invalid("this interface has no valid number"))?;
            let length = size_of::<libc::sockaddr_ll>() as _;
            checked(libc::bind(socket.as_raw_fd(), (&raw const address).cast(), length))?;
        }
        Ok(Self { socket })
    }

    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        // SAFETY: the frame is live and passed with its real size.
        let sent = unsafe { libc::send(self.socket.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
        if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// `None` when nothing arrived for a moment.
    pub fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        let fd = self.socket.as_raw_fd();
        if wait(fd, libc::POLLIN, SLICE, &Cancel::default())? != Some(true) {
            return Ok(None);
        }
        // SAFETY: the buffer is live and passed with its real size.
        let length = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if length < 0 { Err(io::Error::last_os_error()) } else { Ok(Some(length as usize)) }
    }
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
        assert!(!parse_neighbours(&all, &mut list), "the end was reached");
        let ip = |last| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last);
        assert_eq!(list, [(ip(1), 3, Some([2, 0, 0, 0, 0, 1])), (ip(2), 3, None)]);
        for length in 0..all.len() {
            parse_neighbours(&all[..length], &mut Vec::new());
        }
    }

    #[test]
    fn reads_the_kernel_tables() {
        let arp = parse_arp(
            "IP address HW type Flags HW address Mask Device\n\
             10.0.0.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n10.0.0.9 0x1 0x0 00:00:00:00:00:00 * eth0\n",
        );
        assert_eq!(arp[&Ipv4Addr::new(10, 0, 0, 1)], Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        assert_eq!(arp[&Ipv4Addr::new(10, 0, 0, 9)], None);
        let gateway = u32::from_ne_bytes([10, 0, 0, 1]);
        let routes = format!(
            "h\neth0 00000000 {gateway:08X} 0003 0 0 0 00000000 0 0 0\neth0 0000000A 00000000 1 0 0 0 00FFFFFF 0 0 0\n"
        );
        assert_eq!(parse_routes(&routes), [("eth0".to_string(), Ipv4Addr::new(10, 0, 0, 1))]);
    }
}
