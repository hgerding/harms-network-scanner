use std::collections::HashMap;
use std::ffi::{OsString, c_char, c_int, c_void};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{FromRawSocket, OwnedSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::sync::{Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, FILETIME, FreeLibrary, HMODULE, INVALID_HANDLE_VALUE, SYSTEMTIME,
};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

use crate::net::{Interface, NPCAP_MISSING, NPCAP_SITE, Network};
use crate::time::Time;
use crate::{Cancel, Result, SLICE, invalid};

/// The standard library starts Windows networking the first time it makes a socket.
fn start_networking() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| drop(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))));
}

fn socket_error() -> io::Error {
    // SAFETY: takes nothing and only reads this thread's last error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

/// Room for either family, with the length that is really used.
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

/// `Ok(None)` when stopped, `Err(TimedOut)` when nothing came back.
pub fn tcp_connect(
    target: SocketAddr,
    source: Option<(SocketAddr, &str)>,
    limit: Duration,
    stop: &Cancel,
) -> io::Result<Option<TcpStream>> {
    start_networking();
    let family = if target.is_ipv6() { AF_INET6 } else { AF_INET };
    // SAFETY: a new socket that nothing else owns goes straight into its owner.
    let (raw, stream) = unsafe {
        let raw = socket(family as i32, SOCK_STREAM, IPPROTO_TCP);
        if raw == INVALID_SOCKET {
            return Err(socket_error());
        }
        (raw, TcpStream::from(OwnedSocket::from_raw_socket(raw as u64)))
    };
    fail_fast(raw, limit);
    stream.set_nonblocking(true)?;
    // SAFETY: every pointer is to a live value and is passed with its real size.
    unsafe {
        if let Some((source, _)) = source {
            let (address, length) = native(source);
            if bind(raw, (&raw const address).cast(), length) != 0 {
                return Err(socket_error());
            }
        }
        let (address, length) = native(target);
        if connect(raw, (&raw const address).cast(), length) != 0 && WSAGetLastError() != WSAEWOULDBLOCK {
            return Err(socket_error());
        }
    }
    let end = Instant::now() + limit;
    loop {
        if stop.is_stopped() {
            return Ok(None);
        }
        let left = end.saturating_duration_since(Instant::now()).min(SLICE);
        let wait = TIMEVAL { tv_sec: 0, tv_usec: left.as_micros().max(1000) as i32 };
        let mut ready = FD_SET { fd_count: 1, fd_array: [0; 64] };
        ready.fd_array[0] = raw;
        let mut failed = ready;
        // SAFETY: both sets hold one live socket, and all pointers outlive the call.
        let count = unsafe { select(0, std::ptr::null_mut(), &mut ready, &mut failed, &wait) };
        if count < 0 {
            return Err(socket_error());
        }
        if failed.fd_count > 0 {
            return Err(stream.take_error()?.unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
        }
        if ready.fd_count > 0 {
            break;
        }
        if Instant::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
    stream.set_nonblocking(false)?;
    Ok(Some(stream))
}

/// Windows answers a refusal by trying again for about two seconds, so with a shorter timeout every
/// closed port would look filtered. This turns those extra attempts off.
fn fail_fast(socket: SOCKET, limit: Duration) {
    const NO_SYN_RETRANSMISSIONS: u8 = 0xFE;
    const UNSPECIFIED_RTT: u16 = 0xFFFF;
    for rtt in [limit.as_millis().clamp(300, 60_000) as u16, UNSPECIFIED_RTT] {
        let wanted = TCP_INITIAL_RTO_PARAMETERS { Rtt: rtt, MaxSynRetransmissions: NO_SYN_RETRANSMISSIONS };
        let mut returned = 0u32;
        // SAFETY: the input outlives the call, and no output or overlapped I/O is used.
        let result = unsafe {
            WSAIoctl(
                socket,
                SIO_TCP_INITIAL_RTO,
                (&raw const wanted).cast(),
                size_of::<TCP_INITIAL_RTO_PARAMETERS>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if result == 0 {
            return;
        }
    }
}

/// Windows lets every user ping through its helper library.
pub fn ping_allowed() -> bool {
    true
}

fn number(ip: Option<IpAddr>) -> u32 {
    match ip {
        Some(IpAddr::V4(ip)) => u32::from_ne_bytes(ip.octets()),
        _ => 0,
    }
}

/// Blocks for up to `limit`.
pub fn ping(target: SocketAddr, source: Option<IpAddr>, limit: Duration, _: &Cancel) -> Option<Duration> {
    if target.is_ipv6() {
        return ping6(target, source, limit);
    }
    const DATA: [u8; 32] = [0x61; 32];
    // Room for one reply, its data and an ICMP error, aligned for the struct read below.
    let mut buffer = [0u64; 32];
    // SAFETY: the handle is checked and closed once, both buffers outlive the blocking call, and the
    // reply is only read when the call reports at least one.
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let replies = IcmpSendEcho2Ex(
            handle,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            number(source),
            number(Some(target.ip())),
            DATA.as_ptr().cast(),
            DATA.len() as u16,
            std::ptr::null(),
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            limit.as_millis() as u32,
        );
        let reply = (replies > 0).then(|| buffer.as_ptr().cast::<ICMP_ECHO_REPLY>().read());
        IcmpCloseHandle(handle);
        reply.filter(|r| r.Status == 0).map(|r| Duration::from_millis(r.RoundTripTime as u64))
    }
}

/// For a link-local target the zone says which adapter.
fn ping6(target: SocketAddr, source: Option<IpAddr>, limit: Duration) -> Option<Duration> {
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
pub fn resolve(ip: IpAddr, source: Option<IpAddr>, interface: u32) -> std::result::Result<Option<[u8; 6]>, u32> {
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

/// Not needed here, because `resolve` gives a direct answer.
pub fn neighbours() -> HashMap<Ipv4Addr, Option<[u8; 6]>> {
    HashMap::new()
}

/// IPv6 neighbours with the number of their adapter, and a MAC when Neighbor Discovery was answered.
pub fn neighbours6() -> Vec<(Ipv6Addr, u32, Option<[u8; 6]>)> {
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

/// # Safety
/// `text` must be null or point to text that ends with a zero.
unsafe fn wide_text(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: promised by the caller.
    unsafe {
        let length = (0..).take_while(|i| *text.add(*i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    }
}

/// # Safety
/// The address must be null or point to a socket address of the family it names.
unsafe fn read_ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    // SAFETY: promised by the caller; the family decides which type is read.
    unsafe {
        match address.lpSockaddr.as_ref()?.sa_family {
            AF_INET => {
                let v4 = &*address.lpSockaddr.cast::<SOCKADDR_IN>();
                Some(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes()).into())
            }
            AF_INET6 => Some(Ipv6Addr::from((*address.lpSockaddr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

pub fn interfaces() -> io::Result<Vec<Interface>> {
    const FLAGS: u32 =
        GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    const LOOPBACK: u32 = 24;
    const STATES: [&str; 7] = ["up", "down", "testing", "unknown", "dormant", "not present", "lower layer down"];
    let mut family = AF_UNSPEC;
    let mut buffer: Vec<u64> = vec![0; 4096];
    let mut list = Vec::new();
    // The list can grow between two calls, so ask again with the size that was wanted.
    for _ in 0..5 {
        let mut size = (buffer.len() * 8) as u32;
        // SAFETY: the buffer is live, aligned for the struct, and passed with its real size. On success
        // it holds a linked list whose pointers all lead into the same buffer.
        unsafe {
            let first: *mut IP_ADAPTER_ADDRESSES_LH = buffer.as_mut_ptr().cast();
            match GetAdaptersAddresses(family as u32, FLAGS, std::ptr::null(), first, &mut size) {
                ERROR_BUFFER_OVERFLOW => {
                    buffer = vec![0; size as usize / 8 + 1024];
                    continue;
                }
                0 => {}
                // "No data": a computer without any adapter.
                232 => return Ok(list),
                // Where IPv6 is missing altogether, IPv4 alone still answers.
                _ if family == AF_UNSPEC => {
                    family = AF_INET;
                    continue;
                }
                error => return Err(io::Error::from_raw_os_error(error as i32)),
            }
            let mut next = first;
            while let Some(entry) = next.as_ref() {
                next = entry.Next;
                let mut networks = Vec::new();
                let mut address = entry.FirstUnicastAddress;
                while let Some(item) = address.as_ref() {
                    address = item.Next;
                    networks.extend(
                        read_ip(&item.Address).map(|ip| Network { address: ip, prefix: item.OnLinkPrefixLength }),
                    );
                }
                let mut gateways = Vec::new();
                let mut gateway = entry.FirstGatewayAddress;
                while let Some(item) = gateway.as_ref() {
                    gateway = item.Next;
                    gateways.extend(read_ip(&item.Address));
                }
                let state = usize::try_from(entry.OperStatus - 1).ok().and_then(|i| STATES.get(i));
                let index = entry.Anonymous1.Anonymous.IfIndex;
                let mac: [u8; 6] = entry.PhysicalAddress[..6].try_into().expect("six of eight");
                list.push(Interface {
                    index: if index == 0 { entry.Ipv6IfIndex } else { index },
                    name: wide_text(entry.FriendlyName),
                    label: wide_text(entry.Description),
                    device: std::ffi::CStr::from_ptr(entry.AdapterName.cast()).to_string_lossy().into_owned(),
                    state: state.unwrap_or(&"unknown").to_string(),
                    up: entry.OperStatus == 1,
                    loopback: entry.IfType == LOOPBACK,
                    mac: (entry.PhysicalAddressLength == 6 && mac != [0; 6]).then_some(mac),
                    networks,
                    gateways,
                    ..Default::default()
                });
            }
        }
        return Ok(list);
    }
    Err(io::Error::other("the list of network adapters kept changing"))
}

/// Reverse DNS through the system resolver, which also knows the hosts file. May block for seconds.
pub fn reverse_name(ip: IpAddr) -> Option<Vec<u8>> {
    start_networking();
    let (address, length) = native(SocketAddr::new(ip, 0));
    let mut buffer = [0u8; 1025];
    // SAFETY: address and buffer outlive the call and are passed with their real sizes.
    let result = unsafe {
        getnameinfo(
            (&raw const address).cast(),
            length as _,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    (result == 0).then(|| buffer.split(|b| *b == 0).next().unwrap_or_default().to_vec())
}

pub fn is_elevated() -> bool {
    // SAFETY: takes nothing.
    unsafe { IsUserAnAdmin() != 0 }
}

/// Why a SYN scan cannot work here now, if so. Npcap itself decides who may use it: everybody, unless
/// it was installed for administrators only.
pub fn syn_problem() -> Option<&'static str> {
    (!npcap().is_file()).then_some(NPCAP_MISSING)
}

/// Where the installer of Npcap puts its library.
fn npcap() -> PathBuf {
    let mut folder = [0u16; 512];
    // SAFETY: the buffer is live and passed with its real size.
    let length = unsafe { GetSystemDirectoryW(folder.as_mut_ptr(), folder.len() as u32) } as usize;
    let folder = OsString::from_wide(folder.get(..length).unwrap_or_default());
    PathBuf::from(folder).join("Npcap\\wpcap.dll")
}

/// Year, month, day, hour and minute here.
pub fn local_time(time: Time) -> Option<[i64; 5]> {
    // Windows counts tenths of microseconds since 1601.
    let ticks = u64::try_from((time.0 + 11_644_473_600_000).checked_mul(10_000)?).ok()?;
    let file_time = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    // SAFETY: all-zero is a valid SYSTEMTIME, and every pointer is to a live value.
    unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut here: SYSTEMTIME = std::mem::zeroed();
        if FileTimeToSystemTime(&file_time, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut here) == 0
        {
            return None;
        }
        Some([here.wYear, here.wMonth, here.wDay, here.wHour, here.wMinute].map(i64::from))
    }
}

/// Windows has no small limit on open sockets.
pub fn room_for_probes(wanted: usize) -> usize {
    wanted
}

static PRESSED: AtomicU8 = AtomicU8::new(0);
static STOP: OnceLock<Cancel> = OnceLock::new();

/// The first Ctrl-C stops the scan, the second ends the program. Call once.
pub fn stop_on_ctrl_c(stop: &Cancel) {
    unsafe extern "system" fn pressed(what: u32) -> i32 {
        const HANDLED: i32 = 1;
        if (what != CTRL_C_EVENT && what != CTRL_BREAK_EVENT) || PRESSED.fetch_add(1, Relaxed) > 0 {
            return 0; // Windows then ends the program.
        }
        if let Some(stop) = STOP.get() {
            stop.stop();
        }
        HANDLED
    }
    if STOP.set(stop.clone()).is_ok() {
        // SAFETY: the handler has the right signature, lives as long as the program and is thread-safe.
        unsafe { SetConsoleCtrlHandler(Some(pressed), 1) };
    }
}

type Pcap = *mut c_void;
type PcapOpen = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> Pcap;
type PcapClose = unsafe extern "C" fn(Pcap);
type PcapSend = unsafe extern "C" fn(Pcap, *const u8, c_int) -> c_int;
type PcapNext = unsafe extern "C" fn(Pcap, *mut *const PacketHeader, *mut *const u8) -> c_int;
type AnyFunction = unsafe extern "system" fn() -> isize;

#[repr(C)]
struct PacketHeader {
    seconds: i32,
    microseconds: i32,
    captured: u32,
    length: u32,
}

/// Sends and receives whole Ethernet frames through Npcap, if it is installed. Npcap is found while
/// running, so building this program does not need it.
pub struct RawLink {
    library: HMODULE,
    /// One handle for each direction, because a handle may only be used by one thread at a time.
    sender: Mutex<Handle>,
    receiver: Mutex<Handle>,
    close: PcapClose,
    send: PcapSend,
    next: PcapNext,
}

struct Handle(Pcap);

// SAFETY: a handle may move between threads, and the mutexes above keep it to one at a time.
unsafe impl Send for Handle {}
// SAFETY: as above; the library handle and function pointers never change.
unsafe impl Sync for RawLink {}
// SAFETY: as above.
unsafe impl Send for RawLink {}

impl RawLink {
    pub fn open(interface: &Interface) -> Result<Self> {
        const ENOUGH_FOR_HEADERS: c_int = 256;
        const WAIT_MS: c_int = 20;
        let path = npcap();
        if !path.is_file() {
            return Err(invalid(NPCAP_MISSING));
        }
        let broken =
            || invalid(format!("Npcap does not work here; install it again from {NPCAP_SITE}, or use connect"));
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let device = format!("\\Device\\NPF_{}\0", interface.device);
        // SAFETY: the library is loaded by its full path from the system folder. The function types are
        // those of the pcap interface, texts end with a zero, and the error buffer has pcap's size.
        unsafe {
            let library = LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
            if library.is_null() {
                return Err(broken());
            }
            let find = |name: &'static [u8]| GetProcAddress(library, name.as_ptr()).ok_or_else(broken);
            let open = std::mem::transmute::<AnyFunction, PcapOpen>(find(b"pcap_open_live\0")?);
            let mut error = [0u8; 256];
            let mut start = || {
                let handle = open(device.as_ptr().cast(), ENOUGH_FOR_HEADERS, 0, WAIT_MS, error.as_mut_ptr().cast());
                if handle.is_null() {
                    let text = String::from_utf8_lossy(error.split(|b| *b == 0).next().unwrap_or_default());
                    return Err(invalid(format!(
                        "Npcap could not open \"{}\": {text}. If Npcap was installed for administrators only, start \
                         this program as administrator",
                        interface.name
                    )));
                }
                Ok(Handle(handle))
            };
            Ok(Self {
                library,
                sender: Mutex::new(start()?),
                receiver: Mutex::new(start()?),
                close: std::mem::transmute::<AnyFunction, PcapClose>(find(b"pcap_close\0")?),
                send: std::mem::transmute::<AnyFunction, PcapSend>(find(b"pcap_sendpacket\0")?),
                next: std::mem::transmute::<AnyFunction, PcapNext>(find(b"pcap_next_ex\0")?),
            })
        }
    }

    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        let handle = self.sender.lock().map_err(|_| io::Error::other("sender failed"))?;
        // SAFETY: the handle is open and held by this thread, the frame has the length passed.
        match unsafe { (self.send)(handle.0, frame.as_ptr(), frame.len() as c_int) } {
            0 => Ok(()),
            _ => Err(io::Error::other("Npcap could not send")),
        }
    }

    /// `None` when nothing arrived for a moment.
    pub fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        let handle = self.receiver.lock().map_err(|_| io::Error::other("receiver failed"))?;
        let (mut header, mut data) = (std::ptr::null(), std::ptr::null());
        // SAFETY: the handle is open and held by this thread. On 1 both pointers are valid until the
        // next call, and `captured` bytes may be read.
        unsafe {
            match (self.next)(handle.0, &mut header, &mut data) {
                0 => Ok(None),
                1 => {
                    let length = ((*header).captured as usize).min(buffer.len());
                    buffer[..length].copy_from_slice(std::slice::from_raw_parts(data, length));
                    Ok(Some(length))
                }
                _ => Err(io::Error::other("Npcap could not receive")),
            }
        }
    }
}

impl Drop for RawLink {
    fn drop(&mut self) {
        // SAFETY: `&mut self` means no other thread uses the handles, and each is closed once, before
        // the library that owns the code goes away.
        unsafe {
            for handle in [&mut self.sender, &mut self.receiver] {
                (self.close)(handle.get_mut().unwrap_or_else(|e| e.into_inner()).0);
            }
            FreeLibrary(self.library);
        }
    }
}
