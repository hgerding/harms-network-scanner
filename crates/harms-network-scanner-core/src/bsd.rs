//! What macOS, OpenBSD and FreeBSD have in common: the table of neighbours, and whole Ethernet frames through the
//! Berkeley Packet Filter. The layouts are those of `net/route.h` and `net/bpf.h`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A neighbour, the number of the adapter it is behind, and its MAC when it answered.
pub type Neighbour = (IpAddr, u32, Option<[u8; 6]>);

/// Where the systems differ in a message about one neighbour.
#[derive(Clone, Copy)]
struct Layout {
    /// The length of the first part. OpenBSD writes it in each message.
    header: Option<usize>,
    index: usize,
    addresses: usize,
    /// Each address is filled up to a multiple of this.
    align: usize,
    inet6: u8,
}

#[cfg(any(target_os = "macos", test))]
const MACOS: Layout = Layout { header: Some(92), index: 4, addresses: 12, align: 4, inet6: 30 };
/// The longer messages of macOS, which `arp -x` shows as well. They also say how often a neighbour was
/// asked since it last answered.
#[cfg(any(target_os = "macos", test))]
const MACOS_LONG: Layout = Layout { header: Some(136), index: 4, addresses: 16, align: 4, inet6: 30 };
#[cfg(any(target_os = "openbsd", test))]
const OPENBSD: Layout = Layout { header: None, index: 6, addresses: 12, align: 8, inet6: 24 };
#[cfg(any(target_os = "freebsd", test))]
const FREEBSD: Layout = Layout { header: Some(152), index: 4, addresses: 12, align: 8, inet6: 28 };

fn read<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at + N)?.try_into().ok()
}

/// Each message starts with its length.
fn messages(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let length = u16::from_ne_bytes(read(bytes, 0)?) as usize;
        let message = bytes.get(..length).filter(|m| !m.is_empty())?;
        bytes = &bytes[length..];
        Some(message)
    })
}

fn parse(bytes: &[u8], layout: Layout) -> Vec<Neighbour> {
    messages(bytes).filter_map(|message| one(message, layout)).collect()
}

/// Whether macOS has asked this neighbour again and still waits for the answer.
#[cfg(any(target_os = "macos", test))]
fn asked_again(bytes: &[u8], ip: IpAddr) -> bool {
    const TIMES_ASKED: usize = 100;
    messages(bytes)
        .filter(|message| one(message, MACOS_LONG).is_some_and(|(other, ..)| other == ip))
        .any(|message| read(message, TIMES_ASKED).is_some_and(|times| u32::from_ne_bytes(times) > 0))
}

fn one(message: &[u8], layout: Layout) -> Option<Neighbour> {
    const INET: u8 = 2;
    const LINK: u8 = 18;
    const TARGET_AND_ANSWER: u32 = 0b11;
    let index = u16::from_ne_bytes(read(message, layout.index)?) as u32;
    if u32::from_ne_bytes(read(message, layout.addresses)?) & TARGET_AND_ANSWER != TARGET_AND_ANSWER {
        return None;
    }
    let header = layout.header.or_else(|| Some(u16::from_ne_bytes(read(message, 4)?) as usize))?;
    let target = message.get(header..)?;
    let length = (*target.first()? as usize).max(1).next_multiple_of(layout.align);
    let ip: IpAddr = match *target.get(1)? {
        INET => Ipv4Addr::from(read::<4>(target, 4)?).into(),
        family if family == layout.inet6 => {
            let mut ip: [u8; 16] = read(target, 8)?;
            // Inside the system the number of the adapter is written into a link-local address.
            if Ipv6Addr::from(ip).is_unicast_link_local() {
                ip[2..4].fill(0);
            }
            Ipv6Addr::from(ip).into()
        }
        _ => return None,
    };
    let answer = target.get(length..)?;
    if *answer.get(1)? != LINK {
        return None;
    }
    let name_length = *answer.get(5)? as usize;
    let mac = if *answer.get(6)? == 6 { read::<6>(answer, 8 + name_length) } else { None };
    // Groups of devices are in the table as well.
    let group = ip.is_multicast() || mac.is_some_and(|mac| mac[0] & 1 == 1);
    (!group).then_some((ip, index, mac.filter(|mac| *mac != [0; 6])))
}

/// What stands before each frame starts with the time, which is longer on FreeBSD.
#[derive(Clone, Copy)]
struct Filter {
    time: usize,
    /// Each frame is filled up to a multiple of this.
    align: usize,
}

#[cfg(any(target_os = "macos", target_os = "openbsd", test))]
const SHORT_TIME: Filter = Filter { time: 8, align: 4 };
#[cfg(any(target_os = "freebsd", test))]
const LONG_TIME: Filter = Filter { time: 16, align: 8 };

/// Takes the next frame out of what the packet filter delivered, and moves `at` behind it.
fn next_frame<'a>(delivered: &'a [u8], at: &mut usize, filter: Filter) -> Option<&'a [u8]> {
    let rest = delivered.get(*at..)?;
    let captured = u32::from_ne_bytes(read(rest, filter.time)?) as usize;
    let header = u16::from_ne_bytes(read(rest, filter.time + 8)?) as usize;
    let frame = rest.get(header..header.checked_add(captured)?);
    *at += (header + captured).max(1).next_multiple_of(filter.align);
    frame
}

#[cfg(target_os = "macos")]
pub use system::unanswered;
#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "freebsd"))]
pub use system::{Bpf, table};

#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "freebsd"))]
mod system {
    use std::ffi::{c_int, c_ulong};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::sync::Mutex;

    use super::*;

    #[cfg(target_os = "macos")]
    const LAYOUT: Layout = MACOS;
    #[cfg(target_os = "openbsd")]
    const LAYOUT: Layout = OPENBSD;
    #[cfg(target_os = "freebsd")]
    const LAYOUT: Layout = FREEBSD;
    #[cfg(not(target_os = "freebsd"))]
    const FILTER: Filter = SHORT_TIME;
    #[cfg(target_os = "freebsd")]
    const FILTER: Filter = LONG_TIME;

    /// The neighbours the system knows by ARP, or with `v6` by Neighbor Discovery.
    pub fn table(v6: bool) -> Vec<Neighbour> {
        parse(&dump(v6, libc::NET_RT_FLAGS), LAYOUT)
    }

    /// macOS keeps the MAC address of a neighbour that has gone. This says whether it asked for it again in
    /// the last moments, without an answer.
    #[cfg(target_os = "macos")]
    pub fn unanswered(ip: IpAddr) -> bool {
        /// From `sys/socket_private.h`.
        const NET_RT_DUMPX_FLAGS: c_int = 9;
        asked_again(&dump(ip.is_ipv6(), NET_RT_DUMPX_FLAGS), ip)
    }

    fn dump(v6: bool, kind: c_int) -> Vec<u8> {
        let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let question = [libc::CTL_NET, libc::PF_ROUTE, 0, family, kind, libc::RTF_LLINFO, /* routing table */ 0];
        // Only OpenBSD has several routing tables.
        let question = &question[..if cfg!(target_os = "openbsd") { 7 } else { 6 }];
        // The table can grow between asking for its size and for its contents.
        for _ in 0..3 {
            let Ok(size) = ask(question, None) else { break };
            let mut buffer = vec![0u8; size + size / 4 + 1024];
            if let Ok(length) = ask(question, Some(&mut buffer)) {
                buffer.truncate(length);
                return buffer;
            }
        }
        Vec::new()
    }

    /// Returns the length of the answer.
    fn ask(question: &[c_int], buffer: Option<&mut [u8]>) -> io::Result<usize> {
        let mut length = buffer.as_ref().map_or(0, |b| b.len());
        let target = buffer.map_or(std::ptr::null_mut(), |b| b.as_mut_ptr());
        // SAFETY: the question is only read, and the buffer is live and passed with its real size.
        let result = unsafe {
            libc::sysctl(
                question.as_ptr().cast_mut(),
                question.len() as _,
                target.cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if result == 0 { Ok(length) } else { Err(io::Error::last_os_error()) }
    }

    /// `_IOW('B', 109, struct timeval)`
    const BIOCSRTIMEOUT: c_ulong = 0x8010_426d;

    /// One adapter, opened for whole Ethernet frames.
    pub struct Bpf {
        file: File,
        received: Mutex<Received>,
    }

    struct Received {
        buffer: Vec<u8>,
        length: usize,
        at: usize,
    }

    impl Bpf {
        pub fn open(adapter: &str) -> io::Result<Self> {
            const WANTED_BUFFER: libc::c_uint = 512 * 1024;
            let file = device()?;
            let mut name = [0u8; 32];
            // The rest of this `struct ifreq` is not used, and its name ends with a zero.
            if adapter.len() >= libc::IFNAMSIZ {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            name[..adapter.len()].copy_from_slice(adapter.as_bytes());
            let wait = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
            let mut size = WANTED_BUFFER;
            let yes: libc::c_uint = 1;
            // SAFETY: each call gets a live value of the type that belongs to it. The size of the buffer
            // has to be set before the adapter.
            unsafe {
                control(&file, libc::BIOCSBLEN, (&raw mut size).cast())?;
                control(&file, libc::BIOCSETIF, name.as_mut_ptr().cast())?;
                control(&file, libc::BIOCIMMEDIATE, (&raw const yes).cast_mut().cast())?;
                control(&file, libc::BIOCSHDRCMPLT, (&raw const yes).cast_mut().cast())?;
                control(&file, BIOCSRTIMEOUT, (&raw const wait).cast_mut().cast())?;
                control(&file, libc::BIOCGBLEN, (&raw mut size).cast())?;
            }
            let received = Received { buffer: vec![0; size as usize], length: 0, at: 0 };
            Ok(Self { file, received: Mutex::new(received) })
        }

        pub fn send(&self, frame: &[u8]) -> io::Result<()> {
            (&self.file).write(frame).map(drop)
        }

        /// `None` when nothing arrived for a moment.
        pub fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
            let mut received = self.received.lock().map_err(|_| io::Error::other("receiver failed"))?;
            let Received { buffer: all, length, at } = &mut *received;
            if *at >= *length {
                *at = 0;
                *length = 0;
                *length = match (&self.file).read(all) {
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => 0,
                    other => other?,
                };
            }
            let Some(frame) = next_frame(&all[..*length], at, FILTER) else {
                *at = *length;
                return Ok(None);
            };
            let size = frame.len().min(buffer.len());
            buffer[..size].copy_from_slice(&frame[..size]);
            Ok(Some(size))
        }
    }

    /// # Safety
    /// `value` must point to what this request reads or writes.
    unsafe fn control(file: &File, request: c_ulong, value: *mut libc::c_void) -> io::Result<()> {
        // SAFETY: the caller answers for the value, and the file is open.
        if unsafe { libc::ioctl(file.as_raw_fd(), request, value) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn device() -> io::Result<File> {
        let open = |path: &str| OpenOptions::new().read(true).write(true).open(path);
        if cfg!(any(target_os = "openbsd", target_os = "freebsd")) {
            return open("/dev/bpf");
        }
        // Each of these can be used by one program at a time.
        for number in 0..256 {
            match open(&format!("/dev/bpf{number}")) {
                Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {}
                other => return other,
            }
        }
        Err(io::ErrorKind::ResourceBusy.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

    fn message(layout: Layout, ip: IpAddr, mac: Option<[u8; 6]>) -> Vec<u8> {
        let header = layout.header.unwrap_or(96);
        let mut m = vec![0u8; header];
        if layout.header.is_none() {
            m[4..6].copy_from_slice(&(header as u16).to_ne_bytes());
        }
        m[layout.index..][..2].copy_from_slice(&3u16.to_ne_bytes());
        m[layout.addresses..][..4].copy_from_slice(&3u32.to_ne_bytes());
        let target = match ip {
            IpAddr::V4(ip) => [&[16, 2, 0, 0][..], &ip.octets(), &[0; 8]].concat(),
            IpAddr::V6(ip) => [&[28, layout.inet6, 0, 0, 0, 0, 0, 0][..], &ip.octets(), &[0; 4]].concat(),
        };
        m.extend(target);
        m.resize(header + (m.len() - header).next_multiple_of(layout.align), 0);
        m.extend([20, 18, 3, 0, 6, 3, if mac.is_some() { 6 } else { 0 }, 0]);
        m.extend(b"en0");
        m.extend(mac.unwrap_or_default());
        m.resize(m.len().next_multiple_of(8), 0);
        let length = m.len() as u16;
        m[..2].copy_from_slice(&length.to_ne_bytes());
        m
    }

    #[test]
    fn reads_the_neighbours_of_each_system() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        for layout in [MACOS, OPENBSD, FREEBSD] {
            let all = [
                message(layout, ip("10.0.0.9"), Some(MAC)),
                message(layout, ip("10.0.0.10"), None),
                message(layout, ip("10.0.0.255"), Some([0xff; 6])),
                message(layout, ip("224.0.0.251"), Some([1, 0, 0x5e, 0, 0, 0xfb])),
                message(layout, ip("fe80:3::9"), Some(MAC)),
            ]
            .concat();
            let wanted = [(ip("10.0.0.9"), 3, Some(MAC)), (ip("10.0.0.10"), 3, None), (ip("fe80::9"), 3, Some(MAC))];
            assert_eq!(parse(&all, layout), wanted);
            for length in 0..all.len() {
                parse(&all[..length], layout);
            }
            for at in 0..all.len() {
                for value in 0..=255 {
                    let mut damaged = all.clone();
                    damaged[at] = value;
                    parse(&damaged, layout);
                }
            }
        }
    }

    #[test]
    fn a_neighbour_that_macos_waits_for_has_not_answered() {
        let ip = |last| IpAddr::from([10, 0, 0, last]);
        let mut gone = message(MACOS_LONG, ip(9), Some(MAC));
        gone[100..104].copy_from_slice(&4u32.to_ne_bytes());
        let all = [message(MACOS_LONG, ip(8), Some(MAC)), gone].concat();
        assert_eq!(parse(&all, MACOS_LONG).len(), 2);
        assert_eq!([8, 9, 10].map(|last| asked_again(&all, ip(last))), [false, true, false]);
        for length in 0..all.len() {
            asked_again(&all[..length], ip(9));
        }
    }

    #[test]
    fn takes_every_frame_out_of_one_delivery() {
        for filter in [SHORT_TIME, LONG_TIME] {
            let frame = |data: &[u8]| {
                let mut f = vec![0u8; filter.time + 10];
                f[filter.time..][..4].copy_from_slice(&(data.len() as u32).to_ne_bytes());
                let header = f.len() as u16;
                f[filter.time + 8..].copy_from_slice(&header.to_ne_bytes());
                f.extend(data);
                f.resize(f.len().next_multiple_of(filter.align), 0);
                f
            };
            let all = [frame(b"first"), frame(b"second one")].concat();
            let mut at = 0;
            assert_eq!(next_frame(&all, &mut at, filter), Some(&b"first"[..]));
            assert_eq!(next_frame(&all, &mut at, filter), Some(&b"second one"[..]));
            assert_eq!(next_frame(&all, &mut at, filter), None);
            for start in 0..all.len() {
                for value in 0..=255 {
                    let mut damaged = all.clone();
                    damaged[start] = value;
                    let mut at = 0;
                    while next_frame(&damaged, &mut at, filter).is_some() {}
                }
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "freebsd"))]
    #[test]
    fn asks_the_system() {
        // Which neighbours there are depends on the network, but asking has to work.
        for v6 in [false, true] {
            assert!(table(v6).iter().all(|(ip, index, _)| ip.is_ipv6() == v6 && *index > 0));
            #[cfg(target_os = "macos")]
            for (ip, ..) in table(v6) {
                unanswered(ip);
            }
        }
    }
}
