//! Sends and receives whole Ethernet frames, for the SYN scan: through Npcap on Windows, and through
//! the kernel on Linux, macOS and OpenBSD.

pub use system::{RawLink, syn_problem};

#[cfg(windows)]
mod system {
    use std::ffi::{OsString, c_char, c_int, c_void};
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::sync::Mutex;

    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW};
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    use crate::net::{Interface, NPCAP_MISSING, NPCAP_SITE};
    use crate::{Result, invalid};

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
                    let handle =
                        open(device.as_ptr().cast(), ENOUGH_FOR_HEADERS, 0, WAIT_MS, error.as_mut_ptr().cast());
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
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "openbsd", target_os = "freebsd"))]
const ROOT_NEEDED: &str = if cfg!(target_os = "openbsd") {
    "a SYN scan needs root rights; start the program with doas, or use connect instead"
} else if cfg!(target_os = "freebsd") {
    "a SYN scan needs root rights; start the program as root, or use connect instead"
} else {
    "a SYN scan needs root rights; start the program with sudo, or use connect instead"
};

#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "freebsd"))]
mod system {
    use std::io;

    use super::ROOT_NEEDED;
    use crate::bsd::Bpf;
    use crate::net::{Interface, is_elevated};
    use crate::{Result, invalid};

    /// Why a SYN scan cannot work here now, if so.
    pub fn syn_problem() -> Option<&'static str> {
        (!is_elevated()).then_some(ROOT_NEEDED)
    }

    /// Sends and receives whole Ethernet frames.
    pub struct RawLink(Bpf);

    impl RawLink {
        pub fn open(interface: &Interface) -> Result<Self> {
            let failed = |e| invalid(format!("could not open \"{}\" for a SYN scan: {e}", interface.name));
            Bpf::open(&interface.device).map(Self).map_err(failed)
        }

        pub fn send(&self, frame: &[u8]) -> io::Result<()> {
            self.0.send(frame)
        }

        /// `None` when nothing arrived for a moment.
        pub fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
            self.0.receive(buffer)
        }
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::ROOT_NEEDED;
    use crate::net::{Interface, is_elevated};
    use crate::{Result, invalid};

    /// Why a SYN scan cannot work here now, if so.
    pub fn syn_problem() -> Option<&'static str> {
        (!is_elevated()).then_some(ROOT_NEEDED)
    }

    fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
    }

    /// Sends and receives whole Ethernet frames.
    pub struct RawLink {
        socket: OwnedFd,
    }

    impl RawLink {
        pub fn open(interface: &Interface) -> Result<Self> {
            let all = (libc::ETH_P_ALL as u16).to_be();
            // SAFETY: a new descriptor that nothing else owns goes straight into its owner.
            let socket = unsafe {
                let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
                OwnedFd::from_raw_fd(checked(libc::socket(libc::AF_PACKET, kind, all as i32))?)
            };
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
            let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd that outlives the call.
            if checked(unsafe { libc::poll(&mut poll, 1, 100) })? == 0 {
                return Ok(None);
            }
            // SAFETY: the buffer is live and passed with its real size.
            let length = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if length < 0 { Err(io::Error::last_os_error()) } else { Ok(Some(length as usize)) }
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos", target_os = "openbsd", target_os = "freebsd")))]
mod system {
    use std::io;

    use crate::net::Interface;
    use crate::{Result, invalid};

    const NONE: &str = "there is no SYN scan for this system; use connect instead";

    pub fn syn_problem() -> Option<&'static str> {
        Some(NONE)
    }

    pub struct RawLink;

    impl RawLink {
        pub fn open(_: &Interface) -> Result<Self> {
            Err(invalid(NONE))
        }

        pub fn send(&self, _: &[u8]) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn receive(&self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}
