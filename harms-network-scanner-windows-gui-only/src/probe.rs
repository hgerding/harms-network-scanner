//! One probe of one port. Each technique is a `PortScanner`; the engine does not know which it has.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::net::Route;
use crate::{Cancel, PortState, SLICE, services, sys};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub state: PortState,
    pub banner: Option<String>,
}

impl From<PortState> for Answer {
    fn from(state: PortState) -> Self {
        Self { state, banner: None }
    }
}

pub trait PortScanner: Send + Sync {
    /// `Ok(None)` when stopped. An error means this computer could not send the probe, which says
    /// nothing about the port.
    fn probe(&self, ip: IpAddr, port: u16, stop: &Cancel) -> io::Result<Option<Answer>>;
}

/// Sorts a failed connection into an answer about the port, or a problem on this side.
pub fn classify(error: io::Error) -> io::Result<PortState> {
    use ErrorKind::*;
    match error.kind() {
        ConnectionRefused | ConnectionReset | ConnectionAborted => Ok(PortState::Closed),
        TimedOut | HostUnreachable | NetworkUnreachable | PermissionDenied | NetworkDown => Ok(PortState::Timeout),
        // Windows says this about a remote address it will not talk to, such as a network address.
        AddrNotAvailable if cfg!(windows) => Ok(PortState::Timeout),
        _ => Err(error),
    }
}

/// Printable, single-line and short, whatever the other side sent.
pub fn clean(raw: &[u8]) -> Option<String> {
    let text: String =
        String::from_utf8_lossy(raw).chars().map(|c| if c.is_control() || c == '\u{fffd}' { ' ' } else { c }).collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (!text.is_empty()).then(|| text.chars().take(200).collect())
}

pub struct ConnectScanner {
    pub route: Route,
    pub timeout: Duration,
    pub banners: bool,
}

impl ConnectScanner {
    pub fn connect(&self, ip: IpAddr, port: u16, stop: &Cancel) -> io::Result<Option<TcpStream>> {
        let origin = self.route.origin(ip)?;
        let device = self.route.interface.as_ref().map_or("", |i| i.device.as_str());
        sys::tcp_connect(self.route.address(ip, port), origin.map(|o| (o, device)), self.timeout, stop)
    }
}

impl PortScanner for ConnectScanner {
    fn probe(&self, ip: IpAddr, port: u16, stop: &Cancel) -> io::Result<Option<Answer>> {
        match self.connect(ip, port, stop) {
            Ok(Some(mut stream)) => {
                let banner = if self.banners { read_banner(&mut stream, ip, port, stop) } else { None };
                Ok(Some(Answer { state: PortState::Open, banner }))
            }
            Ok(None) => Ok(None),
            Err(error) => classify(error).map(|state| Some(state.into())),
        }
    }
}

fn not_yet(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted)
}

const BANNER_WAIT: Duration = Duration::from_millis(1200);

/// Listens for a greeting. Only ports known for plain HTTP are ever sent anything, because
/// unexpected bytes make some devices misbehave; a printer on port 9100 would print them.
fn read_banner(stream: &mut TcpStream, ip: IpAddr, port: u16, stop: &Cancel) -> Option<String> {
    let http = services::speaks_http(port);
    stream.set_read_timeout(Some(SLICE)).ok()?;
    if http {
        let host = SocketAddr::new(ip, port);
        stream.set_write_timeout(Some(SLICE)).ok()?;
        stream.write_all(format!("HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n").as_bytes()).ok()?;
    }
    let mut buffer = [0u8; 2048];
    let mut used = 0;
    let end = Instant::now() + BANNER_WAIT;
    // A reply may arrive in pieces; stop at the end of the HTTP headers or the first line.
    let done: &[u8] = if http { b"\r\n\r\n" } else { b"\n" };
    while used < buffer.len() && Instant::now() < end && !stop.is_stopped() {
        match stream.read(&mut buffer[used..]) {
            Ok(0) => break,
            Ok(length) => used += length,
            Err(error) if not_yet(&error) => continue,
            Err(_) => break,
        }
        if buffer[..used].windows(done.len()).any(|w| w == done) {
            break;
        }
    }
    if http { http_summary(&buffer[..used]) } else { clean(&buffer[..used]) }
}

fn http_summary(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.lines();
    let status = lines.next()?;
    if !status.starts_with("HTTP/") {
        return clean(raw);
    }
    let server = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("server"))
        .map(|(_, value)| value.trim());
    clean(
        match server {
            Some(server) => format!("{status} ({server})"),
            None => status.to_string(),
        }
        .as_bytes(),
    )
}

/// Any reply means open, an ICMP refusal means closed, silence proves nothing.
pub struct UdpScanner {
    pub route: Route,
    pub timeout: Duration,
}

impl PortScanner for UdpScanner {
    fn probe(&self, ip: IpAddr, port: u16, stop: &Cancel) -> io::Result<Option<Answer>> {
        let any = if ip.is_ipv6() { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        let socket = UdpSocket::bind(self.route.origin(ip)?.unwrap_or(SocketAddr::new(any, 0)))?;
        socket.set_read_timeout(Some(SLICE.min(self.timeout)))?;
        let sent = socket.connect(self.route.address(ip, port)).and_then(|()| socket.send(&payload(port)));
        if let Err(error) = sent {
            return classify(error).map(|state| Some(state.into()));
        }
        let end = Instant::now() + self.timeout;
        let mut buffer = [0u8; 2048];
        while Instant::now() < end {
            if stop.is_stopped() {
                return Ok(None);
            }
            match socket.recv(&mut buffer) {
                Ok(_) => return Ok(Some(PortState::Open.into())),
                // Windows: the reply was longer than the buffer, which is still a reply.
                Err(error) if cfg!(windows) && error.raw_os_error() == Some(10040) => {
                    return Ok(Some(PortState::Open.into()));
                }
                Err(error) if not_yet(&error) => {}
                Err(error) => return classify(error).map(|state| Some(state.into())),
            }
        }
        Ok(Some(PortState::Timeout.into()))
    }
}

/// Most UDP services ignore anything that is not their own protocol, so ask properly.
fn payload(port: u16) -> Vec<u8> {
    /// A DNS question with one name; also the shape of mDNS, LLMNR and NetBIOS queries.
    fn dns(flags: u16, name: &[&[u8]], kind: u16, class: u16) -> Vec<u8> {
        let mut packet = vec![0x13, 0x37];
        packet.extend(flags.to_be_bytes());
        packet.extend([0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name {
            packet.push(label.len() as u8);
            packet.extend(*label);
        }
        packet.push(0);
        packet.extend(kind.to_be_bytes());
        packet.extend(class.to_be_bytes());
        packet
    }
    match port {
        // version.bind, TXT, CHAOS: answered or refused by any DNS server, never forwarded.
        53 => dns(0x0100, &[b"version", b"bind"], 16, 3),
        5353 => dns(0, &[b"_services", b"_dns-sd", b"_udp", b"local"], 12, 0x8001),
        // Node status for the wildcard name "*", in NetBIOS half-byte encoding.
        137 => dns(0, &[b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"], 0x21, 1),
        123 => {
            let mut packet = vec![0u8; 48];
            packet[0] = 0x23; // version 4, client
            packet
        }
        // SNMPv1 get-request, community "public", sysDescr.0.
        161 => vec![
            0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x1c, 0x02, 0x04,
            0x13, 0x37, 0x13, 0x37, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b,
            0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ],
        69 => b"\x00\x01harms-network-scanner-probe\0octet\0".to_vec(),
        1434 => vec![0x02],
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
            .to_vec(),
        // STUN binding request.
        3478 => {
            let mut packet = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
            packet.extend([0x13; 12]);
            packet
        }
        11211 => b"\x13\x37\x00\x00\x00\x01\x00\x00version\r\n".to_vec(),
        _ => vec![0],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banners_are_made_safe() {
        assert_eq!(clean(b"SSH-2.0-x\r\n\x1b[31mred\0").as_deref(), Some("SSH-2.0-x [31mred"));
        assert_eq!(clean(b"\r\n \0"), None);
        assert_eq!(clean(&[b'a'; 900]).unwrap().len(), 200);
    }

    #[test]
    fn http_keeps_status_and_server() {
        let reply = b"HTTP/1.1 200 OK\r\nDate: x\r\nSERVER: nginx/1.2\r\n\r\nServer: body";
        assert_eq!(http_summary(reply).as_deref(), Some("HTTP/1.1 200 OK (nginx/1.2)"));
    }

    #[test]
    fn snmp_lengths_add_up() {
        let packet = payload(161);
        assert_eq!(packet[1] as usize, packet.len() - 2);
        assert_eq!(packet[14] as usize, packet.len() - 15);
    }

    #[test]
    fn netbios_name_is_32_characters() {
        assert_eq!(payload(137)[12], 32);
    }
}
