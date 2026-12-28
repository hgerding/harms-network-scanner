use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

use super::{Answer, PortScanner, classify, clean};
use crate::net::Route;
use crate::{PortState, services};

pub struct ConnectScanner {
    pub route: Route,
    pub timeout: Duration,
    pub banners: bool,
}

pub fn address(ip: IpAddr, port: u16, route: &Route) -> SocketAddr {
    match ip {
        IpAddr::V6(v6) if v6.is_unicast_link_local() => SocketAddrV6::new(v6, port, 0, route.scope()).into(),
        _ => SocketAddr::new(ip, port),
    }
}

/// `Err(TimedOut)` when nothing came back in time.
pub async fn connect(ip: IpAddr, port: u16, route: &Route, limit: Duration) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(address(ip, port, route)), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    #[cfg(windows)]
    fail_fast(&socket, limit);
    #[cfg(target_os = "macos")]
    refuse_at_once(&socket);
    route.apply(&socket, ip.is_ipv6())?;
    let socket = TcpSocket::from_std_stream(socket.into());
    match timeout(limit, socket.connect(address(ip, port, route))).await {
        Ok(result) => result,
        Err(_) => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Windows answers a refusal by trying again for about two seconds, so with a shorter timeout
/// every closed port would look filtered. This turns those extra attempts off.
#[cfg(windows)]
fn fail_fast(socket: &Socket, limit: Duration) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_TCP_INITIAL_RTO, TCP_INITIAL_RTO_PARAMETERS, WSAIoctl};

    const NO_SYN_RETRANSMISSIONS: u8 = 0xFE;
    const UNSPECIFIED_RTT: u16 = 0xFFFF;
    for rtt in [limit.as_millis().clamp(300, 60_000) as u16, UNSPECIFIED_RTT] {
        let wanted = TCP_INITIAL_RTO_PARAMETERS { Rtt: rtt, MaxSynRetransmissions: NO_SYN_RETRANSMISSIONS };
        let mut returned = 0u32;
        // SAFETY: the input buffer outlives the call, and no output or overlapped I/O is used.
        let result = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as usize,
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

/// macOS ignores the first refusal from the local network and tries again a second later without ECN, a way
/// to report crowded networks. A closed port would then look filtered. Without ECN it believes the first.
#[cfg(target_os = "macos")]
fn refuse_at_once(socket: &Socket) {
    use std::os::fd::AsRawFd;
    /// From `netinet/tcp.h`.
    const TCP_ENABLE_ECN: libc::c_int = 0x104;
    let off: libc::c_int = 0;
    // SAFETY: the value outlives the call and is passed with its real size. If macOS says no, scanning
    // still works, only less exactly.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_ENABLE_ECN,
            (&raw const off).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

impl PortScanner for ConnectScanner {
    fn probe(&self, ip: IpAddr, port: u16) -> BoxFuture<'_, io::Result<Answer>> {
        async move {
            match connect(ip, port, &self.route, self.timeout).await {
                Ok(mut stream) => {
                    let banner = if self.banners { read_banner(&mut stream, ip, port).await } else { None };
                    Ok(Answer { state: PortState::Open, banner })
                }
                Err(error) => classify(error).map(Answer::from),
            }
        }
        .boxed()
    }
}

const BANNER_WAIT: Duration = Duration::from_millis(1200);

/// Listens for a greeting. Only ports known for plain HTTP are ever sent anything, because
/// unexpected bytes make some devices misbehave; a printer on port 9100 would print them.
async fn read_banner(stream: &mut TcpStream, ip: IpAddr, port: u16) -> Option<String> {
    let http = services::speaks_http(port);
    if http {
        let host = if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };
        let request = format!("HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
    }
    let mut buffer = vec![0u8; 2048];
    let mut used = 0;
    // A reply may arrive in pieces; stop at the end of the HTTP headers or the first line.
    let _ = timeout(BANNER_WAIT, async {
        while used < buffer.len() {
            match stream.read(&mut buffer[used..]).await {
                Ok(n) if n > 0 => used += n,
                _ => break,
            }
            let done: &[u8] = if http { b"\r\n\r\n" } else { b"\n" };
            if buffer[..used].windows(done.len()).any(|w| w == done) {
                break;
            }
        }
    })
    .await;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banners_are_made_safe() {
        assert_eq!(clean(b"SSH-2.0-x\r\n\x1b[31mred\0").as_deref(), Some("SSH-2.0-x [31mred"));
        assert_eq!(clean(b"\r\n \0"), None);
        assert_eq!(clean("a\u{202e}b\u{200b}c é".as_bytes()).as_deref(), Some("abc é"));
        assert_eq!(clean(&[b'a'; 900]).unwrap().len(), 200);
    }

    #[test]
    fn http_keeps_status_and_server() {
        let reply = b"HTTP/1.1 200 OK\r\nDate: x\r\nSERVER: nginx/1.2\r\n\r\nServer: body";
        assert_eq!(http_summary(reply).as_deref(), Some("HTTP/1.1 200 OK (nginx/1.2)"));
    }
}
