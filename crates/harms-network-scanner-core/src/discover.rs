//! Is there a host at this address? Three answers: alive, down, or unknown.
//!
//! Silence is not proof of absence. `Down` is only reported where ARP, or Neighbor Discovery for IPv6,
//! can prove it, on the local segment; everywhere else no reply means `Unknown`.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
#[cfg(windows)]
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use futures::StreamExt;
use futures::future::{BoxFuture, FutureExt};
use futures::stream::FuturesUnordered;
use tokio::sync::Semaphore;

use crate::neighbours::{self, mac_text};
use crate::net::{self, Interface, Network, Route};
use crate::probe::{classify, connect::connect};
use crate::{Discovery, Liveness, PortState};

/// Between them these are answered, or refused, by most devices.
const TCP_PING: [u16; 8] = [443, 80, 22, 445, 3389, 135, 53, 8080];

/// Linux waits 5 seconds before it doubts a known neighbour, then asks three times.
const ARP_RECHECK: Duration = Duration::from_secs(9);

#[derive(Debug, Clone)]
pub struct Found {
    pub liveness: Liveness,
    pub reason: String,
    pub latency: Option<Duration>,
    pub mac: Option<String>,
}

pub struct Discoverer {
    mode: Discovery,
    route: Route,
    timeout: Duration,
    permits: Arc<Semaphore>,
    /// The addresses of this computer, with the MAC of their adapter.
    own: Vec<(IpAddr, Option<String>)>,
    /// Networks on this segment, where ARP or Neighbor Discovery settles the question.
    segments: Vec<(u32, Network)>,
    known_before: HashSet<IpAddr>,
    pinger: Pinger,
}

struct Reply {
    reason: String,
    mac: Option<String>,
    latency: Duration,
}

impl Discoverer {
    pub fn new(
        mode: Discovery,
        route: Route,
        timeout: Duration,
        permits: Arc<Semaphore>,
        interfaces: &[Interface],
    ) -> Self {
        let own = interfaces.iter().flat_map(|i| i.networks.iter().map(|n| (n.address, i.mac.clone()))).collect();
        let segments = interfaces
            .iter()
            .filter(|i| i.up && !i.loopback && i.mac.is_some())
            .filter(|i| route.interface.as_ref().is_none_or(|chosen| chosen.index == i.index))
            .flat_map(|i| i.networks.iter().map(|n| (i.index, n.clone())))
            .collect();
        let pinger = if mode == Discovery::Auto { Pinger::new(&route) } else { Pinger::none() };
        let v4 = net::neighbours().into_iter().map(|(ip, mac)| (IpAddr::V4(ip), mac.is_some()));
        let v6 = neighbours::table().into_iter().map(|(ip, _, mac)| (IpAddr::V6(ip), mac.is_some()));
        let known_before = v4.chain(v6).filter(|(_, answered)| *answered).map(|(ip, _)| ip).collect();
        Self { mode, route, timeout, permits, own, segments, known_before, pinger }
    }

    pub async fn check(&self, ip: IpAddr) -> Found {
        if self.mode == Discovery::Off {
            return Found { liveness: Liveness::Unknown, reason: "discovery is off".into(), latency: None, mac: None };
        }
        let own = self.own.iter().find(|(own, _)| *own == ip);
        if ip.is_loopback() || own.is_some() {
            let mac = own.and_then(|(_, mac)| mac.clone());
            return Found { liveness: Liveness::Alive, reason: "this computer".into(), latency: None, mac };
        }

        let segment = self.segments.iter().find(|(_, n)| n.contains(ip)).map(|(interface, _)| *interface);
        let segment = segment.filter(|_| matches!(self.mode, Discovery::Auto | Discovery::Arp));
        let on_segment = segment.is_some();
        let arp_only = self.mode == Discovery::Arp;
        let asking = if ip.is_ipv6() { "Neighbor Discovery" } else { "ARP" };
        if arp_only && !on_segment {
            let reason = format!("{asking} does not reach past the local network");
            return Found { liveness: Liveness::Unknown, reason, latency: None, mac: None };
        }
        let alone = format!("answered {asking}{}", if arp_only { "" } else { " only" });
        let started = Instant::now();
        let refused = AtomicBool::new(false);
        let mut attempts: FuturesUnordered<BoxFuture<'_, Option<Reply>>> = FuturesUnordered::new();
        // ARP has the last word on this segment, so a few ports are enough there.
        // Other systems have no way to ask ARP directly, so there they also make the system ask.
        let ports = match (arp_only, on_segment) {
            (true, _) if cfg!(windows) => 0,
            (_, true) => 3,
            _ => TCP_PING.len(),
        };
        for port in TCP_PING.into_iter().take(ports) {
            attempts.push(self.tcp_ping(ip, port, &refused).boxed());
        }
        if self.mode == Discovery::Auto {
            attempts.push(self.ping(ip).boxed());
        }
        let mut no_arp_reply = false;
        #[cfg(windows)]
        if let Some(interface) = segment {
            let source = self.route.source(ip.is_ipv6());
            // Windows waits a few seconds for a reply, and its answer decides the matter.
            let arp = tokio::task::spawn_blocking(move || neighbours::resolve(ip, source, interface));
            let quick = async {
                while let Some(reply) = attempts.next().await {
                    if reply.is_some() {
                        return reply;
                    }
                }
                None
            };
            let (arp, reply) = tokio::join!(arp, quick);
            match &arp {
                // This one stands for everybody.
                Ok(Ok(Some(mac))) if *mac != [0xff; 6] => {
                    let mac = mac_text(*mac);
                    let (reason, latency) = match reply {
                        Some(reply) => (reply.reason, reply.latency),
                        None => {
                            return Found { liveness: Liveness::Alive, reason: alone, latency: None, mac: Some(mac) };
                        }
                    };
                    return alive(Reply { reason, mac: Some(mac), latency });
                }
                Ok(Ok(None)) if reply.is_none() => no_arp_reply = true,
                _ => {}
            }
            if let Some(mut reply) = reply {
                let why = match arp {
                    Ok(Err(error)) => format!("Windows could not ask by {asking}, error {error}"),
                    Err(error) => format!("asking by {asking} went wrong: {error}"),
                    _ => format!("no {asking} reply"),
                };
                reply.reason = format!("{}; no MAC: {why}", reply.reason);
                return alive(reply);
            }
        }
        while let Some(reply) = attempts.next().await {
            if let Some(mut reply) = reply {
                if arp_only {
                    break;
                }
                if let Some(interface) = segment {
                    reply.mac = self.neighbour(ip, interface).flatten();
                    if reply.mac.is_none() {
                        reply.reason.push_str(&format!("; no MAC: no {asking} reply"));
                    }
                } else if self.mode == Discovery::Tcp {
                    reply.reason.push_str("; no MAC: \"Find hosts\" is set to TCP only");
                } else {
                    reply.reason.push_str("; no MAC: not on the network of the adapter in use");
                }
                return alive(reply);
            }
        }

        if on_segment && refused.load(Relaxed) {
            // Nobody was asked, so an empty entry in the table means nothing.
            let reason = net::REFUSED_BY_MACOS.to_string();
            return Found { liveness: Liveness::Unknown, reason, latency: None, mac: None };
        }
        // Nothing answered. On this segment the kernel had to ask for the MAC, so look at that.
        if let Some(interface) = segment {
            let mut entry = self.neighbour(ip, interface);
            if matches!(entry, Some(Some(_))) && self.known_before.contains(&ip) {
                // The entry may be left over from a host that has gone. The probes above make the
                // system check it again, and by then it is either confirmed or marked as failed.
                if cfg!(any(target_os = "openbsd", target_os = "freebsd")) && ip.is_ipv4() {
                    // It keeps an entry for up to 20 minutes without checking it, so it proves nothing.
                    let reason = format!("no reply; it answered {asking} earlier and may be gone now");
                    return Found { liveness: Liveness::Unknown, reason, latency: None, mac: entry.flatten() };
                }
                entry = self.recheck(ip, interface).await;
            }
            match entry {
                Some(Some(mac)) => {
                    return Found { liveness: Liveness::Alive, reason: alone, latency: None, mac: Some(mac) };
                }
                Some(None) => no_arp_reply = true,
                None => {}
            }
        }
        let (liveness, reason) = if no_arp_reply {
            (Liveness::Down, format!("no {asking} reply"))
        } else {
            (Liveness::Unknown, format!("no reply in {} ms", started.elapsed().as_millis()))
        };
        Found { liveness, reason, latency: None, mac: None }
    }

    #[cfg(not(target_os = "macos"))]
    async fn recheck(&self, ip: IpAddr, interface: u32) -> Option<Option<String>> {
        tokio::time::sleep(ARP_RECHECK).await;
        self.neighbour(ip, interface)
    }

    /// macOS believes an answer for up to three minutes. After that the probes above made it ask again, but
    /// it keeps the old entry, so whether an answer came has to be asked separately.
    #[cfg(target_os = "macos")]
    async fn recheck(&self, ip: IpAddr, interface: u32) -> Option<Option<String>> {
        if ip.is_ipv6() {
            tokio::time::sleep(ARP_RECHECK).await;
        }
        self.neighbour(ip, interface).map(|mac| mac.filter(|_| !crate::bsd::unanswered(ip)))
    }

    /// Outer `None`: not in the table. Inner `None`: asked, and nobody answered.
    fn neighbour(&self, ip: IpAddr, interface: u32) -> Option<Option<String>> {
        match ip {
            IpAddr::V4(ip) => net::neighbours().remove(&ip),
            IpAddr::V6(ip) => {
                let entry = neighbours::table().into_iter().find(|(other, i, _)| (*other, *i) == (ip, interface));
                entry.map(|(.., mac)| mac.map(mac_text))
            }
        }
    }

    async fn tcp_ping(&self, ip: IpAddr, port: u16, refused: &AtomicBool) -> Option<Reply> {
        let _permit = self.permits.acquire().await.ok()?;
        let started = Instant::now();
        let what = match connect(ip, port, &self.route, self.timeout).await {
            Ok(_) => "open",
            Err(e) => {
                refused.fetch_or(net::refused_by_macos(&e), Relaxed);
                match classify(e) {
                    Ok(PortState::Closed) => "refused",
                    _ => return None,
                }
            }
        };
        Some(Reply { reason: format!("tcp {port} {what}"), mac: None, latency: started.elapsed() })
    }

    async fn ping(&self, ip: IpAddr) -> Option<Reply> {
        let latency = self.pinger.ping(ip, self.timeout, &self.route).await.ok()??;
        Some(Reply { reason: "answered ping".into(), mac: None, latency })
    }
}

fn alive(reply: Reply) -> Found {
    Found { liveness: Liveness::Alive, reason: reply.reason, latency: Some(reply.latency), mac: reply.mac }
}

/// ICMP echo, by whichever route the system allows without elevation.
#[cfg(unix)]
pub struct Pinger {
    v4: Option<surge_ping::Client>,
    v6: Option<surge_ping::Client>,
    #[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
    enabled: bool,
}

/// OpenBSD and FreeBSD let nobody but root send a ping, except through their own program.
#[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
async fn ping_program(ip: IpAddr, timeout: Duration, route: &Route) -> io::Result<Option<Duration>> {
    /// A user may not start many programs at once.
    static AT_ONCE: Semaphore = Semaphore::const_new(24);
    let _permit = AT_ONCE.acquire().await.map_err(io::Error::other)?;
    let link_local = matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
    let target = if link_local { format!("{ip}%{}", route.scope()) } else { ip.to_string() };
    // FreeBSD has one program for both, and other letters for the limit and the source.
    let openbsd = cfg!(target_os = "openbsd");
    let (limit_is, source_is) = if openbsd { ("-w", "-I") } else { ("-t", "-S") };
    let mut ping = std::process::Command::new(if openbsd && ip.is_ipv6() { "/sbin/ping6" } else { "/sbin/ping" });
    ping.args(["-n", "-q", "-c", "1", limit_is, &timeout.as_secs_f64().ceil().max(1.0).to_string()]);
    if let Some(source) = route.source(ip.is_ipv6()).filter(|_| !link_local) {
        ping.args([source_is, &source.to_string()]);
    }
    ping.arg(target).stdin(std::process::Stdio::null());
    let started = Instant::now();
    let output = tokio::task::spawn_blocking(move || ping.output()).await.map_err(io::Error::other)??;
    if !output.status.success() {
        return Ok(None);
    }
    // round-trip min/avg/max/std-dev = 0.329/0.329/0.329/0.000 ms
    let text = String::from_utf8_lossy(&output.stdout);
    let shortest = text.rsplit_once("= ").and_then(|(_, times)| times.split('/').next()?.parse::<f64>().ok());
    let shortest = shortest.and_then(|ms| Duration::try_from_secs_f64(ms / 1000.0).ok());
    Ok(Some(shortest.unwrap_or_else(|| started.elapsed())))
}

#[cfg(unix)]
impl Pinger {
    /// Must be called inside a Tokio runtime.
    pub fn new(route: &Route) -> Self {
        let client = |kind| {
            let mut config = surge_ping::Config::builder().kind(kind);
            if let Some(interface) = &route.interface {
                config = config.interface(&interface.name);
                if let Some(index) = std::num::NonZeroU32::new(interface.index) {
                    config = config.interface_index(index);
                }
            }
            surge_ping::Client::new(&config.build()).ok()
        };
        Self {
            v4: client(surge_ping::ICMP::V4),
            v6: client(surge_ping::ICMP::V6),
            #[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
            enabled: true,
        }
    }

    pub fn none() -> Self {
        Self {
            v4: None,
            v6: None,
            #[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
            enabled: false,
        }
    }

    pub fn available(&self) -> bool {
        self.v4.is_some() || cfg!(any(target_os = "openbsd", target_os = "freebsd"))
    }

    async fn ping(&self, ip: IpAddr, timeout: Duration, route: &Route) -> io::Result<Option<Duration>> {
        use std::hash::{BuildHasher, RandomState};
        let Some(client) = (if ip.is_ipv6() { &self.v6 } else { &self.v4 }) else {
            #[cfg(any(target_os = "openbsd", target_os = "freebsd"))]
            if self.enabled {
                return ping_program(ip, timeout, route).await;
            }
            return Ok(None);
        };
        let id = RandomState::new().hash_one(ip) as u16;
        let mut pinger = client.pinger(ip, surge_ping::PingIdentifier(id)).await;
        pinger.timeout(timeout).scope_id(route.scope());
        match pinger.ping(surge_ping::PingSequence(0), &[0x61; 32]).await {
            Ok((surge_ping::IcmpPacket::V4(p), rtt)) if p.get_icmp_type().0 == 0 => Ok(Some(rtt)),
            Ok((surge_ping::IcmpPacket::V6(p), rtt)) if p.get_icmpv6_type().0 == 129 => Ok(Some(rtt)),
            _ => Ok(None),
        }
    }
}

/// Windows offers ping to every user through its own helper library.
#[cfg(windows)]
pub struct Pinger {
    enabled: bool,
}

#[cfg(windows)]
impl Pinger {
    pub fn new(_: &Route) -> Self {
        Self { enabled: true }
    }

    pub fn none() -> Self {
        Self { enabled: false }
    }

    pub fn available(&self) -> bool {
        self.enabled
    }

    async fn ping(&self, ip: IpAddr, timeout: Duration, route: &Route) -> io::Result<Option<Duration>> {
        if !self.enabled {
            return Ok(None);
        }
        let (source, scope) = (route.source(ip.is_ipv6()), route.scope());
        let ping = move || match ip {
            IpAddr::V4(ip) => windows_ping(ip, source, timeout),
            IpAddr::V6(ip) => neighbours::ping6(SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, scope)), source, timeout),
        };
        tokio::task::spawn_blocking(ping).await.map_err(io::Error::other)
    }
}

#[cfg(not(any(unix, windows)))]
pub struct Pinger;

#[cfg(not(any(unix, windows)))]
impl Pinger {
    pub fn new(_: &Route) -> Self {
        Self
    }
    pub fn none() -> Self {
        Self
    }
    pub fn available(&self) -> bool {
        false
    }
    async fn ping(&self, _: IpAddr, _: Duration, _: &Route) -> io::Result<Option<Duration>> {
        Ok(None)
    }
}

#[cfg(windows)]
fn native(ip: Option<IpAddr>) -> u32 {
    match ip {
        Some(IpAddr::V4(ip)) => u32::from_ne_bytes(ip.octets()),
        _ => 0,
    }
}

#[cfg(windows)]
fn windows_ping(ip: Ipv4Addr, source: Option<IpAddr>, timeout: Duration) -> Option<Duration> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
    };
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
            native(source),
            native(Some(ip.into())),
            DATA.as_ptr().cast(),
            DATA.len() as u16,
            std::ptr::null(),
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            timeout.as_millis() as u32,
        );
        let reply = (replies > 0).then(|| buffer.as_ptr().cast::<ICMP_ECHO_REPLY>().read());
        IcmpCloseHandle(handle);
        // To a broadcast address the first device that hears it answers, with its own address.
        reply
            .filter(|r| r.Status == 0 && r.Address == native(Some(ip.into())))
            .map(|r| Duration::from_millis(r.RoundTripTime as u64))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pings_this_computer() {
        let route = Route::default();
        let pinger = Pinger::new(&route);
        // Some systems let this user send no ping, and then discovery goes on without it.
        if pinger.available() {
            let answer = pinger.ping([127, 0, 0, 1].into(), Duration::from_secs(2), &route).await;
            assert!(matches!(answer, Ok(Some(_))), "{answer:?}");
        }
    }
}
