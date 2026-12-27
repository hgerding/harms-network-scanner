//! Is there a host at this address? Three answers: alive, down, or unknown.
//!
//! Silence is not proof of absence. `Down` is only reported where ARP, or Neighbor Discovery for IPv6,
//! can prove it, on the local segment; everywhere else no reply means `Unknown`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use crate::engine::Pool;
use crate::net::{Interface, Network, mac_text};
use crate::probe::{ConnectScanner, classify};
use crate::{Cancel, Discovery, Liveness, PortState, SLICE, sys};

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
    tcp: Arc<ConnectScanner>,
    ping: bool,
    /// The addresses of this computer, with the MAC of their adapter.
    own: Vec<(IpAddr, Option<[u8; 6]>)>,
    /// Networks on this segment, where ARP or Neighbor Discovery settles the question.
    segments: Vec<(u32, Network)>,
    known_before: HashSet<IpAddr>,
}

/// What one attempt found out.
enum News {
    Reply {
        reason: String,
        latency: Duration,
    },
    /// The outcome of asking ARP or Neighbor Discovery: the owner's MAC, nobody, or the number of an error.
    Arp(Result<Option<[u8; 6]>, u32>),
}

impl Discoverer {
    pub fn new(mode: Discovery, tcp: Arc<ConnectScanner>, interfaces: &[Interface]) -> Self {
        let chosen = tcp.route.interface.as_ref().map(|i| i.index);
        let segments = interfaces
            .iter()
            .filter(|i| i.up && !i.loopback && i.mac.is_some())
            .filter(|i| chosen.is_none_or(|index| index == i.index))
            .flat_map(|i| i.networks.iter().map(|n| (i.index, n.clone())))
            .collect();
        let v4 = sys::neighbours().into_iter().map(|(ip, mac)| (ip.into(), mac));
        let v6 = sys::neighbours6().into_iter().map(|(ip, _, mac)| (ip.into(), mac));
        let known_before = v4.chain(v6).filter(|(_, mac)| mac.is_some()).map(|(ip, _)| ip).collect();
        Self {
            mode,
            ping: mode == Discovery::Auto && sys::ping_allowed(),
            own: interfaces.iter().flat_map(|i| i.networks.iter().map(|n| (n.address, i.mac))).collect(),
            segments,
            known_before,
            tcp,
        }
    }

    /// `None` when stopped before anything was known.
    pub fn check(&self, ip: IpAddr, pool: &Pool, stop: &Cancel) -> Option<Found> {
        let plain = |liveness, reason: &str| Found { liveness, reason: reason.into(), latency: None, mac: None };
        if self.mode == Discovery::Off {
            return Some(plain(Liveness::Unknown, "discovery is off"));
        }
        let own = self.own.iter().find(|(own, _)| *own == ip);
        if ip.is_loopback() || own.is_some() {
            let mac = own.and_then(|(_, mac)| *mac).map(mac_text);
            return Some(Found { mac, ..plain(Liveness::Alive, "this computer") });
        }

        let started = Instant::now();
        let segment = self.segments.iter().find(|(_, n)| n.contains(ip)).map(|(interface, _)| *interface);
        let segment = segment.filter(|_| matches!(self.mode, Discovery::Auto | Discovery::Arp));
        let on_segment = segment.is_some();
        let arp_only = self.mode == Discovery::Arp;
        let asking = if ip.is_ipv6() { "Neighbor Discovery" } else { "ARP" };
        if arp_only && !on_segment {
            return Some(plain(Liveness::Unknown, &format!("{asking} does not reach past the local network")));
        }
        let (tell, news) = channel();
        // ARP has the last word on this segment, so a few ports are enough there.
        // Linux has no way to ask ARP directly, so there they also make the system ask.
        let ports = match (arp_only, on_segment) {
            (true, _) if cfg!(windows) => 0,
            (_, true) => 3,
            _ => TCP_PING.len(),
        };
        for port in TCP_PING.into_iter().take(ports) {
            let (tcp, tell, stop) = (self.tcp.clone(), tell.clone(), stop.clone());
            pool.run(move || {
                let started = Instant::now();
                let what = match tcp.connect(ip, port, &stop).map_err(classify) {
                    Ok(Some(_)) => "open",
                    Err(Ok(PortState::Closed)) => "refused",
                    _ => return,
                };
                let _ = tell.send(News::Reply { reason: format!("tcp {port} {what}"), latency: started.elapsed() });
            });
        }
        if self.ping {
            let (tcp, tell, stop) = (self.tcp.clone(), tell.clone(), stop.clone());
            pool.run(move || {
                let source = tcp.route.source(ip.is_ipv6());
                if let Some(latency) = sys::ping(tcp.route.address(ip, 0), source, tcp.timeout, &stop) {
                    let _ = tell.send(News::Reply { reason: "answered ping".into(), latency });
                }
            });
        }
        if let (true, Some(interface)) = (cfg!(windows), segment) {
            let (source, tell) = (self.tcp.route.source(ip.is_ipv6()), tell.clone());
            pool.run(move || {
                let _ = tell.send(News::Arp(sys::resolve(ip, source, interface)));
            });
        }
        drop(tell);

        // The channel ends when the last attempt is over.
        let (mut reply, mut arp, mut trouble) = (None, None, None);
        loop {
            match news.recv_timeout(SLICE) {
                Err(RecvTimeoutError::Disconnected) => break,
                // ARP on Windows cannot be interrupted, so do not wait for it after a stop.
                Err(RecvTimeoutError::Timeout) if stop.is_stopped() => break,
                Err(RecvTimeoutError::Timeout) => {}
                Ok(News::Reply { reason, latency }) => {
                    reply.get_or_insert((reason, latency));
                }
                Ok(News::Arp(Ok(answer))) => arp = Some(answer),
                Ok(News::Arp(Err(error))) => trouble = Some(error),
            }
            // On Windows the ARP answer brings the MAC, and comes quickly when there is a host.
            if reply.is_some() && (!cfg!(windows) || !on_segment || arp.is_some() || trouble.is_some()) {
                break;
            }
        }
        if let (false, Some(interface), false) = (cfg!(windows), segment, stop.is_stopped()) {
            arp = self.neighbour(ip, interface, reply.is_none(), stop);
        }
        if reply.is_none() && stop.is_stopped() {
            return None;
        }
        if arp_only {
            reply = None;
        }
        let mac = arp.flatten().map(mac_text);
        Some(match (reply, arp) {
            (Some((reason, latency)), _) => {
                let why = match (arp, trouble) {
                    (Some(Some(_)), _) => String::new(),
                    _ if !on_segment && matches!(self.mode, Discovery::Tcp) => {
                        "; no MAC: \"Find hosts\" is set to TCP only".into()
                    }
                    _ if !on_segment => "; no MAC: not on the network of the adapter in use".into(),
                    (Some(None), _) => format!("; no MAC: no {asking} reply"),
                    (None, Some(error)) => format!("; no MAC: Windows could not ask by {asking}, error {error}"),
                    (None, None) => format!("; no MAC: the system has not asked by {asking}"),
                };
                Found { liveness: Liveness::Alive, reason: format!("{reason}{why}"), latency: Some(latency), mac }
            }
            (None, Some(Some(_))) => {
                let only = if arp_only { "" } else { " only" };
                Found { mac, ..plain(Liveness::Alive, &format!("answered {asking}{only}")) }
            }
            (None, Some(None)) => plain(Liveness::Down, &format!("no {asking} reply")),
            (None, None) => plain(Liveness::Unknown, &format!("no reply in {} ms", started.elapsed().as_millis())),
        })
    }

    /// What Linux learned about the MAC while the attempts above were sent.
    fn neighbour(&self, ip: IpAddr, interface: u32, silent: bool, stop: &Cancel) -> Option<Option<[u8; 6]>> {
        let look = || match ip {
            IpAddr::V4(ip) => sys::neighbours().remove(&ip),
            IpAddr::V6(ip) => {
                sys::neighbours6().into_iter().find(|(other, i, _)| (*other, *i) == (ip, interface)).map(|e| e.2)
            }
        };
        let entry = look();
        if silent && matches!(entry, Some(Some(_))) && self.known_before.contains(&ip) {
            // The entry may be left over from a host that has gone. The attempts make the system
            // check it again, and by then it is either confirmed or marked as failed.
            stop.sleep(ARP_RECHECK);
            return look();
        }
        entry
    }
}
