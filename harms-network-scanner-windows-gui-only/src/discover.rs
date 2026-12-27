//! Is there a host at this address? Three answers: alive, down, or unknown.
//!
//! Silence is not proof of absence. `Down` is only reported where ARP can prove it, on the local
//! segment; everywhere else no reply means `Unknown`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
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
    own: Vec<Network>,
    /// Networks on this segment, where ARP settles the question.
    segments: Vec<(u32, Network)>,
    known_before: HashSet<Ipv4Addr>,
}

/// What one attempt found out.
enum News {
    Reply {
        reason: String,
        latency: Duration,
    },
    /// The outcome of asking ARP: the owner's MAC, or nobody.
    Arp(Option<[u8; 6]>),
}

impl Discoverer {
    pub fn new(mode: Discovery, tcp: Arc<ConnectScanner>, interfaces: &[Interface]) -> Self {
        let chosen = tcp.route.interface.as_ref().map(|i| i.index);
        let segments = interfaces
            .iter()
            .filter(|i| i.up && !i.loopback && i.mac.is_some())
            .filter(|i| chosen.is_none_or(|index| index == i.index))
            .flat_map(|i| i.networks.iter().filter(|n| n.address.is_ipv4()).map(|n| (i.index, n.clone())))
            .collect();
        Self {
            mode,
            ping: mode == Discovery::Auto && sys::ping_allowed(),
            own: interfaces.iter().flat_map(|i| i.networks.clone()).collect(),
            segments,
            known_before: sys::neighbours().into_iter().filter(|(_, mac)| mac.is_some()).map(|(ip, _)| ip).collect(),
            tcp,
        }
    }

    /// `None` when stopped before anything was known.
    pub fn check(&self, ip: IpAddr, pool: &Pool, stop: &Cancel) -> Option<Found> {
        let plain = |liveness, reason: &str| Found { liveness, reason: reason.into(), latency: None, mac: None };
        if self.mode == Discovery::Off {
            return Some(plain(Liveness::Unknown, "discovery is off"));
        }
        if ip.is_loopback() || self.own.iter().any(|n| n.address == ip) {
            return Some(plain(Liveness::Alive, "this computer"));
        }

        let started = Instant::now();
        let segment = self.segments.iter().find(|(_, n)| n.contains(ip)).map(|(interface, _)| *interface);
        let segment = segment.filter(|_| matches!(self.mode, Discovery::Auto | Discovery::Arp));
        let on_segment = segment.is_some();
        let arp_only = self.mode == Discovery::Arp;
        if arp_only && !on_segment {
            return Some(plain(Liveness::Unknown, "ARP does not reach past the local network"));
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
        if let (true, Some(interface), IpAddr::V4(v4)) = (cfg!(windows), segment, ip) {
            let (source, tell) = (self.tcp.route.source(false), tell.clone());
            pool.run(move || {
                if let Some(answer) = sys::arp(v4, source, interface) {
                    let _ = tell.send(News::Arp(answer));
                }
            });
        }
        drop(tell);

        // The channel ends when the last attempt is over.
        let (mut reply, mut arp) = (None, None);
        loop {
            match news.recv_timeout(SLICE) {
                Err(RecvTimeoutError::Disconnected) => break,
                // ARP on Windows cannot be interrupted, so do not wait for it after a stop.
                Err(RecvTimeoutError::Timeout) if stop.is_stopped() => break,
                Err(RecvTimeoutError::Timeout) => {}
                Ok(News::Reply { reason, latency }) => {
                    reply.get_or_insert((reason, latency));
                }
                Ok(News::Arp(answer)) => arp = Some(answer),
            }
            // On Windows the ARP answer brings the MAC, and comes quickly when there is a host.
            if reply.is_some() && (!cfg!(windows) || !on_segment || arp.is_some()) {
                break;
            }
        }
        if !cfg!(windows) && on_segment && !stop.is_stopped() {
            arp = self.neighbour(ip, reply.is_none(), stop);
        }
        if reply.is_none() && stop.is_stopped() {
            return None;
        }
        if arp_only {
            reply = None;
        }
        let mac = arp.flatten().map(mac_text);
        Some(match (reply, arp) {
            (Some((reason, latency)), _) => Found { liveness: Liveness::Alive, reason, latency: Some(latency), mac },
            (None, Some(Some(_))) => {
                Found { mac, ..plain(Liveness::Alive, if arp_only { "answered ARP" } else { "answered ARP only" }) }
            }
            (None, Some(None)) => plain(Liveness::Down, "no ARP reply"),
            (None, None) => plain(Liveness::Unknown, &format!("no reply in {} ms", started.elapsed().as_millis())),
        })
    }

    /// What Linux learned about the MAC while the attempts above were sent.
    fn neighbour(&self, ip: IpAddr, silent: bool, stop: &Cancel) -> Option<Option<[u8; 6]>> {
        let IpAddr::V4(ip) = ip else { return None };
        let entry = sys::neighbours().remove(&ip);
        if silent && matches!(entry, Some(Some(_))) && self.known_before.contains(&ip) {
            // The entry may be left over from a host that has gone. The attempts make the system
            // check it again, and by then it is either confirmed or marked as failed.
            stop.sleep(ARP_RECHECK);
            return sys::neighbours().remove(&ip);
        }
        entry
    }
}
