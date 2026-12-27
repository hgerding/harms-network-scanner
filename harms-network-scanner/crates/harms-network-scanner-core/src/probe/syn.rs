//! Half-open TCP scan: send a SYN, read the answer, never finish the handshake.
//!
//! The operating system did not open these connections, so it resets them itself when a SYN-ACK
//! arrives. IPv4 over Ethernet only; anything else falls back to a normal connection.
//!
//! Every received byte comes from strangers. It is only read through checked slices, so a malformed
//! packet can at worst be ignored.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use tokio::sync::oneshot;

use super::connect::ConnectScanner;
use super::{Answer, PortScanner};
use crate::link::RawLink;
use crate::net::{Interface, Network, outbound_interface, source_for};
use crate::{PortState, Result, invalid};

type Mac = [u8; 6];

const FIN_SYN_RST_ACK: u8 = 0x17;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const SYN_ACK: u8 = 0x12;

#[derive(Default)]
struct Shared {
    waiting: Mutex<HashMap<(Ipv4Addr, u16), oneshot::Sender<PortState>>>,
    macs: Mutex<HashMap<Ipv4Addr, Mac>>,
    stop: AtomicBool,
}

pub struct SynScanner {
    fallback: ConnectScanner,
    own: Vec<Network>,
    segments: Vec<Network>,
    gateway: Option<Ipv4Addr>,
    source: Ipv4Addr,
    source_mac: Mac,
    /// Bound and never used, so no other program gets this port and its traffic mixed with ours.
    _reserved: TcpListener,
    source_port: u16,
    link: Arc<RawLink>,
    shared: Arc<Shared>,
}

impl SynScanner {
    pub fn new(fallback: ConnectScanner, interfaces: &[Interface], first_target: Option<IpAddr>) -> Result<Self> {
        let chosen = fallback
            .route
            .interface
            .as_ref()
            .or_else(|| first_target.and_then(|ip| outbound_interface(ip, interfaces)))
            .ok_or_else(|| invalid("could not tell which interface to use for a SYN scan; choose one"))?;
        // Scanning this computer itself goes through the fallback, so any Ethernet adapter will do.
        let chosen = if chosen.loopback {
            interfaces.iter().find(|i| i.up && !i.loopback && i.mac.is_some()).unwrap_or(chosen)
        } else {
            chosen
        };
        let source = first_target
            .and_then(source_for)
            .filter(|ip| chosen.networks.iter().any(|n| n.address == *ip))
            .or_else(|| chosen.networks.iter().map(|n| n.address).find(IpAddr::is_ipv4));
        let Some(IpAddr::V4(source)) = source else {
            return Err(invalid(format!("interface \"{}\" has no IPv4 address for a SYN scan", chosen.name)));
        };
        let source_mac = chosen
            .mac
            .as_deref()
            .and_then(parse_mac)
            .ok_or_else(|| invalid(format!("interface \"{}\" is not Ethernet; use a connect scan", chosen.name)))?;
        let link = Arc::new(RawLink::open(chosen)?);
        let reserved = TcpListener::bind((source, 0))?;
        let source_port = reserved.local_addr()?.port();
        let shared = Arc::new(Shared::default());
        let (thread_link, thread_shared) = (link.clone(), shared.clone());
        std::thread::Builder::new().name("syn-receiver".into()).spawn(move || {
            let mut buffer = [0u8; 2048];
            while !thread_shared.stop.load(Relaxed) {
                match thread_link.receive(&mut buffer) {
                    Ok(Some(length)) => {
                        handle(&buffer[..length], source_port, source, &thread_shared);
                    }
                    Ok(None) => {}
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        })?;
        Ok(Self {
            own: interfaces.iter().flat_map(|i| i.networks.clone()).collect(),
            segments: chosen.networks.clone(),
            gateway: chosen.gateways.iter().find_map(|ip| if let IpAddr::V4(ip) = ip { Some(*ip) } else { None }),
            source,
            source_mac,
            _reserved: reserved,
            source_port,
            link,
            shared,
            fallback,
        })
    }

    /// Asks for the MAC of the next hop. `None` when nobody owns the address.
    async fn next_hop(&self, ip: Ipv4Addr) -> io::Result<Option<Mac>> {
        let hop = if self.segments.iter().any(|n| n.contains(ip.into())) {
            ip
        } else {
            self.gateway.ok_or_else(|| io::Error::other("this interface has no gateway for that address"))?
        };
        let known = || self.shared.macs.lock().ok().and_then(|macs| macs.get(&hop).copied());
        for attempt in 0..3u64 {
            if let Some(mac) = known() {
                return Ok(Some(mac));
            }
            self.link.send(&arp_request(self.source_mac, self.source, hop))?;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(5 * (attempt + 1))).await;
                if known().is_some() {
                    break;
                }
            }
        }
        Ok(known())
    }

    async fn half_open(&self, ip: Ipv4Addr, port: u16) -> io::Result<Answer> {
        let Some(mac) = self.next_hop(ip).await? else { return Ok(PortState::Timeout.into()) };
        let (tell, answer) = oneshot::channel();
        let key = (ip, port);
        self.shared.waiting.lock().map_err(|_| io::Error::other("receiver failed"))?.insert(key, tell);
        let sent = self.link.send(&syn_frame(self.source_mac, mac, self.source, ip, self.source_port, port));
        let state = match sent {
            Ok(()) => tokio::time::timeout(self.fallback.timeout, answer).await,
            Err(error) => {
                self.forget(key);
                return Err(error);
            }
        };
        self.forget(key);
        Ok(state.ok().and_then(|s| s.ok()).unwrap_or(PortState::Timeout).into())
    }

    fn forget(&self, key: (Ipv4Addr, u16)) {
        if let Ok(mut waiting) = self.shared.waiting.lock() {
            waiting.remove(&key);
        }
    }
}

impl Drop for SynScanner {
    fn drop(&mut self) {
        self.shared.stop.store(true, Relaxed);
    }
}

impl PortScanner for SynScanner {
    fn probe(&self, ip: IpAddr, port: u16) -> BoxFuture<'_, io::Result<Answer>> {
        match ip {
            IpAddr::V4(v4) if !v4.is_loopback() && !self.own.iter().any(|n| n.address == ip) => {
                self.half_open(v4, port).boxed()
            }
            _ => self.fallback.probe(ip, port),
        }
    }
}

fn parse_mac(text: &str) -> Option<Mac> {
    let bytes = text.split([':', '-']).map(|part| u8::from_str_radix(part, 16).ok()).collect::<Option<Vec<_>>>()?;
    bytes.try_into().ok()
}

fn read<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at + N)?.try_into().ok()
}

/// `None` for everything that is not an answer to one of our probes.
fn handle(frame: &[u8], our_port: u16, our_ip: Ipv4Addr, shared: &Shared) -> Option<()> {
    let body = frame.get(14..)?;
    match read(frame, 12)? {
        [0x08, 0x06] => {
            let is_reply = read(body, 0)? == [0, 1, 8, 0, 6, 4, 0, 2];
            if is_reply && Ipv4Addr::from(read::<4>(body, 24)?) == our_ip {
                shared.macs.lock().ok()?.insert(read::<4>(body, 14)?.into(), read(body, 8)?);
            }
        }
        [0x08, 0x00] => {
            let [first] = read(body, 0)?;
            let is_first_fragment = u16::from_be_bytes(read(body, 6)?) & 0x1FFF == 0;
            let to_us = Ipv4Addr::from(read::<4>(body, 16)?) == our_ip;
            if first >> 4 != 4 || read(body, 9)? != [6] || !is_first_fragment || !to_us {
                return None;
            }
            let tcp = body.get((first & 0x0F) as usize * 4..)?;
            if u16::from_be_bytes(read(tcp, 2)?) != our_port {
                return None;
            }
            let [flags] = read(tcp, 13)?;
            let state = match flags & FIN_SYN_RST_ACK {
                SYN_ACK => PortState::Open,
                f if f & RST != 0 => PortState::Closed,
                _ => return None,
            };
            let from = (Ipv4Addr::from(read::<4>(body, 12)?), u16::from_be_bytes(read(tcp, 0)?));
            let _ = shared.waiting.lock().ok()?.remove(&from)?.send(state);
        }
        _ => return None,
    }
    Some(())
}

fn arp_request(mac: Mac, source: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    [&[0xFF; 6][..], &mac, &[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1], &mac, &source.octets(), &[0; 6], &target.octets()]
        .concat()
}

/// The Internet checksum: the inverted ones'-complement sum of 16-bit words.
fn checksum(parts: &[&[u8]]) -> [u8; 2] {
    // Each part has an even length, so words never straddle two of them.
    let words = parts.iter().flat_map(|part| part.chunks(2)).map(|w| u16::from_be_bytes([w[0], w[1]]) as u32);
    let mut sum: u32 = words.sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

fn syn_frame(from_mac: Mac, to_mac: Mac, from: Ipv4Addr, to: Ipv4Addr, from_port: u16, to_port: u16) -> Vec<u8> {
    let random = RandomState::new().hash_one((to, to_port)).to_be_bytes();
    // Version and length, total length 44, random id, no fragments, TTL 64, TCP.
    let mut ip = [0x45, 0, 0, 44, random[0], random[1], 0, 0, 64, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ip[12..16].copy_from_slice(&from.octets());
    ip[16..].copy_from_slice(&to.octets());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum);

    let mut tcp = [0u8; 24];
    tcp[..2].copy_from_slice(&from_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&to_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&random[2..6]);
    tcp[12..16].copy_from_slice(&[6 << 4, SYN, 0xFA, 0xF0]);
    // An MSS option of 1460, because some firewalls drop a SYN that has none.
    tcp[20..].copy_from_slice(&[2, 4, 0x05, 0xB4]);
    let sum = checksum(&[&from.octets(), &to.octets(), &[0, 6, 0, 24], &tcp]);
    tcp[16..18].copy_from_slice(&sum);

    [&to_mac[..], &from_mac, &[0x08, 0x00], &ip, &tcp].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const US: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const THEM: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    #[test]
    fn answers_reach_the_right_probe() {
        let shared = Shared::default();
        let (tell, mut answer) = oneshot::channel();
        shared.waiting.lock().unwrap().insert((THEM, 80), tell);
        let mut reply = syn_frame([0; 6], [0; 6], THEM, US, 80, 5000);
        assert!(handle(&reply, 5000, US, &shared).is_none(), "a bare SYN is not an answer");
        reply[14 + 20 + 13] = SYN_ACK;
        assert!(handle(&reply, 5001, US, &shared).is_none(), "another program's port");
        handle(&reply, 5000, US, &shared).unwrap();
        assert_eq!(answer.try_recv(), Ok(PortState::Open));
    }

    #[test]
    fn damaged_frames_are_ignored() {
        let shared = Shared::default();
        let mut good = syn_frame([0; 6], [0; 6], THEM, US, 80, 5000);
        good[14 + 20 + 13] = SYN_ACK;
        for frame in [good, arp_request([1; 6], THEM, US)] {
            for length in 0..frame.len() {
                handle(&frame[..length], 5000, US, &shared);
            }
            for at in 0..frame.len() {
                for value in 0..=255 {
                    let mut damaged = frame.clone();
                    damaged[at] = value;
                    handle(&damaged, 5000, US, &shared);
                }
            }
        }
    }

    #[test]
    fn checksums_verify() {
        // A correct header sums to zero when its own checksum is included.
        let frame = syn_frame([0; 6], [0; 6], US, THEM, 5000, 443);
        assert_eq!(checksum(&[&frame[14..34]]), [0, 0]);
        assert_eq!(checksum(&[&US.octets(), &THEM.octets(), &[0, 6, 0, 24], &frame[34..]]), [0, 0]);
        // The worked example from RFC 1071, section 3.
        assert_eq!(checksum(&[&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]]), (!0xddf2u16).to_be_bytes());
    }
}
