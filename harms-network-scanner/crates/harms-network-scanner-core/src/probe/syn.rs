//! Half-open TCP scan: send a SYN, read the answer, never finish the handshake.
//!
//! The operating system did not open these connections, so it resets them itself when a SYN-ACK
//! arrives. IPv4 over Ethernet only; anything else falls back to a normal connection.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use pnet::datalink::{self, Channel, DataLinkReceiver, DataLinkSender};
use pnet::packet::Packet;
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{self, Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{self, MutableTcpPacket, TcpFlags, TcpOption, TcpPacket};
use pnet::util::MacAddr;
use tokio::sync::oneshot;

use super::connect::ConnectScanner;
use super::{Answer, PortScanner};
use crate::net::{Interface, Network, outbound_interface, source_for};
use crate::{PortState, Result, invalid};

const ETHERNET: usize = 14;
const IP: usize = 20;
/// With an MSS option, because some firewalls drop a SYN that has none.
const TCP: usize = 24;

type Waiting = Mutex<HashMap<(Ipv4Addr, u16), oneshot::Sender<PortState>>>;

#[derive(Default)]
struct Shared {
    waiting: Waiting,
    macs: Mutex<HashMap<Ipv4Addr, MacAddr>>,
    stop: AtomicBool,
}

pub struct SynScanner {
    fallback: ConnectScanner,
    own: Vec<Network>,
    segments: Vec<Network>,
    gateway: Option<Ipv4Addr>,
    source: Ipv4Addr,
    source_mac: MacAddr,
    /// Bound and never used, so no other program gets this port and its traffic mixed with ours.
    reserved: TcpListener,
    sender: Mutex<Box<dyn DataLinkSender>>,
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
        let device = datalink::interfaces()
            .into_iter()
            .find(|i| i.ips.iter().any(|net| net.ip() == IpAddr::V4(source)))
            .ok_or_else(|| invalid(format!("no capture device for interface \"{}\"", chosen.name)))?;
        let source_mac = device
            .mac
            .filter(|mac| *mac != MacAddr::zero())
            .ok_or_else(|| invalid(format!("interface \"{}\" is not Ethernet; use a connect scan", chosen.name)))?;
        let config = datalink::Config { read_timeout: Some(Duration::from_millis(100)), ..Default::default() };
        let (sender, receiver) = match datalink::channel(&device, config)? {
            Channel::Ethernet(sender, receiver) => (sender, receiver),
            _ => return Err(invalid("this interface does not carry Ethernet frames")),
        };
        let reserved = TcpListener::bind((source, 0))?;
        // Only the reservation matters; drop anything that connects.
        reserved.set_nonblocking(true)?;
        let port = reserved.local_addr()?.port();
        let shared = Arc::new(Shared::default());
        let thread_shared = shared.clone();
        std::thread::Builder::new()
            .name("syn-receiver".into())
            .spawn(move || receive(receiver, port, source, &thread_shared))?;
        Ok(Self {
            own: interfaces.iter().flat_map(|i| i.networks.clone()).collect(),
            segments: chosen.networks.clone(),
            gateway: chosen.gateways.iter().find_map(|ip| match ip {
                IpAddr::V4(ip) => Some(*ip),
                IpAddr::V6(_) => None,
            }),
            source,
            source_mac,
            reserved,
            sender: Mutex::new(sender),
            shared,
            fallback,
        })
    }

    fn send(&self, frame: &[u8]) -> io::Result<()> {
        let mut sender = self.sender.lock().map_err(|_| io::Error::other("sender failed"))?;
        sender.send_to(frame, None).unwrap_or_else(|| Err(io::Error::other("no send buffer")))
    }

    /// Asks for the MAC of the next hop. `None` when nobody owns the address.
    async fn next_hop(&self, ip: Ipv4Addr) -> io::Result<Option<MacAddr>> {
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
            self.send(&arp_request(self.source_mac, self.source, hop))?;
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
        let source_port = self.reserved.local_addr()?.port();
        let sent = self.send(&syn_frame(self.source_mac, mac, self.source, ip, source_port, port));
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

fn receive(mut receiver: Box<dyn DataLinkReceiver>, our_port: u16, our_ip: Ipv4Addr, shared: &Shared) {
    while !shared.stop.load(Relaxed) {
        match receiver.next() {
            Ok(frame) => {
                handle(frame, our_port, our_ip, shared);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {}
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn handle(frame: &[u8], our_port: u16, our_ip: Ipv4Addr, shared: &Shared) -> Option<()> {
    let ethernet = EthernetPacket::new(frame)?;
    match ethernet.get_ethertype() {
        EtherTypes::Arp => {
            let arp = ArpPacket::new(ethernet.payload())?;
            if arp.get_operation() == ArpOperations::Reply && arp.get_target_proto_addr() == our_ip {
                shared.macs.lock().ok()?.insert(arp.get_sender_proto_addr(), arp.get_sender_hw_addr());
            }
        }
        EtherTypes::Ipv4 => {
            let ip = Ipv4Packet::new(ethernet.payload())?;
            if ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp || ip.get_destination() != our_ip {
                return None;
            }
            let tcp = TcpPacket::new(ip.payload())?;
            if tcp.get_destination() != our_port {
                return None;
            }
            let flags = tcp.get_flags();
            let state = if flags & TcpFlags::RST != 0 {
                PortState::Closed
            } else if flags & (TcpFlags::SYN | TcpFlags::ACK) == TcpFlags::SYN | TcpFlags::ACK {
                PortState::Open
            } else {
                return None;
            };
            let waiting = shared.waiting.lock().ok()?.remove(&(ip.get_source(), tcp.get_source()))?;
            let _ = waiting.send(state);
        }
        _ => {}
    }
    Some(())
}

fn arp_request(mac: MacAddr, source: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let mut frame = vec![0u8; ETHERNET + 28];
    let (head, body) = frame.split_at_mut(ETHERNET);
    let mut ethernet = MutableEthernetPacket::new(head).expect("sized above");
    ethernet.set_destination(MacAddr::broadcast());
    ethernet.set_source(mac);
    ethernet.set_ethertype(EtherTypes::Arp);
    let mut arp = MutableArpPacket::new(body).expect("sized above");
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherTypes::Ipv4);
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(ArpOperations::Request);
    arp.set_sender_hw_addr(mac);
    arp.set_sender_proto_addr(source);
    arp.set_target_proto_addr(target);
    frame
}

fn syn_frame(
    from_mac: MacAddr,
    to_mac: MacAddr,
    from: Ipv4Addr,
    to: Ipv4Addr,
    from_port: u16,
    to_port: u16,
) -> Vec<u8> {
    use std::hash::{BuildHasher, RandomState};
    let mut frame = vec![0u8; ETHERNET + IP + TCP];
    let (head, rest) = frame.split_at_mut(ETHERNET);
    let (ip_part, tcp_part) = rest.split_at_mut(IP);
    let mut ethernet = MutableEthernetPacket::new(head).expect("sized above");
    ethernet.set_destination(to_mac);
    ethernet.set_source(from_mac);
    ethernet.set_ethertype(EtherTypes::Ipv4);

    let random = RandomState::new().hash_one((to, to_port));
    let mut ip = MutableIpv4Packet::new(ip_part).expect("sized above");
    ip.set_version(4);
    ip.set_header_length((IP / 4) as u8);
    ip.set_total_length((IP + TCP) as u16);
    ip.set_identification((random >> 32) as u16);
    ip.set_ttl(64);
    ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
    ip.set_source(from);
    ip.set_destination(to);
    ip.set_checksum(ipv4::checksum(&ip.to_immutable()));

    let mut packet = MutableTcpPacket::new(tcp_part).expect("sized above");
    packet.set_source(from_port);
    packet.set_destination(to_port);
    packet.set_sequence(random as u32);
    packet.set_data_offset((TCP / 4) as u8);
    packet.set_flags(TcpFlags::SYN);
    packet.set_window(64240);
    packet.set_options(&[TcpOption::mss(1460)]);
    packet.set_checksum(tcp::ipv4_checksum(&packet.to_immutable(), &from, &to));
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_reach_the_right_probe() {
        let (us, them) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let shared = Shared::default();
        let (tell, mut answer) = oneshot::channel();
        shared.waiting.lock().unwrap().insert((them, 80), tell);
        let mut reply = syn_frame(MacAddr::zero(), MacAddr::zero(), them, us, 80, 5000);
        assert!(handle(&reply, 5000, us, &shared).is_none(), "a bare SYN is not an answer");
        reply[ETHERNET + IP + 13] = TcpFlags::SYN | TcpFlags::ACK;
        assert!(handle(&reply, 5001, us, &shared).is_none(), "another program's port");
        handle(&reply, 5000, us, &shared).unwrap();
        assert_eq!(answer.try_recv(), Ok(PortState::Open));
    }

    #[test]
    fn syn_has_valid_checksums() {
        let (us, them) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let frame = syn_frame(MacAddr::zero(), MacAddr::zero(), us, them, 5000, 443);
        let ip = Ipv4Packet::new(&frame[ETHERNET..]).unwrap();
        assert_eq!(ip.get_checksum(), ipv4::checksum(&ip));
        let packet = TcpPacket::new(ip.payload()).unwrap();
        assert_eq!(packet.get_checksum(), tcp::ipv4_checksum(&packet, &us, &them));
    }
}
