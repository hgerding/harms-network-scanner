use std::io;
use std::net::IpAddr;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::connect::address;
use super::{Answer, PortScanner, classify};
use crate::PortState;
use crate::net::Route;

/// Any reply means open, an ICMP refusal means closed, silence proves nothing.
pub struct UdpScanner {
    pub route: Route,
    pub timeout: Duration,
}

impl PortScanner for UdpScanner {
    fn probe(&self, ip: IpAddr, port: u16) -> BoxFuture<'_, io::Result<Answer>> {
        async move {
            let target = address(ip, port, &self.route);
            let socket = Socket::new(Domain::for_address(target), Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_nonblocking(true)?;
            if self.route.interface.is_some() {
                self.route.apply(&socket, ip.is_ipv6())?;
            } else {
                let any: IpAddr = if ip.is_ipv6() { [0u16; 8].into() } else { [0u8; 4].into() };
                socket.bind(&std::net::SocketAddr::new(any, 0).into())?;
            }
            let socket = UdpSocket::from_std(socket.into())?;
            let exchange = async {
                socket.connect(target).await?;
                socket.send(&payload(port)).await?;
                let mut buffer = [0u8; 2048];
                match socket.recv(&mut buffer).await {
                    // Windows: the reply was longer than the buffer, which is still a reply.
                    Err(e) if cfg!(windows) && e.raw_os_error() == Some(10040) => Ok(0),
                    other => other,
                }
            };
            match timeout(self.timeout, exchange).await {
                Ok(Ok(_)) => Ok(PortState::Open.into()),
                Ok(Err(error)) => classify(error).map(Answer::from),
                Err(_) => Ok(PortState::Timeout.into()),
            }
        }
        .boxed()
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
