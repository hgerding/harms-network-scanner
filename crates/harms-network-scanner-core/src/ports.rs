//! Port notation: `22,80,8000-8100` plus a few named sets.

use std::fmt;

use crate::{Error, Proto, Result, invalid, services};

/// Sorted, merged, inclusive port ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortSet {
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    pub fn parse(text: &str, proto: Proto) -> Result<Self> {
        let mut ranges = Vec::new();
        for word in text.split([',', ' ', '\n', '\t']).filter(|w| !w.is_empty()) {
            match word.to_ascii_lowercase().as_str() {
                "none" => {}
                "all" => ranges.push((1, 65535)),
                "well-known" => ranges.push((1, 1023)),
                "common" => ranges.extend(services::common(proto).map(|p| (p, p))),
                "quick" => ranges.extend(if proto == Proto::Udp { QUICK_UDP } else { QUICK }.iter().map(|p| (*p, *p))),
                "web" => ranges.extend([80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9443].map(|p| (p, p))),
                // The words above have no numbers of their own in the lists, so this ends.
                word => match LISTS.iter().find(|l| l.word == word) {
                    Some(list) => ranges.extend(Self::parse(list.ports(proto), proto)?.ranges),
                    None => ranges.push(parse_range(word)?),
                },
            }
        }
        Ok(Self::from_ranges(ranges))
    }

    pub fn from_ranges(mut ranges: Vec<(u16, u16)>) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self { ranges: merged }
    }

    pub fn count(&self) -> usize {
        self.ranges.iter().map(|(start, end)| (end - start) as usize + 1).sum()
    }

    /// Adds the port, or takes it out when it is there.
    pub fn flip(&self, port: u16) -> Self {
        let mut ranges = self.ranges.clone();
        match ranges.iter().position(|(start, end)| (*start..=*end).contains(&port)) {
            Some(place) => {
                let (start, end) = ranges.remove(place);
                ranges.extend((start < port).then(|| (start, port - 1)));
                ranges.extend((port < end).then(|| (port + 1, end)));
            }
            None => ranges.push((port, port)),
        }
        Self::from_ranges(ranges)
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.ranges.iter().flat_map(|(start, end)| *start..=*end)
    }
}

fn parse_range(word: &str) -> Result<(u16, u16)> {
    let port = |text: &str| -> Result<u16> {
        text.parse().ok().filter(|p| *p != 0).ok_or_else(|| -> Error {
            invalid(format!(
                "\"{word}\" is not a port: use 1 to 65535, a range such as 8000-8100, or the name of a list such as quick, web or all"
            ))
        })
    };
    let (start, end) = match word.split_once('-') {
        Some((start, end)) => (port(start)?, port(end)?),
        None => (port(word)?, port(word)?),
    };
    if start > end {
        return Err(invalid(format!("port range \"{word}\" runs backwards")));
    }
    Ok((start, end))
}

impl fmt::Display for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ranges.is_empty() {
            return f.write_str("none");
        }
        for (index, (start, end)) in self.ranges.iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            if start == end {
                write!(f, "{start}")?;
            } else {
                write!(f, "{start}-{end}")?;
            }
        }
        Ok(())
    }
}

/// Ports that belong to one purpose, to pick by name instead of typing numbers. Every list can be used for
/// TCP and for UDP.
pub struct PortList {
    /// The short name for the command line.
    pub word: &'static str,
    pub title: &'static str,
    pub tcp: &'static str,
    /// What `--port-list` scans over UDP as well. For all that UDP can scan see `ports`.
    pub udp: &'static str,
}

impl PortList {
    /// The ports of this list for TCP, or for UDP. A purpose that has UDP ports of its own uses those, and any
    /// other uses the same numbers.
    pub fn ports(&self, proto: Proto) -> &'static str {
        let own = UDP_PORTS.iter().find(|own| proto == Proto::Udp && own.0 == self.word);
        own.map_or(self.tcp, |own| own.1)
    }
}

const fn list(word: &'static str, title: &'static str, tcp: &'static str, udp: &'static str) -> PortList {
    PortList { word, title, tcp, udp }
}

/// The ports most often found open, a few from each purpose.
const QUICK: &[u16] =
    &[21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 465, 587, 993, 995, 3389, 8006, 8008, 8080, 9100];
/// The same for UDP, which has other services.
const QUICK_UDP: &[u16] =
    &[53, 67, 69, 111, 123, 137, 138, 161, 389, 500, 514, 1194, 1434, 1900, 3702, 4500, 5060, 5353];
const POPULAR_50: &str = "21-23,25,53,80,88,110,111,135,139,143,389,443,445,465,554,587,631,636,873,993,995,1433,1521,\
     1723,1883,2049,2222,3000,3306,3389,5000,5060,5432,5900,5985,6379,7547,8000,8008,8080,8081,8443,8888,9000,9090,\
     9100,10000,27017";
const EXPOSED: &str = "21,23,111,135,139,445,512-514,873,1433,1521,2049,2375,3306,3389,5432,5900,5985,6379,9200,10250,\
     11211,27017";

pub const LISTS: &[PortList] = &[
    // By what people look for most. These are picked by hand and not a measured ranking.
    list("quick", "Quick look: 20 common ports", "quick", "none"),
    list("popular-50", "Popular: 50 ports", POPULAR_50, "none"),
    list("common", "Popular: common services", "common", "none"),
    list("exposed", "Popular: often left open by mistake", EXPOSED, "none"),
    // By purpose.
    list("web", "Web servers (HTTP and HTTPS)", "web", "none"),
    list("rdp", "Remote Desktop (RDP)", "3389", "none"),
    list("remote-access", "Remote access (SSH, Telnet, VNC, RDP)", "22,23,3389,5900-5903,5985,5986", "none"),
    list("file-sharing", "File sharing", "21,139,445,548,873,2049", "none"),
    list("mail", "Mail servers", "25,110,143,465,587,993,995", "none"),
    list("databases", "Databases", "1433,1521,3306,5432,5984,6379,9042,9200,27017", "none"),
    list("dns", "DNS servers", "53", "53"),
    list("network-services", "Network services (DNS, NTP, SNMP, LDAP)", "53,88,389,636", "53,123,161"),
    list("directory", "Windows domain controllers", "53,88,135,139,389,445,464,636,3268,3269,9389", "none"),
    list("printers", "Printers", "515,631,9100", "none"),
    list("cameras", "Cameras and recorders", "80,443,554,8000,8080,8554,37777", "none"),
    list("smart-home", "Smart home and media players", "80,443,1400,1883,8008,8009,8060,8080,8123,8883,32400", "none"),
    list("phones", "Internet phones (SIP)", "80,443,2000,5060,5061", "5060"),
    list(
        "management",
        "Routers, switches and servers",
        "22,23,80,443,623,830,4443,8006,8080,8291,8443,10000",
        "161,623",
    ),
    list("vpn", "VPN gateways", "443,1194,1723", "500,1194,1701,4500,51820"),
    list("containers", "Containers and virtual machines", "902,2375,2376,5000,6443,8006,8443,9443,10250", "none"),
    // Whole ranges.
    list("well-known", "Well-known ports (1 to 1023)", "well-known", "none"),
    list("all", "All 65,535 ports", "all", "none"),
    list("none", "No ports, only find devices", "none", "none"),
];

/// For the lists above whose purpose has other ports over UDP.
const UDP_PORTS: &[(&str, &str)] = &[
    ("exposed", "53,69,111,123,137,161,389,1434,1900,3702,5353,11211"),
    ("network-services", "53,123,161,389"),
    ("directory", "53,88,123,137,389,464"),
    ("file-sharing", "69,111,137,138,2049"),
    ("databases", "1434"),
    ("vpn", "500,1194,1701,4500,51820"),
    ("printers", "161,3702,5353"),
    ("cameras", "1900,3702"),
    ("smart-home", "1900,5353"),
    ("phones", "3478,5060"),
    ("management", "161,623"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(text: &str) -> PortSet {
        PortSet::parse(text, Proto::Tcp).unwrap()
    }

    #[test]
    fn merges_and_counts() {
        let set = tcp("443, 80,81-90,85,22");
        assert_eq!(set.to_string(), "22,80-90,443");
        assert_eq!((set.count(), set.iter().count()), (13, 13));
        assert_eq!(tcp("1-65535").count(), 65535);
        assert_eq!(tcp("all"), tcp("1-65535,65535"));
    }

    #[test]
    fn a_port_is_added_and_taken_out() {
        assert_eq!(tcp("80-82").flip(81).to_string(), "80,82");
        assert_eq!(tcp("80,82").flip(81).to_string(), "80-82");
        assert_eq!(tcp("22").flip(22).to_string(), "none");
        assert_eq!(tcp("none").flip(65535).to_string(), "65535");
    }

    #[test]
    fn names_depend_on_the_protocol() {
        assert!(tcp("common").iter().any(|p| p == 22));
        assert!(PortSet::parse("common", Proto::Udp).unwrap().iter().all(|p| p != 22));
        assert!(tcp("none").is_empty());
    }

    #[test]
    fn mistakes_are_refused() {
        for text in ["0", "65536", "90-80", "http", "-5", "1-"] {
            assert!(PortSet::parse(text, Proto::Tcp).is_err(), "{text}");
        }
    }

    #[test]
    fn every_list_works_for_tcp_and_udp() {
        for proto in [Proto::Tcp, Proto::Udp] {
            for list in LISTS {
                let typed = PortSet::parse(list.word, proto).unwrap();
                assert_eq!(typed, PortSet::parse(list.ports(proto), proto).unwrap(), "{}", list.word);
                assert_eq!(typed.is_empty(), list.word == "none", "{}", list.word);
            }
            assert_eq!(PortSet::parse("quick", proto).unwrap().count(), if proto == Proto::Tcp { 20 } else { 18 });
        }
        for (word, _) in UDP_PORTS {
            assert!(LISTS.iter().any(|l| l.word == *word), "{word}");
        }
        let udp = |text: &str| PortSet::parse(text, Proto::Udp).unwrap();
        assert_eq!((udp("vpn,53").count(), udp("rdp").to_string()), (6, "3389".into()));
    }

    #[test]
    fn every_list_can_be_scanned() {
        for list in LISTS {
            for (text, proto) in [(list.tcp, Proto::Tcp), (list.udp, Proto::Udp)] {
                let count = PortSet::parse(text, proto).unwrap().count();
                assert_eq!(count == 0, text == "none", "{}", list.word);
            }
            if let Some(count) = [("quick", 20), ("popular-50", 50)].iter().find(|c| c.0 == list.word) {
                assert_eq!(PortSet::parse(list.tcp, Proto::Tcp).unwrap().count(), count.1);
            }
            assert_eq!(LISTS.iter().filter(|l| l.word == list.word || l.title == list.title).count(), 1);
        }
    }
}
