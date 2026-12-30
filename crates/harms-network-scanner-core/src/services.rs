//! A small, hand-picked table of well-known ports. It names a port; it does not identify software.

use crate::Proto;

const BOTH: &[(u16, &str)] = &[(53, "dns"), (88, "kerberos"), (389, "ldap"), (3389, "rdp"), (5060, "sip")];

const TCP: &[(u16, &str)] = &[
    (7, "echo"),
    (9, "discard"),
    (13, "daytime"),
    (19, "chargen"),
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (37, "time"),
    (43, "whois"),
    (49, "tacacs"),
    (70, "gopher"),
    (79, "finger"),
    (80, "http"),
    (81, "http-alt"),
    (102, "iso-tsap"),
    (110, "pop3"),
    (111, "rpcbind"),
    (113, "ident"),
    (119, "nntp"),
    (135, "msrpc"),
    (139, "netbios-ssn"),
    (143, "imap"),
    (179, "bgp"),
    (264, "bgmp"),
    (427, "svrloc"),
    (443, "https"),
    (445, "smb"),
    (464, "kpasswd"),
    (465, "smtps"),
    (502, "modbus"),
    (512, "rexec"),
    (513, "rlogin"),
    (514, "rsh"),
    (515, "printer-lpd"),
    (543, "klogin"),
    (548, "afp"),
    (554, "rtsp"),
    (587, "submission"),
    (593, "msrpc-http"),
    (623, "ipmi"),
    (631, "ipp"),
    (636, "ldaps"),
    (646, "ldp"),
    (853, "dns-tls"),
    (873, "rsync"),
    (902, "vmware-auth"),
    (989, "ftps-data"),
    (990, "ftps"),
    (993, "imaps"),
    (995, "pop3s"),
    (1025, "msrpc"),
    (1080, "socks"),
    (1194, "openvpn"),
    (1433, "mssql"),
    (1521, "oracle"),
    (1720, "h323"),
    (1723, "pptp"),
    (1883, "mqtt"),
    (2000, "cisco-sccp"),
    (2049, "nfs"),
    (2082, "cpanel"),
    (2083, "cpanel-tls"),
    (2121, "ftp-alt"),
    (2222, "ssh-alt"),
    (2375, "docker"),
    (2376, "docker-tls"),
    (2379, "etcd"),
    (3000, "http-dev"),
    (3128, "http-proxy"),
    (3260, "iscsi"),
    (3268, "ldap-gc"),
    (3269, "ldaps-gc"),
    (3306, "mysql"),
    (3690, "svn"),
    (4443, "https-alt"),
    (5000, "http-alt"),
    (5001, "synology-https"),
    (5061, "sips"),
    (5222, "xmpp"),
    (5357, "wsdapi"),
    (5432, "postgres"),
    (5555, "adb"),
    (5601, "kibana"),
    (5666, "nrpe"),
    (5672, "amqp"),
    (5800, "vnc-http"),
    (5900, "vnc"),
    (5901, "vnc-1"),
    (5985, "winrm-http"),
    (5986, "winrm-https"),
    (6000, "x11"),
    (6379, "redis"),
    (6443, "kubernetes-api"),
    (6667, "irc"),
    (7000, "http-alt"),
    (7001, "weblogic"),
    (8000, "http-alt"),
    (8006, "proxmox-https"),
    (8008, "http-alt"),
    (8009, "ajp"),
    (8080, "http-proxy"),
    (8081, "http-alt"),
    (8086, "influxdb"),
    (8088, "http-alt"),
    (8123, "http-home-assistant"),
    (8291, "winbox"),
    (8443, "https-alt"),
    (8883, "mqtt-tls"),
    (8888, "http-alt"),
    (9000, "http-alt"),
    (9090, "http-alt"),
    (9091, "http-alt"),
    (9100, "jetdirect"),
    (9200, "http-elasticsearch"),
    (9443, "https-alt"),
    (9999, "abyss"),
    (10000, "webmin"),
    (10050, "zabbix-agent"),
    (10051, "zabbix-trapper"),
    (11211, "memcached"),
    (15672, "http-rabbitmq"),
    (27017, "mongodb"),
    (32400, "http-plex"),
    (47001, "winrm"),
    (49152, "dynamic"),
    (49153, "dynamic"),
    (49154, "dynamic"),
    (51413, "bittorrent"),
];

const UDP: &[(u16, &str)] = &[
    (67, "dhcp-server"),
    (68, "dhcp-client"),
    (69, "tftp"),
    (111, "rpcbind"),
    (123, "ntp"),
    (137, "netbios-ns"),
    (138, "netbios-dgm"),
    (161, "snmp"),
    (162, "snmp-trap"),
    (443, "quic"),
    (500, "ike"),
    (514, "syslog"),
    (520, "rip"),
    (623, "ipmi"),
    (1194, "openvpn"),
    (1434, "mssql-browser"),
    (1701, "l2tp"),
    (1812, "radius"),
    (1813, "radius-acct"),
    (1900, "ssdp"),
    (3478, "stun"),
    (3702, "ws-discovery"),
    (4500, "ipsec-nat"),
    (5353, "mdns"),
    (5355, "llmnr"),
    (11211, "memcached"),
    (51820, "wireguard"),
];

fn table(proto: Proto) -> &'static [(u16, &'static str)] {
    match proto {
        Proto::Tcp => TCP,
        Proto::Udp => UDP,
    }
}

pub fn name(proto: Proto, port: u16) -> Option<&'static str> {
    table(proto).iter().chain(BOTH).find(|(p, _)| *p == port).map(|(_, name)| *name)
}

pub fn common(proto: Proto) -> impl Iterator<Item = u16> {
    table(proto).iter().chain(BOTH).map(|(port, _)| *port)
}

/// What a service speaks by its own words, whatever the number of the port.
pub(crate) fn spoken(banner: &str) -> Option<&'static str> {
    let banner = banner.to_ascii_lowercase();
    let starts = |word: &str| banner.starts_with(word);
    match () {
        () if starts("ssh-") => Some("ssh"),
        () if starts("rfb ") => Some("vnc"),
        () if starts("http/") => Some("http"),
        () if starts("220") && banner.contains("ftp") => Some("ftp"),
        () if starts("220") && banner.contains("smtp") => Some("smtp"),
        () => None,
    }
}

pub fn speaks_https(port: u16) -> bool {
    name(Proto::Tcp, port).is_some_and(|n| n.starts_with("https") || n == "proxmox-https")
}

pub fn speaks_http(port: u16) -> bool {
    name(Proto::Tcp, port).is_some_and(|n| n.starts_with("http") && !n.starts_with("https"))
}
