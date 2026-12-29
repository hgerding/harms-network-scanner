//! Files for other programs.

use std::fmt::Write;
use std::net::IpAddr;

use super::{Device, Netbox, alive, clean, devices, plain_name};
use crate::kind::kind_of;
use crate::makers::Makers;
use crate::ports::PortSet;
use crate::report::safe;
use crate::{DISPLAY_NAME, Liveness, PortState, Proto, Result, ScanRecord, Technique, VERSION, invalid};

pub fn addresses(scan: &ScanRecord) -> String {
    alive(scan).iter().map(|host| format!("{}\n", host.ip)).collect()
}

/// For the text and the attributes of XML and HTML.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in clean(text).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The way `nmap -oX` writes it, by the rules of nmap.dtd.
pub fn nmap(scan: &ScanRecord, makers: &Makers) -> String {
    let s = &scan.summary;
    let start = s.started_at.timestamp();
    let end = s.finished_at.unwrap_or(s.started_at).timestamp();
    let mut x = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n");
    let _ = writeln!(
        x,
        "<nmaprun scanner=\"nmap\" args=\"{} {VERSION}: {}\" start=\"{start}\" startstr=\"{}\" version=\"7.99\" \
         xmloutputversion=\"1.05\">",
        escape(DISPLAY_NAME),
        escape(&s.targets),
        s.started_at.format("%a %b %e %H:%M:%S %Y"),
    );
    let tcp = if scan.snapshot.settings.technique == Technique::Syn { "syn" } else { "connect" };
    for (proto, kind, ports) in
        [(Proto::Tcp, tcp, &scan.snapshot.tcp_ports), (Proto::Udp, "udp", &scan.snapshot.udp_ports)]
    {
        if let Some(set) = PortSet::parse(ports, proto).ok().filter(|set| !set.is_empty()) {
            let _ = writeln!(
                x,
                "<scaninfo type=\"{kind}\" protocol=\"{proto}\" numservices=\"{}\" services=\"{}\"/>",
                set.count(),
                escape(ports)
            );
        }
    }
    x.push_str("<verbose level=\"0\"/>\n<debugging level=\"0\"/>\n");
    // An address that stayed silent is left out, as Nmap does.
    let shown = scan.results.iter().filter(|h| h.liveness != Liveness::Unknown);
    for host in shown {
        let up = host.liveness == Liveness::Alive;
        let _ = writeln!(
            x,
            "<host starttime=\"{start}\" endtime=\"{end}\"><status state=\"{}\" reason=\"{}\" reason_ttl=\"0\"/>",
            if up { "up" } else { "down" },
            escape(&host.reason)
        );
        let kind = if host.ip.is_ipv4() { "ipv4" } else { "ipv6" };
        let _ = writeln!(x, "<address addr=\"{}\" addrtype=\"{kind}\"/>", host.ip);
        if let Some(mac) = &host.mac {
            let _ = writeln!(
                x,
                "<address addr=\"{}\" addrtype=\"mac\" vendor=\"{}\"/>",
                escape(&mac.to_uppercase()),
                escape(makers.of(mac))
            );
        }
        if let Some(name) = &host.hostname {
            let _ = writeln!(x, "<hostnames><hostname name=\"{}\" type=\"PTR\"/></hostnames>", escape(name));
        }
        if !host.ports.is_empty() {
            x.push_str("<ports>");
            for (proto, state, name) in [
                (Proto::Tcp, PortState::Closed, "closed"),
                (Proto::Tcp, PortState::Timeout, "filtered"),
                (Proto::Udp, PortState::Closed, "closed"),
                (Proto::Udp, PortState::Timeout, "open|filtered"),
            ] {
                let runs = host.ports.iter().filter(|run| run.proto == proto && run.state == state);
                let count: usize = runs.map(|run| run.len()).sum();
                if count > 0 {
                    let _ = writeln!(x, "<extraports state=\"{name}\" count=\"{count}\"/>");
                }
            }
            for run in host.open() {
                let reason = if run.proto == Proto::Tcp { "syn-ack" } else { "udp-response" };
                for port in run.start..=run.end {
                    let _ = write!(
                        x,
                        "<port protocol=\"{}\" portid=\"{port}\"><state state=\"open\" reason=\"{reason}\" \
                         reason_ttl=\"0\"/>",
                        run.proto
                    );
                    if let Some(service) = &run.service {
                        let _ = write!(x, "<service name=\"{}\" method=\"table\" conf=\"3\"/>", escape(service));
                    }
                    if let Some(banner) = &run.banner {
                        let _ = write!(x, "<script id=\"banner\" output=\"{}\"/>", escape(banner));
                    }
                    x.push_str("</port>\n");
                }
            }
            x.push_str("</ports>\n");
        }
        x.push_str("</host>\n");
    }
    let up = scan.results.iter().filter(|h| h.liveness == Liveness::Alive).count();
    let total = scan.results.len();
    let _ = writeln!(
        x,
        "<runstats><finished time=\"{end}\" timestr=\"{}\" elapsed=\"{}\" exit=\"success\"/>\
         <hosts up=\"{up}\" down=\"{}\" total=\"{total}\"/></runstats>\n</nmaprun>",
        s.finished_at.unwrap_or(s.started_at).format("%a %b %e %H:%M:%S %Y"),
        end - start,
        total - up,
    );
    x
}

fn csv(rows: Vec<Vec<String>>) -> Result<String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    for row in rows {
        writer.write_record(row).map_err(|e| invalid(format!("could not write CSV: {e}")))?;
    }
    let bytes = writer.into_inner().map_err(|e| invalid(format!("could not write CSV: {e}")))?;
    String::from_utf8(bytes).map_err(|e| invalid(e.to_string()))
}

fn cut(text: &str, most: usize) -> String {
    text.chars().take(most).collect()
}

/// How long the network part is, when the targets of the scan say so. Otherwise the address alone.
fn network_length(ip: IpAddr, targets: &str) -> u8 {
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => (u128::from(u32::from(ip)) << 96, 32),
        IpAddr::V6(ip) => (u128::from(ip), 128),
    };
    let (own, most) = bits(ip);
    let networks = targets.split([',', ' ', ';', '\n']).filter_map(|target| {
        let (network, length) = target.trim().split_once('/')?;
        let (network, length) = (network.parse::<IpAddr>().ok()?, length.parse::<u8>().ok()?);
        let same = network.is_ipv4() == ip.is_ipv4()
            && length > 0
            && length <= most
            && (bits(network).0 ^ own) >> (128 - u32::from(length)) == 0;
        same.then_some(length)
    });
    networks.max().unwrap_or(most)
}

pub fn netbox_addresses(scan: &ScanRecord, makers: &Makers) -> Result<String> {
    let mut rows = vec![["address", "status", "dns_name", "description"].map(String::from).to_vec()];
    for host in alive(scan) {
        let kind = kind_of(host, makers).map(|kind| kind.what);
        let maker = host.mac.as_deref().map(|mac| format!("{mac} {}", makers.of(mac)));
        let about: Vec<_> = kind.map(String::from).into_iter().chain(maker).collect();
        rows.push(vec![
            format!("{}/{}", host.ip, network_length(host.ip, &scan.summary.targets)),
            "active".into(),
            plain_name(host).unwrap_or_default().into(),
            safe(&cut(&clean(&about.join(", ")), 199)),
        ]);
    }
    csv(rows)
}

pub fn netbox_devices(scan: &ScanRecord, makers: &Makers, netbox: &Netbox) -> Result<String> {
    netbox.complete()?;
    let heads = ["name", "role", "manufacturer", "device_type", "status", "site", "comments"];
    let mut rows = vec![heads.map(String::from).to_vec()];
    for device in devices(scan) {
        let kind = kind_of(device.hosts[0], makers).map(|kind| kind.to_string());
        let maker = device.mac().map(|mac| format!("{mac} {}", makers.of(mac)));
        let ips = device.hosts.iter().map(|h| h.ip.to_string());
        let about: Vec<_> = ips.chain(kind).chain(maker).collect();
        rows.push(vec![
            device.name.clone(),
            netbox.role.trim().into(),
            netbox.manufacturer.trim().into(),
            netbox.device_type.trim().into(),
            "active".into(),
            netbox.site.trim().into(),
            safe(&clean(&about.join(", "))),
        ]);
    }
    csv(rows)
}

/// One row for each kind of service of a device, with all its ports.
pub fn netbox_services(scan: &ScanRecord) -> Result<String> {
    let heads = ["parent_object_type", "parent", "name", "port_mappings"];
    let mut rows = vec![heads.map(String::from).to_vec()];
    for device in devices(scan) {
        let mut services = std::collections::BTreeMap::<String, Vec<String>>::new();
        for proto in [Proto::Tcp, Proto::Udp] {
            for (port, service) in device.open(proto) {
                let name = if service.is_empty() { format!("{proto} {port}") } else { cut(&clean(&service), 100) };
                services.entry(safe(&name)).or_default().push(format!("{proto}/{port}"));
            }
        }
        for (name, ports) in services {
            rows.push(vec!["dcim.device".into(), device.name.clone(), name, ports.join(",")]);
        }
    }
    csv(rows)
}

/// A text in double quotes, which means the same in YAML as in JSON.
fn quoted(text: &str) -> String {
    serde_json::Value::from(clean(text)).to_string()
}

/// Zabbix wants this number for a group. It is made up once and has to stay the same.
const GROUP_ID: &str = "7c1f0e2ab54d4d0f9a3be6c85d21f7a4";

pub fn zabbix(scan: &ScanRecord, makers: &Makers) -> String {
    let group = quoted(DISPLAY_NAME);
    let mut y =
        format!("zabbix_export:\n  version: '8.0'\n  host_groups:\n    - uuid: {GROUP_ID}\n      name: {group}\n");
    let devices = devices(scan);
    if !devices.is_empty() {
        y.push_str("  hosts:\n");
    }
    for device in devices {
        // Zabbix takes no colons here, which IPv6 addresses have.
        let host = device.name.replace(':', "-");
        let kind = kind_of(device.hosts[0], makers).map(|kind| kind.to_string()).unwrap_or_default();
        let ports = |proto| device.open(proto).keys().map(|port| format!("{port}/{proto}")).collect::<Vec<_>>();
        let open = [ports(Proto::Tcp), ports(Proto::Udp)].concat().join(", ");
        let about: Vec<_> = [kind, open].into_iter().filter(|part| !part.is_empty()).collect();
        let _ = write!(
            y,
            "    - host: {}\n      name: {}\n      description: {}\n      groups:\n        - name: {group}\n      interfaces:\n",
            quoted(&format!("{}{host}", if host.starts_with('-') { "0" } else { "" })),
            quoted(&device.name),
            quoted(&cut(&about.join(". "), 2000)),
        );
        let snmp = device.open(Proto::Udp).contains_key(&161);
        for (index, address) in device.hosts.iter().enumerate() {
            let default = if index == 0 { "YES" } else { "NO" };
            let _ = write!(
                y,
                "        - default: '{default}'\n          ip: {}\n          interface_ref: if{}\n",
                quoted(&address.ip.to_string()),
                index + 1
            );
        }
        if snmp {
            let _ = write!(
                y,
                "        - type: SNMP\n          ip: {}\n          port: '161'\n          details:\n            \
                 community: '{{$SNMP_COMMUNITY}}'\n          interface_ref: if{}\n",
                quoted(&device.ip().to_string()),
                device.hosts.len() + 1
            );
        }
        match device.mac() {
            Some(mac) => {
                let _ = write!(
                    y,
                    "      inventory_mode: MANUAL\n      inventory:\n        vendor: {}\n        macaddress_a: {}\n",
                    quoted(&cut(&clean(makers.of(mac)), 64)),
                    quoted(&cut(mac, 64))
                );
            }
            None => y.push_str("      inventory_mode: DISABLED\n"),
        }
    }
    y
}

/// Ansible fills in and runs what stands in double curly braces, so nothing from a device goes in
/// except addresses and names of plain letters.
pub fn ansible(scan: &ScanRecord) -> String {
    let devices = devices(scan);
    let mut y = format!("# Scan {} of {DISPLAY_NAME}\nall:\n", scan.summary.id);
    if devices.is_empty() {
        y.push_str("  hosts: {}\n");
        return y;
    }
    y.push_str("  hosts:\n");
    for device in &devices {
        let _ = write!(y, "    {}:\n      ansible_host: {}\n", quoted(&device.name), quoted(&device.ip().to_string()));
    }
    let having = |ports: &[u16]| -> Vec<&Device> {
        devices.iter().filter(|d| d.open(Proto::Tcp).keys().any(|port| ports.contains(port))).collect()
    };
    let groups = [("with_ssh", having(&[22])), ("with_winrm", having(&[5985, 5986])), ("with_web", having(&[80, 443]))];
    if groups.iter().any(|(_, members)| !members.is_empty()) {
        y.push_str("  children:\n");
    }
    for (group, members) in groups.into_iter().filter(|(_, members)| !members.is_empty()) {
        let _ = write!(y, "    {group}:\n      hosts:\n");
        for device in members {
            let _ = writeln!(y, "        {}: {{}}", quoted(&device.name));
        }
    }
    y
}
