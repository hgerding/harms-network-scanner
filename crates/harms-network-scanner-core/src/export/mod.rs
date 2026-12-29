//! A saved scan as a file for people or for another program.
//!
//! Names and greetings come from the scanned devices, so from strangers. Every format escapes them
//! in its own way, and where a program would act on a text (Ansible runs templates in names), only
//! plain letters and digits get through.

mod data;
mod excel;
mod font;
mod paper;
mod pdf;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::kind::kind_of;
use crate::makers::Makers;
use crate::report::{self, device_key, same_device};
use crate::{APP_NAME, HostReport, Liveness, Proto, Result, ScanRecord, invalid};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Csv,
    Json,
    Excel,
    Pdf,
    Html,
    Markdown,
    Addresses,
    Nmap,
    NetboxAddresses,
    NetboxDevices,
    NetboxServices,
    Zabbix,
    Ansible,
}

impl Format {
    pub const ALL: [Format; 13] = [
        Format::Csv,
        Format::Json,
        Format::Excel,
        Format::Pdf,
        Format::Html,
        Format::Markdown,
        Format::Addresses,
        Format::Nmap,
        Format::NetboxAddresses,
        Format::NetboxDevices,
        Format::NetboxServices,
        Format::Zabbix,
        Format::Ansible,
    ];

    /// The word for the command line, the name for people, and the end of the file name. The name
    /// says the version of the other program that the file was made for.
    fn facts(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Format::Csv => ("csv", "CSV", ".csv"),
            Format::Json => ("json", "JSON", ".json"),
            Format::Excel => ("xlsx", "Excel (.xlsx)", ".xlsx"),
            Format::Pdf => ("pdf", "PDF", ".pdf"),
            Format::Html => ("html", "Web page (HTML)", ".html"),
            Format::Markdown => ("markdown", "Markdown", ".md"),
            Format::Addresses => ("list", "List of addresses", ".txt"),
            Format::Nmap => ("nmap", "Nmap XML (7.99)", "-nmap.xml"),
            Format::NetboxAddresses => ("netbox-addresses", "NetBox IP addresses (4.7)", "-netbox-addresses.csv"),
            Format::NetboxDevices => ("netbox-devices", "NetBox devices (4.7)", "-netbox-devices.csv"),
            Format::NetboxServices => ("netbox-services", "NetBox services (4.7)", "-netbox-services.csv"),
            Format::Zabbix => ("zabbix", "Zabbix hosts (8.0)", "-zabbix.yaml"),
            Format::Ansible => ("ansible", "Ansible inventory (core 2.22)", "-ansible.yml"),
        }
    }

    pub fn word(self) -> &'static str {
        self.facts().0
    }

    pub fn name(self) -> &'static str {
        self.facts().1
    }

    pub fn file_name(self, scan: i64) -> String {
        format!("{APP_NAME}-scan-{scan}{}", self.facts().2)
    }

    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.word() == word)
    }

    /// Not readable on a screen, so it has to go to a file.
    pub fn binary(self) -> bool {
        matches!(self, Format::Excel | Format::Pdf)
    }
}

/// What NetBox demands for a device and a scan cannot know. The names have to exist in NetBox.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Netbox {
    pub site: String,
    pub role: String,
    pub manufacturer: String,
    pub device_type: String,
}

impl Netbox {
    /// Fails with the names of what is still missing.
    pub fn complete(&self) -> Result<()> {
        let fields = [
            ("site", &self.site),
            ("device role", &self.role),
            ("manufacturer", &self.manufacturer),
            ("device type", &self.device_type),
        ];
        let missing: Vec<_> =
            fields.iter().filter(|(_, value)| value.trim().is_empty()).map(|(what, _)| *what).collect();
        if missing.is_empty() {
            return Ok(());
        }
        Err(invalid(format!("NetBox needs more than a scan can know. Still missing: {}", missing.join(", "))))
    }
}

/// `say` translates the words of the program in the reports for people.
pub fn export(
    format: Format,
    scan: &ScanRecord,
    makers: &Makers,
    netbox: &Netbox,
    say: &dyn Fn(&str) -> String,
) -> Result<Vec<u8>> {
    let text = match format {
        Format::Csv => report::scan_csv(scan, makers)?,
        Format::Json => report::json(scan)?,
        Format::Excel => return Ok(excel::workbook(&Report::new(scan, makers, say))),
        Format::Pdf => return Ok(pdf::document(&Report::new(scan, makers, say))),
        Format::Html => paper::html(&Report::new(scan, makers, say)),
        Format::Markdown => paper::markdown(&Report::new(scan, makers, say)),
        Format::Addresses => data::addresses(scan),
        Format::Nmap => data::nmap(scan, makers),
        Format::NetboxAddresses => data::netbox_addresses(scan, makers)?,
        Format::NetboxDevices => data::netbox_devices(scan, makers, netbox)?,
        Format::NetboxServices => data::netbox_services(scan)?,
        Format::Zabbix => data::zabbix(scan, makers),
        Format::Ansible => data::ansible(scan),
    };
    Ok(text.into_bytes())
}

/// Without the characters that a file format forbids or that change how the rest is shown.
pub(crate) fn clean(text: &str) -> String {
    let bad = |c: char| {
        c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{fffe}' | '\u{ffff}')
    };
    text.chars().map(|c| if matches!(c, '\n' | '\r' | '\t') { ' ' } else { c }).filter(|c| !bad(*c)).collect()
}

fn alive(scan: &ScanRecord) -> Vec<&HostReport> {
    let macs = scan.results.iter().filter_map(|h| Some((h.ip, h.mac.clone()?))).collect();
    let same = same_device(&macs);
    let mut alive: Vec<_> = scan.results.iter().filter(|h| h.liveness == Liveness::Alive).collect();
    alive.sort_by_key(|h| device_key(h.ip, &same));
    alive
}

/// One device with all its addresses, under a name that no other device of the scan has.
struct Device<'a> {
    name: String,
    hosts: Vec<&'a HostReport>,
}

impl Device<'_> {
    fn ip(&self) -> IpAddr {
        self.hosts[0].ip
    }

    fn mac(&self) -> Option<&str> {
        self.hosts.iter().find_map(|h| h.mac.as_deref())
    }

    fn open(&self, proto: Proto) -> BTreeMap<u16, String> {
        let runs = self.hosts.iter().flat_map(|h| h.open()).filter(|run| run.proto == proto);
        runs.flat_map(|run| (run.start..=run.end).map(|port| (port, run.service.clone().unwrap_or_default()))).collect()
    }
}

/// A name of letters, digits, dots and dashes, or nothing. Safe in every format.
fn plain_name(host: &HostReport) -> Option<&str> {
    let name = host.hostname.as_deref()?.trim_end_matches('.');
    let fits = !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.parse::<IpAddr>().is_err()
        // These mean something else to Ansible.
        && !["all", "ungrouped", "localhost"].contains(&name.to_ascii_lowercase().as_str());
    fits.then_some(name)
}

fn devices(scan: &ScanRecord) -> Vec<Device<'_>> {
    let macs = scan.results.iter().filter_map(|h| Some((h.ip, h.mac.clone()?))).collect();
    let same = same_device(&macs);
    let mut grouped: BTreeMap<IpAddr, Vec<&HostReport>> = BTreeMap::new();
    for host in alive(scan) {
        grouped.entry(device_key(host.ip, &same).0).or_default().push(host);
    }
    let mut taken = BTreeSet::new();
    let devices = grouped.into_values().map(|hosts| {
        let name = hosts.iter().find_map(|h| plain_name(h)).filter(|name| taken.insert(name.to_ascii_lowercase()));
        Device { name: name.map_or_else(|| hosts[0].ip.to_string(), String::from), hosts }
    });
    devices.collect()
}

/// The words for a report, the same in every format that people read.
struct Report {
    title: String,
    facts: Vec<(String, String)>,
    heads: [String; 6],
    rows: Vec<Row>,
    port_heads: [String; 6],
    /// Names for the pages of the workbook.
    sheets: [String; 3],
    notes: Vec<String>,
}

struct Row {
    ip: String,
    name: String,
    kind: String,
    mac: String,
    ports: Vec<Port>,
    others: String,
}

struct Port {
    number: u16,
    proto: &'static str,
    service: String,
    banner: String,
}

impl Port {
    fn text(&self) -> String {
        let mut text = format!("{}/{}", self.number, self.proto);
        for extra in [&self.service, &self.banner] {
            if !extra.is_empty() {
                text.push(' ');
                text.push_str(extra);
            }
        }
        text
    }
}

impl Row {
    fn new(host: &HostReport, makers: &Makers, say: &dyn Fn(&str) -> String) -> Self {
        let early = if host.complete { "" } else { ", stopped early" };
        let (closed, silent) = (host.count(crate::PortState::Closed), host.count(crate::PortState::Timeout));
        Self {
            ip: host.ip.to_string(),
            name: clean(host.hostname.as_deref().unwrap_or_default()),
            kind: kind_of(host, makers).map_or_else(String::new, |kind| match kind.why.as_str() {
                "" => say(kind.what),
                why => format!("{} ({})", say(kind.what), say(&format!("probably, {why}"))),
            }),
            mac: host.mac.as_deref().map_or_else(String::new, |mac| clean(&format!("{mac} {}", say(makers.of(mac))))),
            ports: host
                .open()
                .flat_map(|run| {
                    (run.start..=run.end).map(|number| Port {
                        number,
                        proto: run.proto.as_str(),
                        service: clean(run.service.as_deref().unwrap_or_default()),
                        banner: clean(run.banner.as_deref().unwrap_or_default()),
                    })
                })
                .collect(),
            others: say(&format!("{closed} closed, {silent} silent{early}")),
        }
    }
}

impl Report {
    fn new(scan: &ScanRecord, makers: &Makers, say: &dyn Fn(&str) -> String) -> Self {
        let s = &scan.summary;
        let count = |wanted| scan.results.iter().filter(|h| h.liveness == wanted).count();
        let silent = count(Liveness::Unknown);
        let time = |at: chrono::DateTime<chrono::Utc>| at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M");
        let mut facts = vec![
            ("Targets", s.targets.clone()),
            ("Site", s.site.clone()),
            ("Started", time(s.started_at).to_string()),
            ("Status", say(s.status.as_str())),
            (
                "Addresses",
                format!(
                    "{} {}, {silent} {}, {} {}",
                    count(Liveness::Alive),
                    say("alive"),
                    say("silent"),
                    count(Liveness::Down),
                    say("down")
                ),
            ),
            ("TCP ports", say(&scan.snapshot.tcp_ports)),
            ("UDP ports", say(&scan.snapshot.udp_ports)),
            ("Version of the program", scan.snapshot.version.clone()),
        ];
        facts.retain(|(_, value)| !value.is_empty());
        let mut notes = Vec::new();
        if count(Liveness::Alive) == 0 {
            notes.push(say("No host answered."));
        }
        if silent > 0 {
            notes.push(say("An address that gave no answer can still have a device."));
        }
        notes.push(say("The kind of device is a guess. Check the results before you rely on them."));
        Self {
            title: clean(&say(&format!("Scan {}: {}", s.id, s.name))),
            facts: facts.into_iter().map(|(what, value)| (say(what), clean(&value))).collect(),
            heads: ["Address", "Name", "Kind of device", "MAC address", "Open ports", "Other ports"].map(say),
            rows: alive(scan).into_iter().map(|host| Row::new(host, makers, say)).collect(),
            port_heads: ["Address", "Name", "Port", "Protocol", "Service", "Greeting"].map(say),
            sheets: ["Devices", "Open ports", "About this scan"].map(say),
            notes,
        }
    }
}

#[cfg(test)]
mod tests;
