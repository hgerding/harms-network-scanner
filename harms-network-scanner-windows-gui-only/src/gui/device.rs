//! Devices as rows of a table, what changed about them, and going to them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use harms_network_scanner_windows_gui_only::compare::{Comparison, HostChange, PortChange};
use harms_network_scanner_windows_gui_only::kind::kind_of;
use harms_network_scanner_windows_gui_only::makers::Makers;
use harms_network_scanner_windows_gui_only::ways::{Action, way_to};
use harms_network_scanner_windows_gui_only::{HostReport, Liveness, PortRun, PortState, Proto, ScanRecord, report};
use windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONWARNING;

use super::App;
use super::win::{ACCENT, BAD, GOOD, MUTED, Table, TableRow, choose, copy_text, message, open_outside, popup};
use crate::guide;

const NEW: &str = "New device";
const MISSING: &str = "Missing";

const COLUMNS: [(&str, i32); 7] = [
    ("Change", 11),
    ("Address", 14),
    ("Name", 15),
    ("Port", 10),
    ("Service", 11),
    ("What it says", 20),
    ("Kind of device", 19),
];

const WITH_ADAPTER: [(&str, i32); 8] = [
    ("Change", 8),
    ("Address", 12),
    ("Name", 11),
    ("Port", 8),
    ("Service", 8),
    ("What it says", 11),
    ("Kind of device", 18),
    ("MAC address and maker", 24),
];

pub fn columns(with_adapter: bool) -> &'static [(&'static str, i32)] {
    if with_adapter { &WITH_ADAPTER } else { &COLUMNS }
}

/// The network adapters of the devices in a list, and what kind of devices they probably are.
#[derive(Default)]
pub struct Adapters {
    pub macs: BTreeMap<IpAddr, String>,
    /// Why the others have none.
    unknown: BTreeMap<IpAddr, String>,
    kinds: BTreeMap<IpAddr, String>,
}

impl Adapters {
    pub fn add(&mut self, host: &HostReport, makers: &Makers) {
        if let Some(kind) = kind_of(host, makers) {
            self.kinds.insert(host.ip, kind.to_string());
        }
        match &host.mac {
            Some(mac) => drop(self.macs.insert(host.ip, mac.clone())),
            None => drop(self.unknown.insert(host.ip, report::no_mac(&host.reason).to_string())),
        }
    }

    fn text(&self, ip: IpAddr, makers: &Makers) -> String {
        match self.macs.get(&ip) {
            Some(mac) => format!("{mac}  {}", makers.of(mac)),
            None => self.unknown.get(&ip).cloned().unwrap_or_default(),
        }
    }
}

/// Of the devices in a scan, and of those that are missing from it.
pub fn adapters(scan: &ScanRecord, diff: Option<&Comparison>, makers: &Makers) -> Adapters {
    let missing = diff.iter().flat_map(|d| &d.hosts).filter_map(|h| Some((h.ip, h.mac.clone()?)));
    let mut all = Adapters { macs: missing.collect(), ..Default::default() };
    scan.results.iter().for_each(|host| all.add(host, makers));
    all
}

fn row(change: &str, ip: IpAddr, name: &str, port: &str, service: &str, details: &str) -> TableRow {
    let cells = [change, &ip.to_string(), name, port, service, details].map(str::to_string).to_vec();
    TableRow { cells, place: Some((ip, None)), ..Default::default() }
}

fn port_row(ip: IpAddr, name: &str, port: &PortRun) -> TableRow {
    let text = |text: &Option<String>| text.clone().unwrap_or_default();
    TableRow {
        color: Some((3, GOOD)),
        place: Some((ip, (port.proto == Proto::Tcp).then_some(port.start))),
        ..row("", ip, name, &port.label(), &text(&port.service), &text(&port.banner))
    }
}

/// One row for each open port, or one for a host without any, unless only open ports are wanted.
pub fn host_rows(rows: &mut Vec<TableRow>, ip: IpAddr, name: &str, open: &[PortRun], none: &str, only_open: bool) {
    if open.is_empty() && !only_open {
        rows.push(TableRow { color: Some((3, MUTED)), ..row("", ip, name, none, "", "") });
    }
    rows.extend(open.iter().map(|port| port_row(ip, name, port)));
    number(rows);
}

/// Puts the IPv4 and IPv6 addresses of a device below each other, and says that they are one device.
/// Changes stay on top.
fn together(rows: &mut [TableRow], macs: &BTreeMap<IpAddr, String>) {
    let same = report::same_device(macs);
    if same.is_empty() {
        return;
    }
    let first = |row: &TableRow| row.place.map(|(ip, _)| report::device_key(ip, &same));
    rows.sort_by_key(|row| if row.cells[0].is_empty() { (true, first(row)) } else { (false, None) });
    for row in rows.iter_mut() {
        if let Some((first, _)) = first(row).filter(|(first, ip)| first != ip) {
            let name = &mut row.cells[2];
            let comma = if name.is_empty() { "" } else { ", " };
            name.push_str(&format!("{comma}same device as {first}"));
        }
    }
    number(rows);
}

/// Rows are told apart by their place in the list.
fn number(rows: &mut [TableRow]) {
    for (id, row) in (0..).zip(rows) {
        row.id = id;
    }
}

/// Which part of a comparison the person wants to see.
#[derive(Clone, Copy, PartialEq)]
pub enum Show {
    Everything,
    Changes,
    New,
    Missing,
    /// Alive both times.
    Before,
}

pub const SHOW: [(Show, &str); 5] = [
    (Show::Everything, "everything"),
    (Show::Changes, "only what changed"),
    (Show::New, "only new devices"),
    (Show::Missing, "only missing devices"),
    (Show::Before, "only devices seen before"),
];

/// The devices of a scan with a note on what changed since another one. Changes come first, because
/// that is what the person is looking for. `only_open`
/// leaves out devices without open ports, but never one that is new or changed.
pub fn rows(scan: &ScanRecord, diff: Option<&Comparison>, show: Show, only_open: bool) -> Vec<TableRow> {
    let hosts: BTreeMap<IpAddr, &HostReport> = scan.results.iter().map(|h| (h.ip, h)).collect();
    let name = |ip: &IpAddr| hosts.get(ip).and_then(|h| h.hostname.clone()).unwrap_or_default();
    let mark = |mut row: TableRow, change: &str, color| {
        row.cells[0] = change.into();
        row.color = Some((0, color));
        row
    };
    let mut rows = Vec::new();
    let mut new_hosts = BTreeSet::new();
    let mut new_ports = BTreeSet::new();
    let everything = show == Show::Everything;
    if let Some(diff) = diff {
        for change in diff.hosts.iter().filter(|c| c.after == Liveness::Alive) {
            new_hosts.insert(change.ip);
            if let Some(host) = hosts.get(&change.ip) {
                let mut found = Vec::new();
                let open: Vec<_> = host.open().cloned().collect();
                host_rows(&mut found, change.ip, &name(&change.ip), &open, "none open", false);
                rows.extend(found.into_iter().map(|row| mark(row, NEW, GOOD)));
            }
        }
        for change in diff.hosts.iter().filter(|c| c.before == Liveness::Alive) {
            let (what, name) =
                (format!("was alive, now {}", change.after), change.hostname.clone().unwrap_or_default());
            let had = if change.open_ports.is_empty() {
                String::new()
            } else {
                format!("; had {}", change.open_ports.join(", "))
            };
            let gone = row("", change.ip, &name, "", "", &format!("{what}{had}"));
            rows.push(mark(gone, MISSING, BAD));
        }
        for change in diff.ports.iter().filter(|c| !new_hosts.contains(&c.ip)) {
            let run = PortRun {
                proto: change.proto,
                start: change.start,
                end: change.end,
                state: change.after,
                service: change.service.clone(),
                banner: change.banner.clone(),
            };
            let row = port_row(change.ip, change.hostname.as_deref().unwrap_or_default(), &run);
            if change.after == PortState::Open {
                new_ports.insert((change.ip, change.proto, change.start));
                rows.push(mark(row, "New port", GOOD));
            } else if !diff.hosts.iter().any(|h| h.ip == change.ip) {
                rows.push(mark(
                    row,
                    if change.after == PortState::Closed { "Port closed" } else { "Port silent" },
                    BAD,
                ));
            }
        }
        for change in &diff.details {
            let what = format!("{}: {} → {}", change.what, change.before, change.after);
            rows.push(mark(row("", change.ip, &name(&change.ip), "", "", &what), "Changed", ACCENT));
        }
        if !everything {
            // Hundreds of ports usually change together, so they share a row.
            let mut groups: BTreeMap<_, Vec<&PortChange>> = BTreeMap::new();
            for change in diff.filtering.iter().filter(|c| !diff.hosts.iter().any(|h| h.ip == c.ip)) {
                groups.entry((change.ip, change.before, change.after)).or_default().push(change);
            }
            for ((ip, before, after), changes) in groups {
                let number: usize = changes.iter().map(|c| usize::from(c.end - c.start) + 1).sum();
                let ports = match changes[..] {
                    [one] => report::ports_label(one.start, one.end, one.proto),
                    _ => format!("{number} ports"),
                };
                let what = format!("{before} → {after}, often a firewall");
                rows.push(mark(row("", ip, &name(&ip), &ports, "", &what), "Filtering", MUTED));
            }
        }
    }
    if matches!(show, Show::Everything | Show::Before) {
        for host in scan.results.iter().filter(|h| h.liveness == Liveness::Alive && !new_hosts.contains(&h.ip)) {
            let all: Vec<_> = host.open().cloned().collect();
            let old: Vec<_> =
                all.iter().filter(|p| !new_ports.contains(&(host.ip, p.proto, p.start))).cloned().collect();
            // A host whose ports are all new is already in the list.
            if !old.is_empty() || all.is_empty() {
                host_rows(
                    &mut rows,
                    host.ip,
                    host.hostname.as_deref().unwrap_or_default(),
                    &old,
                    "none open",
                    only_open,
                );
            }
        }
    }
    let missing: BTreeSet<String> =
        diff.iter().flat_map(|d| &d.hosts).filter(|h| h.after != Liveness::Alive).map(|h| h.ip.to_string()).collect();
    rows.retain(|row| match show {
        Show::Everything | Show::Changes => true,
        Show::New => row.cells[0] == NEW,
        Show::Missing => row.cells[0] == MISSING,
        Show::Before => row.cells[0] != NEW && !missing.contains(&row.cells[1]),
    });
    number(&mut rows);
    rows
}

/// The changes in one sentence.
pub fn headline(diff: &Comparison, before: &ScanRecord) -> String {
    let since = format!("Since scan {} ({})", before.summary.id, before.summary.started_at.local());
    let hosts = |wanted: fn(&&HostChange) -> bool| diff.hosts.iter().filter(wanted).count();
    // The ports of a new or missing device go without saying.
    let ports: Vec<_> = diff.ports.iter().filter(|p| !diff.hosts.iter().any(|h| h.ip == p.ip)).collect();
    let open = ports.iter().filter(|p| p.after == PortState::Open).count();
    let parts: Vec<String> = [
        (hosts(|h| h.after == Liveness::Alive), "new device", "new devices"),
        (hosts(|h| h.before == Liveness::Alive), "device missing", "devices missing"),
        (open, "new open port", "new open ports"),
        (ports.len() - open, "port no longer open", "ports no longer open"),
        (diff.details.len(), "other change", "other changes"),
    ]
    .into_iter()
    .filter(|(number, ..)| *number > 0)
    .map(|(number, one, many)| report::count(number, one, many))
    .collect();
    let mut text =
        if parts.is_empty() { format!("{since}: nothing changed.") } else { format!("{since}: {}.", parts.join(", ")) };
    if !diff.settings.is_empty() {
        text.push_str(" The two scans used different settings.");
    }
    text
}

impl App {
    /// Fills a list of devices, with their network adapters if the person wants to see those.
    pub fn show_devices(&self, table: &Table, mut rows: Vec<TableRow>, adapters: &Adapters, keep: bool) {
        together(&mut rows, &adapters.macs);
        let wanted = !self.settings.borrow().hide_makers;
        table.set_columns(columns(wanted));
        let makers = self.makers.borrow();
        for row in &mut rows {
            let kind = row.place.and_then(|(ip, _)| adapters.kinds.get(&ip));
            row.cells.push(kind.cloned().unwrap_or_default());
            if wanted {
                row.cells.push(row.place.map(|(ip, _)| adapters.text(ip, &makers)).unwrap_or_default());
            }
        }
        table.set_rows(rows, keep);
    }

    /// Always asks first, because it contacts the device.
    pub fn go_to(&self, table: &Table) {
        const SAYS: usize = 5;
        let Some((ip, port)) = table.selected_devices().first().copied() else { return };
        let place = port.map_or(ip.to_string(), |port| SocketAddr::new(ip, port).to_string());
        let says = table.selected_cell(SAYS).unwrap_or_default();
        let way = way_to(ip, port, &says, port.and_then(|port| guide::purpose(Proto::Tcp, port)));
        let copy = if port.is_some() { "Copy address and port" } else { "Copy address" };
        let mut buttons = Vec::new();
        let mut actions = Vec::new();
        if let Some((button, action)) = way.main {
            buttons.push(button);
            actions.push(action);
        }
        if let Some(address) = way.maybe {
            buttons.push("Try in browser".into());
            actions.push(Action::Page(address));
        }
        buttons.push(copy.into());
        let buttons: Vec<&str> = buttons.iter().map(String::as_str).collect();
        let Some(chosen) = choose(self.main.0, &place, &way.text, &buttons) else { return };
        let (what, arguments) = match actions.into_iter().nth(chosen) {
            Some(Action::Page(address)) => (address, String::new()),
            Some(Action::Program { path, arguments }) => (path.display().to_string(), arguments.join(" ")),
            None => return copy_text(&place),
        };
        if !open_outside(self.main.0, &what, &arguments) {
            message(self.main.0, &format!("Windows could not open {what}."), MB_ICONWARNING);
        }
    }

    /// Copies each address once, in the order of the list.
    pub fn copy_devices(&self, table: &Table, with_port: bool) {
        let mut lines: Vec<String> = Vec::new();
        for (ip, port) in table.selected_devices() {
            let line = match port.filter(|_| with_port) {
                Some(port) => SocketAddr::new(ip, port).to_string(),
                None => ip.to_string(),
            };
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
        if !lines.is_empty() {
            copy_text(&lines.join("\r\n"));
        }
    }

    pub fn device_menu(&self, table: &Table) {
        let devices = table.selected_devices();
        let Some((ip, port)) = devices.first() else { return };
        let one = devices.len() == 1;
        let shown = |port: Option<u16>| port.map_or(ip.to_string(), |port| SocketAddr::new(*ip, port).to_string());
        let copy = if one { format!("Copy {ip}") } else { "Copy addresses".into() };
        let copy_port = if one { format!("Copy {}", shown(*port)) } else { "Copy addresses with ports".into() };
        let has_port = devices.iter().any(|(_, port)| port.is_some());
        let go = format!("Go to {}…", shown(*port));
        match popup(self.main.0, &[(&copy, true), (&copy_port, has_port), ("Copy whole row", true), (&go, one)]) {
            1 => self.copy_devices(table, false),
            2 => self.copy_devices(table, true),
            3 => table.copy(),
            4 => self.go_to(table),
            _ => {}
        }
    }
}
