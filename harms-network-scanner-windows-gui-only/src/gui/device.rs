//! Devices as rows of a table, what changed about them, and going to them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use harms_network_scanner_windows_gui_only::compare::{Comparison, HostChange, PortChange};
use harms_network_scanner_windows_gui_only::kind::kind_of;
use harms_network_scanner_windows_gui_only::makers::Makers;
use harms_network_scanner_windows_gui_only::ways::{Action, way_to};
use harms_network_scanner_windows_gui_only::{HostReport, Liveness, PortRun, PortState, Proto, ScanRecord, report};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, WS_CLIPCHILDREN, WS_EX_CONTROLPARENT, WS_POPUP};

use super::look::{self, BAD, GOOD, MUTED, Surface, WHITE};
use super::win::{Control, Table, TableRow, copy_text, message, open_outside, popup, wait_for_message};
use super::{App, Layout, PAGE_CLASS, button, id, label};
use crate::guide;

const NEW: &str = "New device";
const MISSING: &str = "Missing";

/// The columns, with those that the list needs at the moment. Those from "Open ports" to "What it says" are
/// about one port, the others about the device.
pub fn columns(with_adapter: bool, with_change: bool, with_others: bool) -> Vec<(&'static str, i32)> {
    let adapter = ("MAC address and maker", 20);
    let kind = if with_adapter { 18 } else { 24 };
    let mut all = vec![("Address", 14), ("Name", 13), ("Kind of device", kind)];
    all.extend(with_adapter.then_some(adapter));
    all.extend([("Open ports", 10), ("Service", 10), ("What it says", 18)]);
    if with_change {
        all.insert(0, ("Change", 11));
    }
    all.extend(with_others.then_some(("Other ports", 12)));
    all
}

/// The network that an address belongs to, as the heading above its devices. Most networks have 256 addresses, and
/// a larger one is easier to read in such parts too.
fn network_of(ip: IpAddr) -> (u128, String) {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            (u128::from(ip.to_bits() >> 8), format!("{a}.{b}.{c}.x"))
        }
        IpAddr::V6(ip) => {
            let network = Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX));
            (network.to_bits().max(1 << 64), format!("IPv6 {network}/64"))
        }
    }
}

/// The network adapters of the devices in a list, and what kind of devices they probably are.
#[derive(Default)]
pub struct Adapters {
    pub macs: BTreeMap<IpAddr, String>,
    /// How many ports were closed or silent. Only for the page about one scan.
    pub others: BTreeMap<IpAddr, String>,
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
            Some(mac) => format!("{mac}\n{}", makers.of(mac)),
            None => self.unknown.get(&ip).cloned().unwrap_or_default(),
        }
    }
}

/// For the page about one scan, which has room for it.
pub fn other_ports(scan: &ScanRecord) -> BTreeMap<IpAddr, String> {
    let text = |host: &HostReport| {
        let early = if host.complete { "" } else { ", stopped early" };
        format!("{} closed, {} silent{early}", host.count(PortState::Closed), host.count(PortState::Timeout))
    };
    scan.results.iter().map(|host| (host.ip, text(host))).collect()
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

/// The rows, and how many devices are left out because they have no open ports.
pub fn listed(only_open: bool, rows: impl Fn(bool) -> Vec<TableRow>) -> (Vec<TableRow>, usize) {
    let devices = |rows: &[TableRow]| rows.iter().filter_map(|r| Some(r.place?.0)).collect::<BTreeSet<_>>().len();
    let shown = rows(only_open);
    let hidden = if only_open { devices(&rows(false)) - devices(&shown) } else { 0 };
    (shown, hidden)
}

/// One row for each open port, or one for a host without any, unless only open ports are wanted.
pub fn host_rows(rows: &mut Vec<TableRow>, ip: IpAddr, name: &str, open: &[PortRun], none: &str, only_open: bool) {
    if open.is_empty() && !only_open {
        rows.push(TableRow { color: Some((3, MUTED)), ..row("", ip, name, none, "", "") });
    }
    rows.extend(open.iter().map(|port| port_row(ip, name, port)));
    number(rows);
}

/// Puts all rows of a device below each other, network by network. The IPv6 addresses of a device come after its
/// IPv4 address, with a note that they are one device. Devices with changes come first in their network.
fn together(rows: &mut [TableRow], macs: &BTreeMap<IpAddr, String>) {
    let same = report::same_device(macs);
    let changed: BTreeSet<IpAddr> =
        rows.iter().filter(|row| !row.cells[0].is_empty()).filter_map(|row| Some(row.place?.0)).collect();
    rows.sort_by_cached_key(|row| {
        let (ip, _) = row.place?;
        let (first, ip) = report::device_key(ip, &same);
        let changed = [first, ip].iter().any(|ip| changed.contains(ip));
        Some((network_of(first).0, !changed, first, ip, row.cells[0].is_empty()))
    });
    for row in rows.iter_mut() {
        let Some((first, ip)) = row.place.map(|(ip, _)| report::device_key(ip, &same)) else { continue };
        row.network = network_of(first).1;
        if first != ip {
            row.cells[1].push_str(&format!("\nsame device as {first}"));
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
                host_rows(&mut found, change.ip, &name(&change.ip), &open, "none found", false);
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
            rows.push(mark(row("", change.ip, &name(&change.ip), "", "", &what), "Changed", GOOD));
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
                    "none found",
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
        let changes = rows.iter().any(|row| !row.cells[0].is_empty());
        let others = !adapters.others.is_empty();
        table.set_columns(&columns(wanted, changes, others));
        let makers = self.makers.borrow();
        for row in &mut rows {
            let Some((ip, _)) = row.place else { continue };
            // The reason for the guess goes on a line of its own where there is room.
            let kind = adapters.kinds.get(&ip).map(|kind| kind.replacen(", probably", "\nprobably", 1));
            let mut about = vec![kind.unwrap_or_default()];
            if wanted {
                about.push(adapters.text(ip, &makers));
            }
            // The rows were made with the change, the address and the name first, and then the port.
            let mut moved = about.len();
            row.cells.splice(3..3, about);
            if !changes {
                row.cells.remove(0);
                moved -= 1;
            }
            if others {
                row.cells.push(adapters.others.get(&ip).cloned().unwrap_or_default());
            }
            row.color = row.color.map(|(cell, color)| (if cell < 3 { cell } else { cell + moved }, color));
        }
        table.set_rows(rows, keep);
    }

    /// Asks what to do with an address, because going to it contacts the device.
    pub fn go_to(&self, table: &Table, ip: IpAddr, port: Option<u16>) {
        let place = port.map_or(ip.to_string(), |port| SocketAddr::new(ip, port).to_string());
        let says = table.says(ip, port);
        let way = way_to(ip, port, &says, port.and_then(|port| guide::purpose(Proto::Tcp, port)));
        let mut buttons = Vec::new();
        let mut actions = Vec::new();
        if let Some((button, action)) = way.main {
            buttons.push((button, id::BOX_OPEN));
            actions.push((id::BOX_OPEN, action));
        }
        if let Some(address) = way.maybe {
            buttons.push(("Try in browser".into(), id::BOX_TRY));
            actions.push((id::BOX_TRY, Action::Page(address)));
        }
        buttons.push(("Copy address".into(), id::BOX_COPY));
        if port.is_some() {
            buttons.push(("Copy address and port".into(), id::BOX_COPY_PORT));
        }
        let chosen = self.show_box(&place, &way.text, &buttons, |id| {
            let text = if id == id::BOX_COPY { ip.to_string() } else { place.clone() };
            matches!(id, id::BOX_COPY | id::BOX_COPY_PORT).then(|| {
                copy_text(&text);
                format!("Copied {text}")
            })
        });
        let (what, arguments) = match actions.into_iter().find(|(id, _)| Some(*id) == chosen) {
            Some((_, Action::Page(address))) => (address, String::new()),
            Some((_, Action::Program { path, arguments })) => (path.display().to_string(), arguments.join(" ")),
            None => return,
        };
        if !open_outside(self.main.0, &what, &arguments) {
            message(self.main.0, &format!("Windows could not open {what}."), MB_ICONWARNING);
        }
    }

    /// The box that opens over the window. The buttons that `stays` answers with a text leave it open and show the
    /// text; the others close it and are the result.
    fn show_box(
        &self,
        title: &str,
        text: &str,
        buttons: &[(String, u16)],
        stays: impl Fn(u16) -> Option<String>,
    ) -> Option<u16> {
        const WIDTH: i32 = 480;
        const EDGE: i32 = 20;
        if self.boxed.get().is_some() {
            return None;
        }
        let window = Control::new(self.main.0, PAGE_CLASS, title, WS_POPUP | WS_CLIPCHILDREN, WS_EX_CONTROLPARENT, 0);
        let heading = label(window.0, title, id::HEADING);
        let words = label(window.0, text, 0);
        let made: Vec<Control> = buttons.iter().map(|(text, id)| button(window.0, text, *id)).collect();
        let close = button(window.0, "Close", id::BOX_CLOSE);
        let copied = label(window.0, "", id::MUTED);
        let to = Layout { dpi: self.main.dpi(), up: 0 };
        let inner = WIDTH - 2 * EDGE;
        {
            let fonts = self.fonts.borrow();
            heading.set_font(fonts.heading);
            [words, close, copied].iter().chain(&made).for_each(|control| control.set_font(fonts.normal));
        }
        to.put(heading, EDGE, EDGE - 2, inner, 24);
        let tall = to.units(words.text_height(to.px(inner))) + 4;
        to.put(words, EDGE, EDGE + 32, inner, tall);
        let mut y = EDGE + 32 + tall + 14;
        // The way to open it has a line of its own.
        let copies = made.len() - usize::from(buttons[0].1 == id::BOX_OPEN);
        let (first, others) = made.split_at(made.len() - copies);
        if !first.is_empty() {
            to.row(EDGE, y, 34, first);
            y += 34 + 10;
        }
        to.row(EDGE, y, 32, others);
        to.row_right(WIDTH - EDGE, y, 32, &[close]);
        to.put(copied, EDGE, y + 32 + 8, inner, 20);
        let height = y + 32 + 8 + 20 + 10;
        let (whole, line) = (to.area(0, 0, WIDTH, height), to.px(1));
        let lines = vec![
            RECT { bottom: line, ..whole },
            RECT { right: line, ..whole },
            RECT { top: whole.bottom - line, ..whole },
            RECT { left: whole.right - line, ..whole },
        ];
        look::set_surface(window, Surface { back: WHITE, lines, ..Default::default() });
        let around = self.main.area();
        let left = (around.left + around.right - whole.right) / 2;
        let top = (around.top + around.bottom - whole.bottom) / 2;
        window.place(left, top, whole.right, whole.bottom);

        self.boxed.set(Some(0));
        self.main.enable(false);
        window.show(true);
        made[0].focus();
        let chosen = loop {
            wait_for_message(window);
            match self.boxed.get() {
                Some(0) => {}
                Some(id) => {
                    self.boxed.set(Some(0));
                    match stays(id) {
                        Some(text) => copied.set_text(&text),
                        None => break Some(id).filter(|id| *id != id::BOX_CLOSE),
                    }
                }
                None => break None,
            }
        };
        self.boxed.set(None);
        // In this order, or another program would come to the front.
        self.main.enable(true);
        window.destroy();
        chosen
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
            4 => self.go_to(table, *ip, *port),
            _ => {}
        }
    }
}
