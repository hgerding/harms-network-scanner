//! Scans, comparisons and plans as text, JSON or CSV. Shared by the command line and the window.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

use serde::Serialize;

use crate::compare::{Comparison, DetailChange, PortChange};
use crate::kind::kind_of;
use crate::makers::Makers;
use crate::plan::Plan;
use crate::{Liveness, PortState, Result, ScanRecord, invalid};

pub fn json(value: &impl Serialize) -> Result<String> {
    Ok(serde_json::to_string_pretty(value)? + "\n")
}

/// Lines up columns; the last one is left ragged.
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut text = String::new();
    let header: Vec<String> = header.iter().map(|h| h.to_string()).collect();
    for row in std::iter::once(&header).chain(rows) {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(&widths) {
            let _ = write!(line, "{cell:<width$}  ");
        }
        text.push_str(line.trim_end());
        text.push('\n');
    }
    text
}

pub fn count(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

pub fn scan_text(scan: &ScanRecord, makers: &Makers) -> String {
    let mut text = String::new();
    let s = &scan.summary;
    let _ = writeln!(text, "Scan {}  {}  {}", s.id, s.name, s.status);
    if !s.site.is_empty() {
        let _ = writeln!(text, "Site: {}", s.site);
    }
    let of = |wanted| scan.results.iter().filter(move |h| h.liveness == wanted);
    let _ = writeln!(
        text,
        "{} alive, {} unknown, {} down\n",
        of(Liveness::Alive).count(),
        of(Liveness::Unknown).count(),
        of(Liveness::Down).count()
    );
    let macs = scan.results.iter().filter_map(|h| Some((h.ip, h.mac.clone()?))).collect();
    let same = same_device(&macs);
    let mut alive: Vec<_> = of(Liveness::Alive).collect();
    alive.sort_by_key(|h| device_key(h.ip, &same));
    for host in alive {
        let _ = write!(text, "{}", host.ip);
        if let Some(name) = &host.hostname {
            let _ = write!(text, "  {name}");
        }
        if let Some(mac) = &host.mac {
            let _ = write!(text, "  {mac} [{}]", makers.of(mac));
        }
        if let Some(latency) = host.latency_ms {
            let _ = write!(text, "  {latency} ms");
        }
        let _ = writeln!(text, "  ({})", host.reason);
        if let Some(kind) = kind_of(host, makers).filter(|kind| !kind.why.is_empty()) {
            let _ = writeln!(text, "  {kind}");
        }
        if let Some(others) = same.get(&host.ip) {
            let others: Vec<_> = others.iter().map(ToString::to_string).collect();
            let _ = writeln!(text, "  the same device as {}", others.join(", "));
        }
        let rows: Vec<Vec<String>> = host
            .open()
            .map(|p| {
                vec![
                    format!("  {}", p.label()),
                    p.state.to_string(),
                    p.service.clone().unwrap_or_default(),
                    p.banner.clone().unwrap_or_default(),
                ]
            })
            .collect();
        if !rows.is_empty() {
            text.push_str(&table(&["  PORT", "STATE", "SERVICE", "BANNER"], &rows));
        }
        if !host.ports.is_empty() {
            let partial = if host.complete { "" } else { " (stopped early)" };
            let _ = writeln!(
                text,
                "  {} closed, {} timeout{partial}",
                host.count(PortState::Closed),
                host.count(PortState::Timeout)
            );
        }
        text.push('\n');
    }
    let unknown = of(Liveness::Unknown).count();
    if unknown > 0 {
        let _ =
            writeln!(text, "{} gave no answer, which does not prove absence.", count(unknown, "address", "addresses"));
    }
    text
}

/// The other addresses of the devices that have both IPv4 and IPv6 addresses in a scan. They are the
/// ones with the same MAC address.
pub fn same_device(macs: &BTreeMap<IpAddr, String>) -> BTreeMap<IpAddr, Vec<IpAddr>> {
    let mut devices: BTreeMap<&str, Vec<IpAddr>> = BTreeMap::new();
    for (ip, mac) in macs {
        devices.entry(mac).or_default().push(*ip);
    }
    let mixed = devices.into_values().filter(|ips| ips.len() > 1 && ips.iter().any(IpAddr::is_ipv6));
    mixed.flat_map(|ips| ips.clone().into_iter().map(move |ip| (ip, without(&ips, ip)))).collect()
}

fn without(ips: &[IpAddr], ip: IpAddr) -> Vec<IpAddr> {
    ips.iter().copied().filter(|other| *other != ip).collect()
}

/// Sorts by address, with all addresses of one device behind its first one.
pub fn device_key(ip: IpAddr, same: &BTreeMap<IpAddr, Vec<IpAddr>>) -> (IpAddr, IpAddr) {
    (same.get(&ip).into_iter().flatten().copied().fold(ip, IpAddr::min), ip)
}

/// Why a device shows no MAC address, from the reason that the scan saved. Empty for old scans.
pub fn no_mac(reason: &str) -> &str {
    reason.split_once("no MAC: ").map_or("", |(_, why)| why)
}

/// A spreadsheet runs cells that start like a formula, and banners come from strangers.
pub(crate) fn safe(cell: &str) -> String {
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{cell}") } else { cell.to_string() }
}

/// One row per open port or run of ports, and one row for each host without any.
pub fn scan_csv(scan: &ScanRecord, makers: &Makers) -> Result<String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    let failed = |e: csv::Error| invalid(format!("could not write CSV: {e}"));
    writer
        .write_record([
            "scan_id",
            "ip",
            "hostname",
            "mac",
            "maker",
            "kind_of_device",
            "liveness",
            "reason",
            "latency_ms",
            "proto",
            "port_start",
            "port_end",
            "state",
            "service",
            "banner",
        ])
        .map_err(failed)?;
    for host in &scan.results {
        let start = [
            scan.summary.id.to_string(),
            host.ip.to_string(),
            safe(host.hostname.as_deref().unwrap_or_default()),
            safe(host.mac.as_deref().unwrap_or_default()),
            host.mac.as_deref().map(|mac| safe(makers.of(mac))).unwrap_or_default(),
            kind_of(host, makers).map(|kind| kind.to_string()).unwrap_or_default(),
            host.liveness.to_string(),
            safe(&host.reason),
            host.latency_ms.map(|l| l.to_string()).unwrap_or_default(),
        ];
        if host.ports.is_empty() {
            writer.write_record(start.iter().map(String::as_str).chain([""; 6])).map_err(failed)?;
        }
        for run in &host.ports {
            let end = [
                run.proto.to_string(),
                run.start.to_string(),
                run.end.to_string(),
                run.state.to_string(),
                safe(run.service.as_deref().unwrap_or_default()),
                safe(run.banner.as_deref().unwrap_or_default()),
            ];
            writer.write_record(start.iter().chain(&end)).map_err(failed)?;
        }
    }
    let bytes = writer.into_inner().map_err(|e| invalid(format!("could not write CSV: {e}")))?;
    String::from_utf8(bytes).map_err(|e| invalid(e.to_string()))
}

fn port_change(change: &PortChange) -> String {
    let ports =
        if change.start == change.end { change.start.to_string() } else { format!("{}-{}", change.start, change.end) };
    let mut line = format!("{}  {ports}/{}  {} -> {}", change.ip, change.proto, change.before, change.after);
    for extra in [&change.service, &change.banner].into_iter().flatten() {
        let _ = write!(line, "  {extra}");
    }
    line
}

/// `texts` is whether to show where a service only answered with another text. Without it they are counted.
pub fn comparison_text(diff: &Comparison, texts: bool) -> String {
    let mut text = format!("Changes from scan {} to scan {}\n", diff.before, diff.after);
    let mut section = |title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            let _ = writeln!(text, "\n{title}");
            for line in lines {
                let _ = writeln!(text, "  {line}");
            }
        }
    };
    section("Read with care", diff.cautions.clone());
    section("Settings", diff.settings.iter().map(|c| format!("{}: {} -> {}", c.setting, c.before, c.after)).collect());
    section(
        "Hosts",
        diff.hosts
            .iter()
            .map(|c| {
                let mut line = format!("{}  {} -> {}", c.ip, c.before, c.after);
                if let Some(name) = &c.hostname {
                    let _ = write!(line, "  {name}");
                }
                if !c.open_ports.is_empty() {
                    let _ = write!(line, "  open: {}", c.open_ports.join(", "));
                }
                line
            })
            .collect(),
    );
    section("Ports", diff.ports.iter().map(port_change).collect());
    section("Filtering (closed to silent, or back)", diff.filtering.iter().map(port_change).collect());
    let detail = |c: &DetailChange| format!("{}  {}: {} -> {}", c.ip, c.what, c.before, c.after);
    section("Details", diff.details.iter().map(detail).collect());
    if texts {
        section("Texts of services", diff.texts.iter().map(detail).collect());
    }
    if !diff.has_changes() && !(texts && !diff.texts.is_empty()) {
        text.push_str("\nNo differences in what both scans covered.\n");
    }
    if !texts && !diff.texts.is_empty() {
        let line = match diff.texts.len() {
            1 => "1 service only answered with another text.".to_string(),
            number => format!("{number} services only answered with another text."),
        };
        let _ = writeln!(text, "\n{line}");
    }
    if diff.ports_not_comparable > 0 {
        let _ = writeln!(text, "\nNot compared: {} ports probed in only one scan.", diff.ports_not_comparable);
    }
    text
}

/// Such as "3 scans".
pub fn scans(number: usize) -> String {
    count(number, "scan", "scans")
}

/// Names what erasing the history takes away.
pub fn erased((scans, schedules): (usize, usize)) -> String {
    format!("{} and {}", count(scans, "saved scan", "saved scans"), count(schedules, "schedule", "schedules"))
}

pub fn duration(seconds: f64) -> String {
    match seconds {
        s if s < 90.0 => format!("{} seconds", s.ceil()),
        s if s < 5400.0 => format!("{} minutes", (s / 60.0).ceil()),
        s if s < 172_800.0 => format!("{} hours", (s / 360.0).round() / 10.0),
        s => format!("{:.0} days", s / 86_400.0),
    }
}

pub fn plan_text(plan: &Plan) -> String {
    let mut text = String::new();
    for item in &plan.items {
        let _ = write!(text, "{}", item.input);
        match (item.first, item.last, item.addresses) {
            (Some(first), Some(last), Some(addresses)) => {
                let _ = write!(text, "  ->  {}", item.normalised);
                if first != last {
                    let _ = write!(text, ", {first} to {last}, {addresses} addresses");
                }
                match item.usable_hosts {
                    Some(usable) if usable != addresses => {
                        let _ = write!(text, " ({usable} without network and broadcast)");
                    }
                    _ if item.normalised.ends_with("/31") => {
                        text.push_str(" (no network or broadcast address in this range)");
                    }
                    _ => {}
                }
            }
            _ => text.push_str("  ->  a name, looked up when the scan starts"),
        }
        text.push('\n');
    }
    let mut row = |label: &str, value: String| {
        let _ = writeln!(text, "{label:<11}{value}");
    };
    let mut targets = count(plan.targets as usize, "address", "addresses");
    if !plan.hostnames.is_empty() {
        let _ = write!(targets, " and {}", count(plan.hostnames.len(), "name", "names"));
    }
    if plan.duplicates > 0 {
        let _ = write!(targets, ", {} listed more than once", plan.duplicates);
    }
    if plan.excluded > 0 {
        let _ = write!(targets, ", {} excluded", plan.excluded);
    }
    row("targets", targets);
    row("tcp ports", plan.tcp_ports.clone());
    row("udp ports", plan.udp_ports.clone());
    row("probes", format!("{} at most ({} per address)", plan.probes, plan.ports_per_host));
    row("worst case", format!("about {}, if nothing ever answers", duration(plan.worst_case_seconds)));
    if let Some(interface) = &plan.interface {
        row("interface", interface.clone());
    }
    for warning in &plan.warnings {
        row("note", warning.clone());
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formulas_are_defused() {
        assert_eq!(safe("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")");
        assert_eq!(safe("SSH-2.0"), "SSH-2.0");
    }

    #[test]
    fn tables_line_up() {
        let text = table(&["A", "B"], &[vec!["long".into(), "x".into()], vec!["é".into(), "y".into()]]);
        assert_eq!(text, "A     B\nlong  x\né     y\n");
    }
}
