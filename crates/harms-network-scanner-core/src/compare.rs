//! What changed between two scans. Worked out when asked and never stored, so the meaning of
//! "different" can improve without touching old data.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Serialize;

use crate::{HostReport, Liveness, PortRun, PortState, Proto, ScanRecord, ScanStatus, Snapshot, services};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SettingChange {
    pub setting: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HostChange {
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub before: Liveness,
    pub after: Liveness,
    /// Open ports that came or went together with the host.
    pub open_ports: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PortChange {
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub proto: Proto,
    pub start: u16,
    pub end: u16,
    pub before: PortState,
    pub after: PortState,
    pub service: Option<String>,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DetailChange {
    pub ip: IpAddr,
    pub what: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Comparison {
    pub before: i64,
    pub after: i64,
    /// Reasons to distrust the differences below.
    pub cautions: Vec<String>,
    pub settings: Vec<SettingChange>,
    pub hosts: Vec<HostChange>,
    /// Changes that involve an open port, only where both scans really probed it.
    pub ports: Vec<PortChange>,
    /// Closed to silent or back, which usually means a firewall changed.
    pub filtering: Vec<PortChange>,
    pub details: Vec<DetailChange>,
    /// What a service said when it was asked, on a port that was open both times. Many put the time or a
    /// number in it, so this alone is no reason to worry.
    pub texts: Vec<DetailChange>,
    /// Ports probed in only one of the scans, so nothing can be said about them.
    pub ports_not_comparable: u64,
    pub hosts_only_before: Vec<IpAddr>,
    pub hosts_only_after: Vec<IpAddr>,
}

impl Comparison {
    /// Without counting other texts of the same services.
    pub fn has_changes(&self) -> bool {
        !(self.hosts.is_empty() && self.ports.is_empty() && self.filtering.is_empty() && self.details.is_empty())
    }
}

pub fn compare(before: &ScanRecord, after: &ScanRecord) -> Comparison {
    let mut result = Comparison {
        before: before.summary.id,
        after: after.summary.id,
        settings: setting_changes(&before.snapshot, &after.snapshot),
        ..Default::default()
    };
    if !result.settings.is_empty() {
        result.cautions.push("the two scans used different settings".into());
    }
    if before.summary.site != after.summary.site {
        result.cautions.push(format!(
            "the scans belong to different sites (\"{}\" and \"{}\"), so equal addresses may be different machines",
            before.summary.site, after.summary.site
        ));
    }
    for scan in [&before.summary, &after.summary] {
        if scan.status != ScanStatus::Complete {
            result.cautions.push(format!("scan {} is {}, so its results are partial", scan.id, scan.status));
        }
    }

    let mut after_hosts: BTreeMap<IpAddr, &HostReport> = after.results.iter().map(|h| (h.ip, h)).collect();
    for old in &before.results {
        match after_hosts.remove(&old.ip) {
            Some(new) => compare_host(old, new, &mut result),
            None => result.hosts_only_before.push(old.ip),
        }
    }
    result.hosts_only_after = after_hosts.into_keys().collect();
    if !(result.hosts_only_before.is_empty() && result.hosts_only_after.is_empty()) {
        result.cautions.push("some addresses were scanned only once and are not compared".into());
    }
    result
}

fn setting_changes(before: &Snapshot, after: &Snapshot) -> Vec<SettingChange> {
    let list = |s: &Snapshot| {
        let o = &s.settings;
        [
            ("tcp ports", s.tcp_ports.clone()),
            ("udp ports", s.udp_ports.clone()),
            ("technique", o.technique.to_string()),
            ("discovery", o.discovery.to_string()),
            ("scan unknown hosts", o.scan_unknown.to_string()),
            ("timeout (ms)", o.timeout_ms.to_string()),
            ("retries", o.retries.to_string()),
            ("concurrency", o.concurrency.to_string()),
            ("rate limit", o.rate.to_string()),
            ("banners", o.banners.to_string()),
            ("excluded", o.exclude.clone()),
            ("interface", s.outbound.clone().unwrap_or_default()),
            ("elevated", s.elevated.to_string()),
        ]
    };
    list(before)
        .into_iter()
        .zip(list(after))
        .filter(|((_, old), (_, new))| old != new)
        .map(|((setting, before), (_, after))| SettingChange { setting: setting.into(), before, after })
        .collect()
}

fn compare_host(old: &HostReport, new: &HostReport, result: &mut Comparison) {
    let hostname = new.hostname.clone().or_else(|| old.hostname.clone());
    // Silent once and down another time: no device was seen either time.
    let seen = |host: &HostReport| host.liveness == Liveness::Alive || host.open().next().is_some();
    if old.liveness != new.liveness && (seen(old) || seen(new)) {
        let side = if new.liveness == Liveness::Alive { new } else { old };
        result.hosts.push(HostChange {
            ip: new.ip,
            hostname: hostname.clone(),
            before: old.liveness,
            after: new.liveness,
            open_ports: side.open().map(PortRun::label).collect(),
        });
    }

    let mut shared = 0;
    for a in &old.ports {
        // Runs are sorted and never overlap, so everything that meets `a` is found by bounds alone.
        for b in new.ports.iter().filter(|b| b.proto == a.proto && b.start <= a.end && a.start <= b.end) {
            let (start, end) = (a.start.max(b.start), a.end.min(b.end));
            shared += (end - start) as u64 + 1;
            if a.state != b.state {
                let open = if b.state == PortState::Open { b } else { a };
                let change = PortChange {
                    ip: new.ip,
                    hostname: hostname.clone(),
                    proto: a.proto,
                    start,
                    end,
                    before: a.state,
                    after: b.state,
                    service: open.service.clone(),
                    banner: open.banner.clone(),
                };
                if open.state == PortState::Open {
                    result.ports.push(change);
                } else {
                    result.filtering.push(change);
                }
            } else if let (Some(before), Some(after)) = (&a.banner, &b.banner)
                && before != after
            {
                if let (Some(before), Some(after)) = (services::spoken(before), services::spoken(after))
                    && before != after
                {
                    result.details.push(DetailChange {
                        ip: new.ip,
                        what: format!("{} service", a.label()),
                        before: before.into(),
                        after: after.into(),
                    });
                }
                result.texts.push(DetailChange {
                    ip: new.ip,
                    what: format!("{} banner", a.label()),
                    before: before.clone(),
                    after: after.clone(),
                });
            }
        }
    }
    // A host that was down had no ports probed; its liveness change already tells that story.
    if old.liveness != Liveness::Down && new.liveness != Liveness::Down {
        let probed = |host: &HostReport| host.ports.iter().map(|r| r.len() as u64).sum::<u64>();
        result.ports_not_comparable += probed(old) + probed(new) - 2 * shared;
    }

    for (what, before, after) in [("MAC address", &old.mac, &new.mac), ("host name", &old.hostname, &new.hostname)] {
        if let (Some(before), Some(after)) = (before, after)
            && before != after
        {
            result.details.push(DetailChange {
                ip: new.ip,
                what: what.into(),
                before: before.clone(),
                after: after.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanSettings, ScanSummary};

    fn run(start: u16, end: u16, state: PortState) -> PortRun {
        PortRun { proto: Proto::Tcp, start, end, state, service: None, banner: None }
    }

    fn host(ip: &str, liveness: Liveness, ports: Vec<PortRun>) -> HostReport {
        HostReport {
            ip: ip.parse().unwrap(),
            hostname: None,
            liveness,
            reason: String::new(),
            latency_ms: None,
            mac: None,
            complete: true,
            ports,
        }
    }

    fn scan(id: i64, tcp: &str, results: Vec<HostReport>) -> ScanRecord {
        ScanRecord {
            checks: Vec::new(),
            summary: ScanSummary {
                id,
                name: String::new(),
                client: None,
                site: String::new(),
                targets: String::new(),
                started_at: Default::default(),
                finished_at: None,
                status: ScanStatus::Complete,
                trigger: String::new(),
                hosts: 0,
                alive: 0,
                open: 0,
            },
            snapshot: Snapshot {
                settings: ScanSettings::default(),
                tcp_ports: tcp.into(),
                udp_ports: "none".into(),
                outbound: None,
                elevated: false,
                version: String::new(),
            },
            results,
        }
    }

    use Liveness::*;
    use PortState::*;

    #[test]
    fn a_wider_scan_does_not_invent_changes() {
        let old = scan(1, "20-30", vec![host("10.0.0.1", Alive, vec![run(20, 30, Closed)])]);
        let new = scan(
            2,
            "20-90",
            vec![host("10.0.0.1", Alive, vec![run(20, 79, Closed), run(80, 80, Open), run(81, 90, Closed)])],
        );
        let result = compare(&old, &new);
        assert!(!result.has_changes());
        assert_eq!(result.ports_not_comparable, 60);
        assert_eq!(result.settings[0].setting, "tcp ports");
        assert!(!result.cautions.is_empty());
    }

    #[test]
    fn port_and_firewall_changes_are_told_apart() {
        let old = scan(
            1,
            "",
            vec![host("10.0.0.1", Alive, vec![run(1, 21, Closed), run(22, 22, Open), run(23, 50, Closed)])],
        );
        let new = scan(
            2,
            "",
            vec![host(
                "10.0.0.1",
                Alive,
                vec![run(1, 9, Closed), run(10, 10, Open), run(11, 30, Timeout), run(31, 50, Closed)],
            )],
        );
        let result = compare(&old, &new);
        let show = |c: &PortChange| (c.start, c.end, c.before, c.after);
        assert_eq!(
            result.ports.iter().map(show).collect::<Vec<_>>(),
            [(10, 10, Closed, Open), (22, 22, Open, Timeout)]
        );
        assert_eq!(
            result.filtering.iter().map(show).collect::<Vec<_>>(),
            [(11, 21, Closed, Timeout), (23, 30, Closed, Timeout)]
        );
        assert_eq!(result.ports_not_comparable, 0);
    }

    #[test]
    fn another_text_is_told_apart_from_another_service() {
        let said = |port, text: &str| PortRun { banner: Some(text.into()), ..run(port, port, Open) };
        let before = vec![said(21, "220 FTP ready, 10:15"), said(22, "SSH-2.0-a"), said(80, "HTTP/1.1 200 OK")];
        let after = vec![said(21, "220 FTP ready, 10:20"), said(22, "HTTP/1.1 200 OK"), said(80, "HTTP/1.1 200 OK")];
        let old = scan(1, "", vec![host("10.0.0.1", Alive, before.clone())]);
        let result = compare(&old, &scan(2, "", vec![host("10.0.0.1", Alive, after)]));
        assert_eq!((result.texts.len(), result.details.len()), (2, 1));
        let change = &result.details[0];
        assert_eq!((&*change.what, &*change.before, &*change.after), ("22/tcp service", "ssh", "http"));
        let mut only_text = before;
        only_text[0] = said(21, "220 FTP ready, 10:25");
        let result = compare(&old, &scan(3, "", vec![host("10.0.0.1", Alive, only_text)]));
        assert!(!result.has_changes() && result.texts.len() == 1);
        let text = crate::report::comparison_text(&result, false);
        assert!(text.contains("No differences") && !text.contains("10:25"), "{text}");
        assert!(text.contains("1 service only answered with another text"), "{text}");
        let text = crate::report::comparison_text(&result, true);
        assert!(text.contains("10:25") && !text.contains("No differences"), "{text}");
    }

    #[test]
    fn hosts_that_vanish_or_were_not_scanned() {
        let old = scan(1, "", vec![host("10.0.0.1", Alive, vec![run(22, 22, Open)]), host("10.0.0.2", Alive, vec![])]);
        let new = scan(2, "", vec![host("10.0.0.1", Down, vec![]), host("10.0.0.3", Alive, vec![])]);
        let result = compare(&old, &new);
        assert_eq!(result.hosts.len(), 1);
        assert_eq!(result.hosts[0].open_ports, ["22/tcp"]);
        assert_eq!(result.hosts_only_before.len() + result.hosts_only_after.len(), 2);
        assert_eq!(result.ports_not_comparable, 0);
        let nobody = |id, liveness| scan(id, "", vec![host("10.0.0.9", liveness, vec![])]);
        assert!(!compare(&nobody(1, Unknown), &nobody(2, Down)).has_changes());
    }
}
