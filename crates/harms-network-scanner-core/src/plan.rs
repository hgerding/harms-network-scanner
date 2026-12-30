//! Turns settings into exactly what a scan would touch. Describing a scan and running it both
//! read this value, so the printed count cannot drift from the scanned set.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;

use crate::net::{self, Interface, Route};
use crate::ports::PortSet;
use crate::services;
use crate::target::{TargetSet, TargetSpec};
use crate::{Discovery, Error, Proto, Result, ScanSettings, Snapshot, Technique, invalid};

/// Results are kept per host, so a scan has to stay within what memory and patience allow.
pub const MAX_TARGETS: u128 = 1 << 20;
const LARGE: u128 = 4096;
const NEEDS_ADAPTER: &str = "link-local IPv6 addresses (fe80::) need an interface to be chosen";
const NOTHING_LEFT: &str = "nothing is left to scan, because every address is also in the ones to leave out";

#[derive(Debug, Clone, Serialize)]
pub struct PlanItem {
    pub input: String,
    pub normalised: String,
    pub first: Option<IpAddr>,
    pub last: Option<IpAddr>,
    pub addresses: Option<u128>,
    /// Convention only: what is left after network and broadcast. The scan covers every address.
    pub usable_hosts: Option<u128>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub items: Vec<PlanItem>,
    pub ranges: Vec<String>,
    /// Distinct addresses that will be scanned, not counting names still to be looked up.
    pub targets: u128,
    /// Addresses typed more than once.
    pub duplicates: u128,
    pub excluded: u128,
    pub hostnames: Vec<String>,
    pub tcp_ports: String,
    pub udp_ports: String,
    pub ports_per_host: usize,
    pub probes: u128,
    /// If every address had to be probed and nothing ever answered.
    pub worst_case_seconds: f64,
    pub interface: Option<String>,
    pub warnings: Vec<String>,
    #[serde(skip)]
    pub(crate) set: TargetSet,
    #[serde(skip)]
    excluded_set: TargetSet,
    #[serde(skip)]
    pub(crate) tcp: PortSet,
    #[serde(skip)]
    pub(crate) udp: PortSet,
    #[serde(skip)]
    pub(crate) route: Route,
    #[serde(skip)]
    canonical: String,
}

/// Works out a scan without sending anything: no probes, no ARP, no DNS.
pub fn describe(settings: &ScanSettings) -> Result<Plan> {
    describe_on(settings, &net::interfaces())
}

/// The same for adapters that were read before, because Windows can take seconds to list them.
pub fn describe_on(settings: &ScanSettings, interfaces: &[Interface]) -> Result<Plan> {
    let spec: TargetSpec = settings.targets.parse()?;
    let excluded = if settings.exclude.trim().is_empty() {
        TargetSet::default()
    } else {
        let spec: TargetSpec = settings.exclude.parse()?;
        if let Some(name) = spec.hostnames().next() {
            return Err(invalid(format!("exclusions must be addresses, and \"{name}\" is a name")));
        }
        spec.addresses()
    };
    let tcp = PortSet::parse(&settings.tcp, Proto::Tcp)?;
    let udp = PortSet::parse(&settings.udp, Proto::Udp)?;
    if tcp.is_empty() && udp.is_empty() && settings.discovery == Discovery::Off {
        return Err(invalid("nothing to do: no ports are chosen and host discovery is off"));
    }
    check_limits(settings)?;
    let route = Route::new(&settings.interface, interfaces)?;

    let mut warnings = Vec::new();
    let typed = spec.addresses();
    let allowed = typed.without(&unscannable());
    if allowed.count() < typed.count() {
        warnings.push("multicast, broadcast and unspecified addresses were left out".to_string());
    }
    let set = allowed.without(&excluded);
    let hostnames: Vec<String> = spec.hostnames().map(str::to_string).collect();
    if set.count() == 0 && hostnames.is_empty() {
        return Err(invalid(NOTHING_LEFT));
    }
    check_size(&set)?;
    if set.count() < allowed.count() {
        warnings.push(format!("left out and not scanned: {}", shortened(&allowed.without(&set).describe_spans())));
    }

    let link_local = |v6: bool| {
        let block = if v6 { "fe80::/10" } else { "169.254.0.0/16" };
        let block = block.parse::<TargetSpec>().expect("constant").addresses();
        set.without(&block).count() < set.count()
    };
    if link_local(true) && route.interface.is_none() {
        return Err(invalid(NEEDS_ADAPTER));
    }
    if let Some(adapter) = &route.interface {
        let mut kinds: Vec<bool> = set.spans().iter().map(|span| span.v6).collect();
        kinds.sort();
        kinds.dedup();
        for v6 in kinds.iter().copied().filter(|v6| adapter.first(*v6).is_none()) {
            let kind = if v6 { "IPv6" } else { "IPv4" };
            let problem =
                format!("the adapter \"{}\" has no {kind} address, so it cannot reach {kind} targets", adapter.name);
            if kinds.len() == 1 {
                return Err(invalid(format!("{problem}; choose another one to send from")));
            }
            warnings.push(problem);
        }
    }
    if link_local(false) {
        warnings.push("169.254.x.x addresses are self-assigned and rarely lead to a real network".into());
    }
    if set.count() > LARGE {
        warnings.push(format!("{} addresses is a lot; consider scanning one subnet at a time", set.count()));
    }
    if !udp.is_empty() {
        warnings.push("UDP ports that stay silent are reported as timeout, whether open or filtered".into());
        let known = udp.iter().filter(|port| services::name(Proto::Udp, *port).is_some()).count();
        if known * 2 < udp.count() {
            warnings.push(
                "most of these ports have no known UDP service, so over UDP hardly anything will answer, slowly".into(),
            );
        }
    }
    let far = beyond_arp(&set, &route, interfaces);
    if settings.discovery == Discovery::Arp && far.count() > 0 {
        warnings.push(format!(
            "ARP only works on a network this computer is directly connected to, so it will not find {}. \
             See \"ARP\" in the guide",
            shortened(&far.describe_spans())
        ));
    } else if settings.discovery == Discovery::Auto && far.count() > 0 && far.count() == set.count() {
        warnings.push(why_no_mac(&set, &route, interfaces));
    }
    if settings.technique == Technique::Syn {
        if let Some(problem) = net::syn_problem() {
            return Err(invalid(problem));
        }
        if settings.banners {
            warnings.push("a SYN scan never completes a connection, so it reads no banners".into());
        }
    }
    let interface = route
        .interface
        .as_ref()
        .or_else(|| set.iter().next().and_then(|ip| net::outbound_interface(ip, interfaces)))
        .map(|i| if i.label == i.name { i.name.clone() } else { format!("{} ({})", i.name, i.label) });

    let items: Vec<PlanItem> = spec
        .items
        .iter()
        .map(|item| PlanItem {
            input: item.input.clone(),
            normalised: item.normalised(),
            first: item.span().map(|s| s.first()),
            last: item.span().map(|s| s.last()),
            addresses: item.span().map(|s| s.count()),
            usable_hosts: item.usable_hosts(),
        })
        .collect();
    let listed = items.iter().filter_map(|i| i.addresses).fold(0u128, u128::saturating_add);
    let ports_per_host = tcp.count() + udp.count();
    let hosts = set.count() + hostnames.len() as u128;
    let probes = hosts * ports_per_host as u128;

    Ok(Plan {
        ranges: set.describe_spans(),
        targets: set.count(),
        duplicates: listed - typed.count(),
        excluded: allowed.count() - set.count(),
        hostnames,
        tcp_ports: tcp.to_string(),
        udp_ports: udp.to_string(),
        ports_per_host,
        probes,
        worst_case_seconds: worst_case(probes, settings),
        interface,
        warnings,
        items,
        set,
        excluded_set: excluded,
        tcp,
        udp,
        route,
        canonical: spec.canonical(),
    })
}

/// In seconds, when nothing ever answers.
fn worst_case(probes: u128, settings: &ScanSettings) -> f64 {
    let tries = probes as f64 * (settings.retries + 1) as f64;
    let waiting = tries * settings.timeout_ms as f64 / 1000.0 / settings.concurrency as f64;
    if settings.rate > 0 { waiting.max(tries / settings.rate as f64) } else { waiting }
}

/// The gateway to leave out of a scan of these targets. Nothing when it is not among them, and nothing
/// when it is a target by itself, because then the person clearly means it.
pub fn gateway_among(targets: &str, adapter: &str, interfaces: &[Interface]) -> String {
    let gateway = net::gateway_to_leave_out(interfaces, adapter);
    let (Ok(spec), Ok(out)) = (targets.parse::<TargetSpec>(), gateway.parse::<TargetSpec>()) else {
        return String::new();
    };
    let out = out.addresses();
    let inside = |set: &TargetSet| set.without(&out).count() < set.count();
    let meant = spec.items.iter().filter_map(|i| i.span()).any(|s| s.count() == 1 && out.contains(s.first()));
    if meant || !inside(&spec.addresses()) { String::new() } else { gateway }
}

/// Whether the targets contain one of these addresses. Nothing while that is not known: for names, and for
/// text that is not finished.
pub fn contains(targets: &str, addresses: &str) -> Option<bool> {
    let set = targets.parse::<TargetSpec>().ok()?.addresses();
    let some = addresses.parse::<TargetSpec>().ok()?.addresses();
    (set.count() > 0 && some.count() > 0).then(|| set.without(&some).count() < set.count())
}

/// What to do with "Leave out" after other targets were chosen or typed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Gateway {
    /// It is there and none of the targets, so it only confuses.
    TakeOut,
    /// It was taken out, and is one of the targets again.
    PutBack,
    Stay,
}

/// `taken_out` is whether the program emptied the field. What the person emptied stays empty.
pub fn gateway_after(targets: &str, leave_out: &str, gateway: &str, taken_out: bool) -> Gateway {
    match contains(targets, gateway) {
        Some(false) if leave_out.trim() == gateway => Gateway::TakeOut,
        Some(true) if leave_out.trim().is_empty() && taken_out => Gateway::PutBack,
        _ => Gateway::Stay,
    }
}

/// The addresses that ARP cannot reach through the adapters this scan may use.
fn beyond_arp(set: &TargetSet, route: &Route, interfaces: &[Interface]) -> TargetSet {
    let usable = interfaces
        .iter()
        .filter(|i| i.up && (i.loopback || i.mac.is_some()))
        .filter(|i| i.loopback || route.interface.as_ref().is_none_or(|chosen| chosen.index == i.index));
    outside(set, usable)
}

/// The addresses that are not on the networks of these adapters.
fn outside<'a>(set: &TargetSet, adapters: impl Iterator<Item = &'a Interface>) -> TargetSet {
    adapters.flat_map(|i| &i.networks).fold(set.clone(), |far, n| {
        match format!("{}/{}", n.address, n.prefix).parse::<TargetSpec>() {
            Ok(block) => far.without(&block.addresses()),
            Err(_) => far,
        }
    })
}

/// Why ARP finds none of these addresses. A router is only one of the reasons.
fn why_no_mac(set: &TargetSet, route: &Route, interfaces: &[Interface]) -> String {
    let near = |i: &&Interface| i.up && outside(set, std::iter::once(*i)).count() < set.count();
    if let Some(chosen) = &route.interface
        && !near(&chosen)
        && let Some(other) = interfaces.iter().find(near)
    {
        return format!(
            "these addresses are on the network of the adapter \"{}\", but the scan is set to leave through \"{}\"",
            other.name, chosen.name
        );
    }
    let adapter = route.interface.as_ref().filter(near).or_else(|| interfaces.iter().find(near));
    match adapter {
        Some(adapter) => format!(
            "the adapter \"{}\" has no MAC address, as is usual for a VPN, so ARP cannot be used on it",
            adapter.name
        ),
        None => "these addresses are behind a router, so their MAC addresses cannot be seen".into(),
    }
}

/// The first few, because the message has to stay readable.
fn shortened(ranges: &[String]) -> String {
    const SHOWN: usize = 3;
    let more = ranges.len().saturating_sub(SHOWN);
    let text = ranges[..ranges.len() - more].join(", ");
    if more == 0 { text } else { format!("{text} and {more} more ranges") }
}

fn check_limits(settings: &ScanSettings) -> Result<()> {
    let within = |name: &str, value: u64, low: u64, high: u64| {
        if (low..=high).contains(&value) {
            Ok(())
        } else {
            Err(invalid(format!("{name} must be between {low} and {high}, not {value}")))
        }
    };
    within("concurrency", settings.concurrency as u64, 1, 10_000)?;
    within("timeout", settings.timeout_ms, 20, 60_000)?;
    within("retries", settings.retries as u64, 0, 10)
}

fn check_size(set: &TargetSet) -> Result<()> {
    if set.count() > MAX_TARGETS {
        let v6 = set.spans().iter().any(|s| s.v6 && s.count() > MAX_TARGETS);
        let hint = if v6 {
            "an IPv6 network is too big to sweep, so list the hosts you know"
        } else {
            "split it into smaller scans"
        };
        return Err(invalid(format!("{} addresses is more than one scan can hold; {hint}", set.count())));
    }
    Ok(())
}

fn unscannable() -> TargetSet {
    "0.0.0.0, 224.0.0.0/4, 255.255.255.255, ::, ff00::/8".parse::<TargetSpec>().expect("constant").addresses()
}

/// A plan with its names looked up, ready to run.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub plan: Plan,
    pub settings: ScanSettings,
    pub snapshot: Snapshot,
    /// Identity of the target list, independent of how it was typed.
    pub canonical: String,
    pub(crate) names: HashMap<IpAddr, String>,
}

pub async fn prepare(settings: &ScanSettings) -> Result<Prepared> {
    let wanted = settings.clone();
    // Listing adapters can take a moment on Windows.
    let mut plan = tokio::task::spawn_blocking(move || describe(&wanted))
        .await
        .map_err(|e| invalid(format!("planning failed: {e}")))??;

    let mut names = HashMap::new();
    for name in &plan.hostnames {
        let lookup = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((name.as_str(), 0)));
        let failed = |reason: String| Error::Lookup { name: name.clone(), reason };
        let found: Vec<IpAddr> = lookup
            .await
            .map_err(|_| failed("no answer within 10 seconds".into()))?
            .map_err(|e| failed(e.to_string()))?
            .map(|addr| addr.ip())
            .collect();
        // One name is one host, so prefer a single IPv4 address over scanning it twice.
        let ip = found
            .iter()
            .find(|ip| ip.is_ipv4())
            .or(found.first())
            .copied()
            .ok_or_else(|| failed("it has no address".into()))?;
        if matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()) && plan.route.interface.is_none() {
            return Err(invalid(format!("\"{name}\" has the address {ip}, and {NEEDS_ADAPTER}")));
        }
        names.insert(ip, name.clone());
    }
    let looked_up = TargetSet::from_ips(names.keys().copied()).without(&plan.excluded_set).without(&unscannable());
    plan.set = plan.set.union(&looked_up);
    plan.targets = plan.set.count();
    if plan.targets == 0 {
        return Err(invalid(NOTHING_LEFT));
    }
    plan.probes = plan.targets * plan.ports_per_host as u128;
    plan.worst_case_seconds = worst_case(plan.probes, settings);

    let mut settings = settings.clone();
    clamp_to_open_files(&mut settings, &mut plan.warnings);
    let snapshot = Snapshot {
        settings: settings.clone(),
        tcp_ports: plan.tcp_ports.clone(),
        udp_ports: plan.udp_ports.clone(),
        outbound: plan.interface.clone(),
        elevated: net::is_elevated(),
        version: crate::VERSION.to_string(),
    };
    Ok(Prepared { canonical: plan.canonical.clone(), plan, settings, snapshot, names })
}

/// Every probe is an open file on Unix. Running out would make open ports look closed.
#[cfg(unix)]
fn clamp_to_open_files(settings: &mut ScanSettings, warnings: &mut Vec<String>) {
    const SPARE: libc::rlim_t = 64;
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls only read or write the struct passed to them.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return;
        }
        let wanted = settings.concurrency as libc::rlim_t + SPARE;
        if limit.rlim_cur < wanted {
            let raised = libc::rlimit { rlim_cur: wanted.min(limit.rlim_max), ..limit };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit = raised;
            }
        }
    }
    let room = limit.rlim_cur.saturating_sub(SPARE).max(1);
    if settings.concurrency as libc::rlim_t > room {
        warnings.push(format!("concurrency lowered to {room}, the most this system's open-file limit allows"));
        settings.concurrency = room as usize;
    }
}

#[cfg(not(unix))]
fn clamp_to_open_files(_: &mut ScanSettings, _: &mut Vec<String>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(targets: &str) -> ScanSettings {
        ScanSettings { targets: targets.into(), tcp: "1-1000".into(), ..Default::default() }
    }

    #[test]
    fn widening_is_visible() {
        let plan = describe(&settings("10.20.30.100/24")).unwrap();
        assert_eq!(plan.items[0].normalised, "10.20.30.0/24");
        assert_eq!((plan.targets, plan.probes), (256, 256_000));
        assert_eq!(plan.items[0].usable_hosts, Some(254));
    }

    #[test]
    fn duplicates_and_exclusions_are_counted() {
        let mut wanted = settings("10.0.0.0/24, 10.0.0.0/25");
        wanted.exclude = "10.0.0.1".into();
        let plan = describe(&wanted).unwrap();
        assert_eq!((plan.targets, plan.duplicates, plan.excluded), (255, 128, 1));
        assert_eq!(plan.warnings[0], "left out and not scanned: 10.0.0.1");
    }

    #[test]
    fn a_gateway_is_left_out_unless_it_is_meant() {
        let mut list = net::interfaces();
        list.truncate(1);
        list[0].default = true;
        list[0].networks = vec![net::Network { address: "10.0.0.5".parse().unwrap(), prefix: 24 }];
        list[0].gateways = vec!["10.0.0.1".parse().unwrap()];
        assert_eq!(gateway_among("10.0.0.0/24", "", &list), "10.0.0.1");
        for targets in ["10.0.0.1", "10.0.0.0/24, 10.0.0.1", "10.0.0.2-9", "10.7.0.0/24", "printer"] {
            assert_eq!(gateway_among(targets, "", &list), "", "{targets}");
        }
    }

    #[test]
    fn a_gateway_in_leave_out_follows_the_targets() {
        let gateway = "10.0.0.1";
        assert_eq!(gateway_after("10.7.0.0/24", gateway, gateway, false), Gateway::TakeOut);
        assert_eq!(gateway_after("10.0.0.2-9", " 10.0.0.1 ", gateway, false), Gateway::TakeOut);
        assert_eq!(gateway_after("10.0.0.0/24", "", gateway, true), Gateway::PutBack);
        // Several gateways count as soon as one of them is a target.
        assert_eq!(gateway_after("10.0.0.0/24", "10.0.0.1, 10.9.0.1", "10.0.0.1, 10.9.0.1", false), Gateway::Stay);
        for (targets, leave_out, taken_out) in [
            // Emptied by the person, or something of their own.
            ("10.0.0.0/24", "", false),
            ("10.7.0.0/24", "10.0.0.1, 10.7.0.9", false),
            ("10.7.0.0/24", "10.7.0.9", false),
            // Nothing is known yet.
            ("", gateway, false),
            ("10.7.0.0/", gateway, false),
            ("printer", gateway, false),
        ] {
            assert_eq!(gateway_after(targets, leave_out, gateway, taken_out), Gateway::Stay, "{targets} {leave_out}");
        }
        assert_eq!(gateway_after("10.7.0.0/24", "", "", false), Gateway::Stay);
    }

    #[test]
    fn the_gateway_is_left_out_however_the_adapter_is_named() {
        let list = net::tests::two_adapters();
        for name in ["Wi-Fi", "wi-fi", "WI-FI", "example wireless", "12"] {
            assert_eq!(gateway_among("10.0.1.0/24", name, &list), "10.0.1.1", "{name}");
            let mut wanted = settings("10.0.1.0/24");
            wanted.interface = name.into();
            wanted.exclude = gateway_among(&wanted.targets, name, &list);
            let plan = describe_on(&wanted, &list).unwrap();
            assert_eq!((plan.targets, plan.excluded), (255, 1), "{name}");
        }
    }

    #[test]
    fn an_adapter_that_cannot_reach_the_targets_is_refused() {
        let list = net::tests::two_adapters();
        let mut wanted = settings("2001:db8::1");
        wanted.interface = "Wi-Fi".into();
        assert!(describe_on(&wanted, &list).unwrap_err().to_string().contains("no IPv6 address"));
        wanted.targets = "2001:db8::1, 10.0.1.9".into();
        assert!(describe_on(&wanted, &list).unwrap().warnings.iter().any(|w| w.contains("no IPv6 address")));
    }

    #[test]
    fn only_addresses_behind_a_router_are_said_to_be_there() {
        let mut list = net::interfaces();
        list.truncate(1);
        list.push(list[0].clone());
        for (number, (name, address)) in
            [("Ethernet 3", "10.20.30.5"), ("Wi-Fi", "192.168.7.5")].into_iter().enumerate()
        {
            let adapter = &mut list[number];
            (adapter.index, adapter.name) = (number as u32 + 1, name.into());
            (adapter.up, adapter.loopback) = (true, false);
            adapter.mac = Some("00:11:22:33:44:55".into());
            adapter.networks = vec![net::Network { address: address.parse().unwrap(), prefix: 24 }];
        }
        let far = |targets: &str, route: &Route, list: &[Interface]| {
            let set = targets.parse::<TargetSpec>().unwrap().addresses();
            beyond_arp(&set, route, list).count()
        };
        let why = |targets: &str, route: &Route, list: &[Interface]| {
            why_no_mac(&targets.parse::<TargetSpec>().unwrap().addresses(), route, list)
        };
        let ethernet = Route::new("ethernet 3", &list).unwrap();
        for route in [&Route::default(), &ethernet] {
            assert_eq!(far("10.20.30.0/24", route, &list), 0);
            assert!(why("8.8.8.8", route, &list).contains("behind a router"));
        }
        assert_eq!(far("192.168.7.0/24", &ethernet, &list), 256);
        assert!(why("192.168.7.0/24", &ethernet, &list).contains("network of the adapter \"Wi-Fi\""));
        list[0].mac = None;
        assert_eq!(far("10.20.30.0/24", &ethernet, &list), 256);
        assert!(why("10.20.30.0/24", &ethernet, &list).contains("no MAC address"));
    }

    #[test]
    fn hopeless_scans_are_refused() {
        for targets in ["2001:db8::/64", "10.0.0.0/8", "224.0.0.1", "fe80::1"] {
            assert!(describe(&settings(targets)).is_err(), "{targets}");
        }
        let nothing = ScanSettings { tcp: "none".into(), discovery: Discovery::Off, ..settings("10.0.0.1") };
        assert!(describe(&nothing).is_err());
        assert!(describe(&ScanSettings { concurrency: 0, ..settings("10.0.0.1") }).is_err());
    }
}
