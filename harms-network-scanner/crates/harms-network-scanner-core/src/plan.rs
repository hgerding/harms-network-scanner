//! Turns settings into exactly what a scan would touch. Describing a scan and running it both
//! read this value, so the printed count cannot drift from the scanned set.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;

use crate::net::{self, Interface, Route};
use crate::ports::PortSet;
use crate::target::{TargetSet, TargetSpec};
use crate::{Discovery, Error, Proto, Result, ScanSettings, Snapshot, Technique, invalid};

/// Results are kept per host, so a scan has to stay within what memory and patience allow.
pub const MAX_TARGETS: u128 = 1 << 20;
const LARGE: u128 = 4096;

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
    let route = Route::new(&settings.interface)?;

    let mut warnings = Vec::new();
    let typed = spec.addresses();
    let allowed = typed.without(&unscannable());
    if allowed.count() < typed.count() {
        warnings.push("multicast, broadcast and unspecified addresses were left out".to_string());
    }
    let set = allowed.without(&excluded);
    let hostnames: Vec<String> = spec.hostnames().map(str::to_string).collect();
    if set.count() == 0 && hostnames.is_empty() {
        return Err(invalid("nothing is left to scan after leaving out the excluded addresses"));
    }
    check_size(&set)?;

    let link_local = |v6: bool| {
        let block = if v6 { "fe80::/10" } else { "169.254.0.0/16" };
        let block = block.parse::<TargetSpec>().expect("constant").addresses();
        set.without(&block).count() < set.count()
    };
    if link_local(true) && route.interface.is_none() {
        return Err(invalid("link-local IPv6 addresses (fe80::) need an interface to be chosen"));
    }
    if link_local(false) {
        warnings.push("169.254.x.x addresses are self-assigned and rarely lead to a real network".into());
    }
    if set.count() > LARGE {
        warnings.push(format!("{} addresses is a lot; consider scanning one subnet at a time", set.count()));
    }
    if !udp.is_empty() {
        warnings.push("UDP ports that stay silent are reported as timeout, whether open or filtered".into());
    }
    let interfaces = net::interfaces();
    let far = beyond_arp(&set, &route, &interfaces);
    if settings.discovery == Discovery::Arp && far.count() > 0 {
        warnings.push(format!(
            "ARP only works on a network this computer is directly connected to, so it will not find {}. \
             See \"ARP\" in the guide",
            shortened(&far.describe_spans())
        ));
    } else if settings.discovery == Discovery::Auto && far.count() > 0 && far.count() == set.count() {
        warnings.push("these addresses are behind a router, so their MAC addresses cannot be seen".into());
    }
    if settings.technique == Technique::Syn {
        if !cfg!(feature = "raw-scan") {
            return Err(invalid("this build has no SYN scanner; use connect, or build with --features raw-scan"));
        }
        if !net::is_elevated() {
            return Err(invalid("a SYN scan needs administrator or root rights; use connect instead"));
        }
        if settings.banners {
            warnings.push("a SYN scan never completes a connection, so it reads no banners".into());
        }
    }
    let interface = route
        .interface
        .as_ref()
        .or_else(|| set.iter().next().and_then(|ip| net::outbound_interface(ip, &interfaces)))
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
    let seconds_each = settings.timeout_ms as f64 / 1000.0 * (settings.retries + 1) as f64;
    let mut worst_case = probes as f64 * seconds_each / settings.concurrency as f64;
    if settings.rate > 0 {
        worst_case = worst_case.max(probes as f64 * (settings.retries + 1) as f64 / settings.rate as f64);
    }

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
        worst_case_seconds: worst_case,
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

/// The addresses that ARP cannot reach through the adapters this scan may use.
fn beyond_arp(set: &TargetSet, route: &Route, interfaces: &[Interface]) -> TargetSet {
    let usable = interfaces
        .iter()
        .filter(|i| i.up && (i.loopback || i.mac.is_some()))
        .filter(|i| i.loopback || route.interface.as_ref().is_none_or(|chosen| chosen.index == i.index));
    usable.flat_map(|i| &i.networks).filter(|n| n.address.is_ipv4()).fold(set.clone(), |far, n| {
        match format!("{}/{}", n.address, n.prefix).parse::<TargetSpec>() {
            Ok(block) => far.without(&block.addresses()),
            Err(_) => far,
        }
    })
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
        names.insert(ip, name.clone());
    }
    let looked_up = TargetSet::from_ips(names.keys().copied()).without(&plan.excluded_set).without(&unscannable());
    plan.set = plan.set.union(&looked_up);
    plan.targets = plan.set.count();
    if plan.targets == 0 {
        return Err(invalid("nothing is left to scan after leaving out the excluded addresses"));
    }
    plan.probes = plan.targets * plan.ports_per_host as u128;

    let mut settings = settings.clone();
    clamp_to_open_files(&mut settings, &mut plan.warnings);
    let snapshot = Snapshot {
        settings: settings.clone(),
        tcp_ports: plan.tcp_ports.clone(),
        udp_ports: plan.udp_ports.clone(),
        outbound: plan.interface.clone(),
        elevated: net::is_elevated(),
        version: env!("CARGO_PKG_VERSION").to_string(),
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
