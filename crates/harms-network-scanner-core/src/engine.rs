//! Runs a prepared scan and streams what it finds. Knows nothing about storage or display.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use futures::StreamExt;
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::discover::{Discoverer, Found};
use crate::plan::Prepared;
use crate::probe::connect::ConnectScanner;
use crate::probe::udp::UdpScanner;
use crate::probe::{Answer, PortScanner};
use crate::{HostReport, Liveness, PortRun, PortState, Progress, Proto, Result, ScanEvent, Technique, net, services};

const TICK: Duration = Duration::from_millis(200);

#[derive(Default)]
struct Counters {
    hosts_total: AtomicU64,
    hosts_done: AtomicU64,
    alive: AtomicU64,
    unknown: AtomicU64,
    probes_total: AtomicU64,
    probes_done: AtomicU64,
    open: AtomicU64,
    not_sent: AtomicU64,
    warned: AtomicBool,
}

impl Counters {
    fn read(&self) -> Progress {
        Progress {
            hosts_total: self.hosts_total.load(Relaxed),
            hosts_done: self.hosts_done.load(Relaxed),
            alive: self.alive.load(Relaxed),
            unknown: self.unknown.load(Relaxed),
            probes_total: self.probes_total.load(Relaxed),
            probes_done: self.probes_done.load(Relaxed),
            open: self.open.load(Relaxed),
        }
    }
}

/// Spaces probes evenly when a rate limit is set.
struct Pacer {
    gap: Option<Duration>,
    next: Mutex<Instant>,
}

impl Pacer {
    fn new(per_second: u32) -> Self {
        let gap = (per_second > 0).then(|| Duration::from_secs(1) / per_second);
        Self { gap, next: Mutex::new(Instant::now()) }
    }

    async fn wait(&self) {
        let Some(gap) = self.gap else { return };
        let turn = {
            let mut next = self.next.lock().await;
            let turn = (*next).max(Instant::now());
            *next = turn + gap;
            turn
        };
        tokio::time::sleep_until(turn).await;
    }
}

struct Job {
    prepared: Prepared,
    discoverer: Discoverer,
    tcp: Arc<dyn PortScanner>,
    udp: Arc<dyn PortScanner>,
    /// The cap is an accuracy setting: too many probes at once lose replies.
    permits: Arc<Semaphore>,
    pacer: Pacer,
    counters: Counters,
    cancel: CancellationToken,
    events: mpsc::Sender<ScanEvent>,
}

/// Returns whether the scan ran to the end. Hosts finished before a stop are still reported, and
/// so are the ports of unfinished hosts.
pub async fn scan(prepared: Prepared, cancel: CancellationToken, events: mpsc::Sender<ScanEvent>) -> Result<bool> {
    let settings = &prepared.settings;
    let timeout = Duration::from_millis(settings.timeout_ms);
    let route = prepared.plan.route.clone();
    let interfaces = tokio::task::spawn_blocking(net::interfaces).await.map_err(io::Error::other)?;
    let permits = Arc::new(Semaphore::new(settings.concurrency));

    let connect = ConnectScanner { route: route.clone(), timeout, banners: settings.banners };
    let tcp: Arc<dyn PortScanner> = match settings.technique {
        Technique::Syn => {
            let first = prepared.plan.set.iter().next();
            Arc::new(crate::probe::syn::SynScanner::new(connect, &interfaces, first)?)
        }
        Technique::Connect => Arc::new(connect),
    };
    let udp = Arc::new(UdpScanner { route: route.clone(), timeout });
    let discoverer = Discoverer::new(settings.discovery, route, timeout, permits.clone(), &interfaces);

    let counters = Counters::default();
    counters.hosts_total.store(prepared.plan.targets as u64, Relaxed);
    counters.probes_total.store(prepared.plan.probes as u64, Relaxed);
    let hosts_at_once = (settings.concurrency / 4).clamp(4, 64);
    let pacer = Pacer::new(settings.rate);
    let job = Arc::new(Job { prepared, discoverer, tcp, udp, permits, pacer, counters, cancel, events });

    for warning in &job.prepared.plan.warnings {
        job.send(ScanEvent::Warning(warning.clone())).await;
    }
    let hosts = futures::stream::iter(job.prepared.plan.set.iter())
        .take_until(job.cancel.cancelled())
        .map(|ip| tokio::spawn(scan_host(job.clone(), ip)))
        .buffer_unordered(hosts_at_once);
    tokio::pin!(hosts);

    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            done = hosts.next() => match done {
                Some(result) => result.map_err(io::Error::other)?,
                None => break,
            },
            _ = ticker.tick() => job.send(ScanEvent::Progress(job.counters.read())).await,
        }
    }
    job.send(ScanEvent::Progress(job.counters.read())).await;
    let not_sent = job.counters.not_sent.load(Relaxed);
    if not_sent > 0 {
        job.send(ScanEvent::Warning(format!(
            "{not_sent} probes could not be sent from this computer and are missing from the results"
        )))
        .await;
    }
    Ok(!job.cancel.is_cancelled())
}

impl Job {
    /// When nobody is listening any more there is no point in going on.
    async fn send(&self, event: ScanEvent) {
        if self.events.send(event).await.is_err() {
            self.cancel.cancel();
        }
    }
}

async fn scan_host(job: Arc<Job>, ip: IpAddr) {
    let ports_per_host = job.prepared.plan.ports_per_host as u64;
    let settings = &job.prepared.settings;
    let found = tokio::select! {
        found = job.discoverer.check(ip) => found,
        // Nothing is known about this host yet, so there is nothing to report.
        _ = job.cancel.cancelled() => return,
    };
    match found.liveness {
        Liveness::Alive => job.counters.alive.fetch_add(1, Relaxed),
        Liveness::Unknown => job.counters.unknown.fetch_add(1, Relaxed),
        Liveness::Down => 0,
    };
    let discovery_off = settings.discovery == crate::Discovery::Off;
    let wanted = match found.liveness {
        Liveness::Alive => true,
        Liveness::Unknown => settings.scan_unknown || discovery_off,
        Liveness::Down => false,
    };

    let mut results: Vec<(Proto, u16, Answer)> = Vec::new();
    let mut complete = true;
    if wanted {
        complete = probe_ports(&job, ip, &mut results).await;
    } else {
        job.counters.probes_total.fetch_sub(ports_per_host, Relaxed);
    }
    let hostname = match job.prepared.names.get(&ip) {
        Some(name) => Some(name.clone()),
        None if settings.resolve_names && found.liveness != Liveness::Down && !job.cancel.is_cancelled() => {
            job.cancel.run_until_cancelled(reverse_lookup(ip)).await.flatten()
        }
        None => None,
    };
    let report = report(ip, hostname, found, complete, results);
    job.counters.hosts_done.fetch_add(1, Relaxed);
    job.send(ScanEvent::Host(report)).await;
}

/// Returns false when the scan was stopped before the last port.
async fn probe_ports(job: &Arc<Job>, ip: IpAddr, results: &mut Vec<(Proto, u16, Answer)>) -> bool {
    let plan = &job.prepared.plan;
    let ports = plan.tcp.iter().map(|p| (Proto::Tcp, p)).chain(plan.udp.iter().map(|p| (Proto::Udp, p)));
    let mut running: JoinSet<(Proto, u16, Option<Answer>)> = JoinSet::new();
    let mut finished = Vec::new();
    let mut stopped = false;
    for (proto, port) in ports {
        // The permit comes first, so the number of waiting tasks stays bounded too.
        let permit = tokio::select! {
            permit = job.permits.clone().acquire_owned() => permit,
            _ = job.cancel.cancelled() => { stopped = true; break }
        };
        let Ok(permit) = permit else { break };
        let task_job = job.clone();
        running.spawn(async move {
            let answer = probe_with_retries(&task_job, proto, ip, port).await;
            drop(permit);
            (proto, port, answer)
        });
        while let Some(done) = running.try_join_next() {
            finished.extend(done.ok());
        }
        for done in finished.drain(..) {
            record(job, ip, done, results).await;
        }
    }
    loop {
        tokio::select! {
            done = running.join_next() => match done {
                Some(Ok(done)) => record(job, ip, done, results).await,
                Some(Err(_)) => {}
                None => break,
            },
            // Dropping the set abandons probes in flight; what already came back is kept.
            _ = job.cancel.cancelled() => { stopped = true; break }
        }
    }
    !stopped
}

async fn probe_with_retries(job: &Job, proto: Proto, ip: IpAddr, port: u16) -> Option<Answer> {
    const LOCAL_TRIES: u32 = 5;
    let scanner = match proto {
        Proto::Tcp => &job.tcp,
        Proto::Udp => &job.udp,
    };
    let (mut timeouts, mut failures) = (0, 0);
    loop {
        job.pacer.wait().await;
        match scanner.probe(ip, port).await {
            Ok(answer) if answer.state == PortState::Timeout && timeouts < job.prepared.settings.retries => {
                timeouts += 1;
            }
            Ok(answer) => return Some(answer),
            // Out of sockets or similar. Wait for some to free up rather than guess.
            Err(_) if failures + 1 < LOCAL_TRIES => {
                failures += 1;
                tokio::time::sleep(Duration::from_millis(100 << failures)).await;
            }
            Err(error) => {
                if !job.counters.warned.swap(true, Relaxed) {
                    job.send(ScanEvent::Warning(format!("could not probe {ip} port {port}: {error}"))).await;
                }
                return None;
            }
        }
    }
}

async fn record(
    job: &Job,
    ip: IpAddr,
    (proto, port, answer): (Proto, u16, Option<Answer>),
    results: &mut Vec<(Proto, u16, Answer)>,
) {
    job.counters.probes_done.fetch_add(1, Relaxed);
    let Some(answer) = answer else {
        job.counters.not_sent.fetch_add(1, Relaxed);
        return;
    };
    if answer.state == PortState::Open {
        job.counters.open.fetch_add(1, Relaxed);
        job.send(ScanEvent::Open { ip, port: open_run(proto, port, &answer) }).await;
    }
    results.push((proto, port, answer));
}

fn open_run(proto: Proto, port: u16, answer: &Answer) -> PortRun {
    PortRun {
        proto,
        start: port,
        end: port,
        state: PortState::Open,
        service: services::name(proto, port).map(str::to_string),
        banner: answer.banner.clone(),
    }
}

fn report(
    ip: IpAddr,
    hostname: Option<String>,
    mut found: Found,
    complete: bool,
    results: Vec<(Proto, u16, Answer)>,
) -> HostReport {
    // A port that answered proves the host is there, whatever discovery thought.
    if found.liveness == Liveness::Unknown
        && let Some((proto, port, answer)) = results.iter().find(|(.., a)| a.state != PortState::Timeout)
    {
        found.liveness = Liveness::Alive;
        found.reason = format!("{proto} {port} {}", answer.state);
    }
    HostReport {
        ip,
        hostname,
        liveness: found.liveness,
        reason: found.reason,
        latency_ms: found.latency.map(|d| (d.as_secs_f64() * 100_000.0).round() / 100.0),
        mac: found.mac,
        complete,
        ports: into_runs(results),
    }
}

/// Packs neighbouring closed or silent ports together; 65,535 rows per host would be mostly noise.
fn into_runs(mut results: Vec<(Proto, u16, Answer)>) -> Vec<PortRun> {
    results.sort_by_key(|(proto, port, _)| (*proto, *port));
    let mut runs: Vec<PortRun> = Vec::new();
    for (proto, port, answer) in results {
        if answer.state == PortState::Open {
            runs.push(open_run(proto, port, &answer));
            continue;
        }
        match runs.last_mut() {
            Some(last)
                if last.proto == proto && last.state == answer.state && last.end.checked_add(1) == Some(port) =>
            {
                last.end = port
            }
            _ => runs.push(PortRun { proto, start: port, end: port, state: answer.state, service: None, banner: None }),
        }
    }
    runs
}

/// How long the scan waits for the name of one device.
const NAME_LIMIT: Duration = Duration::from_secs(3);
/// Lookups the system is still busy with. Each holds a thread, and the program has 512 of those for everything.
const MOST_LOOKUPS: usize = 128;

async fn reverse_lookup(ip: IpAddr) -> Option<String> {
    static GATE: Semaphore = Semaphore::const_new(32);
    static BUSY: Semaphore = Semaphore::const_new(MOST_LOOKUPS);
    let _permit = GATE.acquire().await.ok()?;
    look_up(&BUSY, NAME_LIMIT, move || net::reverse_name(ip)).await
}

/// The system resolver has no async form, and a dead DNS server must not hold up the scan. The system cannot be told
/// to stop either: Windows goes on for a long time after nobody waits any more. So the lookup itself holds its place in
/// `busy`, and a device gets no name when there is none.
async fn look_up<T: Send + 'static>(
    busy: &'static Semaphore,
    limit: Duration,
    lookup: impl FnOnce() -> Option<T> + Send + 'static,
) -> Option<T> {
    tokio::time::timeout(limit, async {
        let place = busy.acquire().await.ok()?;
        let lookup = tokio::task::spawn_blocking(move || {
            let _place = place;
            lookup()
        });
        lookup.await.ok()?
    })
    .await
    .ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_keep_open_ports_apart() {
        use PortState::*;
        let results = [(5, Closed), (3, Open), (4, Open), (1, Closed), (2, Closed), (7, Closed), (8, Timeout)]
            .map(|(port, state)| (Proto::Tcp, port, Answer::from(state)))
            .into_iter()
            .chain([(Proto::Udp, 6, Answer::from(Closed))])
            .collect();
        let runs: Vec<_> = into_runs(results).iter().map(|r| (r.label(), r.state)).collect();
        let expected = [
            ("1-2/tcp", Closed),
            ("3/tcp", Open),
            ("4/tcp", Open),
            ("5/tcp", Closed),
            ("7/tcp", Closed),
            ("8/tcp", Timeout),
            ("6/udp", Closed),
        ];
        assert_eq!(runs, expected.map(|(label, state)| (label.to_string(), state)));
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_spaces_probes() {
        let pacer = Pacer::new(10);
        let started = Instant::now();
        for _ in 0..11 {
            pacer.wait().await;
        }
        assert_eq!(started.elapsed().as_millis(), 1000);
    }

    #[tokio::test]
    async fn lookups_the_system_does_not_end_do_not_pile_up() {
        const LIMIT: Duration = Duration::from_millis(50);
        static BUSY: Semaphore = Semaphore::const_new(2);
        let (end, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
        for _ in 0..2 {
            let wait = wait.clone();
            // Like a lookup that Windows keeps busy with, until the test lets go.
            let stuck = look_up(&BUSY, LIMIT, move || {
                let _ = wait.lock().unwrap().recv();
                Some(())
            });
            assert_eq!(stuck.await, None);
        }
        assert_eq!(BUSY.available_permits(), 0);
        assert_eq!(look_up(&BUSY, LIMIT, || -> Option<()> { panic!("there was no place for it") }).await, None);
        drop(end);
        while BUSY.available_permits() < 2 {
            tokio::time::sleep(LIMIT).await;
        }
        assert_eq!(look_up(&BUSY, LIMIT, || Some("name")).await, Some("name"));
    }
}
