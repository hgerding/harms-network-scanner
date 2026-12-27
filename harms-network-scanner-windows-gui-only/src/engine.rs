//! Runs a prepared scan and streams what it finds. Knows nothing about storage or display.
//!
//! A fixed set of threads sends probes. A smaller set looks after one host each: it finds out whether
//! the host is there, hands its ports to the first set, and reports the result.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::discover::{Discoverer, Found};
use crate::plan::Prepared;
use crate::probe::{Answer, ConnectScanner, PortScanner, UdpScanner, clean};
use crate::raw::SynScanner;
use crate::{
    Cancel, HostReport, Liveness, PortRun, PortState, Progress, Proto, Result, ScanEvent, Technique, invalid, net,
    services, sys,
};

const TICK: Duration = Duration::from_millis(200);
/// Probe threads do little, so they need far less than the usual megabytes of stack.
const STACK: usize = 256 * 1024;

type Work = Box<dyn FnOnce() + Send>;

/// Threads that take work in turn. Their number is the limit on probes in flight, which is an accuracy
/// setting: too many at once lose replies.
pub struct Pool {
    /// Dropping it ends the threads. Nobody waits for them, because a system call may still be blocked.
    queue: SyncSender<Work>,
}

impl Pool {
    fn new(size: usize) -> Result<Self> {
        let (queue, work) = sync_channel::<Work>(size);
        let work = Arc::new(Mutex::new(work));
        for _ in 0..size {
            let work: Arc<Mutex<Receiver<Work>>> = work.clone();
            std::thread::Builder::new().name("probe".into()).stack_size(STACK).spawn(move || {
                loop {
                    // The lock is only held while taking work, not while doing it.
                    let next = work.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    match next {
                        Ok(work) => work(),
                        Err(_) => return,
                    }
                }
            })?;
        }
        Ok(Self { queue })
    }

    /// Waits for room in the queue. Work must never call this itself.
    pub fn run(&self, work: impl FnOnce() + Send + 'static) {
        let _ = self.queue.send(Box::new(work));
    }
}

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

    fn turn(&self) -> Option<Instant> {
        let gap = self.gap?;
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let turn = (*next).max(Instant::now());
        *next = turn + gap;
        Some(turn)
    }
}

struct Job {
    prepared: Prepared,
    discoverer: Discoverer,
    tcp: Arc<dyn PortScanner>,
    udp: Arc<dyn PortScanner>,
    pacer: Pacer,
    counters: Counters,
    stop: Cancel,
    events: SyncSender<ScanEvent>,
}

/// Returns whether the scan ran to the end. Hosts finished before a stop are still reported, and so are
/// the ports of unfinished hosts.
pub fn scan(prepared: Prepared, stop: Cancel, events: SyncSender<ScanEvent>) -> Result<bool> {
    let settings = &prepared.settings;
    let timeout = Duration::from_millis(settings.timeout_ms);
    let route = prepared.plan.route.clone();
    let interfaces = net::interfaces()?;

    let connect = |banners| ConnectScanner { route: route.clone(), timeout, banners };
    let tcp: Arc<dyn PortScanner> = match settings.technique {
        Technique::Syn => Arc::new(SynScanner::new(connect(false), &interfaces, prepared.plan.set.iter().next())?),
        Technique::Connect => Arc::new(connect(settings.banners)),
    };
    let discoverer = Discoverer::new(settings.discovery, Arc::new(connect(false)), &interfaces);
    let udp = Arc::new(UdpScanner { route: route.clone(), timeout });
    let pool = Pool::new(settings.concurrency)?;
    let hosts_at_once = (settings.concurrency / 4).clamp(4, 64);

    let counters = Counters::default();
    counters.hosts_total.store(prepared.plan.targets as u64, Relaxed);
    counters.probes_total.store(prepared.plan.probes as u64, Relaxed);
    let pacer = Pacer::new(settings.rate);
    let job = Arc::new(Job { prepared, discoverer, tcp, udp, pacer, counters, stop, events });
    for warning in &job.prepared.plan.warnings {
        job.send(ScanEvent::Warning(warning.clone()));
    }

    let hosts = Mutex::new(job.prepared.plan.set.iter());
    let working = AtomicUsize::new(hosts_at_once);
    let crashed = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..hosts_at_once)
            .map(|_| {
                scope.spawn(|| {
                    // Counts down even if this thread crashes, or the loop below would never end.
                    let _leaving = Leaving(&working);
                    loop {
                        let next = hosts.lock().unwrap_or_else(|e| e.into_inner()).next();
                        match next {
                            Some(ip) if !job.stop.is_stopped() => scan_host(&job, &pool, ip),
                            _ => return,
                        }
                    }
                })
            })
            .collect();
        while working.load(Relaxed) > 0 {
            job.send(ScanEvent::Progress(job.counters.read()));
            let next_tick = Instant::now() + TICK;
            while working.load(Relaxed) > 0 && Instant::now() < next_tick {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        threads.into_iter().any(|thread| thread.join().is_err())
    });
    if crashed {
        return Err(invalid("a scanning thread crashed; this is a bug"));
    }
    job.send(ScanEvent::Progress(job.counters.read()));
    let not_sent = job.counters.not_sent.load(Relaxed);
    if not_sent > 0 {
        job.send(ScanEvent::Warning(format!(
            "{not_sent} probes could not be sent from this computer and are missing from the results"
        )));
    }
    Ok(!job.stop.is_stopped())
}

struct Leaving<'a>(&'a AtomicUsize);

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Job {
    /// When nobody is listening any more there is no point in going on.
    fn send(&self, event: ScanEvent) {
        if self.events.send(event).is_err() {
            self.stop.stop();
        }
    }
}

fn scan_host(job: &Arc<Job>, pool: &Pool, ip: IpAddr) {
    let settings = &job.prepared.settings;
    // Nothing is known about a host when discovery is stopped, so there is nothing to report.
    let Some(found) = job.discoverer.check(ip, pool, &job.stop) else { return };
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
        complete = probe_ports(job, pool, ip, &mut results);
    } else {
        job.counters.probes_total.fetch_sub(job.prepared.plan.ports_per_host as u64, Relaxed);
    }
    let hostname = match job.prepared.names.get(&ip) {
        Some(name) => Some(name.clone()),
        None if settings.resolve_names && found.liveness != Liveness::Down && !job.stop.is_stopped() => {
            reverse_lookup(ip)
        }
        None => None,
    };
    job.counters.hosts_done.fetch_add(1, Relaxed);
    job.send(ScanEvent::Host(report(ip, hostname, found, complete, results)));
}

/// Returns false when the scan was stopped before the last port.
fn probe_ports(job: &Arc<Job>, pool: &Pool, ip: IpAddr, results: &mut Vec<(Proto, u16, Answer)>) -> bool {
    let plan = &job.prepared.plan;
    let ports = plan.tcp.iter().map(|p| (Proto::Tcp, p)).chain(plan.udp.iter().map(|p| (Proto::Udp, p)));
    let (tell, answers) = channel();
    let mut complete = true;
    for (proto, port) in ports {
        if job.stop.is_stopped() {
            complete = false;
            break;
        }
        let (task, tell) = (job.clone(), tell.clone());
        pool.run(move || {
            let _ = tell.send((proto, port, probe_with_retries(&task, proto, ip, port)));
        });
        for done in answers.try_iter() {
            complete &= record(job, ip, done, results);
        }
    }
    drop(tell);
    for done in answers {
        complete &= record(job, ip, done, results);
    }
    complete
}

enum Outcome {
    Answered(Answer),
    /// This computer could not send the probe.
    NotSent,
    Stopped,
}

fn probe_with_retries(job: &Job, proto: Proto, ip: IpAddr, port: u16) -> Outcome {
    const LOCAL_TRIES: u32 = 5;
    let scanner = match proto {
        Proto::Tcp => &job.tcp,
        Proto::Udp => &job.udp,
    };
    let (mut timeouts, mut failures) = (0, 0);
    loop {
        if let Some(turn) = job.pacer.turn() {
            job.stop.sleep(turn.saturating_duration_since(Instant::now()));
        }
        if job.stop.is_stopped() {
            return Outcome::Stopped;
        }
        match scanner.probe(ip, port, &job.stop) {
            Ok(None) => return Outcome::Stopped,
            Ok(Some(answer)) if answer.state == PortState::Timeout && timeouts < job.prepared.settings.retries => {
                timeouts += 1;
            }
            Ok(Some(answer)) => return Outcome::Answered(answer),
            // Out of sockets or similar. Wait for some to free up rather than guess.
            Err(_) if failures + 1 < LOCAL_TRIES => {
                failures += 1;
                job.stop.sleep(Duration::from_millis(100 << failures));
            }
            Err(error) => {
                if !job.counters.warned.swap(true, Relaxed) {
                    job.send(ScanEvent::Warning(format!("could not probe {ip} port {port}: {error}")));
                }
                return Outcome::NotSent;
            }
        }
    }
}

/// Returns false for a probe that was stopped.
fn record(
    job: &Job,
    ip: IpAddr,
    (proto, port, outcome): (Proto, u16, Outcome),
    results: &mut Vec<(Proto, u16, Answer)>,
) -> bool {
    let answer = match outcome {
        Outcome::Stopped => return false,
        Outcome::NotSent => {
            job.counters.probes_done.fetch_add(1, Relaxed);
            job.counters.not_sent.fetch_add(1, Relaxed);
            return true;
        }
        Outcome::Answered(answer) => answer,
    };
    job.counters.probes_done.fetch_add(1, Relaxed);
    if answer.state == PortState::Open {
        job.counters.open.fetch_add(1, Relaxed);
        job.send(ScanEvent::Open { ip, port: open_run(proto, port, &answer) });
    }
    results.push((proto, port, answer));
    true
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

/// The system resolver cannot be interrupted, and a dead DNS server must not hold up the scan, so a
/// slow lookup is left behind.
fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let (tell, name) = channel();
    std::thread::Builder::new()
        .name("reverse-dns".into())
        .spawn(move || {
            let _ = tell.send(sys::reverse_name(ip).and_then(|name| clean(&name)));
        })
        .ok()?;
    name.recv_timeout(Duration::from_secs(3)).ok().flatten()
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

    #[test]
    fn pacer_spaces_probes() {
        let pacer = Pacer::new(10);
        let first = pacer.turn().unwrap();
        for _ in 0..9 {
            pacer.turn();
        }
        assert_eq!(pacer.turn().unwrap().duration_since(first).as_millis(), 1000);
        assert_eq!(Pacer::new(0).turn(), None);
    }
}
