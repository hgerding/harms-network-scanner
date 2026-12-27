//! Runs one scan at a time, asked for by the person or by a schedule, and feeds the pages.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dioxus::prelude::*;
use futures::StreamExt;
use harms_network_scanner_core::runner::{self, Finished};
use harms_network_scanner_core::{
    HostReport, Liveness, PortRun, Progress, Result, ScanEvent, ScanSettings, ScanStatus, net,
};
use tokio_util::sync::CancellationToken;

use super::{App, Services};

const REFRESH: Duration = Duration::from_millis(150);
const LOOK_FOR_SCHEDULES: Duration = Duration::from_secs(10);

pub struct Request {
    pub settings: ScanSettings,
    pub name: Option<String>,
}

#[derive(Clone, Default, PartialEq)]
pub struct Live {
    pub progress: Progress,
    /// Hosts that are alive or have an open port. Addresses without a host are only counted.
    pub hosts: BTreeMap<IpAddr, LiveHost>,
    pub warnings: Vec<String>,
    pub finished: Option<(i64, ScanStatus)>,
    pub started: bool,
}

#[derive(Clone, Default, PartialEq)]
pub struct LiveHost {
    pub report: Option<HostReport>,
    pub open: Vec<PortRun>,
}

impl Live {
    fn apply(&mut self, event: ScanEvent) {
        match event {
            ScanEvent::Progress(progress) => self.progress = progress,
            ScanEvent::Warning(text) => self.warnings.push(text),
            ScanEvent::Open { ip, port } => {
                let open = &mut self.hosts.entry(ip).or_default().open;
                open.push(port);
                open.sort_by_key(|p| (p.proto, p.start));
            }
            ScanEvent::Host(report) if report.liveness == Liveness::Alive => {
                let host = self.hosts.entry(report.ip).or_default();
                host.open = report.open().cloned().collect();
                host.report = Some(report);
            }
            _ => {}
        }
    }
}

/// Offers the network this computer is on, so the first scan needs no typing.
pub fn defaults(adapters: &[net::Interface], include_gateway: bool) -> ScanSettings {
    let targets = adapters.iter().filter(|i| i.default).find_map(|i| i.suggested_target());
    let exclude = if include_gateway { String::new() } else { net::gateway_to_leave_out(adapters, "") };
    ScanSettings { targets: targets.unwrap_or_default(), exclude, ..Default::default() }
}

pub async fn run(app: App, services: Services, mut requests: UnboundedReceiver<Request>) {
    loop {
        let request = tokio::select! {
            request = requests.next() => match request {
                Some(request) => Some(request),
                None => return,
            },
            _ = tokio::time::sleep(LOOK_FOR_SCHEDULES) => None,
        };
        match request {
            Some(request) => {
                let store = services.store.clone();
                let cancel = CancellationToken::new();
                let events = Events::default();
                let (token, sink) = (cancel.clone(), events.clone());
                begin(app, cancel);
                let task = tokio::spawn(async move {
                    runner::run(&store, &request.settings, request.name, "window", token, sink.writer()).await
                });
                follow(app, &events, &task).await;
                finish(app, task.await.unwrap_or_else(|e| Err(crashed(e))));
            }
            None => scheduled(app, &services).await,
        }
    }
}

async fn scheduled(mut app: App, services: &Services) {
    let now = chrono::Utc::now();
    match services.store.schedules() {
        Ok(list) if list.iter().any(|s| s.enabled && s.next_due_at <= now) => {}
        Ok(_) => return,
        Err(error) => return app.report(error),
    }
    let (store, config) = (services.store.clone(), services.paths.config.clone());
    let cancel = CancellationToken::new();
    let events = Events::default();
    let (token, sink) = (cancel.clone(), events.clone());
    begin(app, cancel);
    let task = tokio::spawn(async move { runner::run_due(&store, &config, token, sink.writer()).await });
    follow(app, &events, &task).await;
    match task.await.unwrap_or_else(|e| Err(crashed(e))) {
        Ok(Some((_, outcome))) => finish(app, outcome),
        // Another copy of the program took it first.
        Ok(None) => app.running.set(None),
        Err(error) => finish(app, Err(error)),
    }
}

fn crashed(error: tokio::task::JoinError) -> harms_network_scanner_core::Error {
    harms_network_scanner_core::Error::Invalid(format!("the scan crashed: {error}"))
}

/// Holds events between two screen updates, because redrawing for each one would freeze the window.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<ScanEvent>>>);

impl Events {
    fn writer(self) -> impl FnMut(&ScanEvent) + Send + 'static {
        move |event| self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event.clone())
    }

    fn take(&self) -> Vec<ScanEvent> {
        std::mem::take(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

fn begin(mut app: App, cancel: CancellationToken) {
    app.live.set(Live { started: true, ..Default::default() });
    app.running.set(Some(cancel));
}

async fn follow<T>(mut app: App, events: &Events, task: &tokio::task::JoinHandle<T>) {
    let mut noticed = false;
    loop {
        let over = task.is_finished();
        let batch = events.take();
        if !batch.is_empty() {
            app.live.with_mut(|live| batch.into_iter().for_each(|event| live.apply(event)));
            if !noticed {
                noticed = true;
                app.changed();
            }
        }
        if over {
            return;
        }
        tokio::time::sleep(REFRESH).await;
    }
}

fn finish(mut app: App, outcome: Result<Finished>) {
    app.running.set(None);
    app.changed();
    match outcome {
        Ok(finished) => app.live.with_mut(|live| live.finished = Some((finished.id, finished.status))),
        Err(error) => app.report(error),
    }
}
