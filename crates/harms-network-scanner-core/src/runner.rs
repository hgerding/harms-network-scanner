//! Joins the engine to the store: every scan is saved as it goes, whoever started it.

use std::time::Duration;

use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::store::{Schedule, Store};
use crate::target::TargetSet;
use crate::{HostReport, Result, ScanEvent, ScanSettings, ScanStatus, engine, invalid, plan};

const SAVE_EVERY: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finished {
    pub id: i64,
    pub status: ScanStatus,
}

/// SQLite calls block, so they run away from the async workers.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work).await.map_err(|e| invalid(format!("internal task failed: {e}")))?
}

/// Looks at a scan before anything is sent, when every address is known, and hears its number.
pub trait Gate: Send + Sync {
    fn allow(&self, addresses: &TargetSet) -> Result<()>;
    fn begun(&self, scan: i64);
}

/// For scans that a person starts.
pub struct Open;

impl Gate for Open {
    fn allow(&self, _: &TargetSet) -> Result<()> {
        Ok(())
    }

    fn begun(&self, _: i64) {}
}

/// Runs a scan to its end or until `cancel`, saving hosts as they finish. `watch` sees every event.
pub async fn run(
    store: &Store,
    settings: &ScanSettings,
    name: Option<String>,
    started_by: &'static str,
    cancel: CancellationToken,
    watch: impl FnMut(&ScanEvent),
) -> Result<Finished> {
    run_through(&Open, store, settings, name, started_by, cancel, watch).await
}

/// The same, for a scan that has to pass the gate first.
pub async fn run_through(
    gate: &dyn Gate,
    store: &Store,
    settings: &ScanSettings,
    name: Option<String>,
    started_by: &'static str,
    cancel: CancellationToken,
    mut watch: impl FnMut(&ScanEvent),
) -> Result<Finished> {
    // The guard below ends this scan only. Whoever started it may still have others to run.
    let cancel = cancel.child_token();
    let prepared = tokio::select! {
        prepared = plan::prepare(settings) => prepared?,
        _ = cancel.cancelled() => return Err(invalid("stopped before the scan began")),
    };
    gate.allow(&prepared.plan.set)?;
    let (begin_store, begin_plan) = (store.clone(), prepared.clone());
    let id = blocking(move || begin_store.begin_scan(&begin_plan, name.as_deref(), started_by)).await?;
    gate.begun(id);

    let (sender, mut events) = mpsc::channel(1024);
    // Ends the engine even when saving fails and this function returns early.
    let _stop_engine = cancel.clone().drop_guard();
    let engine = tokio::spawn(engine::scan(prepared, cancel, sender));

    let mut waiting: Vec<HostReport> = Vec::new();
    let mut ticker = tokio::time::interval(SAVE_EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let saved: Result<()> = async {
        loop {
            tokio::select! {
                event = events.recv() => match event {
                    Some(event) => {
                        watch(&event);
                        if let ScanEvent::Host(host) = event {
                            waiting.push(host);
                        }
                    }
                    None => break save(store, id, &mut waiting).await,
                },
                // Also with nothing to save, because this doubles as the sign of life.
                _ = ticker.tick() => save(store, id, &mut waiting).await?,
            }
        }
    }
    .await;
    drop(events);
    let outcome = match saved {
        Ok(()) => engine.await.map_err(|e| invalid(format!("the scan crashed: {e}"))).and_then(|r| r),
        Err(error) => Err(error),
    };
    let status = match &outcome {
        Ok(true) => ScanStatus::Complete,
        Ok(false) => ScanStatus::Cancelled,
        Err(_) => ScanStatus::Failed,
    };
    let finish_store = store.clone();
    let closed = blocking(move || finish_store.finish_scan(id, status)).await;
    outcome?;
    closed?;
    Ok(Finished { id, status })
}

async fn save(store: &Store, id: i64, waiting: &mut Vec<HostReport>) -> Result<()> {
    let (store, hosts) = (store.clone(), std::mem::take(waiting));
    blocking(move || store.save_hosts(id, &hosts)).await
}

/// Runs one schedule that is due, if any.
pub async fn run_due(
    store: &Store,
    config: &std::path::Path,
    cancel: CancellationToken,
    watch: impl FnMut(&ScanEvent),
) -> Result<Option<(Schedule, Result<Finished>)>> {
    let claim_store = store.clone();
    let Some(schedule) = blocking(move || claim_store.claim_due_schedule(Utc::now())).await? else {
        return Ok(None);
    };
    let settings = Config::load(config).and_then(|c| c.profile(&schedule.profile).cloned());
    let outcome: Result<Finished> = match settings {
        Ok(settings) => run(store, &settings, Some(schedule.profile.clone()), "schedule", cancel, watch).await,
        Err(error) => Err(error),
    };
    let scan = outcome.as_ref().ok().map(|f| f.id);
    let error = outcome.as_ref().err().map(ToString::to_string);
    let (note_store, id) = (store.clone(), schedule.id);
    blocking(move || note_store.note_schedule_result(id, scan, error.as_deref())).await?;
    Ok(Some((schedule, outcome)))
}
