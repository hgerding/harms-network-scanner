//! Joins the engine to the store: every scan is saved as it goes, whoever started it.

use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use crate::settings::Settings;
use crate::store::{Schedule, Store};
use crate::time::Time;
use crate::{Cancel, HostReport, Result, ScanEvent, ScanSettings, ScanStatus, engine, invalid, plan};

const SAVE_EVERY: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finished {
    pub id: i64,
    pub status: ScanStatus,
}

/// Runs a scan to its end or until `stop`, saving hosts as they finish. `watch` sees every event.
pub fn run(
    store: &Store,
    settings: &ScanSettings,
    name: Option<&str>,
    started_by: &str,
    stop: &Cancel,
    watch: impl FnMut(&ScanEvent),
) -> Result<Finished> {
    let prepared = plan::prepare(settings, stop)?;
    let id = store.begin_scan(&prepared, name, started_by)?;
    let (sender, events) = sync_channel(1024);
    let engine = {
        let stop = stop.clone();
        std::thread::spawn(move || engine::scan(prepared, stop, sender))
    };
    // When saving fails this returns early and drops `events`, which makes the engine stop.
    let saved = save_events(store, id, events, watch);
    let outcome = engine.join().unwrap_or_else(|_| Err(invalid("the scan crashed; this is a bug")));
    let outcome = saved.and(outcome);
    let status = match &outcome {
        Ok(true) => ScanStatus::Complete,
        Ok(false) => ScanStatus::Cancelled,
        Err(_) => ScanStatus::Failed,
    };
    let closed = store.finish_scan(id, status);
    outcome?;
    closed?;
    Ok(Finished { id, status })
}

fn save_events(store: &Store, id: i64, events: Receiver<ScanEvent>, mut watch: impl FnMut(&ScanEvent)) -> Result<()> {
    let mut waiting: Vec<HostReport> = Vec::new();
    let mut last_save = Instant::now();
    loop {
        let over = match events.recv_timeout(SAVE_EVERY.saturating_sub(last_save.elapsed())) {
            Ok(event) => {
                watch(&event);
                if let ScanEvent::Host(host) = event {
                    waiting.push(host);
                }
                false
            }
            Err(RecvTimeoutError::Timeout) => false,
            Err(RecvTimeoutError::Disconnected) => true,
        };
        // Also with nothing to save, because this doubles as the sign of life.
        if over || last_save.elapsed() >= SAVE_EVERY {
            store.save_hosts(id, &std::mem::take(&mut waiting))?;
            last_save = Instant::now();
        }
        if over {
            return Ok(());
        }
    }
}

/// Runs one schedule that is due, if any.
pub fn run_due(
    store: &Store,
    settings: &Path,
    stop: &Cancel,
    watch: impl FnMut(&ScanEvent),
) -> Result<Option<(Schedule, Result<Finished>)>> {
    let Some(schedule) = store.claim_due_schedule(Time::now())? else { return Ok(None) };
    let outcome = Settings::load(settings)
        .and_then(|s| s.profile(&schedule.profile).cloned())
        .and_then(|profile| run(store, &profile, Some(&schedule.profile), "schedule", stop, watch));
    let error = outcome.as_ref().err().map(ToString::to_string);
    store.note_schedule_result(schedule.id, outcome.as_ref().ok().map(|f| f.id), error.as_deref())?;
    Ok(Some((schedule, outcome)))
}
