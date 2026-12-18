//! Scans started from the UI or the tray (ADR 015).
//!
//! One scan at a time. [`Scans`] owns the state of the current run; events announce changes and
//! `scan_status` reads the state, so a window that missed an event catches up. The run itself
//! is `lagtrail_core::scan::run` on the engine thread (ADR 009), with the network change
//! watcher bridged in (ADR 013). When it ends, the report and its diagnosis (ADR 014) go to the
//! database in one transaction.

pub mod persist;

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use lagtrail_core::changes;
use lagtrail_core::fingerprint::Fingerprint;
use lagtrail_core::scan::{self, Progress, ScanOptions, ScanOutcome, ScanReport, SystemEnv};
use lagtrail_core::suite::{self, DnsCheckTargets, QuickScanTargets, Suite, SuiteId};
use lagtrail_diagnosis::{Finding, FindingId, Level, messages};
use lagtrail_probe::CancellationToken;
use lagtrail_store::{NewRun, RunId, RunState, RunSummary};
use serde::Serialize;

use crate::db::Db;
use crate::engine::Engine;
use crate::events::{AppEvent, EventBus};
use crate::permissions::{Permissions, Source};

/// How a run ended, for lists and events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    Completed,
    TimeLimit,
    Invalidated,
    NoFingerprint,
    Cancelled,
    /// The app quit (or the run's task failed) before it ended.
    Interrupted,
}

impl OutcomeKind {
    pub fn of(outcome: &ScanOutcome) -> OutcomeKind {
        match outcome {
            ScanOutcome::Completed => OutcomeKind::Completed,
            ScanOutcome::TimeLimit => OutcomeKind::TimeLimit,
            ScanOutcome::Invalidated { .. } => OutcomeKind::Invalidated,
            ScanOutcome::NoFingerprint => OutcomeKind::NoFingerprint,
            ScanOutcome::Cancelled => OutcomeKind::Cancelled,
        }
    }
}

/// Which part of a run is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Starting,
    Fingerprint,
    Stage,
    FinalCheck,
}

/// Where the current run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub phase: Phase,
    /// The stage running (from 0), in [`Phase::Stage`].
    pub stage: Option<u32>,
    pub stages: u32,
    /// Unix milliseconds.
    pub started_at: i64,
    /// The suite's hard limit.
    pub time_limit_ms: u64,
}

/// The current run, for `scan_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStatus {
    pub run_id: RunId,
    pub progress: ScanProgress,
}

/// The main finding of a run, with the message ids of its title and level
/// (`locales/<lang>/findings.ftl`), so a list can show it without the whole diagnosis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MainFinding {
    pub id: String,
    pub level: String,
    pub title_id: Option<&'static str>,
    pub level_id: Option<&'static str>,
}

impl MainFinding {
    pub(crate) fn new(id: String, level: String) -> MainFinding {
        fn parse<T: serde::de::DeserializeOwned>(text: &str) -> Option<T> {
            serde_json::from_value(serde_json::Value::String(text.into())).ok()
        }
        let title_id = parse::<FindingId>(&id).map(|f| messages::finding(f).0);
        let level_id = parse::<Level>(&level).map(messages::level);
        MainFinding {
            id,
            level,
            title_id,
            level_id,
        }
    }
}

/// A row of the run list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunListItem {
    pub id: RunId,
    pub suite: String,
    pub started: i64,
    pub outcome: Option<OutcomeKind>,
    pub duration_ms: Option<i64>,
    pub main_finding: Option<MainFinding>,
}

impl RunListItem {
    fn from(row: RunSummary) -> RunListItem {
        let outcome = match row.state {
            RunState::Running => None,
            RunState::Interrupted => Some(OutcomeKind::Interrupted),
            RunState::Finished => persist::outcome(row.outcome.as_deref())
                .as_ref()
                .map(OutcomeKind::of),
        };
        RunListItem {
            id: row.id,
            suite: row.suite,
            started: row.started,
            outcome,
            duration_ms: row.duration_ms,
            main_finding: row
                .main_finding
                .map(|(id, level)| MainFinding::new(id, level)),
        }
    }
}

/// A stored run with its report and findings (for the Diagnostics tab, S13).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDetail {
    #[serde(flatten)]
    pub summary: RunListItem,
    /// The report as `lagtrail scan --json` prints it; `None` if the run did not finish.
    pub report: Option<ScanReport>,
    pub findings: Vec<Finding>,
    /// Index of the main finding in `findings`.
    pub main: Option<usize>,
}

/// Why a scan cannot start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    AlreadyRunning(RunId),
    Database,
    EngineStopped,
}

struct Current {
    run_id: RunId,
    cancel: CancellationToken,
    progress: ScanProgress,
}

/// The app's scans. Cheap to clone.
#[derive(Clone)]
pub struct Scans {
    inner: Arc<Inner>,
}

struct Inner {
    db: Arc<Db>,
    bus: EventBus,
    permissions: Arc<Permissions>,
    current: Mutex<Option<Current>>,
}

/// The suite `id` with the public targets.
pub fn suite_for(id: SuiteId, options: ScanOptions) -> Suite {
    match id {
        SuiteId::QuickScan => suite::quick_scan(),
        SuiteId::FullDiagnostics => {
            let dns = DnsCheckTargets::public();
            let dns = if options.public_lookup {
                dns
            } else {
                dns.without_identity()
            };
            suite::full_diagnostics_with(
                &QuickScanTargets::public(),
                &dns,
                &suite::NetCheckTargets::public(),
            )
        }
    }
}

/// A run recorded and marked current, not yet running.
pub struct Begun {
    pub run_id: RunId,
    pub cancel: CancellationToken,
}

impl Scans {
    pub fn new(db: Arc<Db>, bus: EventBus, permissions: Arc<Permissions>) -> Scans {
        Scans {
            inner: Arc::new(Inner {
                db,
                bus,
                permissions,
                current: Mutex::new(None),
            }),
        }
    }

    fn current(&self) -> std::sync::MutexGuard<'_, Option<Current>> {
        self.inner.current.lock().expect("scan state lock")
    }

    /// Starts the Quick scan on the engine. Returns its run id.
    pub fn start(&self, engine: &Engine, options: ScanOptions) -> Result<RunId, StartError> {
        self.start_suite(engine, options, SuiteId::QuickScan)
    }

    /// Starts the suite `id` on the engine. Returns its run id. Without the public lookups
    /// (ADR 013), the Full diagnostics leave out the DNS identity question (S21).
    pub fn start_suite(
        &self,
        engine: &Engine,
        options: ScanOptions,
        id: SuiteId,
    ) -> Result<RunId, StartError> {
        let suite = suite_for(id, options);
        let Begun { run_id, cancel } = self.begin(&suite)?;
        let scans = self.clone();
        let spawned = engine.spawn(move |prober| async move {
            // If the task ends without a result (a panic), the run is not left "running".
            let guard = Abandon {
                scans: scans.clone(),
                run_id,
                armed: true,
            };
            let (bridge, rx) = match changes::watch() {
                Ok((bridge, rx)) => (Some(bridge), rx),
                Err(e) => {
                    eprintln!("scan: network change watcher unavailable: {e}");
                    (None, tokio::sync::mpsc::unbounded_channel().1)
                }
            };
            let overruns = prober.watchdog().overruns();
            let mut report = scan::run(&prober, &SystemEnv, &suite, options, rx, &cancel, |p| {
                scans.progress(run_id, p)
            })
            .await;
            report.watchdog_overruns = Some(prober.watchdog().overruns().saturating_sub(overruns));
            drop(bridge);
            scans.finish(run_id, report);
            let mut guard = guard;
            guard.armed = false;
        });
        if !spawned {
            self.abandon(run_id);
            return Err(StartError::EngineStopped);
        }
        Ok(run_id)
    }

    /// Records a run of `suite` and makes it current.
    pub fn begin(&self, suite: &Suite) -> Result<Begun, StartError> {
        let mut current = self.current();
        if let Some(c) = current.as_ref() {
            return Err(StartError::AlreadyRunning(c.run_id));
        }
        let started = SystemTime::now();
        let run_id = self
            .inner
            .db
            .lock()
            .start_run(&NewRun {
                suite: &persist::tag(&suite.id),
                started: persist::unix_ms(started),
                label: None,
            })
            .map_err(|e| {
                eprintln!("scan: cannot record the run: {e}");
                StartError::Database
            })?;
        let cancel = CancellationToken::new();
        let progress = ScanProgress {
            phase: Phase::Starting,
            stage: None,
            stages: u32::try_from(suite.stages.len()).unwrap_or(u32::MAX),
            started_at: persist::unix_ms(started),
            time_limit_ms: u64::try_from(suite.time_limit.as_millis()).unwrap_or(u64::MAX),
        };
        *current = Some(Current {
            run_id,
            cancel: cancel.clone(),
            progress,
        });
        drop(current);
        self.inner
            .bus
            .emit(AppEvent::ScanProgress { run_id, progress });
        Ok(Begun { run_id, cancel })
    }

    /// The run moved on.
    pub fn progress(&self, run_id: RunId, p: Progress) {
        let progress = {
            let mut current = self.current();
            let Some(c) = current.as_mut().filter(|c| c.run_id == run_id) else {
                return;
            };
            let (phase, stage) = match p {
                Progress::Fingerprint => (Phase::Fingerprint, None),
                Progress::Stage { index, .. } => {
                    (Phase::Stage, Some(u32::try_from(index).unwrap_or(u32::MAX)))
                }
                Progress::FinalCheck => (Phase::FinalCheck, None),
            };
            c.progress.phase = phase;
            c.progress.stage = stage;
            c.progress
        };
        self.inner
            .bus
            .emit(AppEvent::ScanProgress { run_id, progress });
    }

    /// The run ended: store it, clear the current run, announce it. Returns whether it was
    /// saved.
    pub fn finish(&self, run_id: RunId, mut report: ScanReport) -> bool {
        if report.fingerprint.is_none() {
            report.steps.clear();
        }
        if let Some(Fingerprint { local, .. }) = &report.fingerprint {
            self.inner
                .permissions
                .record_local_network(local.local_network, Source::Scan);
        }
        let diagnosis = lagtrail_diagnosis::diagnose(&report);
        let saved = match persist::to_rows(&report, &diagnosis, SystemTime::now()) {
            Ok(rows) => self
                .inner
                .db
                .lock()
                .finish_run(run_id, &rows)
                .map_err(|e| eprintln!("scan: cannot save run {run_id}: {e}"))
                .is_ok(),
            Err(e) => {
                eprintln!("scan: cannot serialize run {run_id}: {e}");
                false
            }
        };
        if !saved {
            let _ = self.inner.db.lock().interrupt_run(run_id);
        }
        self.clear(run_id);
        self.inner.bus.emit(AppEvent::ScanFinished {
            run_id,
            outcome: OutcomeKind::of(&report.outcome),
            saved,
        });
        saved
    }

    /// The run's task ended without a report.
    fn abandon(&self, run_id: RunId) {
        let _ = self.inner.db.lock().interrupt_run(run_id);
        if self.clear(run_id) {
            self.inner.bus.emit(AppEvent::ScanFinished {
                run_id,
                outcome: OutcomeKind::Interrupted,
                saved: false,
            });
        }
    }

    fn clear(&self, run_id: RunId) -> bool {
        let mut current = self.current();
        if current.as_ref().is_some_and(|c| c.run_id == run_id) {
            *current = None;
            true
        } else {
            false
        }
    }

    /// Stops the current run; it ends with what it measured (outcome `cancelled`).
    pub fn cancel(&self) -> bool {
        match self.current().as_ref() {
            Some(c) => {
                c.cancel.cancel();
                true
            }
            None => false,
        }
    }

    pub fn status(&self) -> Option<ScanStatus> {
        self.current().as_ref().map(|c| ScanStatus {
            run_id: c.run_id,
            progress: c.progress,
        })
    }

    pub fn runs(&self, limit: u32) -> lagtrail_store::Result<Vec<RunListItem>> {
        Ok(self
            .inner
            .db
            .lock()
            .runs(limit)?
            .into_iter()
            .map(RunListItem::from)
            .collect())
    }

    pub fn run(&self, id: RunId) -> Result<Option<RunDetail>, String> {
        let stored = self.inner.db.lock().run(id).map_err(|e| e.to_string())?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let report = persist::report(&stored).map_err(|e| e.to_string())?;
        let (findings, main) = persist::findings(&stored).map_err(|e| e.to_string())?;
        Ok(Some(RunDetail {
            summary: RunListItem::from(stored.summary),
            report,
            findings,
            main,
        }))
    }
}

struct Abandon {
    scans: Scans,
    run_id: RunId,
    armed: bool,
}

impl Drop for Abandon {
    fn drop(&mut self) {
        if self.armed {
            self.scans.abandon(self.run_id);
        }
    }
}

#[cfg(test)]
mod tests;
