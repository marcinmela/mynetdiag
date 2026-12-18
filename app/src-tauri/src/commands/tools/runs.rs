//! Runs of the tools (ADR 018): in memory only, a few at a time, each with a stop button and a
//! time limit. `tools_run` reads a run; the `toolUpdated` event says that one changed.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use lagtrail_probe::CancellationToken;
use serde::Serialize;

use super::probes::Failure;
use super::request::ToolRequest;
use super::view::ToolResult;
use crate::events::{AppEvent, EventBus};

pub type ToolRunId = u64;

/// Runs measuring at once, across all tools.
pub const MAX_RUNNING: usize = 4;
/// Finished runs kept for the UI (the oldest go first).
pub const MAX_KEPT: usize = 20;

/// Where a run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RunState {
    Running,
    /// Done as asked.
    Completed,
    /// Stopped by the user; the result holds what was measured.
    Stopped,
    /// Stopped by its time limit; the result holds what was measured.
    TimeLimit,
    /// Nothing could be measured (see `failure`).
    Failed,
}

/// Why a run failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "code",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum RunFailure {
    /// The host name has no address.
    NotResolved { detail: String },
    /// ICMP over IPv6 is not supported yet.
    Ipv6NotSupported,
    /// The engine or the run's task ended unexpectedly.
    Interrupted,
}

impl From<Failure> for RunFailure {
    fn from(f: Failure) -> Self {
        match f {
            Failure::NotResolved(detail) => RunFailure::NotResolved { detail },
            Failure::Unsupported => RunFailure::Ipv6NotSupported,
        }
    }
}

/// One run, as `tools_run` returns it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolRun {
    pub id: ToolRunId,
    pub request: ToolRequest,
    /// Unix milliseconds.
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub time_limit_ms: u64,
    pub state: RunState,
    pub failure: Option<RunFailure>,
    /// The address measured, once resolved.
    pub address: Option<IpAddr>,
    pub result: Option<ToolResult>,
}

/// Why a run cannot start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    Busy,
}

struct Entry {
    run: ToolRun,
    cancel: CancellationToken,
}

struct Inner {
    bus: EventBus,
    next: Mutex<ToolRunId>,
    runs: Mutex<BTreeMap<ToolRunId, Entry>>,
}

/// The tools' runs. Cheap to clone; managed by Tauri (`commands::setup`).
#[derive(Clone)]
pub struct ToolRuns {
    inner: Arc<Inner>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Handle a running job uses to report.
#[derive(Clone)]
pub struct Reporter {
    runs: ToolRuns,
    id: ToolRunId,
}

impl Reporter {
    pub fn resolved(&self, address: IpAddr) {
        self.runs.update(self.id, |run| run.address = Some(address));
    }

    pub fn publish(&self, result: ToolResult) {
        self.runs.update(self.id, |run| run.result = Some(result));
    }
}

impl ToolRuns {
    pub fn new(bus: EventBus) -> ToolRuns {
        ToolRuns {
            inner: Arc::new(Inner {
                bus,
                next: Mutex::new(1),
                runs: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    fn runs(&self) -> std::sync::MutexGuard<'_, BTreeMap<ToolRunId, Entry>> {
        self.inner
            .runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records a new run of `request` and returns its id, its stop token and the reporter.
    pub fn begin(
        &self,
        request: ToolRequest,
    ) -> Result<(ToolRunId, CancellationToken, Reporter), StartError> {
        let mut runs = self.runs();
        let running = runs
            .values()
            .filter(|e| e.run.state == RunState::Running)
            .count();
        if running >= MAX_RUNNING {
            return Err(StartError::Busy);
        }
        let id = {
            let mut next = self.inner.next.lock().unwrap_or_else(|e| e.into_inner());
            let id = *next;
            *next += 1;
            id
        };
        let cancel = CancellationToken::new();
        let time_limit = request.time_limit();
        runs.insert(
            id,
            Entry {
                run: ToolRun {
                    id,
                    request,
                    started_at: now_ms(),
                    finished_at: None,
                    time_limit_ms: u64::try_from(time_limit.as_millis()).unwrap_or(u64::MAX),
                    state: RunState::Running,
                    failure: None,
                    address: None,
                    result: None,
                },
                cancel: cancel.clone(),
            },
        );
        // Forget the oldest finished runs.
        while runs.len() > MAX_KEPT {
            let Some(oldest) = runs
                .iter()
                .find(|(_, e)| e.run.state != RunState::Running)
                .map(|(id, _)| *id)
            else {
                break;
            };
            runs.remove(&oldest);
        }
        drop(runs);
        self.emit(id, false);
        Ok((
            id,
            cancel,
            Reporter {
                runs: self.clone(),
                id,
            },
        ))
    }

    fn emit(&self, run_id: ToolRunId, finished: bool) {
        self.inner
            .bus
            .emit(AppEvent::ToolUpdated { run_id, finished });
    }

    /// Changes a running run and announces it. Finished runs no longer change.
    fn update(&self, id: ToolRunId, f: impl FnOnce(&mut ToolRun)) {
        {
            let mut runs = self.runs();
            let Some(entry) = runs
                .get_mut(&id)
                .filter(|e| e.run.state == RunState::Running)
            else {
                return;
            };
            f(&mut entry.run);
        }
        self.emit(id, false);
    }

    /// Ends a run in `state` (unless it already ended).
    pub fn finish(&self, id: ToolRunId, state: RunState, failure: Option<RunFailure>) {
        {
            let mut runs = self.runs();
            let Some(entry) = runs
                .get_mut(&id)
                .filter(|e| e.run.state == RunState::Running)
            else {
                return;
            };
            entry.run.state = state;
            entry.run.failure = failure;
            entry.run.finished_at = Some(now_ms());
        }
        self.emit(id, true);
    }

    /// Stops a run. `false` if it is not running.
    pub fn stop(&self, id: ToolRunId) -> bool {
        match self.runs().get(&id) {
            Some(entry) if entry.run.state == RunState::Running => {
                entry.cancel.cancel();
                true
            }
            _ => false,
        }
    }

    /// Stops every run (the app is quitting, or a test ends).
    #[allow(dead_code)]
    pub fn stop_all(&self) {
        for entry in self.runs().values() {
            entry.cancel.cancel();
        }
    }

    pub fn get(&self, id: ToolRunId) -> Option<ToolRun> {
        self.runs().get(&id).map(|e| e.run.clone())
    }

    /// Every kept run, oldest first.
    pub fn list(&self) -> Vec<ToolRun> {
        self.runs().values().map(|e| e.run.clone()).collect()
    }

    /// Drives `job` for run `id` within the run's time limit, then records how it ended. When
    /// the limit passes, the run is cancelled and given a moment to return what it measured.
    pub async fn drive<F>(&self, id: ToolRunId, cancel: CancellationToken, job: F)
    where
        F: Future<Output = Result<(), Failure>>,
    {
        let mut guard = Abandon {
            runs: self.clone(),
            id,
            armed: true,
        };
        let limit = self
            .get(id)
            .map(|r| std::time::Duration::from_millis(r.time_limit_ms))
            .unwrap_or_default();
        let mut job = std::pin::pin!(job);
        let mut timed_out = false;
        let outcome = tokio::select! {
            outcome = &mut job => outcome,
            () = tokio::time::sleep(limit) => {
                timed_out = true;
                cancel.cancel();
                // Probes end at once when cancelled; this is a safety net.
                tokio::time::timeout(std::time::Duration::from_secs(5), &mut job)
                    .await
                    .unwrap_or(Ok(()))
            }
        };
        let (state, failure) = if timed_out {
            (RunState::TimeLimit, None)
        } else if cancel.is_cancelled() {
            (RunState::Stopped, None)
        } else {
            match outcome {
                Err(failure) => (RunState::Failed, Some(failure.into())),
                Ok(()) => (RunState::Completed, None),
            }
        };
        self.finish(id, state, failure);
        guard.armed = false;
    }
}

/// Marks the run failed if its task ends without recording an outcome (a panic).
struct Abandon {
    runs: ToolRuns,
    id: ToolRunId,
    armed: bool,
}

impl Drop for Abandon {
    fn drop(&mut self) {
        if self.armed {
            self.runs
                .finish(self.id, RunState::Failed, Some(RunFailure::Interrupted));
        }
    }
}
