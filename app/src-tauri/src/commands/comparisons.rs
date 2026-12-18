//! Commands of the Comparisons tab (`app/ui/src/tabs/comparisons/`; DESIGN §9.2, mockup 04,
//! ADR 021): guided experiments and the comparison matrix.
//!
//! - An experiment is a named series of Quick scans (the same test suite every time), each made
//!   after one change. The runs are ordinary stored runs, tagged with the experiment and the
//!   change (`lagtrail_store::experiments`).
//! - A step: `comparisons_begin` shows the instructions and waits for a network change (or
//!   "Done": `comparisons_check`), checks the network against the home network
//!   (`steps`), and `comparisons_run` starts the scan. `experimentUpdated` announces each
//!   change; `comparisons_step` reads it.
//! - `comparisons_view` builds the matrix and the conclusions ([`view`]);
//!   `comparisons_demo` does the same for the five runs of the original session.

pub mod steps;
pub mod view;

use std::time::SystemTime;

use lagtrail_diagnosis::experiments::{self, Change, RunInput};
use lagtrail_diagnosis::{diagnose, fixture};
use lagtrail_store::{ExperimentId, RunId};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use super::connection::read_current;
use super::{CommandError, CommandResult};
use crate::scan::persist::unix_ms;
use crate::scan::{OutcomeKind, RunDetail, RunListItem, StartError};
use crate::state::AppState;
pub use steps::{StepView, Steps};
pub use view::ComparisonsView;
use view::{ExperimentHeader, ViewRun, change_label, parse_change};

/// The longest experiment name kept.
const MAX_NAME_CHARS: usize = 64;

/// Manages the step state (called from `commands::setup`).
pub fn setup(app: &mut tauri::App) {
    let bus = app.state::<AppState>().bus.clone();
    app.manage(Steps::new(bus));
}

/// A row of the experiment list.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExperimentItem {
    pub id: ExperimentId,
    pub name: String,
    /// Unix milliseconds.
    pub created: i64,
    pub runs: u32,
}

fn storage(e: impl ToString) -> CommandError {
    CommandError::with_detail("storage-failed", e)
}

fn now_ms() -> i64 {
    unix_ms(SystemTime::now())
}

fn clean_name(name: &str) -> CommandResult<String> {
    let name: String = name.trim().chars().take(MAX_NAME_CHARS).collect();
    if name.is_empty() {
        return Err(CommandError::new("comparisons-invalid-name"));
    }
    Ok(name)
}

/// An experiment with its runs (oldest first) as stored.
struct Loaded {
    header: ExperimentHeader,
    runs: Vec<(RunId, Change, RunDetail)>,
}

fn load(state: &AppState, id: ExperimentId) -> CommandResult<Option<Loaded>> {
    let (row, rows) = {
        let db = state.db.lock();
        let Some(row) = db.experiment(id).map_err(storage)? else {
            return Ok(None);
        };
        (row, db.experiment_runs(id).map_err(storage)?)
    };
    let mut runs = Vec::new();
    for r in rows {
        if let Some(detail) = state.scans.run(r.run_id).map_err(storage)? {
            runs.push((r.run_id, parse_change(r.label.as_deref()), detail));
        }
    }
    Ok(Some(Loaded {
        header: ExperimentHeader {
            id: Some(row.id),
            name: row.name,
            created: row.created,
        },
        runs,
    }))
}

fn not_found() -> CommandError {
    CommandError::new("comparisons-not-found")
}

/// Every experiment, newest first.
#[tauri::command]
pub fn comparisons_list(state: State<'_, AppState>) -> CommandResult<Vec<ExperimentItem>> {
    Ok(state
        .db
        .lock()
        .experiments()
        .map_err(storage)?
        .into_iter()
        .map(|e| ExperimentItem {
            id: e.id,
            name: e.name,
            created: e.created,
            runs: e.runs,
        })
        .collect())
}

/// One experiment: its matrix, conclusions and the changes to try. `None` if there is none.
#[tauri::command]
pub fn comparisons_view(
    state: State<'_, AppState>,
    id: ExperimentId,
) -> CommandResult<Option<ComparisonsView>> {
    Ok(load(&state, id)?.map(|loaded| {
        let runs: Vec<ViewRun> = loaded
            .runs
            .iter()
            .map(|(run_id, change, detail)| ViewRun {
                run_id: Some(*run_id),
                change: *change,
                detail,
            })
            .collect();
        view::build(loaded.header, &runs, false)
    }))
}

/// The five runs of the original session (S10's fixture and S18's four others), compared.
/// Synthetic data; reads and writes nothing.
pub fn demo() -> ComparisonsView {
    let experiment = fixture::original_experiment();
    let details: Vec<RunDetail> = experiment
        .runs
        .iter()
        .map(|r| {
            let d = diagnose(&r.report);
            RunDetail {
                summary: RunListItem {
                    id: 0,
                    suite: "quick_scan".into(),
                    started: unix_ms(r.report.started_at),
                    outcome: Some(OutcomeKind::of(&r.report.outcome)),
                    duration_ms: i64::try_from(r.report.duration.as_millis()).ok(),
                    main_finding: None,
                },
                report: Some(r.report.clone()),
                findings: d.findings,
                main: d.main,
            }
        })
        .collect();
    let runs: Vec<ViewRun> = experiment
        .runs
        .iter()
        .zip(&details)
        .map(|(r, detail)| ViewRun {
            run_id: None,
            change: r.change,
            detail,
        })
        .collect();
    let header = ExperimentHeader {
        id: None,
        name: experiment.name.clone(),
        created: details.first().map_or(0, |d| d.summary.started),
    };
    view::build(header, &runs, true)
}

/// Demo mode: the original session's experiment (cable, Wi-Fi, another network by mistake,
/// the router restart, cable).
#[tauri::command]
pub fn comparisons_demo() -> ComparisonsView {
    demo()
}

/// Creates an experiment. With `run_id`, that stored run becomes its first run (from the
/// Diagnostics tab); if the run already belongs to an experiment, that one is returned.
#[tauri::command]
pub fn comparisons_create(
    state: State<'_, AppState>,
    name: String,
    run_id: Option<RunId>,
) -> CommandResult<ExperimentId> {
    let name = clean_name(&name)?;
    let mut db = state.db.lock();
    if let Some(run) = run_id {
        if db.run(run).map_err(storage)?.is_none() {
            return Err(CommandError::new("comparisons-run-not-found"));
        }
        if let Some(existing) = db.run_experiment(run).map_err(storage)? {
            return Ok(existing);
        }
    }
    let id = db.add_experiment(&name, now_ms()).map_err(storage)?;
    if let Some(run) = run_id {
        db.add_experiment_run(id, run, &change_label(Change::Baseline))
            .map_err(storage)?;
    }
    Ok(id)
}

/// Renames an experiment. `false` if there is none.
#[tauri::command]
pub fn comparisons_rename(
    state: State<'_, AppState>,
    id: ExperimentId,
    name: String,
) -> CommandResult<bool> {
    let name = clean_name(&name)?;
    state
        .db
        .lock()
        .rename_experiment(id, &name)
        .map_err(storage)
}

/// Deletes an experiment; its runs stay as ordinary scans.
#[tauri::command]
pub fn comparisons_delete(
    state: State<'_, AppState>,
    steps: State<'_, Steps>,
    id: ExperimentId,
) -> CommandResult<bool> {
    steps.cancel(id);
    state.db.lock().delete_experiment(id).map_err(storage)
}

/// Takes a run out of an experiment (a column that should not be compared); the run stays.
#[tauri::command]
pub fn comparisons_remove_run(
    state: State<'_, AppState>,
    id: ExperimentId,
    run_id: RunId,
) -> CommandResult<bool> {
    state
        .db
        .lock()
        .remove_experiment_run(id, run_id)
        .map_err(storage)
}

/// The experiment step in progress, if any.
#[tauri::command]
pub fn comparisons_step(state: State<'_, AppState>, steps: State<'_, Steps>) -> Option<StepView> {
    steps.view(state.scans.status().map(|s| s.run_id))
}

/// Begins a step: shows `change`'s instructions and, for a change of network, waits for the
/// system to report one. An experiment without runs takes its first run as it is (baseline).
#[tauri::command]
pub async fn comparisons_begin(
    app: AppHandle,
    state: State<'_, AppState>,
    steps: State<'_, Steps>,
    id: ExperimentId,
    change: Change,
) -> CommandResult<StepView> {
    let loaded = load(&state, id)?.ok_or_else(not_found)?;
    let change = if loaded.runs.is_empty() {
        Change::Baseline
    } else {
        change
    };
    let inputs: Vec<RunInput> = loaded
        .runs
        .iter()
        .map(|(_, change, d)| RunInput {
            change: *change,
            report: d.report.as_ref(),
            main: d.main.and_then(|i| d.findings.get(i)),
        })
        .collect();
    let home = experiments::compare(&inputs).home;
    let begun = steps.begin(id, change, home, now_ms());
    if change.waits_for_network() {
        let handle = app.clone();
        steps::watch(steps.inner().clone(), begun, move || {
            let state = handle.state::<AppState>();
            tauri::async_runtime::block_on(read_current(&state))
                .ok()
                .map(|c| c.fingerprint)
        });
    } else {
        let current = read_current(&state).await?;
        steps.checked(begun.token, &current.fingerprint);
    }
    steps
        .view(state.scans.status().map(|s| s.run_id))
        .ok_or_else(|| CommandError::new("comparisons-no-step"))
}

/// "Done": checks the network now, without waiting for a change event.
#[tauri::command]
pub async fn comparisons_check(
    state: State<'_, AppState>,
    steps: State<'_, Steps>,
    id: ExperimentId,
) -> CommandResult<StepView> {
    let token = steps
        .token_of(id)
        .ok_or_else(|| CommandError::new("comparisons-no-step"))?;
    let current = read_current(&state).await?;
    steps.checked(token, &current.fingerprint);
    steps
        .view(state.scans.status().map(|s| s.run_id))
        .ok_or_else(|| CommandError::new("comparisons-no-step"))
}

/// Runs the test suite for the checked step and adds the run to the experiment. The UI calls
/// it at once when the check is as expected, and after the user's "Run anyway" otherwise: the
/// column is then marked.
#[tauri::command]
pub fn comparisons_run(
    state: State<'_, AppState>,
    steps: State<'_, Steps>,
    id: ExperimentId,
) -> CommandResult<RunId> {
    let (change, _) = steps
        .check_of(id)
        .ok_or_else(|| CommandError::new("comparisons-no-step"))?;
    let run_id = state.start_scan().map_err(|e| match e {
        StartError::AlreadyRunning(run) => CommandError::with_detail("scan-already-running", run),
        StartError::Database => CommandError::new("storage-failed"),
        StartError::EngineStopped => CommandError::new("engine-stopped"),
    })?;
    let added = state
        .db
        .lock()
        .add_experiment_run(id, run_id, &change_label(change))
        .map_err(storage)?;
    if !added {
        return Err(not_found());
    }
    steps.running(id, run_id);
    Ok(run_id)
}

/// Ends the step in progress without a run.
#[tauri::command]
pub fn comparisons_cancel(steps: State<'_, Steps>, id: ExperimentId) -> bool {
    steps.cancel(id)
}
