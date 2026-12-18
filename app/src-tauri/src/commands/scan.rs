//! Commands of scans, shared by Overview ("Full diagnostics"), Diagnostics and the tray
//! (ADR 015). Progress arrives as `scanProgress` / `scanFinished` events.

use lagtrail_core::suite::SuiteId;
use lagtrail_store::RunId;
use tauri::State;

use super::{CommandError, CommandResult};
use crate::scan::{RunDetail, RunListItem, ScanStatus, StartError};
use crate::state::AppState;

/// The most runs `scan_runs` returns.
const MAX_RUNS: u32 = 500;

/// Starts a Quick scan, or with `suite` = `full_diagnostics` the Full diagnostics (S21). Fails
/// with `scan-already-running` while one runs.
#[tauri::command]
pub fn scan_start(state: State<'_, AppState>, suite: Option<SuiteId>) -> CommandResult<RunId> {
    state
        .start_suite(suite.unwrap_or(SuiteId::QuickScan))
        .map_err(|e| match e {
            StartError::AlreadyRunning(id) => CommandError::with_detail("scan-already-running", id),
            StartError::Database => CommandError::new("storage-failed"),
            StartError::EngineStopped => CommandError::new("engine-stopped"),
        })
}

/// Stops the running scan; it ends with what it measured. `false` if none runs.
#[tauri::command]
pub fn scan_cancel(state: State<'_, AppState>) -> bool {
    state.scans.cancel()
}

/// The running scan, if any.
#[tauri::command]
pub fn scan_status(state: State<'_, AppState>) -> Option<ScanStatus> {
    state.scans.status()
}

/// Stored runs, newest first.
#[tauri::command]
pub fn scan_runs(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> CommandResult<Vec<RunListItem>> {
    state
        .scans
        .runs(limit.unwrap_or(50).min(MAX_RUNS))
        .map_err(|e| CommandError::with_detail("storage-failed", e))
}

/// One stored run with its report and findings.
#[tauri::command]
pub fn scan_run(state: State<'_, AppState>, id: RunId) -> CommandResult<Option<RunDetail>> {
    state
        .scans
        .run(id)
        .map_err(|e| CommandError::with_detail("storage-failed", e))
}
