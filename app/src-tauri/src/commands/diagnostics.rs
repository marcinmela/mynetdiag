//! Commands of the Diagnostics tab (`app/ui/src/tabs/diagnostics/`, mockup 02, ADR 017).
//!
//! Both commands return a [`DiagnosticsView`]: everything the tab shows, built in Rust from a
//! report and its findings (see [`view`]). Starting and watching a scan are the shared `scan_*`
//! commands.

pub mod dns_tests;
pub mod net_tests;
pub mod view;

use lagtrail_core::scan::ScanReport;
use lagtrail_store::RunId;
use tauri::State;

use super::{CommandError, CommandResult};
use crate::state::AppState;
pub use view::DiagnosticsView;

/// The Quick scan report of the session Lagtrail grew out of (S10, ADR 014). Synthetic: only
/// documentation addresses. A unit test of `lagtrail-diagnosis` keeps it equal to
/// `lagtrail_diagnosis::fixture::original_session()`.
const DEMO_REPORT: &str = include_str!("../../../../fixtures/original-session.json");

/// The demo report, parsed.
pub fn demo_report() -> serde_json::Result<ScanReport> {
    serde_json::from_str(DEMO_REPORT)
}

/// Demo mode: the S10 fixture, diagnosed. Reads and writes nothing else, so demo data never
/// reaches the database, the run list or another tab.
#[tauri::command]
pub fn diagnostics_demo() -> CommandResult<DiagnosticsView> {
    demo_report()
        .map(|report| view::demo(&report))
        .map_err(|e| CommandError::with_detail("demo-failed", e))
}

/// A stored run, as the tab shows it. `None` if there is no such run.
#[tauri::command]
pub fn diagnostics_run(
    state: State<'_, AppState>,
    id: RunId,
) -> CommandResult<Option<DiagnosticsView>> {
    let detail = state
        .scans
        .run(id)
        .map_err(|e| CommandError::with_detail("storage-failed", e))?;
    Ok(detail.map(|d| view::of_run(&d)))
}
