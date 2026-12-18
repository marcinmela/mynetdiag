//! Commands of the Overview tab (`app/ui/src/tabs/overview/`; ADR 016).
//!
//! Until monitors exist (S15, S16), the Overview is fed from the newest stored scan with
//! measurements, plus the live connection read the same way as the Connection tab (nothing is
//! sent). The numbers are computed here, in [`summary`], so the UI needs no types of the report.

mod summary;

use lagtrail_store::{RunState, Store};
use tauri::State;

use super::connection::read_current;
use super::{CommandError, CommandResult};
use crate::scan::{OutcomeKind, persist};
use crate::state::AppState;
use summary::{EventItem, FindingRef, LastRun, OverviewSummary};

/// How many recent scans the Events list shows.
const EVENTS: u32 = 8;
/// How many recent scans are searched for one with measurements.
const RUNS_SEARCHED: u32 = 20;

/// The recent scans as events, and the newest one with measurements.
fn recent(store: &Store) -> Result<(Vec<EventItem>, Option<LastRun>), String> {
    let runs = store.runs(RUNS_SEARCHED).map_err(|e| e.to_string())?;
    let events = runs
        .iter()
        .take(EVENTS as usize)
        .map(|run| EventItem {
            run_id: run.id,
            started: run.started,
            outcome: outcome_kind(run.state, run.outcome.as_deref()),
            finding: run
                .main_finding
                .as_ref()
                .map(|(id, level)| FindingRef::new(id, level)),
        })
        .collect();
    let usable = runs.iter().find(|run| {
        matches!(
            outcome_kind(run.state, run.outcome.as_deref()),
            Some(OutcomeKind::Completed | OutcomeKind::TimeLimit | OutcomeKind::Cancelled)
        )
    });
    let Some(run) = usable else {
        return Ok((events, None));
    };
    let Some(stored) = store.run(run.id).map_err(|e| e.to_string())? else {
        return Ok((events, None));
    };
    let report = persist::report(&stored).map_err(|e| e.to_string())?;
    let (findings, main) = persist::findings(&stored).map_err(|e| e.to_string())?;
    let last = report.map(|report| LastRun {
        id: run.id,
        started: run.started,
        outcome: OutcomeKind::of(&report.outcome),
        report,
        findings,
        main,
    });
    Ok((events, last))
}

fn outcome_kind(state: RunState, outcome: Option<&str>) -> Option<OutcomeKind> {
    match state {
        RunState::Running => None,
        RunState::Interrupted => Some(OutcomeKind::Interrupted),
        RunState::Finished => persist::outcome(outcome).as_ref().map(OutcomeKind::of),
    }
}

/// The connection path, key figures, chart and events. Sends nothing.
#[tauri::command]
pub async fn overview_summary(state: State<'_, AppState>) -> CommandResult<OverviewSummary> {
    let current = read_current(&state).await?;
    let (events, last) =
        recent(&state.db.lock()).map_err(|e| CommandError::with_detail("storage-failed", e))?;
    Ok(summary::build(&current, last.as_ref(), events))
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use lagtrail_core::scan::ScanReport;
    use lagtrail_store::NewRun;

    use super::*;

    fn store_fixture(store: &mut Store, started: i64) -> i64 {
        let json = include_str!("../../../../fixtures/original-session.json");
        let report: ScanReport = serde_json::from_str(json).unwrap();
        let diagnosis = lagtrail_diagnosis::diagnose(&report);
        let mut rows = persist::to_rows(&report, &diagnosis, SystemTime::now()).unwrap();
        rows.started = started;
        let id = store
            .start_run(&NewRun {
                suite: "quick_scan",
                started,
                label: None,
            })
            .unwrap();
        store.finish_run(id, &rows).unwrap();
        id
    }

    #[test]
    fn the_newest_scan_with_measurements_feeds_the_overview() {
        let mut store = Store::open_in_memory().unwrap();
        assert!(matches!(recent(&store), Ok((events, None)) if events.is_empty()));

        let measured = store_fixture(&mut store, 1_000);
        // A newer run cut short by quitting the app has nothing to show.
        let cut = store
            .start_run(&NewRun {
                suite: "quick_scan",
                started: 2_000,
                label: None,
            })
            .unwrap();
        store.interrupt_run(cut).unwrap();

        let (events, last) = recent(&store).unwrap();
        let ids: Vec<i64> = events.iter().map(|e| e.run_id).collect();
        assert_eq!(ids, vec![cut, measured]);
        assert_eq!(events[0].outcome, Some(OutcomeKind::Interrupted));
        assert_eq!(events[0].finding, None);
        assert_eq!(events[1].outcome, Some(OutcomeKind::Completed));
        assert_eq!(
            events[1].finding.as_ref().and_then(|f| f.title_id),
            Some("diag-flow-dependent-loss")
        );

        let last = last.unwrap();
        assert_eq!((last.id, last.started), (measured, 1_000));
        assert!(!last.report.steps.is_empty());
        assert!(last.main.is_some());
    }
}
