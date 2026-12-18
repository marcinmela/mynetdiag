use lagtrail_diagnosis::experiments::{ConclusionId, NetworkRelation, Verdict};

use super::*;
use crate::commands::comparisons::demo;

/// The demo view as the UI tests read it (`app/ui/src/tabs/comparisons/demo-view.json`).
const DEMO_VIEW_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ui/src/tabs/comparisons/demo-view.json"
);

#[test]
fn the_demo_is_the_matrix_of_mockup_04() {
    let v = demo();
    assert!(v.demo);
    assert_eq!(v.experiment.id, None);
    assert_eq!(v.experiment.name, "Lost DNS");
    assert!(v.restarted);
    let letters: Vec<&str> = v.columns.iter().map(|c| c.letter.as_str()).collect();
    assert_eq!(letters, ["A", "B", "C", "D", "E"]);
    let c = &v.columns[2];
    assert_eq!(c.network, NetworkRelation::Different);
    assert!(c.unexpected_network);
    assert_eq!(c.change_id, "comparisons-change-repeat");
    assert_eq!(
        v.columns.iter().map(|c| c.verdict).collect::<Vec<_>>(),
        [
            Verdict::Fault,
            Verdict::Fault,
            Verdict::Ok,
            Verdict::Ok,
            Verdict::Ok
        ]
    );
    let main = v.columns[0].main_finding.as_ref().unwrap();
    assert_eq!(main.title_id, "diag-flow-dependent-loss");
    assert_eq!(main.level_id, "diag-level-certain");
    assert!(v.columns.iter().all(|c| c.run_id.is_none()));
    let home = v.home.as_ref().unwrap();
    assert_eq!(home.asn, Some(64500));
    assert_eq!(home.gateway, Some("192.168.50.1".parse().unwrap()));
}

#[test]
fn the_demo_concludes_as_mockup_04() {
    let v = demo();
    let got: Vec<(&str, Vec<String>, Vec<String>)> = v
        .conclusions
        .iter()
        .map(|c| (c.text_id, c.runs.clone(), c.others.clone()))
        .collect();
    let s = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        got,
        vec![
            (
                "comparisons-conclusion-link-ruled-out",
                s(&["A", "B"]),
                s(&[])
            ),
            (
                "comparisons-conclusion-computer-ruled-out",
                s(&["C"]),
                s(&["A", "B"])
            ),
            ("comparisons-conclusion-other-network", s(&["C"]), s(&[])),
            (
                "comparisons-conclusion-cleared-by-restart",
                s(&["D", "E"]),
                s(&["A", "B"])
            ),
            (
                "comparisons-conclusion-router-or-isp-session",
                s(&[]),
                s(&[])
            ),
            ("comparisons-conclusion-if-it-returns", s(&[]), s(&[])),
        ]
    );
    // The fault is gone, so nothing is suggested.
    assert!(v.catalog.iter().all(|c| !c.recommended));
    assert_eq!(v.catalog.len(), Change::CATALOG.len());
    let restart = v
        .catalog
        .iter()
        .find(|c| c.change == Change::RouterRestart)
        .unwrap();
    assert!(restart.wipes_state && restart.waits_for_network);
}

#[test]
fn every_id_is_distinct_and_changes_round_trip_through_labels() {
    let mut ids: Vec<&str> = Change::ALL.iter().map(|c| change_id(*c)).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), Change::ALL.len());
    for change in Change::ALL {
        assert_eq!(parse_change(Some(&change_label(change))), change);
    }
    assert_eq!(change_label(Change::ToWifi), "to_wifi");
    assert_eq!(parse_change(Some("from_the_future")), Change::Repeat);
    assert_eq!(parse_change(None), Change::Repeat);
    let all = [
        ConclusionId::LinkRuledOut,
        ConclusionId::OnlyWifi,
        ConclusionId::OnlyCable,
        ConclusionId::ComputerRuledOut,
        ConclusionId::FaultFollowsComputer,
        ConclusionId::OtherNetworkSaysNothing,
        ConclusionId::ClearedByChange,
        ConclusionId::Intermittent,
        ConclusionId::ClearedByRestart,
        ConclusionId::RestartDidNotHelp,
        ConclusionId::RouterIsCause,
        ConclusionId::BeyondRouter,
        ConclusionId::RouterOrIspSession,
        ConclusionId::IfItReturns,
        ConclusionId::NotUsable,
        ConclusionId::NeedMoreRuns,
        ConclusionId::NoFault,
    ];
    let mut ids: Vec<&str> = all.iter().map(|c| conclusion_id(*c)).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all.len());
}

#[test]
fn suggestions_while_the_fault_is_there() {
    // The first two runs of the demo: the fault over cable, then over Wi-Fi.
    let full = demo();
    let experiment = lagtrail_diagnosis::fixture::original_experiment();
    let details: Vec<RunDetail> = experiment.runs[..1]
        .iter()
        .map(|r| {
            let d = lagtrail_diagnosis::diagnose(&r.report);
            RunDetail {
                summary: crate::scan::RunListItem {
                    id: 1,
                    suite: "quick_scan".into(),
                    started: 0,
                    outcome: None,
                    duration_ms: None,
                    main_finding: None,
                },
                report: Some(r.report.clone()),
                findings: d.findings,
                main: d.main,
            }
        })
        .collect();
    let runs: Vec<ViewRun> = details
        .iter()
        .map(|detail| ViewRun {
            run_id: Some(1),
            change: Change::Baseline,
            detail,
        })
        .collect();
    let v = build(full.experiment.clone(), &runs, false);
    let suggested: Vec<Change> = v
        .catalog
        .iter()
        .filter(|c| c.recommended)
        .map(|c| c.change)
        .collect();
    // Over cable: try Wi-Fi first, then another network.
    assert_eq!(suggested, [Change::ToWifi, Change::OtherNetwork]);
    assert_eq!(v.conclusions[0].id, ConclusionId::NeedMoreRuns);
    // No runs: no catalog yet (the first run is the baseline).
    let empty = build(full.experiment, &[], false);
    assert!(empty.catalog.is_empty() && empty.columns.is_empty());
}

/// The UI tests render the page from this file: it pins the Rust ↔ TypeScript contract.
/// Regenerate with `UPDATE_DEMO_VIEW=1 cargo test -p lagtrail-app comparisons_demo_view_json`,
/// then `npm run format`.
#[test]
fn comparisons_demo_view_json_matches_the_committed_file() {
    let view = serde_json::to_value(demo()).unwrap();
    if std::env::var_os("UPDATE_DEMO_VIEW").is_some() {
        let json = serde_json::to_string_pretty(&view).unwrap() + "\n";
        std::fs::write(DEMO_VIEW_PATH, json).unwrap();
    }
    let committed = std::fs::read_to_string(DEMO_VIEW_PATH).unwrap_or_default();
    let committed: serde_json::Value = serde_json::from_str(&committed).unwrap_or_default();
    assert!(
        committed == view,
        "regenerate: UPDATE_DEMO_VIEW=1 cargo test -p lagtrail-app comparisons_demo_view_json"
    );
}
