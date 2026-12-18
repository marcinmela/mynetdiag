use lagtrail_core::scan::{Invalidation, ScanOutcome};
use lagtrail_diagnosis::{FindingId, Kind, Level, Next, Segment};
use lagtrail_probe::flow::{Attempt, GroupVerdict};
use lagtrail_store::RunId;

use super::*;
use crate::commands::diagnostics::demo_report;
use crate::scan::{RunDetail, RunListItem};

/// The demo view as the UI tests read it (`app/ui/src/tabs/diagnostics/demo-view.json`).
const DEMO_VIEW_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ui/src/tabs/diagnostics/demo-view.json"
);

fn demo_view() -> DiagnosticsView {
    demo(&demo_report().expect("the fixture parses"))
}

fn segment(view: &DiagnosticsView, s: Segment) -> &SegmentRow {
    view.segments.iter().find(|r| r.segment == s).unwrap()
}

#[test]
fn the_demo_is_certain_flow_dependent_loss_in_the_router_or_the_isp() {
    let view = demo_view();
    assert!(view.demo);
    assert_eq!(view.run_id, None);
    assert_eq!(view.outcome, Some(OutcomeKind::Completed));
    assert_eq!(view.fingerprint, FingerprintCheck::Match);
    assert_eq!(view.duration_ms, Some(97_000));

    let main = view.main.as_ref().expect("a main finding");
    assert_eq!(main.id, FindingId::FlowDependentLoss);
    assert_eq!(main.level, Level::Certain);
    assert_eq!(main.title_id, "diag-flow-dependent-loss");
    assert_eq!(main.level_id, "diag-level-certain");
    assert!(!main.evidence.is_empty(), "\"Why?\" has evidence");
    assert!(
        main.evidence
            .iter()
            .any(|e| e.fact_id == "diag-fact-flow-p-value")
    );

    // The detail text's arguments, formatted as the CLI formats them.
    assert_eq!(view.args.get("flow_dead"), Some(&Arg::Number(14)));
    assert!(matches!(view.args.get("flow_p_value"), Some(Arg::Text(p)) if p.contains('⁻')));

    // The router's NAT and the ISP cannot be told apart from here (DESIGN §8.5).
    assert!(
        view.locations
            .iter()
            .any(|f| f.id == FindingId::RouterOrIsp && f.level == Level::CannotDetermine)
    );
    // The permission block is a measurement warning, not a fault (§8.4).
    assert_eq!(
        view.warnings.iter().map(|f| f.id).collect::<Vec<_>>(),
        [FindingId::LocalNetworkBlocked]
    );
    assert!(
        view.warnings[0]
            .next
            .iter()
            .any(|n| n.next == Next::GrantLocalNetwork)
    );
    assert!(view.notes.iter().all(|f| f.kind == Kind::Note));
    assert!(view.notes.iter().any(|f| f.id == FindingId::HopRateLimited));
}

#[test]
fn demo_segments_blame_the_router_wan_and_the_isp_and_clear_dns() {
    let view = demo_view();
    assert_eq!(view.segments.len(), Segment::ALL.len());
    for s in [Segment::RouterWanNat, Segment::Isp] {
        let row = segment(&view, s);
        assert_eq!(row.status, SegmentStatus::Suspect, "{s:?}");
        assert_eq!(row.level, Some(Level::Certain), "{s:?}");
        assert_eq!(row.finding_title_id, Some("diag-flow-dependent-loss"));
    }
    let services = segment(&view, Segment::Services);
    assert_eq!(services.status, SegmentStatus::Cleared);
    assert_eq!(services.level, Some(Level::Certain));
    let computer = segment(&view, Segment::Computer);
    assert_eq!(computer.status, SegmentStatus::NotImplicated);
    assert_eq!(
        computer.level, None,
        "no level is invented for an untested segment"
    );
}

#[test]
fn demo_flow_test_has_three_groups_of_ten_flows_by_six_attempts() {
    let flow = demo_view().flow_test.expect("a flow test");
    assert_eq!(flow.groups.len(), 3);
    assert_eq!(flow.initial, 0);
    let dns = &flow.groups[0];
    assert_eq!((dns.protocol, dns.port), (Protocol::Dns, Some(53)));
    assert_eq!(dns.targets, ["192.0.2.53"]);
    assert_eq!(dns.repetitions, 6);
    assert_eq!(dns.flows.len(), 10);
    assert_eq!(dns.stats.verdict, GroupVerdict::FlowDependent);
    assert_eq!((dns.stats.dead, dns.stats.alive), (5, 5));
    assert!(
        dns.stats
            .p_value
            .as_deref()
            .is_some_and(|p| p.contains('⁻'))
    );
    assert_eq!(dns.flows[0].source_port, 49152);
    assert!(dns.flows[0].attempts.iter().all(|a| *a == Attempt::Lost));
    let icmp = &flow.groups[2];
    assert_eq!((icmp.protocol, icmp.port), (Protocol::Icmp, None));
    assert_eq!(
        icmp.targets.len(),
        3,
        "ICMP spreads its flows over three addresses"
    );
    assert_eq!(flow.flow_dependent_groups, 3);
    assert_eq!(flow.overall.flows, 30);
}

#[test]
fn demo_wizard_reaches_the_experiments() {
    let view = demo_view();
    let states: Vec<_> = view.wizard.iter().map(|s| (s.id, s.state)).collect();
    use WizardStepId::*;
    assert_eq!(
        states,
        [
            (QuickScan, StepState::Done),
            (PathSegments, StepState::Done),
            (FlowTest, StepState::Done),
            (LossDirection, StepState::Done),
            (Experiments, StepState::Current),
            (IspReport, StepState::Pending),
        ]
    );
    assert!(view.probes_sent.is_some_and(|n| n > 100));
    let next: Vec<Next> = view.next_steps.iter().map(|n| n.next).collect();
    assert!(next.contains(&Next::BypassRouter));
    // Most information for least effort: a router restart before leaving the router out.
    let pos = |n| next.iter().position(|x| *x == n);
    if let (Some(restart), Some(bypass)) = (pos(Next::RestartRouter), pos(Next::BypassRouter)) {
        assert!(restart < bypass);
    }
    let mut sorted = next.clone();
    sorted.dedup();
    assert_eq!(sorted, next, "each step once");
}

/// The UI tests render the page from this file: it pins the Rust ↔ TypeScript contract. The
/// comparison is of JSON values, so Prettier may format the file. Regenerate with
/// `UPDATE_DEMO_VIEW=1 cargo test -p lagtrail-app demo_view_json`, then `npm run format`.
#[test]
fn demo_view_json_matches_the_committed_file() {
    let view = serde_json::to_value(demo_view()).unwrap();
    if std::env::var_os("UPDATE_DEMO_VIEW").is_some() {
        let json = serde_json::to_string_pretty(&view).unwrap() + "\n";
        std::fs::write(DEMO_VIEW_PATH, json).unwrap();
    }
    let committed = std::fs::read_to_string(DEMO_VIEW_PATH).unwrap_or_default();
    let committed: serde_json::Value = serde_json::from_str(&committed).unwrap_or_default();
    assert!(
        committed == view,
        "regenerate: UPDATE_DEMO_VIEW=1 cargo test -p lagtrail-app demo_view_json"
    );
}

fn detail(id: RunId, outcome: Option<OutcomeKind>, report: Option<ScanReport>) -> RunDetail {
    let findings = report
        .as_ref()
        .map(|r| diagnose(r).findings)
        .unwrap_or_default();
    let main = report.as_ref().and_then(|r| diagnose(r).main);
    RunDetail {
        summary: RunListItem {
            id,
            suite: "quick_scan".into(),
            started: 1_796_115_600_000,
            outcome,
            duration_ms: Some(97_000),
            main_finding: None,
        },
        report,
        findings,
        main,
    }
}

#[test]
fn a_stored_run_shows_its_saved_findings_with_the_reports_facts() {
    let report = demo_report().unwrap();
    let view = of_run(&detail(7, Some(OutcomeKind::Completed), Some(report)));
    assert_eq!(view.run_id, Some(7));
    assert!(!view.demo);
    assert_eq!(
        view.main.as_ref().map(|f| f.id),
        Some(FindingId::FlowDependentLoss)
    );
    assert_eq!(view.args, demo_view().args);
    assert_eq!(view.segments, demo_view().segments);
}

#[test]
fn a_running_or_unfinished_run_has_no_measurements_to_show() {
    let view = of_run(&detail(8, None, None));
    assert_eq!(view.wizard[0].state, StepState::Current);
    assert!(
        view.wizard[1..]
            .iter()
            .all(|s| s.state == StepState::Pending)
    );
    assert!(view.flow_test.is_none() && view.main.is_none() && view.probes_sent.is_none());
    assert_eq!(view.fingerprint, FingerprintCheck::NotChecked);
    assert!(
        view.segments
            .iter()
            .all(|s| s.status == SegmentStatus::NotImplicated)
    );

    let interrupted = of_run(&detail(9, Some(OutcomeKind::Interrupted), None));
    assert_eq!(interrupted.wizard[0].state, StepState::Failed);
}

#[test]
fn an_invalidated_run_says_the_network_changed() {
    let mut report = demo_report().unwrap();
    report.outcome = ScanOutcome::Invalidated {
        reason: Invalidation::FingerprintChanged { fields: vec![] },
    };
    let view = of_run(&detail(10, Some(OutcomeKind::Invalidated), Some(report)));
    assert_eq!(view.fingerprint, FingerprintCheck::Changed);
    assert_eq!(view.wizard[0].state, StepState::Failed);
    assert!(view.main.is_none());
    assert_eq!(
        view.warnings.iter().map(|f| f.id).collect::<Vec<_>>(),
        [FindingId::RunInvalidated]
    );
}

#[test]
fn a_cut_short_run_is_partial_and_steps_that_did_not_run_say_why() {
    let mut report = demo_report().unwrap();
    report.outcome = ScanOutcome::TimeLimit;
    for step in &mut report.steps {
        if matches!(
            step.step.kind,
            StepKind::DeadFlowPath { .. } | StepKind::LossDirection
        ) {
            step.status = StepStatus::Skipped(lagtrail_core::scan::SkipReason::NoDeadFlows);
            step.result = None;
        }
    }
    let view = of_run(&detail(11, Some(OutcomeKind::TimeLimit), Some(report)));
    let state = |id| view.wizard.iter().find(|s| s.id == id).unwrap().state;
    assert_eq!(state(WizardStepId::QuickScan), StepState::Partial);
    assert_eq!(state(WizardStepId::LossDirection), StepState::NotNeeded);
    assert_eq!(view.fingerprint, FingerprintCheck::NotChecked);
}

/// A next step missing from `EFFORT` would sort before all others (`position` is `None`).
#[test]
fn every_next_step_has_its_place_in_the_effort_order_once() {
    for next in Next::ALL {
        let places = EFFORT.iter().filter(|e| **e == next).count();
        assert_eq!(places, 1, "{next:?} is in EFFORT {places} times");
    }
    assert_eq!(EFFORT.len(), Next::ALL.len());
}
