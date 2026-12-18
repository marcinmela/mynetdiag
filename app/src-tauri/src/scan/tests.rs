//! The scan service on the S10 fixture (`fixtures/original-session.json`): no network.

use std::sync::Arc;

use lagtrail_core::scan::ScanReport;
use lagtrail_core::suite::quick_scan;
use lagtrail_diagnosis::fixture::original_session;
use lagtrail_platform::permissions::PermissionState;
use lagtrail_store::Store;

use super::*;
use crate::events::testing::recording_bus;

/// The committed fixture, read as the app would read a report.
fn fixture() -> ScanReport {
    let json = include_str!("../../../../fixtures/original-session.json");
    serde_json::from_str(json).expect("fixture parses")
}

type Events = Arc<std::sync::Mutex<Vec<AppEvent>>>;

fn service() -> (Scans, Events, Arc<Permissions>) {
    let db = Arc::new(Db::in_memory());
    let (bus, events) = recording_bus();
    let permissions = Arc::new(Permissions::default());
    (
        Scans::new(db, bus, permissions.clone()),
        events,
        permissions,
    )
}

#[test]
fn the_fixture_survives_the_database_unchanged() {
    let report = fixture();
    assert_eq!(
        report,
        original_session(),
        "the committed fixture is the builder's"
    );
    let diagnosis = lagtrail_diagnosis::diagnose(&report);
    let rows = persist::to_rows(&report, &diagnosis, SystemTime::now()).unwrap();

    let mut store = Store::open_in_memory().unwrap();
    let id = store
        .start_run(&NewRun {
            suite: "quick_scan",
            started: 0,
            label: None,
        })
        .unwrap();
    store.finish_run(id, &rows).unwrap();
    let stored = store.run(id).unwrap().unwrap();

    assert_eq!(persist::report(&stored).unwrap(), Some(report));
    let (findings, main) = persist::findings(&stored).unwrap();
    assert_eq!(findings, diagnosis.findings);
    assert_eq!(main, diagnosis.main);
    let test_ids: Vec<&str> = stored.results.iter().map(|r| r.test_id.as_str()).collect();
    assert_eq!(test_ids.first(), Some(&"fingerprint"));
    // The fixture's run went over Wi-Fi, so its radio comes last (S20).
    assert_eq!(test_ids[test_ids.len() - 2..], ["multipath", "wifi"]);
    assert!(test_ids.contains(&"flow_test"));
}

/// A Full diagnostics run (S21): the fixture's Quick scan, then a DNS tests step that found a
/// rewritten NXDOMAIN on the system's resolver.
fn full_report() -> ScanReport {
    use lagtrail_core::scan::{StepReport, StepResult, StepStatus};
    use lagtrail_core::suite::{SuiteId, full_diagnostics};
    use lagtrail_probe::dns_checks::{DnsCheckReport, NxdomainResult, ServerReport, ServerRole};

    let mut report = fixture();
    report.suite = SuiteId::FullDiagnostics;
    let step = full_diagnostics().stages.last().unwrap().steps[0].clone();
    let server = ServerReport {
        address: "192.0.2.53".parse().unwrap(),
        role: ServerRole::System,
        gateway: false,
        transports: Vec::new(),
        cache: None,
        late: None,
        identity: None,
        nxdomain: Some(NxdomainResult {
            queries: 2,
            nxdomain: 0,
            rewritten: 2,
            addresses: vec!["203.0.113.80".parse().unwrap()],
        }),
        dnssec: None,
        large: None,
    };
    report.steps.push(StepReport {
        step,
        status: StepStatus::Done,
        result: Some(StepResult::DnsChecks {
            report: DnsCheckReport {
                servers: vec![server],
            },
        }),
    });
    report
}

#[test]
fn a_full_diagnostics_run_survives_the_database_with_its_dns_tests() {
    let report = full_report();
    let diagnosis = lagtrail_diagnosis::diagnose(&report);
    assert!(
        diagnosis
            .finding(lagtrail_diagnosis::FindingId::NxdomainRewritten)
            .is_some(),
        "{:?}",
        diagnosis.findings
    );
    let (scans, _, _) = service();
    let begun = scans
        .begin(&lagtrail_core::suite::full_diagnostics())
        .unwrap();
    scans.finish(begun.run_id, report.clone());
    let detail = scans.run(begun.run_id).unwrap().unwrap();
    assert_eq!(detail.summary.suite, "full_diagnostics");
    let mut store = Store::open_in_memory().unwrap();
    let rows = persist::to_rows(&report, &diagnosis, SystemTime::now()).unwrap();
    let id = store
        .start_run(&NewRun {
            suite: "full_diagnostics",
            started: 0,
            label: None,
        })
        .unwrap();
    store.finish_run(id, &rows).unwrap();
    let stored = store.run(id).unwrap().unwrap();
    let read = persist::report(&stored).unwrap().unwrap();
    assert_eq!(read, report);
    assert!(stored.results.iter().any(|r| r.test_id == "dns_checks"));
    let card = crate::commands::diagnostics::dns_tests::of(&read).expect("the DNS tests card");
    assert_eq!(card.servers[0].nxdomain_rewritten, Some(2));
}

#[test]
fn a_scan_reports_progress_and_is_stored_with_its_main_finding() {
    let (scans, events, permissions) = service();
    let suite = quick_scan();
    let begun = scans.begin(&suite).unwrap();
    let status = scans.status().unwrap();
    assert_eq!(status.run_id, begun.run_id);
    assert_eq!(status.progress.phase, Phase::Starting);
    assert_eq!(status.progress.stages as usize, suite.stages.len());

    // One scan at a time.
    assert_eq!(
        scans.begin(&suite).err(),
        Some(StartError::AlreadyRunning(begun.run_id))
    );
    // Listed while it runs.
    assert_eq!(scans.runs(10).unwrap()[0].outcome, None);

    scans.progress(begun.run_id, Progress::Fingerprint);
    scans.progress(
        begun.run_id,
        Progress::Stage {
            index: 1,
            of: suite.stages.len(),
            limit: std::time::Duration::from_secs(10),
        },
    );
    let status = scans.status().unwrap();
    assert_eq!(
        (status.progress.phase, status.progress.stage),
        (Phase::Stage, Some(1))
    );

    assert!(scans.finish(begun.run_id, fixture()));
    assert_eq!(scans.status(), None);

    let events = events.lock().unwrap().clone();
    let phases: Vec<Phase> = events
        .iter()
        .filter_map(|e| match e {
            AppEvent::ScanProgress { progress, .. } => Some(progress.phase),
            _ => None,
        })
        .collect();
    assert_eq!(phases, [Phase::Starting, Phase::Fingerprint, Phase::Stage]);
    assert_eq!(
        events.last(),
        Some(&AppEvent::ScanFinished {
            run_id: begun.run_id,
            outcome: OutcomeKind::Completed,
            saved: true
        })
    );

    let listed = scans.runs(10).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].outcome, Some(OutcomeKind::Completed));
    assert_eq!(listed[0].duration_ms, Some(97_000));
    assert_eq!(
        listed[0].main_finding,
        Some(MainFinding {
            id: "flow_dependent_loss".into(),
            level: "certain".into(),
            title_id: Some("diag-flow-dependent-loss"),
            level_id: Some("diag-level-certain"),
        })
    );
    let detail = scans.run(begun.run_id).unwrap().unwrap();
    assert_eq!(detail.report, Some(fixture()));
    assert_eq!(
        detail.main.map(|i| detail.findings[i].id),
        Some(lagtrail_diagnosis::FindingId::FlowDependentLoss)
    );
    // The fixture's fingerprint says Local Network is blocked: the screen learns it.
    assert_eq!(
        permissions.local_network().map(|s| (s.state, s.source)),
        Some((PermissionState::Denied, Source::Scan))
    );
    // The detail is what the UI receives.
    let json = serde_json::to_value(&detail).unwrap();
    assert_eq!(json["mainFinding"]["id"], "flow_dependent_loss");
    assert_eq!(json["report"]["outcome"]["outcome"], "completed");
}

#[test]
fn cancelling_stops_the_current_run_only() {
    let (scans, ..) = service();
    assert!(!scans.cancel());
    let begun = scans.begin(&quick_scan()).unwrap();
    assert!(scans.cancel());
    assert!(begun.cancel.is_cancelled());
}

#[test]
fn an_abandoned_run_is_interrupted_and_frees_the_slot() {
    let (scans, events, _) = service();
    let begun = scans.begin(&quick_scan()).unwrap();
    drop(Abandon {
        scans: scans.clone(),
        run_id: begun.run_id,
        armed: true,
    });
    assert_eq!(scans.status(), None);
    assert_eq!(
        scans.runs(1).unwrap()[0].outcome,
        Some(OutcomeKind::Interrupted)
    );
    assert!(matches!(
        events.lock().unwrap().last(),
        Some(AppEvent::ScanFinished {
            outcome: OutcomeKind::Interrupted,
            saved: false,
            ..
        })
    ));
    // A late result of that run is not stored over it.
    assert!(!scans.finish(begun.run_id, fixture()));
}

#[test]
fn runs_survive_a_restart_and_a_cut_short_run_is_interrupted() {
    let dir = std::env::temp_dir().join(format!("lagtrail-app-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (done, cut) = {
        let db = Arc::new(Db::open(Some(&dir)));
        assert_eq!(db.problem(), None);
        let (bus, _) = recording_bus();
        let scans = Scans::new(db, bus, Arc::new(Permissions::default()));
        let done = scans.begin(&quick_scan()).unwrap().run_id;
        scans.finish(done, fixture());
        // The app quits during the second run.
        let cut = scans.begin(&quick_scan()).unwrap().run_id;
        (done, cut)
    };
    let db = Arc::new(Db::open(Some(&dir)));
    let (bus, _) = recording_bus();
    let scans = Scans::new(db, bus, Arc::new(Permissions::default()));
    let listed = scans.runs(10).unwrap();
    let outcome = |id| listed.iter().find(|r| r.id == id).unwrap().outcome;
    assert_eq!(outcome(done), Some(OutcomeKind::Completed));
    assert_eq!(outcome(cut), Some(OutcomeKind::Interrupted));
    assert_eq!(scans.run(done).unwrap().unwrap().report, Some(fixture()));
    let _ = std::fs::remove_dir_all(&dir);
}
