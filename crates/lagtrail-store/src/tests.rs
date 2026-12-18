use super::*;
use crate::migrations::{MIGRATIONS, latest};

fn finished(findings: Vec<FindingRow>) -> FinishedRun {
    FinishedRun {
        started: 1_700_000_000_500,
        outcome: r#"{"outcome":"completed"}"#.into(),
        finished: 1_700_000_060_000,
        duration_ms: 60_000,
        watchdog_overruns: Some(0),
        results: vec![
            ResultRow {
                test_id: "fingerprint".into(),
                data: "{}".into(),
            },
            ResultRow {
                test_id: "series".into(),
                data: r#"{"n":1}"#.into(),
            },
        ],
        findings,
    }
}

fn finding(code: &str, main: bool) -> FindingRow {
    FindingRow {
        code: code.into(),
        level: "certain".into(),
        main,
        evidence: format!(r#"{{"id":"{code}"}}"#),
    }
}

fn new_run(started: i64) -> NewRun<'static> {
    NewRun {
        suite: "quick_scan",
        started,
        label: None,
    }
}

#[test]
fn numbers_are_consecutive() {
    for (i, m) in MIGRATIONS.iter().enumerate() {
        assert_eq!(m.number as usize, i + 1, "migration {}", m.name);
    }
}

#[test]
fn a_new_database_gets_every_table_of_design_5_5() {
    let store = Store::open_in_memory().unwrap();
    assert_eq!(store.schema_version().unwrap(), latest());
    let tables: Vec<String> = store
        .connection()
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_>>()
        .unwrap();
    for table in [
        "agg_1m",
        "event",
        "experiment",
        "finding",
        "monitor",
        "network",
        "result",
        "run",
        "sample",
    ] {
        assert!(tables.iter().any(|t| t == table), "{table} in {tables:?}");
    }
}

#[test]
fn reopening_a_file_keeps_its_data_and_applies_nothing_twice() {
    let dir = std::env::temp_dir().join(format!("lagtrail-store-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("reopen.sqlite3");
    let _ = std::fs::remove_file(&path);

    let id = {
        let mut store = Store::open(&path).unwrap();
        let id = store.start_run(&new_run(1_700_000_000_000)).unwrap();
        store
            .finish_run(id, &finished(vec![finding("no_problem_found", true)]))
            .unwrap();
        id
    };
    let store = Store::open(&path).unwrap();
    assert_eq!(store.schema_version().unwrap(), latest());
    let run = store.run(id).unwrap().unwrap();
    assert_eq!(run.summary.state, RunState::Finished);
    assert_eq!(
        run.summary.main_finding,
        Some(("no_problem_found".into(), "certain".into()))
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_newer_schema_is_refused() {
    let dir = std::env::temp_dir().join(format!("lagtrail-store-newer-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("newer.sqlite3");
    let _ = std::fs::remove_file(&path);
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", latest() + 1)
            .unwrap();
    }
    let error = Store::open(&path).unwrap_err();
    assert!(migrations::is_newer_schema(&error), "{error}");
    // Another failure to open is not mistaken for it.
    let missing = Store::open(&dir.join("no-such-folder").join("x.sqlite3")).unwrap_err();
    assert!(!migrations::is_newer_schema(&missing), "{missing}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_is_listed_while_running_and_complete_when_finished() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store.start_run(&new_run(1_700_000_000_000)).unwrap();
    let listed = store.runs(10).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, RunState::Running);
    assert_eq!(listed[0].main_finding, None);

    let done = finished(vec![
        finding("local_network_blocked", false),
        finding("flow_dependent_loss", true),
    ]);
    store.finish_run(id, &done).unwrap();
    let run = store.run(id).unwrap().unwrap();
    assert_eq!(run.summary.state, RunState::Finished);
    assert_eq!(run.summary.duration_ms, Some(60_000));
    assert_eq!(run.summary.started, 1_700_000_000_500);
    assert_eq!(
        run.summary.outcome.as_deref(),
        Some(r#"{"outcome":"completed"}"#)
    );
    assert_eq!(
        run.summary.main_finding,
        Some(("flow_dependent_loss".into(), "certain".into()))
    );
    assert_eq!(run.results, done.results);
    assert_eq!(run.findings, done.findings);
    assert_eq!(run.watchdog_overruns, Some(0));
}

#[test]
fn a_run_cannot_be_finished_twice() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store.start_run(&new_run(1)).unwrap();
    store.finish_run(id, &finished(vec![])).unwrap();
    assert!(store.finish_run(id, &finished(vec![])).is_err());
    // Nothing of the second attempt was kept.
    assert_eq!(store.run(id).unwrap().unwrap().results.len(), 2);
    assert!(store.finish_run(999, &finished(vec![])).is_err());
}

#[test]
fn runs_left_running_are_interrupted_at_startup() {
    let mut store = Store::open_in_memory().unwrap();
    let done = store.start_run(&new_run(1)).unwrap();
    store.finish_run(done, &finished(vec![])).unwrap();
    let cut = store.start_run(&new_run(2)).unwrap();
    assert_eq!(store.interrupt_unfinished_runs().unwrap(), 1);
    assert_eq!(
        store.run(cut).unwrap().unwrap().summary.state,
        RunState::Interrupted
    );
    assert_eq!(
        store.run(done).unwrap().unwrap().summary.state,
        RunState::Finished
    );
}

#[test]
fn the_list_is_newest_first_and_limited() {
    let mut store = Store::open_in_memory().unwrap();
    for started in [10, 30, 20] {
        store.start_run(&new_run(started)).unwrap();
    }
    let started: Vec<i64> = store.runs(2).unwrap().iter().map(|r| r.started).collect();
    assert_eq!(started, [30, 20]);
    let cut = store.runs(1).unwrap()[0].id;
    assert!(store.interrupt_run(cut).unwrap());
    assert!(!store.interrupt_run(cut).unwrap());
    assert!(store.run(12345).unwrap().is_none());
}
