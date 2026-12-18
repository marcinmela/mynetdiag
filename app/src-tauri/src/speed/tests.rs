//! The acceptance of S22 on the app's own path (ADR 027): a real prober and real transfers on
//! their threads, against a loopback listener standing in for a server. Without consent, or on
//! a metered connection, nothing reaches it, not even a connection.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use lagtrail_core::monitor::Control;
use lagtrail_core::speed::{Options, Origin, Refusal, ServerChoice, ServerKind, ThreadTransfers};
use lagtrail_probe::{CancellationToken, Prober, ProberConfig};

use super::*;
use crate::db::Db;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A listener that counts connections and closes each at once.
async fn counting_listener() -> (String, Arc<AtomicU32>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicU32::new(0));
    let c2 = count.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            c2.fetch_add(1, Ordering::Relaxed);
            drop(s);
        }
    });
    (url, count)
}

fn own_server(store: &Store, url: &str) {
    let settings = SpeedSettings {
        server: ServerChoice::Ndt7 { url: url.into() },
        latency_target: "127.0.0.1".into(),
        ..SpeedSettings::default()
    };
    write_settings(store, &settings).unwrap();
}

fn manual(allow_metered: bool) -> Options {
    Options {
        origin: Origin::Manual,
        allow_metered,
        server: None,
        duration: Some(Duration::from_secs(1)),
    }
}

async fn run(db: &Db, metered: Option<bool>, options: &Options) -> Result<SpeedReport, Refusal> {
    let prober = Prober::new(ProberConfig::default());
    let transfers = ThreadTransfers {
        prober: prober.clone(),
    };
    let context = context(&db.lock(), metered);
    run_manual(
        &prober,
        &transfers,
        &context,
        options,
        LOOPBACK,
        &CancellationToken::new(),
        &mut |_| {},
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_test_does_not_start_without_consent() {
    let db = Db::in_memory();
    let (url, connections) = counting_listener().await;
    own_server(&db.lock(), &url);
    // No consent at all, then only M-Lab's (which does not cover an own server).
    let refused = run(&db, Some(false), &manual(false)).await;
    assert_eq!(
        refused.unwrap_err(),
        Refusal::ConsentRequired {
            server: ServerKind::Own
        }
    );
    set_consent(&db.lock(), ServerKind::Mlab, true, 1).unwrap();
    assert!(run(&db, Some(false), &manual(false)).await.is_err());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(connections.load(Ordering::Relaxed), 0, "nothing was sent");
    assert_eq!(db.lock().speed_tests(10).unwrap().len(), 0);

    // With the consent, the same path reaches the server (it closes at once: no data).
    set_consent(&db.lock(), ServerKind::Own, true, 2).unwrap();
    let report = run(&db, Some(false), &manual(false)).await.unwrap();
    assert!(connections.load(Ordering::Relaxed) >= 1);
    assert_eq!(report.bytes, 0);
    // Withdrawn again: refused again.
    set_consent(&db.lock(), ServerKind::Own, false, 3).unwrap();
    assert!(run(&db, Some(false), &manual(false)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_a_metered_connection_the_test_is_disabled_by_default() {
    let db = Db::in_memory();
    let (url, connections) = counting_listener().await;
    own_server(&db.lock(), &url);
    set_consent(&db.lock(), ServerKind::Own, true, 1).unwrap();
    assert_eq!(
        run(&db, Some(true), &manual(false)).await.unwrap_err(),
        Refusal::Metered
    );
    // A monitor cannot be confirmed on a metered connection.
    let monitor = Options {
        origin: Origin::Monitor,
        ..manual(true)
    };
    assert_eq!(
        run(&db, Some(true), &monitor).await.unwrap_err(),
        Refusal::Metered
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(connections.load(Ordering::Relaxed), 0, "nothing was sent");
    // The user confirms this one test.
    run(&db, Some(true), &manual(true)).await.unwrap();
    assert!(connections.load(Ordering::Relaxed) >= 1);
}

#[test]
fn consents_settings_and_tests_are_stored() {
    let db = Db::in_memory();
    let store = db.lock();
    assert_eq!(read_settings(&store), SpeedSettings::default());
    assert_eq!(read_consent(&store), Consent::default());
    let consent = set_consent(&store, ServerKind::Mlab, true, 42).unwrap();
    assert!(consent.given(ServerKind::Mlab));
    assert_eq!(consent.mlab.unwrap().at, 42);
    assert!(read_consent(&store).given(ServerKind::Mlab));
    let report = lagtrail_diagnosis::fixture::speed_report(
        lagtrail_diagnosis::fixture::LoadScenario::BloatedUpload,
    );
    let mut today = report.clone();
    today.started_at = now_ms();
    let id = record(&store, &today, Origin::Manual, None, None).unwrap();
    assert_eq!(used_today(&store, now_ms()), report.bytes);
    let row = store.speed_test(id).unwrap().unwrap();
    assert_eq!(row.grade.as_deref(), Some("D"));
    let summary = SpeedTestSummary::from(row);
    assert_eq!(summary.server_kind, "ndt7");
    drop(store);
    let view = crate::commands::tools::speed_view_for_test(&db, id)
        .unwrap()
        .unwrap();
    assert_eq!(view.test_id, Some(id));
    assert_eq!(
        view.findings.first().map(|f| f.id),
        Some(lagtrail_diagnosis::FindingId::Bufferbloat)
    );
    // The used data counts against the policy.
    let settings = SpeedSettings {
        server: ServerChoice::Mlab,
        daily_limit_mb: 10,
        ..SpeedSettings::default()
    };
    write_settings(&db.lock(), &settings).unwrap();
    let ctx = context(&db.lock(), Some(false));
    assert!(matches!(
        lagtrail_core::speed::plan(&ctx, &manual(false), LOOPBACK),
        Err(Refusal::DataLimit { .. })
    ));
}

#[test]
fn a_view_follows_the_events_and_a_refusal_is_a_coded_error() {
    use lagtrail_core::speed::run::LatencySample;
    let mut view = SpeedView::new();
    view.apply(SpeedEvent::Phase {
        phase: Phase::Download,
    });
    view.apply(SpeedEvent::Progress {
        progress: Progress {
            direction: Direction::Download,
            elapsed: Duration::from_secs(1),
            bytes: 1_000_000,
            bps: 8e6,
        },
    });
    view.apply(SpeedEvent::Latency {
        sample: LatencySample {
            phase: Phase::Download,
            at_ms: 100,
            rtt_ms: Some(20.0),
        },
    });
    assert_eq!(view.download_bps, Some(8e6));
    assert_eq!(view.samples.len(), 1);
    let e = refused(Refusal::Metered);
    assert_eq!(e.code, "speed-metered");
    let e = refused(Refusal::ConsentRequired {
        server: ServerKind::Mlab,
    });
    assert_eq!(e.code, "speed-consent-required");
    assert_eq!(
        e.detail.as_deref(),
        Some(r#"{"code":"consent-required","server":"mlab"}"#)
    );
}

#[test]
fn a_manual_test_pauses_other_monitors_until_it_ends() {
    let (monitors, mut rx) = crate::monitors::Monitors::detached(Arc::new(Db::in_memory()));
    let monitors = Arc::new(monitors);
    {
        let _pause = crate::commands::tools::load_pause(monitors.clone());
        assert_eq!(rx.try_recv().unwrap(), Control::Load(true));
    }
    assert_eq!(rx.try_recv().unwrap(), Control::Load(false));
}
