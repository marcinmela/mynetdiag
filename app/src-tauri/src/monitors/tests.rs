//! The monitors service without a scheduler (S15). Synthetic data only.

use std::sync::Arc;

use lagtrail_store::{NewMonitor, SampleRow, SampleStatus};
use serde_json::json;

use super::*;

fn service() -> (Monitors, UnboundedReceiver<Control>) {
    Monitors::detached(Arc::new(Db::in_memory()))
}

fn input(config: serde_json::Value) -> MonitorInput {
    MonitorInput {
        name: String::new(),
        interval_ms: None,
        config,
        enabled: true,
    }
}

#[test]
fn a_monitor_is_created_with_defaults_and_the_scheduler_is_told() {
    let (m, mut rx) = service();
    let view = m
        .create(&input(json!({"kind": "icmp", "target": "gateway"})))
        .unwrap();
    assert_eq!(
        (view.name.as_str(), view.kind.as_str(), view.interval_ms),
        ("", "icmp", 5_000)
    );
    assert_eq!(
        view.config,
        json!({"kind": "icmp", "target": "gateway", "count": 1})
    );
    assert!((view.packets_per_second - 0.2).abs() < 1e-9);
    match rx.try_recv().unwrap() {
        Control::Upsert(monitor) => {
            assert_eq!(monitor.id, view.id);
            assert_eq!(monitor.interval, Duration::from_secs(5));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn bad_monitors_are_refused_with_a_code() {
    let (m, _rx) = service();
    let e = m
        .create(&input(
            json!({"kind": "tcp", "target": "gateway", "port": 0}),
        ))
        .unwrap_err();
    assert_eq!(
        (e.code, e.detail.as_deref()),
        ("monitor-invalid", Some("port"))
    );
    let e = m.create(&input(json!({"kind": "nope"}))).unwrap_err();
    assert_eq!(e.detail.as_deref(), Some("format"));
    let mut fast = input(json!({"kind": "flowTest", "target": "192.0.2.1"}));
    fast.interval_ms = Some(1_000);
    assert_eq!(
        m.create(&fast).unwrap_err().detail.as_deref(),
        Some("interval")
    );
}

#[test]
fn the_budget_counts_enabled_monitors_only() {
    let (m, _rx) = service();
    let mut busy = input(json!({"kind": "icmp", "target": "192.0.2.1", "count": 10}));
    busy.interval_ms = Some(4_000); // 2.5 packets/s
    for _ in 0..8 {
        m.create(&busy).unwrap(); // 20 packets/s in all
    }
    let e = m.create(&busy).unwrap_err();
    assert_eq!(e.code, "monitor-over-budget");
    // Disabled, it fits; enabling it does not.
    busy.enabled = false;
    let off = m.create(&busy).unwrap();
    assert_eq!(
        m.set_enabled(off.id, true).unwrap_err().code,
        "monitor-over-budget"
    );
    let first = m.list().unwrap()[0].id;
    m.set_enabled(first, false).unwrap();
    assert!(m.set_enabled(off.id, true).unwrap().enabled);
    let status = m.status().unwrap();
    assert!((status.packets_per_second - 20.0).abs() < 1e-9);
    assert_eq!(status.budget_packets_per_second, 20.0);
}

#[test]
fn updates_disables_and_deletes_reach_the_scheduler() {
    let (m, mut rx) = service();
    let v = m
        .create(&input(
            json!({"kind": "dns", "server": "system", "name": "example.com"}),
        ))
        .unwrap();
    let _ = rx.try_recv();
    let mut changed = input(json!({"kind": "dns", "server": "192.0.2.53", "name": "example.com"}));
    changed.name = "  Resolver  ".into();
    changed.interval_ms = Some(30_000);
    let u = m.update(v.id, &changed).unwrap();
    assert_eq!((u.name.as_str(), u.interval_ms), ("Resolver", 30_000));
    assert!(matches!(rx.try_recv().unwrap(), Control::Upsert(_)));
    m.set_enabled(v.id, false).unwrap();
    assert_eq!(rx.try_recv().unwrap(), Control::Remove(v.id));
    assert!(m.delete(v.id).unwrap());
    assert_eq!(rx.try_recv().unwrap(), Control::Remove(v.id));
    assert!(!m.delete(v.id).unwrap());
    assert_eq!(
        m.update(v.id, &changed).unwrap_err().code,
        "monitor-not-found"
    );
}

#[test]
fn the_list_carries_the_newest_sample_and_series_are_binary() {
    let (m, _rx) = service();
    let v = m
        .create(&input(json!({"kind": "icmp", "target": "192.0.2.1"})))
        .unwrap();
    let t0 = 1_765_000_000_000;
    let rows: Vec<SampleRow> = (0..10)
        .map(|i| SampleRow {
            monitor_id: v.id,
            t: t0 + i * 5_000,
            seq: 0,
            value_ms: (i != 3).then_some(10.0 + i as f64),
            status: if i == 3 {
                SampleStatus::Timeout
            } else {
                SampleStatus::Ok
            },
            late_ms: 2,
            meta: None,
            network_id: None,
        })
        .collect();
    m.db.lock().insert_samples(&rows).unwrap();
    let list = m.list().unwrap();
    let last = list[0].last.as_ref().unwrap();
    assert_eq!(
        (last.t, last.value_ms, last.status),
        (t0 + 45_000, Some(19.0), "ok")
    );

    let bytes = m.series(v.id, t0, t0 + 60_000, None).unwrap();
    assert_eq!(&bytes[..2], &[series::VERSION, 0]);
    assert_eq!(
        u16::from_le_bytes([bytes[2], bytes[3]]),
        series::RAW_COLUMNS
    );
    assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 10);
    assert_eq!(bytes.len(), 8 + 5 * 10 * 8);
    let f = |i: usize| f64::from_le_bytes(bytes[8 + i * 8..16 + i * 8].try_into().unwrap());
    assert_eq!(f(0), t0 as f64);
    assert_eq!(f(10), 10.0);
    assert!(f(13).is_nan(), "the lost probe has no value");
    assert_eq!(f(23), 1.0, "status timeout");

    let bytes = m.series(v.id, t0, t0 + 60_000, Some("1m")).unwrap();
    assert_eq!(
        (bytes[1], u16::from_le_bytes([bytes[2], bytes[3]])),
        (1, series::AGG_COLUMNS)
    );
    assert_eq!(
        m.series(v.id, t0, t0 + 1, Some("2m")).unwrap_err().code,
        "monitor-invalid"
    );
    assert_eq!(
        m.series(999, t0, t0 + 1, None).unwrap_err().code,
        "monitor-not-found"
    );
}

#[test]
fn the_soak_set_fits_the_budget_and_is_created_once() {
    let (m, mut rx) = service();
    m.create_soak_set().unwrap();
    m.create_soak_set().unwrap();
    let list = m.list().unwrap();
    assert_eq!(list.len(), 10);
    let pps: f64 = list.iter().map(|v| v.packets_per_second).sum();
    assert!(pps < 5.0, "{pps}");
    assert!(m.db.lock().kv_get(SOAK_KEY).unwrap().is_some());
    let mut told = 0;
    while rx.try_recv().is_ok() {
        told += 1;
    }
    assert_eq!(told, 10);
}

#[test]
fn gaps_are_listed_with_their_reason() {
    let (m, _rx) = service();
    m.db.lock()
        .insert_gap(1_000, 2_000, lagtrail_store::GapReason::Sleep)
        .unwrap();
    assert_eq!(
        m.gaps(0, 10_000).unwrap(),
        [GapView {
            start: 1_000,
            end: Some(2_000),
            reason: "sleep"
        }]
    );
}

/// The binary layout, pinned by bytes the UI's decoder reads too (`series.test.ts`, S16).
#[test]
fn series_bytes_match_the_ui_fixtures() {
    use lagtrail_store::{AggRow, Level, Series};
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let t = 1_765_000_200_000;
    let agg = Series::Agg {
        level: Level::FiveMinutes,
        rows: vec![
            AggRow {
                monitor_id: 1,
                t,
                n: 30,
                lost: 1,
                errors: 0,
                p10: Some(10.5),
                p50: Some(12.25),
                p90: Some(20.0),
                max: Some(48.5),
            },
            AggRow {
                monitor_id: 1,
                t: t + 300_000,
                n: 2,
                lost: 2,
                errors: 0,
                p10: None,
                p50: None,
                p90: None,
                max: None,
            },
        ],
    };
    assert_eq!(
        hex(&series::encode(&agg)),
        include_str!("../../../ui/src/tabs/monitors/fixtures/series-agg.hex").trim()
    );
    let sample = |dt: i64, value_ms, status, late_ms| SampleRow {
        monitor_id: 1,
        t: t + dt,
        seq: 0,
        value_ms,
        status,
        late_ms,
        meta: None,
        network_id: None,
    };
    let raw = Series::Raw(vec![
        sample(0, Some(11.5), SampleStatus::Ok, 3),
        sample(5_000, None, SampleStatus::Timeout, 2),
        sample(10_000, Some(250.0), SampleStatus::Ok, 180),
    ]);
    assert_eq!(
        hex(&series::encode(&raw)),
        include_str!("../../../ui/src/tabs/monitors/fixtures/series-raw.hex").trim()
    );
}

#[test]
fn monitors_without_a_name_are_named_by_the_ui() {
    let (m, _rx) = service();
    let v = m.create(&input(json!({"kind": "publicIp"}))).unwrap();
    assert_eq!(v.name, "");
    // Saved before S16 (by the Tools tab, or unnamed by S15): the kind as the name.
    m.db.lock()
        .create_monitor(
            &NewMonitor {
                name: "tcp",
                kind: "tcp",
                config: r#"{"kind":"tcp","target":"192.0.2.1","port":443}"#,
                interval_ms: 10_000,
                enabled: false,
            },
            0,
        )
        .unwrap();
    let mut named = input(json!({"kind": "icmp", "target": "gateway"}));
    named.name = " Router ".into();
    m.create(&named).unwrap();
    let names: Vec<String> = m.list().unwrap().into_iter().map(|v| v.name).collect();
    assert_eq!(names, ["", "", "Router"]);
}

#[test]
fn a_template_creates_what_is_missing_all_or_nothing() {
    let (m, mut rx) = service();
    m.create(&input(json!({"kind": "icmp", "target": "gateway"})))
        .unwrap();
    let _ = rx.try_recv();
    let created = m.apply_template("basic", None, &[]).unwrap().created;
    // The gateway monitor is there already (same configuration).
    assert_eq!(created.len(), 3);
    assert!(created.iter().all(|v| v.enabled && v.name.is_empty()));
    let mut told = 0;
    while rx.try_recv().is_ok() {
        told += 1;
    }
    assert_eq!(told, 3);
    let again = m.apply_template("basic", None, &[]).unwrap();
    assert!(again.created.is_empty() && again.updated.is_empty());

    assert_eq!(
        m.apply_template("remoteWork", Some(""), &[])
            .unwrap_err()
            .detail
            .as_deref(),
        Some("target")
    );
    assert_eq!(
        m.apply_template("nope", None, &[]).unwrap_err().code,
        "monitor-not-found"
    );

    // Over the budget: nothing of the template is stored.
    let mut busy = input(json!({"kind": "icmp", "target": "192.0.2.1", "count": 10}));
    busy.interval_ms = Some(4_000); // 2.5 packets/s each
    for _ in 0..7 {
        m.create(&busy).unwrap();
    }
    busy.interval_ms = Some(10_000); // 1 packet/s: 19.2 in all
    m.create(&busy).unwrap();
    // The template's new monitors add about 1.6 packets/s; the ones it shares with "basic"
    // (same target, another interval) are not added again.
    let before = m.list().unwrap().len();
    assert_eq!(
        m.apply_template("ispComplaint", None, &[])
            .unwrap_err()
            .code,
        "monitor-over-budget"
    );
    assert_eq!(m.list().unwrap().len(), before);
}

#[test]
fn a_template_updates_only_the_existing_monitors_it_is_told_to() {
    let (m, mut rx) = service();
    let mut slow = input(json!({"kind": "icmp", "target": "gateway"}));
    slow.interval_ms = Some(30_000);
    slow.enabled = false;
    slow.name = "Router".into();
    let gateway = m.create(&slow).unwrap();
    let _ = rx.try_recv();

    let plan = m.template_plan("basic", None).unwrap();
    assert_eq!(plan.len(), 4);
    let matched: Vec<_> = plan.iter().filter_map(|p| p.existing.as_ref()).collect();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].id, gateway.id);
    let wanted = plan
        .iter()
        .find(|p| p.existing.is_some())
        .unwrap()
        .interval_ms;
    assert_ne!(wanted, 30_000);

    // Not asked to: the existing monitor keeps its settings.
    let result = m.apply_template("basic", None, &[]).unwrap();
    assert_eq!((result.created.len(), result.updated.len()), (3, 0));
    let kept = m
        .list()
        .unwrap()
        .into_iter()
        .find(|v| v.id == gateway.id)
        .unwrap();
    assert_eq!((kept.interval_ms, kept.enabled), (30_000, false));

    // Asked to: the template's interval, turned on, the name kept.
    while rx.try_recv().is_ok() {}
    let result = m
        .apply_template("basic", None, &[gateway.id, gateway.id])
        .unwrap();
    assert!(result.created.is_empty());
    assert_eq!(result.updated.len(), 1);
    let v = &result.updated[0];
    assert_eq!(
        (v.interval_ms, v.enabled, v.name.as_str()),
        (wanted as i64, true, "Router")
    );
    assert!(matches!(rx.try_recv(), Ok(Control::Upsert(_))));

    // A monitor the template does not contain cannot be updated through it.
    let other = m
        .create(&input(json!({"kind": "icmp", "target": "192.0.2.7"})))
        .unwrap();
    assert_eq!(
        m.apply_template("basic", None, &[other.id])
            .unwrap_err()
            .code,
        "monitor-not-found"
    );
}

#[test]
fn updating_through_a_template_is_checked_against_the_budget() {
    let (m, _rx) = service();
    let mut slow = input(json!({"kind": "icmp", "target": "gateway"}));
    slow.interval_ms = Some(60_000);
    let gateway = m.create(&slow).unwrap();
    m.apply_template("basic", None, &[]).unwrap();
    let mut busy = input(json!({"kind": "icmp", "target": "192.0.2.1", "count": 10}));
    busy.interval_ms = Some(4_000); // 2.5 packets/s each
    let mut enough = 0;
    while m.create(&busy).is_ok() {
        enough += 1;
    }
    assert!(enough > 0);
    // Then fill what is left with 1-minute pings (1/60 packet/s each).
    let mut tiny = input(json!({"kind": "icmp", "target": "192.0.2.2"}));
    tiny.interval_ms = Some(60_000);
    while m.create(&tiny).is_ok() {}
    let before = m.list().unwrap();
    // Bringing the 1-minute gateway ping to the template's interval no longer fits.
    assert_eq!(
        m.apply_template("basic", None, &[gateway.id])
            .unwrap_err()
            .code,
        "monitor-over-budget"
    );
    assert_eq!(m.list().unwrap(), before);
}

#[test]
fn the_status_says_when_the_data_is_synthetic() {
    let (m, _rx) = service();
    assert!(!m.status().unwrap().synthetic);
    super::seed::seed(&mut m.db.lock(), 1_765_000_000_000, 1).unwrap();
    assert!(m.status().unwrap().synthetic);
}

/// The exact JSON the Monitors tab sends (`editorForm.ts`, `inputFromForm`) deserializes and
/// validates: camelCase fields, `enabled` sent, only the kind's fields in `config`.
#[test]
fn the_ui_input_shape_is_accepted() {
    let (m, _rx) = service();
    let input: MonitorInput = serde_json::from_value(json!({
        "name": "",
        "intervalMs": 30_000,
        "config": {"kind": "dns", "server": "192.0.2.53", "name": "example.com",
            "recordType": "AAAA", "randomSubdomain": true},
        "enabled": false
    }))
    .unwrap();
    let v = m.create(&input).unwrap();
    assert_eq!((v.interval_ms, v.enabled), (30_000, false));
    let tcp: MonitorInput = serde_json::from_value(json!({
        "name": "Office",
        "intervalMs": 10_000,
        "config": {"kind": "tcp", "target": "example.com", "port": 8443},
        "enabled": true
    }))
    .unwrap();
    assert_eq!(m.update(v.id, &tcp).unwrap().name, "Office");
}
