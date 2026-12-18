//! Tests of alert rules, events, annotations and availability (S17). Synthetic data only.

use super::*;

const T0: i64 = 1_700_000_000_000 - 1_700_000_000_000 % 3_600_000; // on the hour
const MIN: i64 = 60_000;
const HOUR: i64 = 3_600_000;

fn store_with_monitor() -> (Store, MonitorId) {
    let store = Store::open_in_memory().unwrap();
    let m = store
        .create_monitor(
            &NewMonitor {
                name: "DNS routera",
                kind: "dns",
                config: r#"{"kind":"dns","server":"192.168.50.1","name":"example.com"}"#,
                interval_ms: 10_000,
                enabled: true,
            },
            T0,
        )
        .unwrap();
    (store, m.id)
}

fn rule(monitor_id: MonitorId) -> NewAlertRule<'static> {
    NewAlertRule {
        monitor_id,
        metric: "failures",
        threshold: 5.0,
        trigger_min: 3,
        clear_min: 5,
        notify: true,
        diagnose: false,
        enabled: true,
    }
}

#[test]
fn the_schema_includes_version_three() {
    // Later sessions add migrations (S22: 4); this one only needs S17's.
    let store = Store::open_in_memory().unwrap();
    assert!(store.schema_version().unwrap() >= 3);
}

#[test]
fn alert_rules_keep_their_settings_and_state_and_go_with_their_monitor() {
    let (store, id) = store_with_monitor();
    let r = store.create_alert_rule(&rule(id), T0, T0).unwrap();
    assert_eq!(r.metric, "failures");
    assert_eq!((r.trigger_min, r.clear_min), (3, 5));
    assert_eq!(r.state.phase, "ok");
    assert_eq!(r.state.evaluated_to, Some(T0));

    let event = store
        .insert_event(T0 + MIN, ALERT_EVENT, Some(r#"{"ruleId":1}"#), None)
        .unwrap();
    let state = AlertStateRow {
        phase: "raised".into(),
        since: Some(T0 + MIN),
        streak: 0,
        peak: Some(50.0),
        clean_since: None,
        event_id: Some(event),
        evaluated_to: Some(T0 + 4 * MIN),
    };
    assert!(store.save_alert_state(r.id, &state).unwrap());
    assert_eq!(store.alert_rule(r.id).unwrap().unwrap().state, state);

    // A change of settings resets the state.
    let mut changed = rule(id);
    changed.threshold = 10.0;
    let r2 = store
        .update_alert_rule(r.id, &changed, T0 + 5 * MIN, T0 + 5 * MIN)
        .unwrap()
        .unwrap();
    assert_eq!(r2.threshold, 10.0);
    assert_eq!(r2.state.phase, "ok");
    assert_eq!(r2.state.event_id, None);
    assert_eq!(r2.state.evaluated_to, Some(T0 + 5 * MIN));

    store.delete_monitor(id).unwrap();
    assert!(store.alert_rules().unwrap().is_empty());
    // The alert stays on the timeline.
    assert!(store.event(event).unwrap().is_some());
}

#[test]
fn alerts_overlapping_a_range_include_open_ones() {
    let store = Store::open_in_memory().unwrap();
    let closed = store
        .insert_event(
            T0,
            ALERT_EVENT,
            Some(&format!(r#"{{"end":{}}}"#, T0 + HOUR)),
            None,
        )
        .unwrap();
    let open = store
        .insert_event(T0 + 3 * HOUR, ALERT_EVENT, Some("{}"), None)
        .unwrap();
    store.insert_event(T0, "other", None, None).unwrap();
    let ids = |from, to| -> Vec<EventId> {
        store
            .alerts_overlapping(from, to)
            .unwrap()
            .iter()
            .map(|e| e.id)
            .collect()
    };
    assert_eq!(ids(T0 + 30 * MIN, T0 + 2 * HOUR), vec![closed]);
    assert_eq!(ids(T0 + 2 * HOUR, T0 + 10 * HOUR), vec![open]);
    assert_eq!(ids(T0 - HOUR, T0 + 10 * HOUR), vec![closed, open]);
    assert!(ids(T0 - 2 * HOUR, T0 - HOUR).is_empty());
    assert!(
        store
            .set_event_data(open, &format!(r#"{{"end":{}}}"#, T0 + 4 * HOUR))
            .unwrap()
    );
    assert!(ids(T0 + 5 * HOUR, T0 + 10 * HOUR).is_empty());
    assert_eq!(store.events("other", T0, T0 + 1).unwrap().len(), 1);
}

#[test]
fn annotations_keep_polish_text_and_overlap_ranges() {
    let store = Store::open_in_memory().unwrap();
    let a = store
        .add_annotation(
            &NewAnnotation {
                t: T0,
                end: Some(T0 + 2 * HOUR),
                text: "Wizyta technika: wymiana gniazdka, zażółć gęślą jaźń",
                network_id: None,
            },
            T0,
        )
        .unwrap();
    assert_eq!(
        a.text,
        "Wizyta technika: wymiana gniazdka, zażółć gęślą jaźń"
    );
    let b = store
        .add_annotation(
            &NewAnnotation {
                t: T0 + 5 * HOUR,
                // An end before the start is dropped.
                end: Some(T0),
                text: "Restart routera",
                network_id: None,
            },
            T0,
        )
        .unwrap();
    assert_eq!(b.end, None);
    let in_range = |from, to| -> Vec<AnnotationId> {
        store
            .annotations(from, to)
            .unwrap()
            .iter()
            .map(|a| a.id)
            .collect()
    };
    assert_eq!(in_range(T0 + HOUR, T0 + 3 * HOUR), vec![a.id]);
    assert_eq!(in_range(T0, T0 + 6 * HOUR), vec![a.id, b.id]);
    let edited = store
        .update_annotation(
            b.id,
            &NewAnnotation {
                t: T0 + 6 * HOUR,
                end: None,
                text: "Restart routera (2)",
                network_id: None,
            },
            T0 + HOUR,
        )
        .unwrap()
        .unwrap();
    assert_eq!((edited.t, edited.updated), (T0 + 6 * HOUR, T0 + HOUR));
    assert!(store.delete_annotation(a.id).unwrap());
    assert!(!store.delete_annotation(a.id).unwrap());
    assert_eq!(in_range(T0, T0 + 10 * HOUR), vec![b.id]);
}

#[test]
fn availability_sums_monitors_per_hour_and_leaves_unmeasured_hours_out() {
    let (mut store, a) = store_with_monitor();
    let b = store
        .create_monitor(
            &NewMonitor {
                name: "",
                kind: "icmp",
                config: r#"{"kind":"icmp","target":"192.0.2.1"}"#,
                interval_ms: 60_000,
                enabled: true,
            },
            T0,
        )
        .unwrap()
        .id;
    let mut rows = Vec::new();
    // Hour 0: `a` answers 6 of 6 probes in each minute but one, which loses 3.
    for m in 0..60 {
        for s in 0..6 {
            let lost = m == 10 && s < 3;
            rows.push(SampleRow {
                monitor_id: a,
                t: T0 + m * MIN + s * 10_000,
                seq: 0,
                value_ms: (!lost).then_some(12.0),
                status: if lost {
                    SampleStatus::Timeout
                } else {
                    SampleStatus::Ok
                },
                late_ms: 0,
                meta: None,
                network_id: None,
            });
        }
        // `b` fails every probe of hour 0.
        rows.push(SampleRow {
            monitor_id: b,
            t: T0 + m * MIN,
            seq: 0,
            value_ms: None,
            status: SampleStatus::Error,
            late_ms: 0,
            meta: None,
            network_id: None,
        });
    }
    // Hour 1: nothing (a sleep). Hour 2: one skipped probe only, which measured nothing.
    rows.push(SampleRow {
        monitor_id: a,
        t: T0 + 2 * HOUR,
        seq: 0,
        value_ms: None,
        status: SampleStatus::Skipped,
        late_ms: 0,
        meta: None,
        network_id: None,
    });
    store.insert_samples(&rows).unwrap();
    // Hour 0 aggregated, the rest computed on the fly.
    store.aggregate(T0 + HOUR).unwrap();

    let only_a = store.availability(&[a], T0, T0 + 3 * HOUR).unwrap();
    assert_eq!(
        only_a,
        vec![HourAvailability {
            t: T0,
            measured: 360,
            failed: 3
        }]
    );
    let both = store.availability(&[a, b], T0, T0 + 3 * HOUR).unwrap();
    assert_eq!(both.len(), 1);
    assert_eq!((both[0].measured, both[0].failed), (420, 63));
}
