//! Tests of the alert hysteresis (S17, ADR 022). Synthetic data only.

use super::*;
use lagtrail_store::{NewAlertRule, NewMonitor};

const T0: i64 = 1_700_000_000_000 - 1_700_000_000_000 % 3_600_000; // on the hour
const MIN: i64 = MINUTE_MS;

fn failures(trigger: u32, clear: u32) -> Rule {
    Rule::new("failures", 5.0, trigger, clear).unwrap()
}

/// Runs the state machine over minute values and returns the transitions.
fn run(rule: &Rule, values: &[Option<f64>]) -> Vec<Transition> {
    let mut state = AlertState::default();
    values
        .iter()
        .enumerate()
        .filter_map(|(i, v)| state.step(rule, T0 + i as i64 * MIN, *v))
        .collect()
}

fn raises(transitions: &[Transition]) -> usize {
    transitions
        .iter()
        .filter(|t| matches!(t, Transition::Raised { .. }))
        .count()
}

#[test]
fn a_single_spike_never_raises() {
    // One bad minute (one lost probe of six = 16.7 %) every 7 minutes for a day.
    let values: Vec<Option<f64>> = (0..1440)
        .map(|i| Some(if i % 7 == 3 { 16.7 } else { 0.0 }))
        .collect();
    assert!(run(&failures(3, 5), &values).is_empty());
    assert!(run(&failures(2, 5), &values).is_empty());
    // Without hysteresis every spike is an alert and a clear.
    let naive = run(&failures(1, 1), &values);
    assert_eq!(raises(&naive), 206);
    assert_eq!(naive.len(), 2 * 206);
}

#[test]
fn a_sustained_problem_raises_once_at_the_trigger_and_clears_after_the_clear_minutes() {
    let mut values = vec![Some(0.0); 10];
    values.extend(vec![Some(50.0); 12]); // minutes 10–21
    values.extend(vec![Some(0.0); 10]);
    let t = run(&failures(3, 5), &values);
    assert_eq!(
        t,
        vec![
            Transition::Raised {
                start: T0 + 10 * MIN,
                at: T0 + 13 * MIN,
                peak: 50.0
            },
            Transition::Cleared {
                start: T0 + 10 * MIN,
                end: T0 + 22 * MIN,
                at: T0 + 27 * MIN,
                peak: 50.0
            },
        ]
    );
}

#[test]
fn values_around_the_threshold_do_not_flap() {
    // A problem that comes and goes: bad, bad, bad, then alternating good and bad for an hour.
    let mut values = vec![Some(20.0); 3];
    values.extend((0..60).map(|i| Some(if i % 2 == 0 { 0.0 } else { 20.0 })));
    values.extend(vec![Some(0.0); 5]);
    let t = run(&failures(3, 5), &values);
    // One alert, kept through the alternation, cleared once after 5 good minutes.
    assert_eq!(raises(&t), 1);
    assert_eq!(t.len(), 2);
    assert!(matches!(t[1], Transition::Cleared { end, .. } if end == T0 + 63 * MIN));
    // The same values without hysteresis: an alert every other minute.
    assert_eq!(raises(&run(&failures(1, 1), &values)), 31);
}

#[test]
fn the_threshold_is_exclusive_and_pending_resets_on_a_good_minute() {
    let rule = failures(3, 5);
    let values = [
        Some(5.0),
        Some(6.0),
        Some(6.0),
        Some(0.0),
        Some(6.0),
        Some(6.0),
    ];
    assert!(run(&rule, &values).is_empty());
}

#[test]
fn minutes_without_measurements_freeze_the_state() {
    let rule = failures(3, 3);
    // Two bad minutes, a sleep of 30 minutes, then one bad minute: raised at the third.
    let mut values = vec![Some(40.0), Some(40.0)];
    values.extend(vec![None; 30]);
    values.push(Some(40.0));
    let t = run(&rule, &values);
    assert_eq!(raises(&t), 1);
    // While raised, a sleep neither clears nor keeps counting good minutes.
    let mut values = vec![Some(40.0); 3];
    values.extend([Some(0.0), Some(0.0), None, None, None, Some(40.0)]);
    let t = run(&rule, &values);
    assert_eq!(t.len(), 1, "{t:?}");
}

#[test]
fn metrics_of_a_minute() {
    let sample = |status: SampleStatus, value: Option<f64>, late_ms: u32| SampleRow {
        monitor_id: 1,
        t: T0,
        seq: 0,
        value_ms: value,
        status,
        late_ms,
        meta: None,
        network_id: None,
    };
    let rows = [
        sample(SampleStatus::Ok, Some(10.0), 0),
        sample(SampleStatus::Ok, Some(20.0), 0),
        sample(SampleStatus::Ok, Some(30.0), 0),
        // A stalled tick: not latency evidence.
        sample(SampleStatus::Ok, Some(900.0), 500),
        sample(SampleStatus::Timeout, None, 0),
        // Skipped and blocked probes measured nothing.
        sample(SampleStatus::Skipped, None, 0),
        sample(SampleStatus::Blocked, None, 0),
    ];
    let refs: Vec<&SampleRow> = rows.iter().collect();
    assert_eq!(Metric::Failures.value(&refs), Some(20.0));
    assert_eq!(Metric::LatencyP50.value(&refs), Some(20.0));
    assert_eq!(Metric::LatencyP95.value(&refs), Some(29.0));
    assert_eq!(Metric::Failures.value(&refs[5..]), None);
    assert_eq!(Metric::LatencyP50.value(&refs[4..]), None);
}

#[test]
fn rules_are_checked() {
    assert!(Rule::new("failures", 5.0, 3, 5).is_ok());
    assert_eq!(Rule::new("rssi", 5.0, 3, 5), Err(RuleError::Metric));
    assert_eq!(
        Rule::new("failures", 100.0, 3, 5),
        Err(RuleError::Threshold)
    );
    assert_eq!(Rule::new("failures", -1.0, 3, 5), Err(RuleError::Threshold));
    assert_eq!(
        Rule::new("latency-p95", f64::NAN, 3, 5),
        Err(RuleError::Threshold)
    );
    assert!(Rule::new("latency-p95", 200.0, 1, 1).is_ok());
    assert_eq!(Rule::new("failures", 5.0, 0, 5), Err(RuleError::Minutes));
    assert_eq!(Rule::new("failures", 5.0, 3, 121), Err(RuleError::Minutes));
}

#[test]
fn the_wifi_signal_is_bad_below_its_threshold() {
    let rule = Rule::new("signal-p50", -75.0, 3, 2).unwrap();
    let t = run(
        &rule,
        &[
            Some(-60.0),
            Some(-78.0),
            Some(-80.0),
            Some(-83.0),
            Some(-79.0),
            // The threshold itself is not bad.
            Some(-75.0),
            Some(-70.0),
        ],
    );
    assert_eq!(
        t,
        vec![
            Transition::Raised {
                start: T0 + MIN,
                at: T0 + 4 * MIN,
                peak: -83.0
            },
            Transition::Cleared {
                start: T0 + MIN,
                end: T0 + 5 * MIN,
                at: T0 + 7 * MIN,
                peak: -83.0
            },
        ]
    );
    // The median RSSI of a minute; skipped samples (Wi-Fi off) measure nothing.
    let sample = |status: SampleStatus, value: Option<f64>| SampleRow {
        monitor_id: 1,
        t: T0,
        seq: 0,
        value_ms: value,
        status,
        late_ms: 0,
        meta: None,
        network_id: None,
    };
    let rows = [
        sample(SampleStatus::Ok, Some(-70.0)),
        sample(SampleStatus::Ok, Some(-76.0)),
        sample(SampleStatus::Ok, Some(-80.0)),
        sample(SampleStatus::Skipped, None),
    ];
    let refs: Vec<&SampleRow> = rows.iter().collect();
    assert_eq!(Metric::SignalP50.value(&refs), Some(-76.0));
    assert_eq!(Metric::SignalP50.value(&refs[3..]), None);

    // Thresholds are dBm, and the signal fits Wi-Fi monitors only.
    assert_eq!(
        Rule::new("signal-p50", 5.0, 3, 5),
        Err(RuleError::Threshold)
    );
    assert_eq!(
        Rule::new("signal-p50", -121.0, 3, 5),
        Err(RuleError::Threshold)
    );
    assert!(Metric::SignalP50.fits("wifi"));
    assert!(!Metric::SignalP50.fits("icmp"));
    assert!(!Metric::LatencyP50.fits("wifi"));
    assert!(!Metric::Failures.fits("wifi"));
    assert!(Metric::Failures.fits("icmp"));
}

// ---- evaluate() on a store -------------------------------------------------------------

fn store_with_rule(trigger: u32, clear: u32) -> (Store, MonitorId, AlertRuleId) {
    let store = Store::open_in_memory().unwrap();
    let m = store
        .create_monitor(
            &NewMonitor {
                name: "",
                kind: "dns",
                config: r#"{"kind":"dns","server":"192.168.50.1","name":"example.com"}"#,
                interval_ms: 10_000,
                enabled: true,
            },
            T0,
        )
        .unwrap();
    let r = store
        .create_alert_rule(
            &NewAlertRule {
                monitor_id: m.id,
                metric: "failures",
                threshold: 5.0,
                trigger_min: trigger,
                clear_min: clear,
                notify: true,
                diagnose: true,
                enabled: true,
            },
            T0,
            T0,
        )
        .unwrap();
    (store, m.id, r.id)
}

/// Six probes a minute from `from` for `minutes`; `lost(minute, probe)` says which time out.
fn probes(
    store: &mut Store,
    monitor: MonitorId,
    from: i64,
    minutes: i64,
    lost: impl Fn(i64, i64) -> bool,
) {
    let mut rows = Vec::new();
    for m in 0..minutes {
        for p in 0..6 {
            let t = from + m * MIN + p * 10_000;
            let l = lost((t - T0) / MIN, p);
            rows.push(SampleRow {
                monitor_id: monitor,
                t,
                seq: 0,
                value_ms: (!l).then_some(15.0),
                status: if l {
                    SampleStatus::Timeout
                } else {
                    SampleStatus::Ok
                },
                late_ms: 0,
                meta: None,
                network_id: None,
            });
        }
    }
    store.insert_samples(&rows).unwrap();
}

#[test]
fn evaluate_writes_one_alert_for_a_burst_and_closes_it() {
    let (mut store, m, rule) = store_with_rule(3, 5);
    // An hour with a single lost probe every 10 minutes and a 12-minute burst at minute 30.
    probes(&mut store, m, T0, 60, |minute, p| {
        (minute % 10 == 4 && p == 0) || ((30..42).contains(&minute) && p < 4)
    });
    // Evaluated in passes, as the writer does once a minute.
    let mut notices = Vec::new();
    for pass in 1..=61 {
        notices.extend(evaluate(&store, T0 + pass * MIN + SETTLE_MS).unwrap());
    }
    assert_eq!(notices.len(), 2, "{notices:?}");
    assert!(notices[0].raised && notices[0].diagnose && notices[0].notify);
    assert_eq!(notices[0].start, T0 + 30 * MIN);
    assert!(!notices[1].raised && !notices[1].diagnose);
    // The burst ends at minute 42, but the single lost probe of minute 44 falls into the clear
    // minutes: the alert stays on and ends at minute 45 instead of flapping.
    assert_eq!(notices[1].end, Some(T0 + 45 * MIN));
    let alerts = store.alerts_overlapping(T0, T0 + 2 * 3_600_000).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].t, T0 + 30 * MIN);
    let data: serde_json::Value = serde_json::from_str(alerts[0].data.as_deref().unwrap()).unwrap();
    assert_eq!(data["end"], json!(T0 + 45 * MIN));
    assert_eq!(data["metric"], json!("failures"));
    assert!((data["peak"].as_f64().unwrap() - 66.666).abs() < 0.01);
    let row = store.alert_rule(rule).unwrap().unwrap();
    assert_eq!(row.state.phase, "ok");
    assert_eq!(row.state.evaluated_to, Some(T0 + 61 * MIN));
}

#[test]
fn a_pending_streak_and_a_raised_alert_survive_a_restart() {
    let (mut store, m, rule) = store_with_rule(3, 3);
    probes(&mut store, m, T0, 2, |_, p| p < 3);
    // Two bad minutes evaluated, then the "app" stops: the state is in the database.
    assert!(
        evaluate(&store, T0 + 2 * MIN + SETTLE_MS)
            .unwrap()
            .is_empty()
    );
    let row = store.alert_rule(rule).unwrap().unwrap();
    assert_eq!((row.state.phase.as_str(), row.state.streak), ("pending", 2));
    // Restarted: a third bad minute raises.
    probes(&mut store, m, T0 + 2 * MIN, 1, |_, p| p < 3);
    let n = evaluate(&store, T0 + 3 * MIN + SETTLE_MS).unwrap();
    assert_eq!(n.len(), 1);
    assert!(n[0].raised);
    assert_eq!(n[0].start, T0);
    // The app stops again for an hour; the alert is still open afterwards and nothing is
    // measured in between, so nothing changes.
    assert!(evaluate(&store, T0 + 63 * MIN).unwrap().is_empty());
    let row = store.alert_rule(rule).unwrap().unwrap();
    assert_eq!(row.state.phase, "raised");
    assert_eq!(
        store
            .alerts_overlapping(T0 + 60 * MIN, T0 + 70 * MIN)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn turning_a_monitor_off_closes_its_alert() {
    let (mut store, m, rule) = store_with_rule(1, 3);
    probes(&mut store, m, T0, 1, |_, _| true);
    assert_eq!(evaluate(&store, T0 + MIN + SETTLE_MS).unwrap().len(), 1);
    store.set_monitor_enabled(m, false, T0 + 2 * MIN).unwrap();
    let n = evaluate(&store, T0 + 3 * MIN).unwrap();
    assert_eq!(n.len(), 1);
    assert!(!n[0].raised && !n[0].notify);
    assert_eq!(store.alert_rule(rule).unwrap().unwrap().state.phase, "ok");
    let alert = &store.alerts_overlapping(T0, T0 + 10 * MIN).unwrap()[0];
    assert!(
        alert
            .data
            .as_deref()
            .unwrap()
            .contains(r#""closedBy":"disabled""#)
    );
    // Nothing more to close.
    assert!(evaluate(&store, T0 + 4 * MIN).unwrap().is_empty());
}
