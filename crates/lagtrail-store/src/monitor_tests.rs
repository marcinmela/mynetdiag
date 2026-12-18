//! Tests of monitors, samples, gaps, aggregates, retention and series (S15). Synthetic data only.

use super::*;

const T0: i64 = 1_700_000_000_000 - 1_700_000_000_000 % 3_600_000; // on the hour
const MIN: i64 = 60_000;

fn store_with_monitor(interval_ms: i64) -> (Store, MonitorId) {
    let store = Store::open_in_memory().unwrap();
    let m = store
        .create_monitor(
            &NewMonitor {
                name: "Internet",
                kind: "icmp",
                config: r#"{"kind":"icmp","target":"192.0.2.1"}"#,
                interval_ms,
                enabled: true,
            },
            T0,
        )
        .unwrap();
    (store, m.id)
}

fn sample(monitor_id: MonitorId, t: i64, status: SampleStatus, value: f64) -> SampleRow {
    SampleRow {
        monitor_id,
        t,
        seq: 0,
        value_ms: (status == SampleStatus::Ok).then_some(value),
        status,
        late_ms: 1,
        meta: None,
        network_id: None,
    }
}

#[test]
fn monitors_are_created_updated_disabled_and_deleted_with_their_samples() {
    let (mut store, id) = store_with_monitor(5_000);
    let m = store.monitor(id).unwrap().unwrap();
    assert_eq!(
        (m.name.as_str(), m.created, m.enabled),
        ("Internet", T0, true)
    );
    let updated = store
        .update_monitor(
            id,
            &NewMonitor {
                name: "Gateway",
                kind: "icmp",
                config: r#"{"kind":"icmp","target":"gateway"}"#,
                interval_ms: 10_000,
                enabled: true,
            },
            T0 + 1,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            updated.name.as_str(),
            updated.interval_ms,
            updated.created,
            updated.updated
        ),
        ("Gateway", 10_000, T0, T0 + 1)
    );
    assert!(store.set_monitor_enabled(id, false, T0 + 2).unwrap());
    assert!(!store.monitor(id).unwrap().unwrap().enabled);
    assert!(
        store
            .update_monitor(
                99,
                &NewMonitor {
                    name: "x",
                    kind: "icmp",
                    config: "{}",
                    interval_ms: 1,
                    enabled: true
                },
                0
            )
            .unwrap()
            .is_none()
    );

    store
        .insert_samples(&[sample(id, T0, SampleStatus::Ok, 12.0)])
        .unwrap();
    store.aggregate(T0 + 10 * MIN).unwrap();
    assert!(store.counts().unwrap().agg_1m > 0);
    assert!(store.delete_monitor(id).unwrap());
    let counts = store.counts().unwrap();
    assert_eq!((counts.monitors, counts.samples, counts.agg_1m), (0, 0, 0));
}

#[test]
fn samples_round_trip_and_the_latest_of_each_monitor_is_found() {
    let (mut store, id) = store_with_monitor(5_000);
    let mut s = sample(id, T0, SampleStatus::Error, 0.0);
    s.meta = Some(r#"{"error":"host_unreachable"}"#.into());
    s.late_ms = 150;
    let rows = vec![s, sample(id, T0 + 5_000, SampleStatus::Ok, 11.5)];
    store.insert_samples(&rows).unwrap();
    assert_eq!(store.samples(id, T0, T0 + 10_000).unwrap(), rows);
    assert!(rows[0].stalled());
    let latest = store.latest_samples().unwrap();
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0].t, T0 + 5_000);
}

#[test]
fn quantiles_interpolate_between_ranks() {
    let v = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0];
    assert_eq!(aggregate::quantile(&v, 0.5), Some(6.0));
    assert_eq!(aggregate::quantile(&v, 0.1), Some(2.0));
    assert_eq!(aggregate::quantile(&v, 0.9), Some(10.0));
    assert_eq!(aggregate::quantile(&[4.0, 8.0], 0.5), Some(6.0));
    assert_eq!(aggregate::quantile(&[], 0.5), None);
}

#[test]
fn a_bucket_counts_loss_and_errors_and_leaves_stalled_ticks_out_of_the_percentiles() {
    let mut samples = vec![
        sample(1, T0, SampleStatus::Ok, 10.0),
        sample(1, T0 + 1, SampleStatus::Ok, 20.0),
        sample(1, T0 + 2, SampleStatus::Timeout, 0.0),
        sample(1, T0 + 3, SampleStatus::Error, 0.0),
        sample(1, T0 + 4, SampleStatus::Skipped, 0.0),
        sample(1, T0 + 5, SampleStatus::Ok, 900.0),
    ];
    samples[5].late_ms = 400; // a stalled tick: its 900 ms is not latency evidence
    let b = aggregate::bucket(1, T0, &samples).unwrap();
    assert_eq!((b.n, b.lost, b.errors), (5, 1, 1));
    assert_eq!((b.p50, b.max), (Some(15.0), Some(20.0)));
    // Only skipped samples: nothing measured, no bucket (it reads as a gap).
    assert!(aggregate::bucket(1, T0, &samples[4..5]).is_none());
}

#[test]
fn aggregation_fills_every_level_and_picks_up_late_samples() {
    let (mut store, id) = store_with_monitor(10_000);
    // Two hours at 10 s, with 1 in 20 lost.
    let rows: Vec<SampleRow> = (0..720)
        .map(|i| {
            let status = if i % 20 == 0 {
                SampleStatus::Timeout
            } else {
                SampleStatus::Ok
            };
            sample(id, T0 + i * 10_000, status, 10.0 + (i % 7) as f64)
        })
        .collect();
    store.insert_samples(&rows).unwrap();
    store.aggregate(T0 + 2 * 60 * MIN).unwrap();
    let m1 = store
        .aggregates(Level::Minute, id, T0, T0 + 120 * MIN)
        .unwrap();
    let m5 = store
        .aggregates(Level::FiveMinutes, id, T0, T0 + 120 * MIN)
        .unwrap();
    let h1 = store
        .aggregates(Level::Hour, id, T0, T0 + 120 * MIN)
        .unwrap();
    assert_eq!((m1.len(), m5.len(), h1.len()), (120, 24, 2));
    assert_eq!(h1[0].n, 360);
    assert_eq!(h1[0].lost, 18);
    assert_eq!(m1.iter().map(|r| r.n).sum::<u32>(), 720);

    // A flow test stored when it ends, 3 minutes after its start, lands in its bucket.
    let late = sample(id, T0 + 119 * MIN + 5_000, SampleStatus::Ok, 50.0);
    store.insert_samples(&[late]).unwrap();
    store.aggregate(T0 + 122 * MIN).unwrap();
    let last = store
        .aggregates(Level::Minute, id, T0 + 119 * MIN, T0 + 120 * MIN)
        .unwrap();
    assert_eq!(last[0].n, 7);
    assert_eq!(last[0].max, Some(50.0));
}

#[test]
fn retention_keeps_raw_samples_until_every_level_has_them() {
    let (mut store, id) = store_with_monitor(60_000);
    let day = 24 * 60 * MIN;
    let rows: Vec<SampleRow> = (0..20 * 24)
        .map(|h| sample(id, T0 + h * 60 * MIN, SampleStatus::Ok, 10.0))
        .collect();
    store.insert_samples(&rows).unwrap();
    let now = T0 + 20 * day;
    // Not aggregated yet: nothing raw is deleted.
    let r = store.apply_retention(now, &Retention::default()).unwrap();
    assert_eq!(r.samples, 0);
    store.aggregate(now).unwrap();
    let r = store.apply_retention(now, &Retention::default()).unwrap();
    assert_eq!(r.samples, 6 * 24);
    assert_eq!(store.counts().unwrap().samples, 14 * 24);
    // Hourly buckets stay for every hour.
    assert_eq!(store.counts().unwrap().agg_1h, 20 * 24);
    let short = Retention {
        minute_ms: Some(day),
        ..Retention::default()
    };
    let r = store.apply_retention(now, &short).unwrap();
    assert_eq!(r.buckets, 19 * 24);
}

#[test]
fn resolution_follows_the_limits_of_adr_006() {
    let l = SeriesLimits::default();
    let hour = 60 * MIN;
    let day = 24 * hour;
    let r = |interval, span| choose_resolution(interval, 1, 0, span, &l);
    // A 10 s monitor: raw up to ~1 day, then 5-minute buckets up to a week, hourly beyond.
    assert_eq!(r(10_000, day), Resolution::Raw);
    assert_eq!(r(10_000, 2 * day), Resolution::Agg(Level::FiveMinutes));
    assert_eq!(r(10_000, 7 * day), Resolution::Agg(Level::FiveMinutes));
    assert_eq!(r(10_000, 30 * day), Resolution::Agg(Level::Hour));
    // A 1 s monitor: raw up to ~3 hours, 1-minute buckets up to 2 days.
    assert_eq!(r(1_000, 2 * hour), Resolution::Raw);
    assert_eq!(r(1_000, 2 * day), Resolution::Agg(Level::Minute));
    assert_eq!(r(1_000, 7 * day), Resolution::Agg(Level::FiveMinutes));
    // An hourly monitor stays raw for years.
    assert_eq!(r(3_600_000, 365 * day), Resolution::Raw);
}

#[test]
fn series_end_with_buckets_computed_on_the_fly() {
    let (mut store, id) = store_with_monitor(10_000);
    let rows: Vec<SampleRow> = (0..60)
        .map(|i| sample(id, T0 + i * 10_000, SampleStatus::Ok, 10.0))
        .collect();
    store.insert_samples(&rows).unwrap();
    store.aggregate(T0 + 5 * MIN).unwrap(); // the first 5 minutes are stored
    let Series::Agg { level, rows } = store
        .series(id, T0, T0 + 10 * MIN, Resolution::Agg(Level::Minute))
        .unwrap()
    else {
        panic!("aggregates expected");
    };
    assert_eq!(level, Level::Minute);
    assert_eq!(rows.len(), 10);
    assert!(rows.iter().all(|r| r.n == 6));
    let Series::Raw(raw) = store.series(id, T0, T0 + MIN, Resolution::Raw).unwrap() else {
        panic!("raw expected");
    };
    assert_eq!(raw.len(), 6);
}

#[test]
fn gaps_open_close_and_overlap_a_range() {
    let store = Store::open_in_memory().unwrap();
    let sleep = store
        .insert_gap(T0, T0 + 60 * MIN, GapReason::Sleep)
        .unwrap();
    let open = store
        .open_gap(T0 + 90 * MIN, GapReason::NetworkChange)
        .unwrap();
    assert_ne!(sleep, open);
    let all = store.gaps(T0 - MIN, T0 + 200 * MIN).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].end, None);
    assert_eq!(store.gaps(T0 + 61 * MIN, T0 + 89 * MIN).unwrap().len(), 0);
    assert_eq!(
        store.gaps(T0 + 30 * MIN, T0 + 31 * MIN).unwrap()[0].reason,
        GapReason::Sleep
    );
    assert!(store.close_gap(open, T0 + 91 * MIN).unwrap());
    assert!(!store.close_gap(open, T0 + 99 * MIN).unwrap());
    store.open_gap(T0 + 100 * MIN, GapReason::Metered).unwrap();
    assert_eq!(store.close_open_gaps(T0 + 101 * MIN).unwrap(), 1);
    assert!(
        store
            .gaps(0, i64::MAX)
            .unwrap()
            .iter()
            .all(|g| g.end.is_some())
    );
    for reason in [
        GapReason::Sleep,
        GapReason::NetworkChange,
        GapReason::Metered,
        GapReason::Paused,
        GapReason::NotRunning,
        GapReason::Offline,
        GapReason::Load,
    ] {
        assert_eq!(GapReason::parse(reason.as_str()), Some(reason));
    }
}

#[test]
fn networks_are_listed_oldest_first_and_marked_as_seen() {
    let store = Store::open_in_memory().unwrap();
    let a = store.insert_seen_network(r#"{"a":1}"#, T0).unwrap();
    let b = store.insert_seen_network(r#"{"b":1}"#, T0 + 1).unwrap();
    assert_ne!(a, b);
    assert!(store.network_seen(a, r#"{"a":2}"#, T0 + 5).unwrap());
    assert!(!store.network_seen(99, "{}", T0).unwrap());
    assert_eq!(
        store.network_fingerprints().unwrap(),
        [(a, r#"{"a":2}"#.to_owned()), (b, r#"{"b":1}"#.to_owned())]
    );
    assert_eq!(store.counts().unwrap().networks, 2);
    store.kv_set("k", "1").unwrap();
    store.kv_set("k", "2").unwrap();
    assert_eq!(store.kv_get("k").unwrap().as_deref(), Some("2"));
}
