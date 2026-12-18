//! The Wi-Fi part of the synthetic week (`--monitors-seed-week`; S20, ADR 025). Never real data:
//! the access points are RFC 7042 addresses, and the values come from the seed's generator.
//!
//! One Wi-Fi monitor every 10 s: a signal around −58 dBm that worsens in the evenings, the
//! computer roaming to a second access point (channel 149) every evening and back in the morning,
//! one hour of weak signal on the second day, a −75 dBm signal alert rule (not replayed, so it
//! raises nothing in the synthetic database), and a short disconnect a day.
//! Samples skip the seed's gaps, like the other monitors.

use lagtrail_core::monitor::MonitorConfig;
use lagtrail_store::{MonitorId, NewAlertRule, NewMonitor, SampleRow, SampleStatus, Store};

/// The two access points of the synthetic home (RFC 7042).
pub const ACCESS_POINTS: [&str; 2] = ["00:00:5e:00:53:10", "00:00:5e:00:53:11"];

const SECOND: i64 = 1_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const INTERVAL: i64 = 10 * SECOND;

/// splitmix64, as the rest of the seed.
struct Rng(u64);

impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Creates the Wi-Fi monitor and fills `[from, now)` with its samples, outside `gaps`. Returns
/// the monitor and the number of samples.
pub fn seed(
    store: &mut Store,
    from: i64,
    now: i64,
    created: i64,
    gaps: &[(i64, i64)],
) -> lagtrail_store::Result<(MonitorId, u64)> {
    let config = MonitorConfig::from_json(r#"{"kind":"wifi"}"#).expect("a valid config");
    let monitor = store.create_monitor(
        &NewMonitor {
            name: "",
            kind: config.kind(),
            config: &config.to_json(),
            interval_ms: INTERVAL,
            enabled: true,
        },
        created,
    )?;
    store.create_alert_rule(
        &NewAlertRule {
            monitor_id: monitor.id,
            metric: "signal-p50",
            threshold: -75.0,
            trigger_min: 3,
            clear_min: 5,
            notify: true,
            diagnose: false,
            enabled: true,
        },
        created,
        created.div_euclid(MINUTE) * MINUTE,
    )?;
    let weak = (from + DAY + 10 * HOUR, from + DAY + 11 * HOUR);
    let mut rng = Rng(0x5EED_0020);
    let mut rows = Vec::new();
    let mut count = 0u64;
    let mut t = from + 3 * SECOND;
    while t < now {
        if !gaps.iter().any(|&(s, e)| t >= s && t < e) {
            rows.push(sample(&mut rng, monitor.id, t, weak));
        }
        if rows.len() >= 20_000 {
            count += rows.len() as u64;
            store.insert_samples(&rows)?;
            rows.clear();
        }
        t += INTERVAL;
    }
    count += rows.len() as u64;
    store.insert_samples(&rows)?;
    Ok((monitor.id, count))
}

fn sample(rng: &mut Rng, monitor_id: MonitorId, t: i64, weak: (i64, i64)) -> SampleRow {
    let hour = t.rem_euclid(DAY) / HOUR;
    let minute_of_day = t.rem_euclid(DAY) / MINUTE;
    // A 40-second disconnect at 13:20 each day.
    if minute_of_day == 13 * 60 + 20 && t.rem_euclid(MINUTE) < 40 * SECOND {
        return SampleRow {
            monitor_id,
            t,
            seq: 0,
            value_ms: None,
            status: SampleStatus::Skipped,
            late_ms: 1,
            meta: Some(r#"{"reason":"not-associated"}"#.into()),
            network_id: None,
        };
    }
    // Evenings on the second access point, farther away.
    let evening = (19..23).contains(&hour);
    let (ap, channel, band, base) = if evening {
        (1, 149, "5 GHz", -66.0)
    } else {
        (0, 36, "5 GHz", -58.0)
    };
    let mut rssi = base + (rng.unit() - 0.5) * 8.0;
    if t >= weak.0 && t < weak.1 {
        rssi = -79.0 + (rng.unit() - 0.5) * 6.0;
    }
    let rssi = rssi.round();
    let noise = (-92.0 + (rng.unit() - 0.5) * 4.0).round();
    // A rough MCS ladder: the weaker the signal, the lower the rate.
    let rate = match rssi as i32 {
        r if r >= -60 => 1200.9,
        r if r >= -67 => 864.6,
        r if r >= -72 => 576.4,
        r if r >= -77 => 288.2,
        _ => 86.5,
    };
    SampleRow {
        monitor_id,
        t,
        seq: 0,
        value_ms: Some(rssi),
        status: SampleStatus::Ok,
        late_ms: 1 + (rng.unit() * 3.0) as u32,
        meta: Some(format!(
            r#"{{"band":"{band}","bssid":"{}","ch":{channel},"noise":{noise},"rate":{rate},"std":"wifi6","width":80}}"#,
            ACCESS_POINTS[ap]
        )),
        network_id: None,
    }
}

#[cfg(test)]
mod tests {
    use lagtrail_core::wifi::{StoredSample, WifiEvent, history};

    use super::*;

    #[test]
    fn a_seeded_day_roams_disconnects_and_has_a_weak_hour() {
        let mut store = Store::open_in_memory().unwrap();
        let from = 1_765_000_000_000 - 1_765_000_000_000 % DAY;
        let now = from + 2 * DAY;
        let (id, n) = seed(&mut store, from, now, from - HOUR, &[]).unwrap();
        assert!(n > 17_000 && n < 17_400, "{n}");
        let rows = store.samples(id, from, now).unwrap();
        let samples: Vec<StoredSample> = rows
            .iter()
            .map(|r| StoredSample {
                t: r.t,
                status: r.status,
                value: r.value_ms,
                meta: r.meta.clone(),
            })
            .collect();
        let h = history(&samples);
        let roams = h
            .events
            .iter()
            .filter(|e| matches!(e, WifiEvent::Roamed { .. }))
            .count();
        let drops = h
            .events
            .iter()
            .filter(|e| matches!(e, WifiEvent::Disconnected { .. }))
            .count();
        // Two evenings out and back, one disconnect a day.
        assert_eq!((roams, drops), (4, 2), "{:?}", h.events);
        assert!(h.points.iter().any(|p| p.rssi_dbm <= -76));
        assert_eq!(store.alert_rules().unwrap().len(), 1);
        // Only documentation access points.
        assert!(rows.iter().all(|r| {
            r.meta
                .as_deref()
                .is_none_or(|m| !m.contains("bssid") || m.contains("00:00:5e:00:53:1"))
        }));
    }
}
