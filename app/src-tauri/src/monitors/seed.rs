//! A synthetic week of monitoring, for developing and measuring the Monitors tab (S16,
//! ADR 020). Never real data: documentation addresses (RFC 5737), `example.com`, the gateway,
//! and values from a seeded generator.
//!
//! `LAGTRAIL_DATA_DIR=<empty folder> lagtrail-app --monitors-seed-week` fills an **empty**
//! database with ten monitors and seven days of samples ending now, aggregates them as the
//! writer would, prints a report (counts, size, how long the tab's queries take) and exits. The
//! database is marked synthetic (`kv`): the app never runs its monitors, so a seeded database
//! never sends a probe and never mixes real samples with generated ones.
//!
//! The week holds what the tab must show: a daily wave, spikes, scattered timeouts, stalled
//! ticks, a loss burst, a DNS incident like mockup 03's, a night's sleep and a network change
//! (both gaps, with no samples inside). S20 adds a Wi-Fi monitor (`seed_wifi`).

use std::time::Instant;

use lagtrail_core::monitor::MonitorConfig;
use lagtrail_store::{GapReason, MonitorId, NewMonitor, SampleRow, SampleStatus, Store};

use super::Monitors;

/// Command-line flag: seed the database and exit.
pub const SEED_FLAG: &str = "--monitors-seed-week";
/// `kv` key marking a database whose samples are generated: its monitors never run.
pub const SYNTHETIC_KEY: &str = "monitors.synthetic";

const SECOND: i64 = 1_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// splitmix64: small, seeded, the same week on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Roughly normal (sum of four uniforms), mean 0, deviation about 1.
    fn normal(&mut self) -> f64 {
        ((0..4).map(|_| self.unit()).sum::<f64>() - 2.0) * 1.73
    }
}

/// One generated monitor: its configuration and how its values behave.
struct Profile {
    config: &'static str,
    interval_ms: i64,
    /// Typical value (ms); `None` for kinds without a value.
    base_ms: Option<f64>,
    jitter_ms: f64,
}

fn profiles() -> Vec<Profile> {
    let p = |config, interval_ms, base_ms, jitter_ms| Profile {
        config,
        interval_ms,
        base_ms,
        jitter_ms,
    };
    vec![
        p(
            r#"{"kind":"icmp","target":"gateway"}"#,
            5 * SECOND,
            Some(2.5),
            0.8,
        ),
        p(
            r#"{"kind":"icmp","target":"198.51.100.1"}"#,
            5 * SECOND,
            Some(14.0),
            3.0,
        ),
        p(
            r#"{"kind":"tcp","target":"example.com","port":443}"#,
            10 * SECOND,
            Some(18.0),
            4.0,
        ),
        p(
            r#"{"kind":"dns","server":"192.0.2.53","name":"example.com","randomSubdomain":true}"#,
            10 * SECOND,
            Some(8.0),
            2.0,
        ),
        p(
            r#"{"kind":"dns","server":"gateway","name":"example.com"}"#,
            10 * SECOND,
            Some(14.0),
            4.0,
        ),
        p(
            r#"{"kind":"dns","server":"203.0.113.53","name":"example.com"}"#,
            10 * SECOND,
            Some(26.0),
            4.0,
        ),
        p(
            r#"{"kind":"http","url":"https://example.com/"}"#,
            MINUTE,
            Some(120.0),
            30.0,
        ),
        p(
            r#"{"kind":"mtr","target":"198.51.100.1"}"#,
            30 * SECOND,
            Some(15.0),
            3.0,
        ),
        p(
            r#"{"kind":"flowTest","target":"198.51.100.1"}"#,
            15 * MINUTE,
            None,
            0.0,
        ),
        p(r#"{"kind":"publicIp"}"#, HOUR, None, 0.0),
    ]
}

/// Why seeding refused or failed.
#[derive(Debug)]
pub enum SeedError {
    /// The database already has monitors or samples: seeding never mixes with real data.
    NotEmpty,
    Store(lagtrail_store::Error),
}

impl From<lagtrail_store::Error> for SeedError {
    fn from(e: lagtrail_store::Error) -> Self {
        SeedError::Store(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedReport {
    pub monitors: usize,
    pub samples: u64,
    pub gaps: usize,
    /// S17: what the seeded alert rules did over the week (ADR 022, acceptance).
    pub alerts: Vec<super::seed_history::RuleReplay>,
}

/// The DNS incident as `(start, end)`, for the seeded annotations.
fn dns_incident_span(span: &Span) -> (i64, i64) {
    (span.start, span.end)
}

/// A time span `[start, end)` relative to the start of the seeded range.
struct Span {
    start: i64,
    end: i64,
}

impl Span {
    fn contains(&self, t: i64) -> bool {
        t >= self.start && t < self.end
    }
}

/// Fills an empty store with `days` of samples of the ten [`profiles`], ending at `now`, and
/// aggregates them.
pub fn seed(store: &mut Store, now: i64, days: i64) -> Result<SeedReport, SeedError> {
    if !store.monitors()?.is_empty() || store.counts()?.samples > 0 {
        return Err(SeedError::NotEmpty);
    }
    store.kv_set(SYNTHETIC_KEY, "1")?;
    let from = (now - days * DAY).div_euclid(MINUTE) * MINUTE;
    let created = now - days * DAY - HOUR;
    let mut ids: Vec<MonitorId> = Vec::new();
    for profile in profiles() {
        let config = MonitorConfig::from_json(profile.config).expect("seed configs are valid");
        let row = store.create_monitor(
            &NewMonitor {
                name: "",
                kind: config.kind(),
                config: &config.to_json(),
                interval_ms: profile.interval_ms,
                enabled: true,
            },
            created,
        )?;
        ids.push(row.id);
    }

    // Events, relative to `from` and clipped to the range.
    let at = |offset: i64| (from + offset).min(now);
    // A night's sleep in the middle of the range, a network change later on.
    let sleep = Span {
        start: at(days / 2 * DAY + HOUR),
        end: at(days / 2 * DAY + HOUR + 6 * HOUR + 30 * MINUTE),
    };
    let change = Span {
        start: at(days * DAY * 3 / 4),
        end: at(days * DAY * 3 / 4 + 40 * SECOND),
    };
    // Mockup 03: the router's DNS slows down and times out for a little over an hour.
    let dns_incident = Span {
        start: now - 3 * HOUR - 10 * MINUTE,
        end: now - 2 * HOUR,
    };
    // A loss burst on the internet path.
    let loss_burst = Span {
        start: at(days * DAY / 3 + 14 * HOUR),
        end: at(days * DAY / 3 + 14 * HOUR + 12 * MINUTE),
    };
    let mut gaps = 0;
    for (span, reason) in [
        (&sleep, GapReason::Sleep),
        (&change, GapReason::NetworkChange),
    ] {
        if span.start < span.end {
            store.insert_gap(span.start, span.end, reason)?;
            gaps += 1;
        }
    }

    // S20: the Wi-Fi monitor, after the others so their indexes stay, and before the days are
    // aggregated (the writer aggregates only from shortly before its watermark).
    let (_, wifi_samples) = super::seed_wifi::seed(
        store,
        from,
        now,
        created,
        &[(sleep.start, sleep.end), (change.start, change.end)],
    )?;
    let mut samples = wifi_samples;
    let mut rng = Rng(0x5EED_0016);
    let mut day_start = from;
    while day_start < now {
        let day_end = (day_start + DAY).min(now);
        let mut rows = Vec::new();
        for (i, (profile, id)) in profiles().iter().zip(&ids).enumerate() {
            // Each monitor on its own grid, as the scheduler's stagger puts it.
            let phase = (i as i64 * 997) % profile.interval_ms;
            let first =
                (day_start - phase).div_euclid(profile.interval_ms) * profile.interval_ms + phase;
            let mut t = if first < day_start {
                first + profile.interval_ms
            } else {
                first
            };
            while t < day_end {
                if !sleep.contains(t) && !change.contains(t) {
                    let mut row = sample(&mut rng, profile, i, *id, t, &dns_incident, &loss_burst);
                    // The public address (S17): a documentation address that changes with the
                    // network, for the History tab's "public address changed" entries.
                    if profile.config.contains("publicIp") && row.status == SampleStatus::Ok {
                        let address = if t < change.start {
                            "203.0.113.7"
                        } else {
                            "203.0.113.70"
                        };
                        row.meta = Some(format!(r#"{{"address":"{address}","asn":64500}}"#));
                    }
                    rows.push(row);
                }
                t += profile.interval_ms;
            }
        }
        samples += rows.len() as u64;
        store.insert_samples(&rows)?;
        store.aggregate(day_end)?;
        day_start = day_end;
    }
    store.aggregate(now)?;
    let alerts =
        super::seed_history::seed(store, &ids, from, now, &dns_incident_span(&dns_incident))?;
    Ok(SeedReport {
        monitors: ids.len() + 1,
        samples,
        gaps,
        alerts,
    })
}

fn sample(
    rng: &mut Rng,
    profile: &Profile,
    index: usize,
    monitor_id: MonitorId,
    t: i64,
    dns_incident: &Span,
    loss_burst: &Span,
) -> SampleRow {
    let row = |value_ms: Option<f64>, status: SampleStatus, late_ms: u32| SampleRow {
        monitor_id,
        t,
        seq: 0,
        value_ms,
        status,
        late_ms,
        meta: None,
        network_id: None,
    };
    let Some(base) = profile.base_ms else {
        // Flow test and public address: no value, an occasional failed run.
        return if rng.unit() < 0.02 {
            row(None, SampleStatus::Error, 2)
        } else {
            row(None, SampleStatus::Ok, 2)
        };
    };
    // Evenings are busier (a daily wave of ±20 %, peaking around 21:00 UTC).
    let hour = (t.rem_euclid(DAY) as f64) / HOUR as f64;
    let wave = 1.0 + 0.2 * ((hour - 15.0) / 24.0 * std::f64::consts::TAU).sin();
    let mut value = base * wave + profile.jitter_ms * rng.normal().abs();
    let mut loss = 0.003;
    // The router's resolver (index 4) during the incident.
    if index == 4 && dns_incident.contains(t) {
        value += 18.0 + 4.0 * rng.normal().abs();
        loss = 0.45;
    }
    // The internet path (indexes 1, 2, 7) during the loss burst.
    if matches!(index, 1 | 2 | 7) && loss_burst.contains(t) {
        value += 40.0;
        loss = 0.3;
    }
    if rng.unit() < loss {
        return row(None, SampleStatus::Timeout, 2);
    }
    if rng.unit() < 0.01 {
        value *= 3.0 + 7.0 * rng.unit();
    }
    // A stalled tick: kept, but out of the percentiles (ADR 006, rule 3).
    let late = if rng.unit() < 0.001 {
        value += 200.0;
        150 + (rng.unit() * 450.0) as u32
    } else {
        1 + (rng.unit() * 4.0) as u32
    };
    row(
        Some((value * 1000.0).round() / 1000.0),
        SampleStatus::Ok,
        late,
    )
}

/// Seeds the app's database (`--monitors-seed-week`), prints the report and how long the tab's
/// series queries take on it, and returns the process's exit code.
pub fn run(monitors: &Monitors) -> i32 {
    let now = super::now_ms();
    let started = Instant::now();
    let result = seed(&mut monitors.db.lock(), now, 7);
    match result {
        Ok(report) => {
            let bytes = monitors.db.lock().size_bytes().unwrap_or(0);
            println!(
                "seeded {} monitors, {} samples, {} gaps, {:.1} MiB in {:.1} s",
                report.monitors,
                report.samples,
                report.gaps,
                bytes as f64 / 1_048_576.0,
                started.elapsed().as_secs_f64()
            );
            print_query_times(monitors, now);
            super::seed_history::print(&report.alerts);
            0
        }
        Err(SeedError::NotEmpty) => {
            eprintln!(
                "{SEED_FLAG}: the database already has monitors or samples; \
                 point LAGTRAIL_DATA_DIR at an empty folder"
            );
            1
        }
        Err(SeedError::Store(e)) => {
            eprintln!("{SEED_FLAG}: {e}");
            1
        }
    }
}

/// The windows the tab asks for (ADR 020): times of `Monitors::series` (query and binary
/// encoding), median and worst over the monitors with a value.
fn print_query_times(monitors: &Monitors, now: i64) {
    let windows: [(&str, i64, &str); 6] = [
        ("7 d, 5-minute buckets", 7 * DAY, "5m"),
        ("7 d, hourly buckets", 7 * DAY, "1h"),
        ("24 h, 5-minute buckets", DAY, "5m"),
        ("6 h, 1-minute buckets", 6 * HOUR, "1m"),
        ("1 h, raw", HOUR, "raw"),
        ("1 h sparkline, 1-minute buckets", HOUR, "1m"),
    ];
    let ids: Vec<MonitorId> = monitors
        .list()
        .unwrap_or_default()
        .iter()
        .filter(|m| !matches!(m.kind.as_str(), "flowTest" | "publicIp"))
        .map(|m| m.id)
        .collect();
    println!("| Window | Median ms | Max ms | Bytes (max) |");
    println!("|---|--:|--:|--:|");
    for (label, span, resolution) in windows {
        let mut times = Vec::new();
        let mut bytes = 0;
        for id in &ids {
            let t0 = Instant::now();
            let data = monitors
                .series(*id, now - span, now, Some(resolution))
                .unwrap_or_default();
            times.push(t0.elapsed().as_secs_f64() * 1000.0);
            bytes = bytes.max(data.len());
        }
        times.sort_by(f64::total_cmp);
        let median = times.get(times.len() / 2).copied().unwrap_or(0.0);
        let max = times.last().copied().unwrap_or(0.0);
        println!("| {label} | {median:.1} | {max:.1} | {bytes} |");
    }
}

#[cfg(test)]
mod tests {
    use lagtrail_store::{Level, Series};

    use super::*;

    const NOW: i64 = 1_765_000_000_000;

    #[test]
    fn a_seeded_day_has_samples_aggregates_gaps_and_the_incident() {
        let mut store = Store::open_in_memory().unwrap();
        let report = seed(&mut store, NOW, 1).unwrap();
        assert_eq!(report.monitors, 11);
        assert_eq!(report.gaps, 2);
        // S17: the router's DNS incident and the 12-minute loss burst raise one alert each;
        // scattered timeouts raise none, although many single minutes are above the threshold.
        let router = &report.alerts[0];
        assert_eq!(router.alerts, 1, "{:?}", report.alerts);
        let internet = &report.alerts[1];
        assert!(internet.bad_minutes > 10, "{internet:?}");
        assert!(internet.naive_alerts > 10, "{internet:?}");
        assert_eq!(internet.alerts, 1, "{internet:?}");
        assert_eq!(store.annotations(0, i64::MAX).unwrap().len(), 2);
        // About a day of each monitor, minus the gaps.
        assert!(
            report.samples > 45_000 && report.samples < 80_000,
            "{report:?}"
        );
        assert_eq!(store.kv_get(SYNTHETIC_KEY).unwrap().as_deref(), Some("1"));
        let monitors = store.monitors().unwrap();
        assert!(monitors.iter().all(|m| m.name.is_empty() && m.enabled));

        // No sample inside a gap.
        for gap in store.gaps(0, i64::MAX).unwrap() {
            for m in &monitors {
                let inside = store.samples(m.id, gap.start, gap.end.unwrap()).unwrap();
                assert!(inside.is_empty(), "{gap:?}");
            }
        }
        // The router's DNS times out during the incident; 1-minute buckets are stored.
        let router = monitors[4].id;
        let Series::Agg { rows, .. } = store
            .series(
                router,
                NOW - 3 * HOUR,
                NOW - 2 * HOUR,
                lagtrail_store::Resolution::Agg(Level::Minute),
            )
            .unwrap()
        else {
            panic!("aggregates")
        };
        let lost: u32 = rows.iter().map(|r| r.lost).sum();
        let n: u32 = rows.iter().map(|r| r.n).sum();
        assert!(f64::from(lost) / f64::from(n) > 0.3, "{lost}/{n}");
        assert!(rows.iter().filter_map(|r| r.p50).all(|p50| p50 > 20.0));

        // S20: the Wi-Fi monitor is aggregated like the others (its signal is negative).
        let wifi = monitors.iter().find(|m| m.kind == "wifi").unwrap().id;
        let Series::Agg { rows, .. } = store
            .series(
                wifi,
                NOW - 3 * HOUR,
                NOW - 2 * HOUR,
                lagtrail_store::Resolution::Agg(Level::Minute),
            )
            .unwrap()
        else {
            panic!("aggregates")
        };
        assert!(rows.len() >= 50, "{}", rows.len());
        assert!(rows.iter().filter_map(|r| r.p50).all(|p50| p50 < -40.0));

        // Seeding again is refused.
        assert!(matches!(seed(&mut store, NOW, 1), Err(SeedError::NotEmpty)));
    }

    #[test]
    fn seeding_refuses_a_database_with_monitors() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .create_monitor(
                &NewMonitor {
                    name: "",
                    kind: "publicIp",
                    config: r#"{"kind":"publicIp"}"#,
                    interval_ms: HOUR,
                    enabled: false,
                },
                NOW,
            )
            .unwrap();
        assert!(matches!(seed(&mut store, NOW, 1), Err(SeedError::NotEmpty)));
        assert!(store.kv_get(SYNTHETIC_KEY).unwrap().is_none());
    }
}
