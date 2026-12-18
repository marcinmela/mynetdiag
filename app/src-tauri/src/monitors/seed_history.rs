//! The synthetic week's history (S17, ADR 022): alert rules evaluated over the seeded samples,
//! and a few annotations, so the History tab and the Monitors list have something to show.
//!
//! It is also the acceptance measurement for "an alert does not flap on a single spike": each
//! rule's minutes are counted, and the alerts the same rule would raise without hysteresis
//! (raise and clear after one minute) are counted next to those it raises with it.

use lagtrail_core::monitor::alerts::{self, AlertState, Rule, minute_values};
use lagtrail_store::{MonitorId, NewAlertRule, NewAnnotation, Store};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// What one seeded rule did over the week.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleReplay {
    pub label: &'static str,
    /// Minutes with a value (measured).
    pub minutes: usize,
    /// Minutes above the threshold.
    pub bad_minutes: usize,
    /// Alerts without hysteresis (trigger 1, clear 1).
    pub naive_alerts: usize,
    /// Alerts with the rule's hysteresis (written to the database).
    pub alerts: usize,
}

/// The seeded rules: monitor index (in `seed::profiles`), metric, threshold, trigger, clear.
const RULES: &[(&str, usize, &str, f64, u32, u32)] = &[
    // Mockup 03: "timeouts > 5 % for 3 min".
    (
        "router DNS, failures > 5 % for 3 min",
        4,
        "failures",
        5.0,
        3,
        5,
    ),
    (
        "internet ICMP, failures > 5 % for 3 min",
        1,
        "failures",
        5.0,
        3,
        5,
    ),
    (
        "public DNS, p95 > 60 ms for 5 min",
        3,
        "latency-p95",
        60.0,
        5,
        5,
    ),
];

/// Creates the rules, evaluates them over `[from, now)` day by day (the evaluator looks back at
/// most a day at a time) and adds annotations around the DNS incident.
pub fn seed(
    store: &mut Store,
    ids: &[MonitorId],
    from: i64,
    now: i64,
    dns_incident: &(i64, i64),
) -> lagtrail_store::Result<Vec<RuleReplay>> {
    let mut replays = Vec::new();
    let mut rule_ids = Vec::new();
    for &(label, index, metric, threshold, trigger, clear) in RULES {
        let Some(&monitor_id) = ids.get(index) else {
            continue;
        };
        let row = store.create_alert_rule(
            &NewAlertRule {
                monitor_id,
                metric,
                threshold,
                trigger_min: trigger,
                clear_min: clear,
                notify: true,
                diagnose: index == 4,
                enabled: true,
            },
            from,
            from,
        )?;
        rule_ids.push(row.id);
        // Without hysteresis, for comparison (nothing written).
        let rule = Rule::new(metric, threshold, trigger, clear).expect("seeded rules are valid");
        let naive = Rule::new(metric, threshold, 1, 1).expect("valid");
        let samples = store.samples(monitor_id, from, now)?;
        let to = now.div_euclid(MINUTE) * MINUTE;
        let values = minute_values(rule.metric, &samples, from, to);
        let mut state = AlertState::default();
        let naive_alerts = values
            .iter()
            .filter_map(|(t, v)| state.step(&naive, *t, *v))
            .filter(|t| matches!(t, alerts::Transition::Raised { .. }))
            .count();
        replays.push(RuleReplay {
            label,
            minutes: values.iter().filter(|(_, v)| v.is_some()).count(),
            bad_minutes: values
                .iter()
                .filter(|(_, v)| v.is_some_and(|v| v > threshold))
                .count(),
            naive_alerts,
            alerts: 0,
        });
    }
    // The evaluator, as the writer runs it, a day at a time.
    let mut t = from + DAY;
    loop {
        let pass = t.min(now);
        for notice in alerts::evaluate(store, pass)? {
            if notice.raised
                && let Some(i) = rule_ids.iter().position(|&r| r == notice.rule_id)
            {
                replays[i].alerts += 1;
            }
        }
        if pass == now {
            break;
        }
        t += DAY;
    }

    let (start, end) = *dns_incident;
    for (t, end, text) in [
        (
            end + 10 * MINUTE,
            None,
            "Router restarted (power off for 30 s)",
        ),
        (
            start - 20 * HOUR,
            Some(start - 18 * HOUR),
            "Technician visit: new cable in the wall socket",
        ),
    ] {
        if t > from && t < now {
            store.add_annotation(
                &NewAnnotation {
                    t,
                    end,
                    text,
                    network_id: None,
                },
                now,
            )?;
        }
    }
    Ok(replays)
}

/// Prints the replay as a table (the `--monitors-seed-week` report).
pub fn print(replays: &[RuleReplay]) {
    println!();
    println!("| Rule | Minutes | Above threshold | Alerts without hysteresis | Alerts |");
    println!("|---|--:|--:|--:|--:|");
    for r in replays {
        println!(
            "| {} | {} | {} | {} | {} |",
            r.label, r.minutes, r.bad_minutes, r.naive_alerts, r.alerts
        );
    }
}
