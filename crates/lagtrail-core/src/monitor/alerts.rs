//! Alerts with hysteresis (DESIGN §10.3; S17, ADR 022).
//!
//! A rule watches one metric of one monitor, minute by minute: the share of probes that timed
//! out or failed, or the median or 95th percentile of latency. A minute is "bad" when its value is
//! above the threshold. The Wi-Fi signal (S20, ADR 025) is the exception: its minute is bad when
//! the median RSSI is **below** the threshold (DESIGN §10.3, "RSSI < −75 dBm").
//!
//! - **Raise** after `trigger` bad minutes in a row; one bad minute among good ones never raises
//!   (a single spike does not alert, PLAN S17).
//! - **Clear** after `clear` good minutes in a row; a bad minute while clearing keeps the alert.
//! - **Minutes without measurements** (sleep, network change, pause, the app not running, a
//!   monitor slower than one run per minute) leave the state as it is: they neither raise nor
//!   clear (DESIGN §5.3). So for a monitor that runs every 15 minutes, "3 minutes" means three
//!   measurements in a row.
//! - **Stalled ticks** (ADR 006) are left out of latency metrics, as in the aggregates.
//!
//! [`AlertState::step`] is the pure state machine. [`evaluate`] runs it over the minutes stored
//! since the last pass, writes alerts as `event` rows (kind `alert`) and returns what changed,
//! for notifications and automatic diagnostics.

use lagtrail_store::{
    ALERT_EVENT, AlertRuleId, AlertRuleRow, AlertStateRow, EventId, MonitorId, SampleRow,
    SampleStatus, Store, aggregate::quantile,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// One minute (Unix milliseconds).
pub const MINUTE_MS: i64 = 60_000;
/// A minute is evaluated this long after it ended, so the runs that started in it are stored.
pub const SETTLE_MS: i64 = 30_000;
/// After a long downtime, the evaluator looks back at most this far.
pub const MAX_CATCH_UP_MS: i64 = 24 * 3_600_000;
/// Limits of a rule's settings.
pub const MAX_MINUTES: u32 = 120;

/// What a rule measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Metric {
    /// Timeouts and errors, % of the minute's measured probes.
    Failures,
    /// Median latency of the minute's answered probes, ms.
    LatencyP50,
    /// 95th percentile of latency, ms.
    LatencyP95,
    /// Median Wi-Fi signal (RSSI) of the minute, dBm; bad when **below** the threshold (S20).
    SignalP50,
}

impl Metric {
    pub fn as_str(self) -> &'static str {
        match self {
            Metric::Failures => "failures",
            Metric::LatencyP50 => "latency-p50",
            Metric::LatencyP95 => "latency-p95",
            Metric::SignalP50 => "signal-p50",
        }
    }

    pub fn parse(text: &str) -> Option<Metric> {
        Some(match text {
            "failures" => Metric::Failures,
            "latency-p50" => Metric::LatencyP50,
            "latency-p95" => Metric::LatencyP95,
            "signal-p50" => Metric::SignalP50,
            _ => return None,
        })
    }

    /// The metric of one minute's samples; `None` when the minute measured nothing it needs.
    pub fn value(self, samples: &[&SampleRow]) -> Option<f64> {
        match self {
            Metric::Failures => {
                let measured = samples.iter().filter(|s| s.status.is_measured()).count();
                let failed = samples
                    .iter()
                    .filter(|s| matches!(s.status, SampleStatus::Timeout | SampleStatus::Error))
                    .count();
                (measured > 0).then(|| failed as f64 * 100.0 / measured as f64)
            }
            Metric::LatencyP50 | Metric::LatencyP95 | Metric::SignalP50 => {
                let mut values: Vec<f64> = samples
                    .iter()
                    .filter(|s| s.status == SampleStatus::Ok && !s.stalled())
                    .filter_map(|s| s.value_ms)
                    .collect();
                values.sort_by(f64::total_cmp);
                let q = if self == Metric::LatencyP95 {
                    0.95
                } else {
                    0.5
                };
                quantile(&values, q)
            }
        }
    }
}

impl Metric {
    /// A minute with `value` is bad: above the threshold, or below it for the signal.
    pub fn is_bad(self, value: f64, threshold: f64) -> bool {
        if self == Metric::SignalP50 {
            value < threshold
        } else {
            value > threshold
        }
    }

    /// The worse of two values: the higher, or the lower for the signal.
    fn worse(self, a: Option<f64>, b: f64) -> f64 {
        match a {
            None => b,
            Some(a) if self == Metric::SignalP50 => a.min(b),
            Some(a) => a.max(b),
        }
    }

    /// Whether a rule on this metric makes sense for a monitor of `kind` (`MonitorConfig::kind`):
    /// the signal only for Wi-Fi monitors, which have neither latency nor failures.
    pub fn fits(self, kind: &str) -> bool {
        (self == Metric::SignalP50) == (kind == "wifi")
    }
}

/// A rule's settings, checked.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rule {
    pub metric: Metric,
    pub threshold: f64,
    /// Bad minutes in a row that raise the alert (≥ 1).
    pub trigger: u32,
    /// Good minutes in a row that clear it (≥ 1).
    pub clear: u32,
}

/// Why a rule's settings are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleError {
    Metric,
    Threshold,
    Minutes,
}

impl Rule {
    pub fn new(metric: &str, threshold: f64, trigger: u32, clear: u32) -> Result<Rule, RuleError> {
        let metric = Metric::parse(metric).ok_or(RuleError::Metric)?;
        let (min, max) = match metric {
            Metric::Failures => (0.0, 100.0),
            Metric::LatencyP50 | Metric::LatencyP95 => (0.0, 60_000.0),
            Metric::SignalP50 => (-120.0, 0.0),
        };
        if !threshold.is_finite() || threshold < min || threshold >= max {
            return Err(RuleError::Threshold);
        }
        if !(1..=MAX_MINUTES).contains(&trigger) || !(1..=MAX_MINUTES).contains(&clear) {
            return Err(RuleError::Minutes);
        }
        Ok(Rule {
            metric,
            threshold,
            trigger,
            clear,
        })
    }

    pub fn from_row(row: &AlertRuleRow) -> Result<Rule, RuleError> {
        Rule::new(&row.metric, row.threshold, row.trigger_min, row.clear_min)
    }
}

/// Where a rule is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    #[default]
    Ok,
    /// Bad minutes, not enough yet.
    Pending,
    Raised,
    /// Raised, with good minutes, not enough yet.
    Clearing,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Ok => "ok",
            Phase::Pending => "pending",
            Phase::Raised => "raised",
            Phase::Clearing => "clearing",
        }
    }

    pub fn parse(text: &str) -> Phase {
        match text {
            "pending" => Phase::Pending,
            "raised" => Phase::Raised,
            "clearing" => Phase::Clearing,
            _ => Phase::Ok,
        }
    }

    /// The alert is on (raised or clearing).
    pub fn is_active(self) -> bool {
        matches!(self, Phase::Raised | Phase::Clearing)
    }
}

/// The hysteresis state of one rule.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct AlertState {
    pub phase: Phase,
    /// Pending: the first bad minute. Raised or clearing: when the problem began.
    pub since: Option<i64>,
    /// Minutes in the current streak (bad while pending, good while clearing).
    pub streak: u32,
    /// The worst value since the streak or the alert began.
    pub peak: Option<f64>,
    /// Clearing: the first good minute.
    pub clean_since: Option<i64>,
}

/// What a minute changed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Transition {
    /// The alert is raised at the end of minute `at - 1 min`; the problem began at `start`.
    Raised { start: i64, at: i64, peak: f64 },
    /// The alert cleared; the problem ended at `end` (the first of the good minutes), seen at
    /// `at`.
    Cleared {
        start: i64,
        end: i64,
        at: i64,
        peak: f64,
    },
}

impl AlertState {
    /// Moves the state by the minute starting at `t` whose metric is `value` (`None`: nothing
    /// measured, the state stays).
    pub fn step(&mut self, rule: &Rule, t: i64, value: Option<f64>) -> Option<Transition> {
        let value = value?;
        let bad = rule.metric.is_bad(value, rule.threshold);
        let worse = |a: Option<f64>, b: f64| rule.metric.worse(a, b);
        let end = t + MINUTE_MS;
        match (self.phase, bad) {
            (Phase::Ok, false) => None,
            (Phase::Ok, true) => {
                *self = AlertState {
                    phase: Phase::Pending,
                    since: Some(t),
                    streak: 1,
                    peak: Some(value),
                    clean_since: None,
                };
                self.raise_if_due(rule, end)
            }
            (Phase::Pending, true) => {
                self.streak += 1;
                self.peak = Some(worse(self.peak, value));
                self.raise_if_due(rule, end)
            }
            (Phase::Pending, false) => {
                *self = AlertState::default();
                None
            }
            (Phase::Raised, true) => {
                self.peak = Some(worse(self.peak, value));
                None
            }
            (Phase::Raised, false) => {
                self.phase = Phase::Clearing;
                self.streak = 1;
                self.clean_since = Some(t);
                self.clear_if_due(rule, end)
            }
            (Phase::Clearing, true) => {
                self.phase = Phase::Raised;
                self.streak = 0;
                self.clean_since = None;
                self.peak = Some(worse(self.peak, value));
                None
            }
            (Phase::Clearing, false) => {
                self.streak += 1;
                self.clear_if_due(rule, end)
            }
        }
    }

    fn raise_if_due(&mut self, rule: &Rule, at: i64) -> Option<Transition> {
        if self.streak < rule.trigger {
            return None;
        }
        self.phase = Phase::Raised;
        self.streak = 0;
        Some(Transition::Raised {
            start: self.since.unwrap_or(at),
            at,
            peak: self.peak.unwrap_or_default(),
        })
    }

    fn clear_if_due(&mut self, rule: &Rule, at: i64) -> Option<Transition> {
        if self.streak < rule.clear {
            return None;
        }
        let transition = Transition::Cleared {
            start: self.since.unwrap_or(at),
            end: self.clean_since.unwrap_or(at),
            at,
            peak: self.peak.unwrap_or_default(),
        };
        *self = AlertState::default();
        Some(transition)
    }

    fn from_row(row: &AlertStateRow) -> AlertState {
        AlertState {
            phase: Phase::parse(&row.phase),
            since: row.since,
            streak: row.streak,
            peak: row.peak,
            clean_since: row.clean_since,
        }
    }

    fn to_row(self, event_id: Option<EventId>, evaluated_to: i64) -> AlertStateRow {
        AlertStateRow {
            phase: self.phase.as_str().to_owned(),
            since: self.since,
            streak: self.streak,
            peak: self.peak,
            clean_since: self.clean_since,
            event_id: if self.phase.is_active() {
                event_id
            } else {
                None
            },
            evaluated_to: Some(evaluated_to),
        }
    }
}

/// The metric of each minute of `[from, to)` (`from` and `to` on minute boundaries), from the
/// samples of that range in time order.
pub fn minute_values(
    metric: Metric,
    samples: &[SampleRow],
    from: i64,
    to: i64,
) -> Vec<(i64, Option<f64>)> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut t = from;
    while t < to {
        let end = t + MINUTE_MS;
        while i < samples.len() && samples[i].t < t {
            i += 1;
        }
        let start = i;
        while i < samples.len() && samples[i].t < end {
            i += 1;
        }
        let minute: Vec<&SampleRow> = samples[start..i].iter().collect();
        out.push((t, metric.value(&minute)));
        t = end;
    }
    out
}

/// A change of an alert, for the app's side effects (notification, automatic diagnostics, an
/// event to the UI).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertNotice {
    pub rule_id: AlertRuleId,
    pub monitor_id: MonitorId,
    /// The alert's `event` row.
    pub event_id: EventId,
    pub raised: bool,
    pub metric: Metric,
    pub threshold: f64,
    pub peak: f64,
    /// When the problem began.
    pub start: i64,
    /// When it ended (cleared only).
    pub end: Option<i64>,
    pub notify: bool,
    pub diagnose: bool,
}

/// How an alert ended, when not by its rule's clear minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedBy {
    /// The rule's settings changed or the rule was deleted.
    RuleChanged,
    /// The monitor or the rule was turned off.
    Disabled,
}

impl ClosedBy {
    fn as_str(self) -> &'static str {
        match self {
            ClosedBy::RuleChanged => "rule-changed",
            ClosedBy::Disabled => "disabled",
        }
    }
}

fn alert_data(
    row: &AlertRuleRow,
    rule: &Rule,
    start: i64,
    at: i64,
    peak: f64,
) -> serde_json::Value {
    json!({
        "ruleId": row.id,
        "monitorId": row.monitor_id,
        "metric": rule.metric,
        "threshold": rule.threshold,
        "trigger": rule.trigger,
        "clear": rule.clear,
        "start": start,
        "raisedAt": at,
        "peak": peak,
    })
}

/// Records the end of an alert in its event: `end`, the peak, when it was seen and why.
fn close_event(
    store: &Store,
    event_id: EventId,
    end: i64,
    at: i64,
    peak: Option<f64>,
    closed_by: Option<ClosedBy>,
) -> lagtrail_store::Result<()> {
    let Some(event) = store.event(event_id)? else {
        return Ok(());
    };
    let mut data: serde_json::Value = event
        .data
        .as_deref()
        .and_then(|d| serde_json::from_str(d).ok())
        .unwrap_or_else(|| json!({}));
    data["end"] = json!(end.max(event.t));
    data["clearedAt"] = json!(at);
    if let Some(peak) = peak {
        data["peak"] = json!(peak);
    }
    if let Some(by) = closed_by {
        data["closedBy"] = json!(by.as_str());
    }
    store.set_event_data(event_id, &data.to_string())?;
    Ok(())
}

/// Ends the open alert of `row`, if any, at `now` (a rule changed, deleted or turned off) and
/// resets its state. Returns the notice for the UI.
pub fn close_open(
    store: &Store,
    row: &AlertRuleRow,
    now: i64,
    by: ClosedBy,
) -> lagtrail_store::Result<Option<AlertNotice>> {
    let state = AlertState::from_row(&row.state);
    let Some(event_id) = row.state.event_id.filter(|_| state.phase.is_active()) else {
        return Ok(None);
    };
    close_event(store, event_id, now, now, state.peak, Some(by))?;
    let evaluated_to = now.div_euclid(MINUTE_MS) * MINUTE_MS;
    store.save_alert_state(row.id, &AlertState::default().to_row(None, evaluated_to))?;
    let rule = Rule::from_row(row).ok();
    Ok(Some(AlertNotice {
        rule_id: row.id,
        monitor_id: row.monitor_id,
        event_id,
        raised: false,
        metric: rule.map_or(Metric::Failures, |r| r.metric),
        threshold: row.threshold,
        peak: state.peak.unwrap_or_default(),
        start: state.since.unwrap_or(now),
        end: Some(now),
        // Closed by the user: no notification, nothing to diagnose.
        notify: false,
        diagnose: false,
    }))
}

/// Evaluates every enabled rule over the complete minutes since its last pass, up to
/// `now - SETTLE_MS`. Writes alerts and the rules' state. Rules of a disabled monitor are not
/// evaluated, and an alert they had open is closed.
pub fn evaluate(store: &Store, now: i64) -> lagtrail_store::Result<Vec<AlertNotice>> {
    let to = (now - SETTLE_MS).div_euclid(MINUTE_MS) * MINUTE_MS;
    let enabled_monitors: std::collections::HashSet<MonitorId> = store
        .monitors()?
        .into_iter()
        .filter(|m| m.enabled)
        .map(|m| m.id)
        .collect();
    let mut notices = Vec::new();
    for row in store.alert_rules()? {
        if !row.enabled || !enabled_monitors.contains(&row.monitor_id) {
            if let Some(n) = close_open(store, &row, now, ClosedBy::Disabled)? {
                notices.push(n);
            }
            continue;
        }
        let Ok(rule) = Rule::from_row(&row) else {
            continue;
        };
        let from = row
            .state
            .evaluated_to
            .unwrap_or(to)
            .max(to - MAX_CATCH_UP_MS)
            .div_euclid(MINUTE_MS)
            * MINUTE_MS;
        if from >= to {
            continue;
        }
        let samples = store.samples(row.monitor_id, from, to)?;
        let mut state = AlertState::from_row(&row.state);
        let mut event_id = row.state.event_id;
        for (t, value) in minute_values(rule.metric, &samples, from, to) {
            match state.step(&rule, t, value) {
                Some(Transition::Raised { start, at, peak }) => {
                    let data = alert_data(&row, &rule, start, at, peak).to_string();
                    let network = samples
                        .iter()
                        .rev()
                        .find(|s| s.t < at)
                        .and_then(|s| s.network_id);
                    let id = store.insert_event(start, ALERT_EVENT, Some(&data), network)?;
                    event_id = Some(id);
                    notices.push(AlertNotice {
                        rule_id: row.id,
                        monitor_id: row.monitor_id,
                        event_id: id,
                        raised: true,
                        metric: rule.metric,
                        threshold: rule.threshold,
                        peak,
                        start,
                        end: None,
                        notify: row.notify,
                        diagnose: row.diagnose,
                    });
                }
                Some(Transition::Cleared {
                    start,
                    end,
                    at,
                    peak,
                }) => {
                    if let Some(id) = event_id.take() {
                        close_event(store, id, end, at, Some(peak), None)?;
                        notices.push(AlertNotice {
                            rule_id: row.id,
                            monitor_id: row.monitor_id,
                            event_id: id,
                            raised: false,
                            metric: rule.metric,
                            threshold: rule.threshold,
                            peak,
                            start,
                            end: Some(end),
                            notify: row.notify,
                            diagnose: false,
                        });
                    }
                }
                None => {}
            }
        }
        // A raised alert's event may have grown worse: keep its peak current.
        if state.phase.is_active()
            && let Some(id) = event_id
            && state.peak != row.state.peak
            && let Some(event) = store.event(id)?
        {
            let mut data: serde_json::Value = event
                .data
                .as_deref()
                .and_then(|d| serde_json::from_str(d).ok())
                .unwrap_or_else(|| json!({}));
            data["peak"] = json!(state.peak);
            store.set_event_data(id, &data.to_string())?;
        }
        store.save_alert_state(row.id, &state.to_row(event_id, to))?;
    }
    Ok(notices)
}

#[cfg(test)]
mod tests;
