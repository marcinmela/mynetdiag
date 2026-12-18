//! Alert rules of monitors, as the Monitors tab's editor sees them (S17, ADR 022). The
//! hysteresis is `lagtrail_core::monitor::alerts`; the writer thread evaluates it once a minute.

use lagtrail_core::monitor::alerts::{self, AlertNotice, ClosedBy, Rule, RuleError};
use lagtrail_store::{AlertRuleId, AlertRuleRow, MonitorId, NewAlertRule};
use serde::{Deserialize, Serialize};

use super::{Monitors, now_ms, storage};
use crate::commands::CommandError;

/// A rule with its state.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleView {
    pub id: AlertRuleId,
    pub monitor_id: MonitorId,
    pub metric: String,
    pub threshold: f64,
    pub trigger_min: u32,
    pub clear_min: u32,
    pub notify: bool,
    pub diagnose: bool,
    pub enabled: bool,
    /// `ok`, `pending`, `raised`, `clearing`.
    pub phase: String,
    /// When the open alert's problem began.
    pub since: Option<i64>,
    pub peak: Option<f64>,
}

impl From<&AlertRuleRow> for AlertRuleView {
    fn from(r: &AlertRuleRow) -> Self {
        let active = alerts::Phase::parse(&r.state.phase).is_active();
        AlertRuleView {
            id: r.id,
            monitor_id: r.monitor_id,
            metric: r.metric.clone(),
            threshold: r.threshold,
            trigger_min: r.trigger_min,
            clear_min: r.clear_min,
            notify: r.notify,
            diagnose: r.diagnose,
            enabled: r.enabled,
            phase: r.state.phase.clone(),
            since: r.state.since.filter(|_| active),
            peak: r.state.peak.filter(|_| active),
        }
    }
}

/// What `monitors_save_alert_rule` takes: a new rule without `id`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleInput {
    pub id: Option<AlertRuleId>,
    pub monitor_id: MonitorId,
    pub metric: String,
    pub threshold: f64,
    pub trigger_min: u32,
    pub clear_min: u32,
    #[serde(default = "yes")]
    pub notify: bool,
    #[serde(default)]
    pub diagnose: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

fn rule_error(e: RuleError) -> CommandError {
    let field = match e {
        RuleError::Metric => "metric",
        RuleError::Threshold => "threshold",
        RuleError::Minutes => "minutes",
    };
    CommandError::with_detail("alert-invalid", field)
}

/// The start of the current minute: a new or changed rule is evaluated from here on.
fn this_minute(now: i64) -> i64 {
    now.div_euclid(alerts::MINUTE_MS) * alerts::MINUTE_MS
}

impl Monitors {
    pub fn alert_rules(&self) -> Result<Vec<AlertRuleView>, CommandError> {
        Ok(self
            .db
            .lock()
            .alert_rules()
            .map_err(storage)?
            .iter()
            .map(AlertRuleView::from)
            .collect())
    }

    /// Creates or changes a rule. A change closes the rule's open alert ("rule changed") and
    /// starts its hysteresis again. Returns the rule and the closed alert, if any.
    pub fn save_alert_rule(
        &self,
        input: &AlertRuleInput,
    ) -> Result<(AlertRuleView, Option<AlertNotice>), CommandError> {
        Rule::new(
            &input.metric,
            input.threshold,
            input.trigger_min,
            input.clear_min,
        )
        .map_err(rule_error)?;
        let store = self.db.lock();
        let monitor = store
            .monitor(input.monitor_id)
            .map_err(storage)?
            .ok_or_else(|| CommandError::new("monitor-not-found"))?;
        // The Wi-Fi signal for Wi-Fi monitors only, and only it (ADR 025).
        if alerts::Metric::parse(&input.metric).is_some_and(|m| !m.fits(&monitor.kind)) {
            return Err(rule_error(RuleError::Metric));
        }
        let rule = NewAlertRule {
            monitor_id: input.monitor_id,
            metric: &input.metric,
            threshold: input.threshold,
            trigger_min: input.trigger_min,
            clear_min: input.clear_min,
            notify: input.notify,
            diagnose: input.diagnose,
            enabled: input.enabled,
        };
        let now = now_ms();
        let (row, closed) = match input.id {
            None => (
                store
                    .create_alert_rule(&rule, now, this_minute(now))
                    .map_err(storage)?,
                None,
            ),
            Some(id) => {
                let old = store
                    .alert_rule(id)
                    .map_err(storage)?
                    .ok_or_else(|| CommandError::new("alert-not-found"))?;
                let closed = alerts::close_open(&store, &old, now, ClosedBy::RuleChanged)
                    .map_err(storage)?;
                let row = store
                    .update_alert_rule(id, &rule, now, this_minute(now))
                    .map_err(storage)?
                    .ok_or_else(|| CommandError::new("alert-not-found"))?;
                (row, closed)
            }
        };
        Ok((AlertRuleView::from(&row), closed))
    }

    /// Deletes a rule; its open alert is closed and stays on the timeline.
    pub fn delete_alert_rule(
        &self,
        id: AlertRuleId,
    ) -> Result<(bool, Option<AlertNotice>), CommandError> {
        let store = self.db.lock();
        let Some(row) = store.alert_rule(id).map_err(storage)? else {
            return Ok((false, None));
        };
        let closed =
            alerts::close_open(&store, &row, now_ms(), ClosedBy::RuleChanged).map_err(storage)?;
        let deleted = store.delete_alert_rule(id).map_err(storage)?;
        Ok((deleted, closed))
    }

    /// Closes the open alerts of a monitor's rules (the monitor is turned off or deleted).
    pub(super) fn close_alerts_of(
        &self,
        monitor_id: MonitorId,
        by: ClosedBy,
    ) -> Result<Vec<AlertNotice>, CommandError> {
        let store = self.db.lock();
        let now = now_ms();
        let mut closed = Vec::new();
        for row in store
            .alert_rules()
            .map_err(storage)?
            .iter()
            .filter(|r| r.monitor_id == monitor_id)
        {
            closed.extend(alerts::close_open(&store, row, now, by).map_err(storage)?);
        }
        Ok(closed)
    }
}
