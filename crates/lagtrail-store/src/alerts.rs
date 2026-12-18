//! Alert rules and the state of their hysteresis (DESIGN §10.3; S17, ADR 022).
//!
//! The store keeps rows; what the metric means and how the state moves is the core's
//! (`lagtrail_core::monitor::alerts`). An alert is an `event` row (see [`crate::events`]).

use rusqlite::{OptionalExtension, Row, params};

use crate::{EventId, MonitorId, Result, Store};

/// Row id of an alert rule.
pub type AlertRuleId = i64;

/// A rule's settings.
#[derive(Debug, Clone, PartialEq)]
pub struct NewAlertRule<'a> {
    pub monitor_id: MonitorId,
    /// `failures`, `latency-p50`, `latency-p95`, `signal-p50` (S20, below the threshold).
    pub metric: &'a str,
    pub threshold: f64,
    /// Measured minutes above the threshold before the alert is raised.
    pub trigger_min: u32,
    /// Measured minutes below it before the alert clears.
    pub clear_min: u32,
    /// Show a system notification.
    pub notify: bool,
    /// Start a full diagnostics run when raised.
    pub diagnose: bool,
    pub enabled: bool,
}

/// The evaluator's state of one rule.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AlertStateRow {
    /// `ok`, `pending`, `raised`, `clearing`.
    pub phase: String,
    /// When the streak (pending) or the alert (raised, clearing) began.
    pub since: Option<i64>,
    /// Minutes in the current streak.
    pub streak: u32,
    /// The worst value of the streak or the alert.
    pub peak: Option<f64>,
    /// While clearing: when the clean minutes began.
    pub clean_since: Option<i64>,
    /// The open alert's event.
    pub event_id: Option<EventId>,
    /// The end of the last minute evaluated (Unix milliseconds).
    pub evaluated_to: Option<i64>,
}

/// A stored rule with its state.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertRuleRow {
    pub id: AlertRuleId,
    pub monitor_id: MonitorId,
    pub metric: String,
    pub threshold: f64,
    pub trigger_min: u32,
    pub clear_min: u32,
    pub notify: bool,
    pub diagnose: bool,
    pub enabled: bool,
    pub created: i64,
    pub updated: i64,
    pub state: AlertStateRow,
}

const COLUMNS: &str = "id, monitor_id, metric, threshold, trigger_min, clear_min, notify, \
     diagnose, enabled, created, updated, phase, since, streak, peak, clean_since, event_id, \
     evaluated_to";

fn rule_row(row: &Row<'_>) -> rusqlite::Result<AlertRuleRow> {
    Ok(AlertRuleRow {
        id: row.get(0)?,
        monitor_id: row.get(1)?,
        metric: row.get(2)?,
        threshold: row.get(3)?,
        trigger_min: row.get(4)?,
        clear_min: row.get(5)?,
        notify: row.get(6)?,
        diagnose: row.get(7)?,
        enabled: row.get(8)?,
        created: row.get(9)?,
        updated: row.get(10)?,
        state: AlertStateRow {
            phase: row.get(11)?,
            since: row.get(12)?,
            streak: row.get(13)?,
            peak: row.get(14)?,
            clean_since: row.get(15)?,
            event_id: row.get(16)?,
            evaluated_to: row.get(17)?,
        },
    })
}

impl Store {
    /// Stores a new rule. It is evaluated from `evaluated_from` on (normally now: a new rule
    /// does not look back).
    pub fn create_alert_rule(
        &self,
        rule: &NewAlertRule<'_>,
        now: i64,
        evaluated_from: i64,
    ) -> Result<AlertRuleRow> {
        self.conn.execute(
            "INSERT INTO alert_rule (monitor_id, metric, threshold, trigger_min, clear_min, notify,
               diagnose, enabled, created, updated, evaluated_to)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)",
            params![
                rule.monitor_id,
                rule.metric,
                rule.threshold,
                rule.trigger_min,
                rule.clear_min,
                rule.notify,
                rule.diagnose,
                rule.enabled,
                now,
                evaluated_from
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        Ok(self.alert_rule(id)?.expect("just inserted"))
    }

    /// Replaces a rule's settings and resets its state, evaluating again from `evaluated_from`
    /// (the caller closes an open alert first). `None` if there is no such rule.
    pub fn update_alert_rule(
        &self,
        id: AlertRuleId,
        rule: &NewAlertRule<'_>,
        now: i64,
        evaluated_from: i64,
    ) -> Result<Option<AlertRuleRow>> {
        let changed = self.conn.execute(
            "UPDATE alert_rule SET monitor_id = ?2, metric = ?3, threshold = ?4, trigger_min = ?5,
               clear_min = ?6, notify = ?7, diagnose = ?8, enabled = ?9, updated = ?10,
               phase = 'ok', since = NULL, streak = 0, peak = NULL, clean_since = NULL,
               event_id = NULL, evaluated_to = ?11
             WHERE id = ?1",
            params![
                id,
                rule.monitor_id,
                rule.metric,
                rule.threshold,
                rule.trigger_min,
                rule.clear_min,
                rule.notify,
                rule.diagnose,
                rule.enabled,
                now,
                evaluated_from
            ],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        self.alert_rule(id)
    }

    /// Deletes a rule (its alerts stay on the timeline). `false` if there was none.
    pub fn delete_alert_rule(&self, id: AlertRuleId) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM alert_rule WHERE id = ?1", params![id])?
            == 1)
    }

    pub fn alert_rule(&self, id: AlertRuleId) -> Result<Option<AlertRuleRow>> {
        self.conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM alert_rule WHERE id = ?1"),
                params![id],
                rule_row,
            )
            .optional()
    }

    /// Every rule, by monitor and then oldest first.
    pub fn alert_rules(&self) -> Result<Vec<AlertRuleRow>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM alert_rule ORDER BY monitor_id, id"
        ))?;
        stmt.query_map([], rule_row)?.collect()
    }

    /// Stores the evaluator's state of a rule.
    pub fn save_alert_state(&self, id: AlertRuleId, state: &AlertStateRow) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE alert_rule SET phase = ?2, since = ?3, streak = ?4, peak = ?5,
               clean_since = ?6, event_id = ?7, evaluated_to = ?8
             WHERE id = ?1",
            params![
                id,
                state.phase,
                state.since,
                state.streak,
                state.peak,
                state.clean_since,
                state.event_id,
                state.evaluated_to
            ],
        )? == 1)
    }
}
