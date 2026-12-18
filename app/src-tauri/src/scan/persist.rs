//! A scan in the database (ADR 015): [`ScanReport`] and [`Diagnosis`] to rows and back.
//!
//! - `run`: the suite, start time, duration, outcome and watchdog count of the report.
//! - `result`: one row per part, in order: `fingerprint`, then each step (`test_id` is the
//!   step's kind: `series`, `flow_test`, `trace`, `dead_flow_path`, `loss_direction`), then
//!   `multipath`, then `wifi` for a run over Wi-Fi (S20). The data is the part's own JSON, as in
//!   `lagtrail scan --json`.
//! - `finding`: one row per finding, in the diagnosis order; `evidence` is the whole finding.
//!
//! Times are stored in milliseconds, so a report read back loses its sub-millisecond digits.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lagtrail_core::scan::{ScanOutcome, ScanReport, StepReport};
use lagtrail_core::suite::{StepKind, SuiteId};
use lagtrail_diagnosis::{Diagnosis, Finding};
use lagtrail_store::{FindingRow, FinishedRun, ResultRow, StoredRun};
use serde::Serialize;

const FINGERPRINT: &str = "fingerprint";
const MULTIPATH: &str = "multipath";
/// The Wi-Fi radio of a run over Wi-Fi (S20); absent otherwise and in older runs.
const WIFI: &str = "wifi";

pub fn unix_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub fn from_unix_ms(ms: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

/// `test_id` of a step: its kind.
fn step_id(step: &StepReport) -> &'static str {
    match step.step.kind {
        StepKind::Series { .. } => "series",
        StepKind::FlowTest { .. } => "flow_test",
        StepKind::Trace { .. } => "trace",
        StepKind::DeadFlowPath { .. } => "dead_flow_path",
        StepKind::LossDirection => "loss_direction",
        StepKind::DnsChecks { .. } => "dns_checks",
        StepKind::NetChecks { .. } => "net_checks",
    }
}

/// A serde enum as its string (`FindingId::FlowDependentLoss` → `flow_dependent_loss`).
pub fn tag<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

/// The rows of a finished scan.
pub fn to_rows(
    report: &ScanReport,
    diagnosis: &Diagnosis,
    finished: SystemTime,
) -> serde_json::Result<FinishedRun> {
    let mut results = vec![ResultRow {
        test_id: FINGERPRINT.into(),
        data: serde_json::to_string(&report.fingerprint)?,
    }];
    for step in &report.steps {
        results.push(ResultRow {
            test_id: step_id(step).into(),
            data: serde_json::to_string(step)?,
        });
    }
    results.push(ResultRow {
        test_id: MULTIPATH.into(),
        data: serde_json::to_string(&report.multipath)?,
    });
    if let Some(wifi) = &report.wifi {
        results.push(ResultRow {
            test_id: WIFI.into(),
            data: serde_json::to_string(wifi)?,
        });
    }
    let findings = diagnosis
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            Ok(FindingRow {
                code: tag(&f.id),
                level: tag(&f.level),
                main: diagnosis.main == Some(i),
                evidence: serde_json::to_string(f)?,
            })
        })
        .collect::<serde_json::Result<_>>()?;
    Ok(FinishedRun {
        started: unix_ms(report.started_at),
        outcome: serde_json::to_string(&report.outcome)?,
        finished: unix_ms(finished),
        duration_ms: i64::try_from(report.duration.as_millis()).unwrap_or(i64::MAX),
        watchdog_overruns: report
            .watchdog_overruns
            .map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
        results,
        findings,
    })
}

/// The outcome of a stored run, if it finished.
pub fn outcome(stored: Option<&str>) -> Option<ScanOutcome> {
    stored.and_then(|json| serde_json::from_str(json).ok())
}

/// The report of a finished run. `None` for a run that did not finish.
pub fn report(stored: &StoredRun) -> serde_json::Result<Option<ScanReport>> {
    let Some(outcome) = stored.summary.outcome.as_deref() else {
        return Ok(None);
    };
    let suite: SuiteId =
        serde_json::from_value(serde_json::Value::String(stored.summary.suite.clone()))?;
    let mut report = ScanReport {
        suite,
        started_at: from_unix_ms(stored.summary.started),
        duration: Duration::from_millis(
            u64::try_from(stored.summary.duration_ms.unwrap_or(0)).unwrap_or(0),
        ),
        outcome: serde_json::from_str(outcome)?,
        fingerprint: None,
        steps: Vec::new(),
        multipath: Vec::new(),
        watchdog_overruns: stored
            .watchdog_overruns
            .map(|n| u64::try_from(n).unwrap_or(0)),
        wifi: None,
    };
    for row in &stored.results {
        match row.test_id.as_str() {
            FINGERPRINT => report.fingerprint = serde_json::from_str(&row.data)?,
            MULTIPATH => report.multipath = serde_json::from_str(&row.data)?,
            WIFI => report.wifi = Some(serde_json::from_str(&row.data)?),
            _ => report.steps.push(serde_json::from_str(&row.data)?),
        }
    }
    Ok(Some(report))
}

/// The stored findings and the index of the main one.
pub fn findings(stored: &StoredRun) -> serde_json::Result<(Vec<Finding>, Option<usize>)> {
    let findings = stored
        .findings
        .iter()
        .map(|f| serde_json::from_str(&f.evidence))
        .collect::<serde_json::Result<Vec<Finding>>>()?;
    let main = stored.findings.iter().position(|f| f.main);
    Ok((findings, main))
}
