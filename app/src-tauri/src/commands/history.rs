//! Commands of the History and events tab (`app/ui/src/tabs/history/`; S17, ADR 022): the
//! timeline, the availability calendar and the user's annotations (DESIGN §10.3, §11.1, G1–G6).
//!
//! The timeline is built when asked, from what is stored anyway:
//! - **alerts** (`event` rows of kind `alert`, written by the evaluator);
//! - **annotations**;
//! - **gaps** (sleep, network change, metered, offline, paused, the app not running);
//! - **diagnostic runs**;
//! - **public address changes**, from the public-IP monitors' samples.

use std::sync::Arc;

use lagtrail_core::export::TimelineEntry;
use lagtrail_i18n::{FluentArgs, Localizer};
use lagtrail_store::{AnnotationId, AnnotationRow, MonitorId, NewAnnotation, SampleStatus, Store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::State;

use super::{CommandError, CommandResult};
use crate::monitors::notify::number;
use crate::monitors::{Monitors, now_ms};
use crate::scan::MainFinding;
use crate::state::AppState;

/// Longest annotation text, in characters.
pub const MAX_TEXT: usize = 500;
/// Public address changes are found from the address before the range, at most this far back.
const PUBLIC_IP_LOOKBACK_MS: i64 = 7 * 24 * 3_600_000;

fn storage(e: impl ToString) -> CommandError {
    CommandError::with_detail("storage-failed", e)
}

/// `history_timeline`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Timeline {
    /// Oldest first.
    pub entries: Vec<TimelineEntry>,
}

fn parse(data: Option<&str>) -> Value {
    data.and_then(|d| serde_json::from_str(d).ok())
        .unwrap_or_else(|| json!({}))
}

fn annotation_entry(a: &AnnotationRow) -> TimelineEntry {
    TimelineEntry {
        kind: "annotation".into(),
        start: a.t,
        end: a.end,
        monitor_id: None,
        text: String::new(),
        data: json!({ "id": a.id, "text": a.text, "networkId": a.network_id }),
    }
}

/// Everything on the timeline that overlaps `[from, to)`, oldest first.
pub fn timeline(store: &Store, from: i64, to: i64) -> Result<Timeline, CommandError> {
    let mut entries = Vec::new();
    for e in store.alerts_overlapping(from, to).map_err(storage)? {
        let mut data = parse(e.data.as_deref());
        data["eventId"] = json!(e.id);
        let end = data.get("end").and_then(Value::as_i64);
        entries.push(TimelineEntry {
            kind: "alert".into(),
            start: e.t,
            end,
            monitor_id: data.get("monitorId").and_then(Value::as_i64),
            text: String::new(),
            data,
        });
    }
    for a in store.annotations(from, to).map_err(storage)? {
        entries.push(annotation_entry(&a));
    }
    for g in store.gaps(from, to).map_err(storage)? {
        entries.push(TimelineEntry {
            kind: "gap".into(),
            start: g.start,
            end: g.end,
            monitor_id: None,
            text: String::new(),
            data: json!({ "id": g.id, "reason": g.reason.as_str(), "open": g.end.is_none() }),
        });
    }
    for r in store.runs_between(from, to).map_err(storage)? {
        let main = r
            .main_finding
            .clone()
            .map(|(id, level)| MainFinding::new(id, level));
        entries.push(TimelineEntry {
            kind: "run".into(),
            start: r.started,
            end: r.duration_ms.map(|d| r.started + d),
            monitor_id: None,
            text: String::new(),
            data: json!({
                "id": r.id,
                "suite": r.suite,
                "state": r.state.as_str(),
                "mainFinding": main,
            }),
        });
    }
    // Public address changes: consecutive answers of a public-IP monitor that differ.
    for m in store
        .monitors()
        .map_err(storage)?
        .iter()
        .filter(|m| m.kind == "publicIp")
    {
        let mut previous: Option<String> = None;
        for s in store
            .samples(m.id, from - PUBLIC_IP_LOOKBACK_MS, to)
            .map_err(storage)?
            .iter()
            .filter(|s| s.status == SampleStatus::Ok)
        {
            let Some(address) = parse(s.meta.as_deref())
                .get("address")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                continue;
            };
            if let Some(before) = previous.as_ref().filter(|p| **p != address)
                && s.t >= from
            {
                entries.push(TimelineEntry {
                    kind: "public-ip".into(),
                    start: s.t,
                    end: None,
                    monitor_id: Some(m.id),
                    text: String::new(),
                    data: json!({ "previous": before, "address": address }),
                });
            }
            previous = Some(address);
        }
    }
    entries.sort_by_key(|e| e.start);
    Ok(Timeline { entries })
}

fn metric_id(metric: &str) -> &'static str {
    match metric {
        "latency-p50" => "history-export-alert-latency-p50",
        "latency-p95" => "history-export-alert-latency-p95",
        "signal-p50" => "history-export-alert-signal-p50",
        _ => "history-export-alert-failures",
    }
}

fn gap_id(reason: &str) -> &'static str {
    match reason {
        "sleep" => "history-export-gap-sleep",
        "network-change" => "history-export-gap-network-change",
        "metered" => "history-export-gap-metered",
        "paused" => "history-export-gap-paused",
        "offline" => "history-export-gap-offline",
        _ => "history-export-gap-not-running",
    }
}

/// A timeline entry in words, in the UI's language (for the CSV export; the tab formats its
/// own).
pub fn describe(l10n: &Localizer, e: &TimelineEntry) -> String {
    let d = &e.data;
    let text = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let num = |k: &str| d.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    let mut args = FluentArgs::new();
    match e.kind.as_str() {
        "alert" => {
            args.set("threshold", number(l10n, num("threshold")));
            args.set("peak", number(l10n, num("peak")));
            args.set("minutes", num("trigger"));
            l10n.format(metric_id(&text("metric")), Some(&args))
        }
        "annotation" => text("text"),
        "gap" => l10n.format(gap_id(&text("reason")), None),
        "run" => {
            let finding = d
                .get("mainFinding")
                .and_then(|f| f.get("titleId"))
                .and_then(Value::as_str)
                .map_or_else(String::new, |id| l10n.format(id, None));
            args.set("finding", finding);
            args.set("state", text("state"));
            l10n.format("history-export-run", Some(&args))
        }
        "public-ip" => {
            args.set("previous", text("previous"));
            args.set("address", text("address"));
            l10n.format("history-export-public-ip", Some(&args))
        }
        _ => String::new(),
    }
}

/// The timeline of `[from, to)` (Unix milliseconds).
#[tauri::command]
pub async fn history_timeline(
    state: State<'_, AppState>,
    from: i64,
    to: i64,
) -> CommandResult<Timeline> {
    let db = state.db.clone();
    tauri::async_runtime::spawn_blocking(move || timeline(&db.lock(), from, to))
        .await
        .map_err(storage)?
}

/// One hour of the availability calendar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HourView {
    pub t: i64,
    pub measured: u64,
    pub failed: u64,
}

/// Hours of `[from, to)` with measurements of `monitorIds` (all monitors when missing).
#[tauri::command]
pub async fn history_availability(
    state: State<'_, AppState>,
    from: i64,
    to: i64,
    monitor_ids: Option<Vec<MonitorId>>,
) -> CommandResult<Vec<HourView>> {
    let db = state.db.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let store = db.lock();
        let ids = match monitor_ids {
            Some(ids) => ids,
            None => store
                .monitors()
                .map_err(storage)?
                .iter()
                .map(|m| m.id)
                .collect(),
        };
        Ok(store
            .availability(&ids, from, to)
            .map_err(storage)?
            .iter()
            .map(|h| HourView {
                t: h.t,
                measured: h.measured,
                failed: h.failed,
            })
            .collect())
    })
    .await
    .map_err(storage)?
}

/// An annotation as the UI sends it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnnotationInput {
    pub t: i64,
    pub end: Option<i64>,
    pub text: String,
}

fn checked(input: &AnnotationInput) -> Result<String, CommandError> {
    let text = input.text.trim();
    if text.is_empty() || text.chars().count() > MAX_TEXT {
        return Err(CommandError::with_detail("annotation-invalid", "text"));
    }
    if input.end.is_some_and(|e| e < input.t) {
        return Err(CommandError::with_detail("annotation-invalid", "end"));
    }
    Ok(text.to_owned())
}

/// Adds an annotation on the network the monitors are on now.
#[tauri::command]
pub async fn history_add_annotation(
    state: State<'_, AppState>,
    monitors: State<'_, Arc<Monitors>>,
    annotation: AnnotationInput,
) -> CommandResult<TimelineEntry> {
    let text = checked(&annotation)?;
    let network_id = monitors.status().ok().and_then(|s| s.scheduler.network_id);
    let db = state.db.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let row = db
            .lock()
            .add_annotation(
                &NewAnnotation {
                    t: annotation.t,
                    end: annotation.end,
                    text: &text,
                    network_id,
                },
                now_ms(),
            )
            .map_err(storage)?;
        Ok(annotation_entry(&row))
    })
    .await
    .map_err(storage)?
}

/// Changes an annotation's time and text.
#[tauri::command]
pub async fn history_update_annotation(
    state: State<'_, AppState>,
    id: AnnotationId,
    annotation: AnnotationInput,
) -> CommandResult<TimelineEntry> {
    let text = checked(&annotation)?;
    let db = state.db.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let row = db
            .lock()
            .update_annotation(
                id,
                &NewAnnotation {
                    t: annotation.t,
                    end: annotation.end,
                    text: &text,
                    network_id: None,
                },
                now_ms(),
            )
            .map_err(storage)?
            .ok_or_else(|| CommandError::new("annotation-not-found"))?;
        Ok(annotation_entry(&row))
    })
    .await
    .map_err(storage)?
}

/// Deletes an annotation. `false` if there was none.
#[tauri::command]
pub async fn history_delete_annotation(
    state: State<'_, AppState>,
    id: AnnotationId,
) -> CommandResult<bool> {
    let db = state.db.clone();
    tauri::async_runtime::spawn_blocking(move || db.lock().delete_annotation(id).map_err(storage))
        .await
        .map_err(storage)?
}

#[cfg(test)]
mod tests;
