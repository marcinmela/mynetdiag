//! What happens when an alert changes (S17, ADR 022): an event to the UI, a system notification
//! if the rule asks for one (macOS: `UNUserNotificationCenter`, see [`show`]), and, when raised, a full diagnostics run if the rule asks for that,
//! so the run captures the problem while it lasts (DESIGN §10.3).
//!
//! Automatic diagnostics run at most once per [`DIAGNOSE_COOLDOWN_MS`] and never next to a scan
//! that is already running. The run's id is recorded in the alert's event (`runId`).

use std::sync::Mutex;

use lagtrail_core::monitor::alerts::{AlertNotice, Metric};
use lagtrail_i18n::{FluentArgs, Localizer};
use lagtrail_platform::notify::NotifyError;
use lagtrail_store::MonitorRow;
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_notification::NotificationExt;

use super::now_ms;
use crate::events::AppEvent;
use crate::state::AppState;

/// The shortest time between two automatic diagnostics runs.
pub const DIAGNOSE_COOLDOWN_MS: i64 = 30 * 60_000;

static LAST_AUTO_RUN: Mutex<Option<i64>> = Mutex::new(None);

/// Handles alert changes (the writer's hook, `Monitors::start`).
pub fn handle<R: Runtime>(app: &AppHandle<R>, notices: Vec<AlertNotice>) {
    let state = app.state::<AppState>();
    for notice in notices {
        let mut diagnosing = false;
        if notice.raised
            && notice.diagnose
            && let Some(previous) = take_cooldown(now_ms())
        {
            match state.start_scan() {
                Ok(run_id) => {
                    diagnosing = true;
                    record_run(&state, notice.event_id, run_id);
                }
                Err(e) => {
                    // Not started (a scan is running): the next alert may try again.
                    restore_cooldown(previous);
                    eprintln!("alerts: automatic diagnostics not started: {e:?}");
                }
            }
        }
        state.bus.emit(AppEvent::AlertChanged {
            rule_id: notice.rule_id,
            monitor_id: notice.monitor_id,
            raised: notice.raised,
        });
        if notice.notify {
            let monitor = state.db.lock().monitor(notice.monitor_id).ok().flatten();
            let (title, body) = texts(&state.localizer(), &notice, monitor.as_ref(), diagnosing);
            show(app, notice.event_id, title, body);
        }
    }
}

/// How long a notification may wait for the system (the first one waits for the user's answer to
/// the permission prompt).
const NOTIFY_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Shows a system notification on a thread of its own, so a permission prompt never holds the
/// database writer. macOS: `UNUserNotificationCenter` (`lagtrail_platform::notify`); elsewhere
/// the notification plugin.
fn show<R: Runtime>(app: &AppHandle<R>, event_id: i64, title: String, body: String) {
    show_with_id(app, format!("lagtrail-alert-{event_id}"), title, body);
}

/// [`show`] with any notification id (S25: "an update is available").
pub(crate) fn show_with_id<R: Runtime>(
    app: &AppHandle<R>,
    id: String,
    title: String,
    body: String,
) {
    let app = app.clone();
    let spawned = std::thread::Builder::new()
        .name("alert-notification".into())
        .spawn(
            move || match lagtrail_platform::notify::post(&id, &title, &body, NOTIFY_WAIT) {
                Ok(()) => {}
                Err(NotifyError::Unsupported) => {
                    if let Err(e) = app.notification().builder().title(title).body(body).show() {
                        eprintln!("alerts: notification: {e}");
                    }
                }
                Err(e) => eprintln!("alerts: notification: {e:?}"),
            },
        );
    if let Err(e) = spawned {
        eprintln!("alerts: notification thread: {e}");
    }
}

/// Takes the cooldown if it has passed; returns the time it held before, to put back if the scan
/// does not start.
fn take_cooldown(now: i64) -> Option<Option<i64>> {
    let mut last = LAST_AUTO_RUN.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|t| now - t < DIAGNOSE_COOLDOWN_MS) {
        return None;
    }
    Some(last.replace(now))
}

fn restore_cooldown(previous: Option<i64>) {
    *LAST_AUTO_RUN.lock().unwrap_or_else(|e| e.into_inner()) = previous;
}

fn record_run(state: &AppState, event_id: i64, run_id: i64) {
    let store = state.db.lock();
    let Ok(Some(event)) = store.event(event_id) else {
        return;
    };
    let mut data: serde_json::Value = event
        .data
        .as_deref()
        .and_then(|d| serde_json::from_str(d).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    data["runId"] = serde_json::json!(run_id);
    let _ = store.set_event_data(event_id, &data.to_string());
}

/// A monitor's name for a notification: the user's, or its kind and target.
pub fn plain_name(l10n: &Localizer, row: &MonitorRow) -> String {
    if !row.name.trim().is_empty() && row.name != row.kind {
        return row.name.clone();
    }
    let config: serde_json::Value = serde_json::from_str(&row.config).unwrap_or_default();
    let target = ["target", "server", "url"]
        .iter()
        .find_map(|k| config.get(k).and_then(|v| v.as_str()))
        .unwrap_or("");
    let mut args = FluentArgs::new();
    args.set("kind", row.kind.to_uppercase());
    args.set("target", target.to_owned());
    l10n.format("monitors-alert-auto-name", Some(&args))
        .trim()
        .to_owned()
}

/// A number for a text made in Rust: whole above 10, one decimal below, with the decimal
/// separator of the UI's language (Fluent in Rust does not localise numbers).
pub fn number(l10n: &Localizer, v: f64) -> String {
    let rounded = if v.abs() >= 10.0 {
        v.round()
    } else {
        (v * 10.0).round() / 10.0
    };
    let text = format!("{rounded}");
    if lagtrail_core::export::CsvDialect::for_language(l10n.language())
        == lagtrail_core::export::CsvDialect::Semicolon
    {
        text.replace('.', ",")
    } else {
        text
    }
}

/// The notification's title and body.
pub fn texts(
    l10n: &Localizer,
    notice: &AlertNotice,
    monitor: Option<&MonitorRow>,
    diagnosing: bool,
) -> (String, String) {
    let name = monitor.map_or_else(
        || format!("#{}", notice.monitor_id),
        |m| plain_name(l10n, m),
    );
    let mut args = FluentArgs::new();
    args.set("monitor", name);
    args.set("threshold", number(l10n, notice.threshold));
    args.set("peak", number(l10n, notice.peak));
    let minutes = (notice.end.unwrap_or_else(now_ms) - notice.start).max(0) / 60_000;
    args.set("minutes", minutes);
    if !notice.raised {
        return (
            l10n.format("monitors-alert-cleared-title", Some(&args)),
            l10n.format("monitors-alert-cleared-body", Some(&args)),
        );
    }
    let mut body = match notice.metric {
        Metric::Failures => l10n.format("monitors-alert-body-failures", Some(&args)),
        Metric::LatencyP50 => l10n.format("monitors-alert-body-latency-p50", Some(&args)),
        Metric::LatencyP95 => l10n.format("monitors-alert-body-latency-p95", Some(&args)),
        Metric::SignalP50 => l10n.format("monitors-alert-body-signal-p50", Some(&args)),
    };
    if diagnosing {
        body.push(' ');
        body.push_str(&l10n.format("monitors-alert-diagnosing", None));
    }
    (
        l10n.format("monitors-alert-raised-title", Some(&args)),
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::i18n::builtin;

    fn notice(raised: bool) -> AlertNotice {
        AlertNotice {
            rule_id: 1,
            monitor_id: 2,
            event_id: 3,
            raised,
            metric: Metric::Failures,
            threshold: 5.0,
            peak: 47.4,
            start: 0,
            end: Some(12 * 60_000),
            notify: true,
            diagnose: true,
        }
    }

    fn router() -> MonitorRow {
        MonitorRow {
            id: 2,
            name: String::new(),
            kind: "dns".into(),
            config: r#"{"kind":"dns","server":"192.168.50.1","name":"example.com"}"#.into(),
            interval_ms: 10_000,
            enabled: true,
            created: 0,
            updated: 0,
        }
    }

    #[test]
    fn notifications_name_the_monitor_and_the_rule_in_the_ui_language() {
        let en = Localizer::new(builtin(), "en");
        let (title, body) = texts(&en, &notice(true), Some(&router()), true);
        assert_eq!(title, "Alert: DNS 192.168.50.1");
        assert!(body.starts_with("Timeouts and errors above 5 %"), "{body}");
        assert!(body.contains("47 %"), "{body}");
        assert_eq!(number(&en, 2.46), "2.5");
        assert!(body.ends_with("Full diagnostics started."), "{body}");
        let pl = Localizer::new(builtin(), "pl");
        let (title, body) = texts(&pl, &notice(false), Some(&router()), false);
        assert_eq!(title, "Rozwiązane: DNS 192.168.50.1");
        assert!(body.contains("12 min"), "{body}");
        assert_eq!(number(&pl, 2.46), "2,5");
    }

    #[test]
    fn automatic_diagnostics_wait_for_the_cooldown() {
        let now = 1_000_000_000_000;
        let previous = take_cooldown(now).expect("free");
        assert!(take_cooldown(now + 60_000).is_none());
        // A scan that did not start gives the cooldown back.
        restore_cooldown(previous);
        assert!(take_cooldown(now + 60_000).is_some());
        assert!(take_cooldown(now + 120_000).is_none());
        assert!(take_cooldown(now + 60_000 + DIAGNOSE_COOLDOWN_MS).is_some());
    }
}
