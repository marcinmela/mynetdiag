//! Commands of the Monitors tab (`app/ui/src/tabs/monitors/`; S15, ADR 019; S16, ADR 020). The
//! service lives in `crate::monitors`.
//!
//! Every command runs its SQLite work off Tauri's main thread (`spawn_blocking`).

use std::sync::Arc;

use lagtrail_store::MonitorId;
use tauri::{Manager, State};

use super::{CommandError, CommandResult};
use crate::events::AppEvent;
use crate::monitors::alert_rules::{AlertRuleInput, AlertRuleView};
use crate::monitors::templates::{self, Template};
use crate::monitors::{
    AlertHook, GapView, MonitorInput, MonitorView, Monitors, MonitorsStatus, SOAK_FLAG,
    TemplatePlanItem, TemplateResult, notify, seed,
};
use crate::state::AppState;
use lagtrail_core::monitor::alerts::AlertNotice;
use lagtrail_store::AlertRuleId;

/// Starts monitoring (`commands::setup`).
pub fn setup(app: &mut tauri::App) {
    let state = app.state::<AppState>();
    // A synthetic week for developing the tab (ADR 020): seed an empty database and exit.
    if std::env::args().any(|a| a == seed::SEED_FLAG) {
        // Only into a folder named on purpose, never the app's own data folder.
        let code = if std::env::var_os(crate::db::DATA_DIR_ENV).is_some_and(|d| !d.is_empty()) {
            seed::run(&Monitors::detached(state.db.clone()).0)
        } else {
            eprintln!(
                "{}: set {} to an empty folder",
                seed::SEED_FLAG,
                crate::db::DATA_DIR_ENV
            );
            2
        };
        std::process::exit(code);
    }
    let detached = Monitors::detached(state.db.clone()).0;
    // The S04 spikes run several instances on one database, and a seeded database holds
    // generated samples: neither measures anything.
    let monitors = if std::env::args().any(|a| a.starts_with("--spike")) || detached.is_synthetic()
    {
        detached
    } else {
        let soak = std::env::args().any(|a| a == SOAK_FLAG);
        let handle = app.handle().clone();
        let on_alerts: AlertHook = Arc::new(move |notices| notify::handle(&handle, notices));
        Monitors::start(state.db.clone(), &state.engine, soak, on_alerts)
    };
    app.manage(Arc::new(monitors));
}

type Service<'a> = State<'a, Arc<Monitors>>;

async fn blocking<T: Send + 'static>(
    service: &Arc<Monitors>,
    f: impl FnOnce(&Monitors) -> CommandResult<T> + Send + 'static,
) -> CommandResult<T> {
    let service = service.clone();
    tauri::async_runtime::spawn_blocking(move || f(&service))
        .await
        .map_err(|e| CommandError::with_detail("storage-failed", e))?
}

/// Every monitor, with its newest sample.
#[tauri::command]
pub async fn monitors_list(service: Service<'_>) -> CommandResult<Vec<MonitorView>> {
    blocking(&service, |m| m.list()).await
}

/// Stores a new monitor and starts it if enabled. Fails with `monitor-invalid` (the detail
/// names the field) or `monitor-over-budget`.
#[tauri::command]
pub async fn monitors_create(
    service: Service<'_>,
    monitor: MonitorInput,
) -> CommandResult<MonitorView> {
    blocking(&service, move |m| m.create(&monitor)).await
}

/// Replaces a monitor's settings.
#[tauri::command]
pub async fn monitors_update(
    service: Service<'_>,
    id: MonitorId,
    monitor: MonitorInput,
) -> CommandResult<MonitorView> {
    blocking(&service, move |m| m.update(id, &monitor)).await
}

/// Turns a monitor on or off.
#[tauri::command]
pub async fn monitors_set_enabled(
    service: Service<'_>,
    id: MonitorId,
    enabled: bool,
) -> CommandResult<MonitorView> {
    blocking(&service, move |m| m.set_enabled(id, enabled)).await
}

/// Deletes a monitor with its samples. `false` if there was none.
#[tauri::command]
pub async fn monitors_delete(service: Service<'_>, id: MonitorId) -> CommandResult<bool> {
    blocking(&service, move |m| m.delete(id)).await
}

/// Pauses or resumes all monitoring (recorded as a gap).
#[tauri::command]
pub fn monitors_pause(service: Service<'_>, paused: bool) {
    service.pause(paused);
}

/// Runs a monitor now, off its schedule.
#[tauri::command]
pub fn monitors_run_now(service: Service<'_>, id: MonitorId) {
    service.run_now(id);
}

/// The scheduler's state, the packet budget and the database's size.
#[tauri::command]
pub async fn monitors_status(service: Service<'_>) -> CommandResult<MonitorsStatus> {
    blocking(&service, |m| m.status()).await
}

/// Gaps (sleep, network change, metered, offline, paused, not running) overlapping
/// `[from, to)`.
#[tauri::command]
pub async fn monitors_gaps(
    service: Service<'_>,
    from: i64,
    to: i64,
) -> CommandResult<Vec<GapView>> {
    blocking(&service, move |m| m.gaps(from, to)).await
}

/// A chart series of `[from, to)` as binary (layout in `monitors/series.rs`). `resolution`
/// (`raw`, `1m`, `5m`, `1h`) is chosen automatically when missing (ADR 006).
#[tauri::command]
pub async fn monitors_series(
    service: Service<'_>,
    id: MonitorId,
    from: i64,
    to: i64,
    resolution: Option<String>,
) -> CommandResult<tauri::ipc::Response> {
    blocking(&service, move |m| {
        m.series(id, from, to, resolution.as_deref())
    })
    .await
    .map(tauri::ipc::Response::new)
}

/// The ready-made sets of monitors (DESIGN §10.1).
#[tauri::command]
pub fn monitors_templates() -> Vec<Template> {
    templates::templates()
}

/// What a template would add, and which of its monitors are there already
/// (`param` as for `monitors_apply_template`).
#[tauri::command]
pub async fn monitors_template_plan(
    service: Service<'_>,
    id: String,
    param: Option<String>,
) -> CommandResult<Vec<TemplatePlanItem>> {
    blocking(&service, move |m| m.template_plan(&id, param.as_deref())).await
}

/// Creates the monitors of a template that are not there yet, and gives the existing monitors
/// in `update` the template's interval, all or none (the budget is checked for the whole
/// result). `param` is the host name the "remote work" template asks for.
#[tauri::command]
pub async fn monitors_apply_template(
    service: Service<'_>,
    id: String,
    param: Option<String>,
    update: Option<Vec<MonitorId>>,
) -> CommandResult<TemplateResult> {
    blocking(&service, move |m| {
        m.apply_template(&id, param.as_deref(), &update.unwrap_or_default())
    })
    .await
}

/// Tells the UI that an alert was closed by a change of its rule or monitor.
fn announce(state: &AppState, closed: Option<AlertNotice>) {
    if let Some(n) = closed {
        state.bus.emit(AppEvent::AlertChanged {
            rule_id: n.rule_id,
            monitor_id: n.monitor_id,
            raised: false,
        });
    }
}

/// Every alert rule with its state (S17, ADR 022).
#[tauri::command]
pub async fn monitors_alert_rules(service: Service<'_>) -> CommandResult<Vec<AlertRuleView>> {
    blocking(&service, |m| m.alert_rules()).await
}

/// Creates a rule (no `id`) or changes one, which closes its open alert and starts its
/// hysteresis again. Fails with `alert-invalid` (the detail names the field: `metric`,
/// `threshold`, `minutes`).
#[tauri::command]
pub async fn monitors_save_alert_rule(
    service: Service<'_>,
    state: State<'_, AppState>,
    rule: AlertRuleInput,
) -> CommandResult<AlertRuleView> {
    let (view, closed) = blocking(&service, move |m| m.save_alert_rule(&rule)).await?;
    announce(&state, closed);
    Ok(view)
}

/// Deletes a rule; its alerts stay on the timeline. `false` if there was none.
#[tauri::command]
pub async fn monitors_delete_alert_rule(
    service: Service<'_>,
    state: State<'_, AppState>,
    id: AlertRuleId,
) -> CommandResult<bool> {
    let (deleted, closed) = blocking(&service, move |m| m.delete_alert_rule(id)).await?;
    announce(&state, closed);
    Ok(deleted)
}
