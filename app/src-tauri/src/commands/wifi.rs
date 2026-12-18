//! Commands of the Wi-Fi tab (`app/ui/src/tabs/wifi/`; DESIGN §7 B1–B4; S20, ADR 025).
//!
//! - `wifi_status`: the connection now (B1, B2): read from the OS, nothing sent. With the reason
//!   when there is nothing to show (no Wi-Fi, radio off, not associated, not supported), and the
//!   Location notice when the OS hides the network's name and access point (ADR 005).
//! - `wifi_history`: the signal, roaming and disconnects (B2, B3), from the Wi-Fi monitor's
//!   samples. The tab measures nothing itself: without a monitor there is no history.
//! - `wifi_start_monitor`: turns on the Wi-Fi monitor, creating it if there is none.
//! - `wifi_scan`: the radio environment (B4), **only when the user asks**: a scan takes the
//!   radio off its channel for a few seconds. Its result is returned and kept nowhere: neither in
//!   the database nor in a report (the neighbours' names are not the user's to share).
//!
//! macOS only until stage 7: elsewhere `wifi_status` says `not-supported` and `wifi_scan` fails
//! with that code. A database seeded with the synthetic week (ADR 020) shows a synthetic
//! connection and scan (`demo`), so the tab can be shown and pictured without the real network.

use std::time::Duration;

use lagtrail_core::monitor::MonitorConfig;
use lagtrail_core::wifi::{self, Environment, History, Quality, StoredSample, WifiRead};
use lagtrail_platform::permissions::{self as platform_permissions, PermissionState};
use lagtrail_platform::wifi::{Band, NearbyNetwork, Security, Standard, WifiConnection};
use lagtrail_store::MonitorId;
use serde::Serialize;
use tauri::{AppHandle, State};

use super::{CommandError, CommandResult};
use crate::monitors::{MonitorInput, Monitors, now_ms, seed};
use crate::permissions;
use crate::state::AppState;

mod demo;
#[cfg(test)]
mod tests;

/// The longest a scan may take before it is given up.
const SCAN_LIMIT: Duration = Duration::from_secs(20);
/// The longest range of history the tab asks for.
const MAX_RANGE_MS: i64 = 7 * 24 * 3_600_000;
/// Most points of the signal chart; more are thinned to the weakest of each slice.
const MAX_POINTS: usize = 4_000;

/// The connection as the tab shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionView {
    pub interface: Option<String>,
    /// `None`: hidden by the OS (Location) or a hidden network.
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub snr_db: Option<i32>,
    pub quality: Option<Quality>,
    pub channel: Option<u32>,
    pub band: Option<Band>,
    pub channel_width_mhz: Option<u32>,
    pub standard: Option<Standard>,
    pub security: Option<Security>,
    pub tx_rate_mbps: Option<f64>,
}

impl ConnectionView {
    pub fn of(c: &WifiConnection) -> ConnectionView {
        let snr = c.snr_db();
        ConnectionView {
            interface: c.interface.clone(),
            ssid: c.ssid_text(),
            bssid: c.bssid.map(lagtrail_platform::wifi::format_mac),
            rssi_dbm: c.rssi_dbm,
            noise_dbm: c.noise_dbm,
            snr_db: snr,
            quality: wifi::quality(c.rssi_dbm, snr),
            channel: c.channel,
            band: c.band,
            channel_width_mhz: c.channel_width_mhz,
            standard: c.standard,
            security: c.security,
            tx_rate_mbps: c.tx_rate_mbps,
        }
    }
}

/// What `wifi_status` returns.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiStatusView {
    /// Synthetic data (a seeded database): nothing was read from this computer.
    pub demo: bool,
    /// `associated`, `not-associated`, `off`, `no-wifi`, `read-failed` or `not-supported`.
    pub state: &'static str,
    pub connection: Option<ConnectionView>,
    /// The default route goes over this Wi-Fi interface (otherwise the Wi-Fi is not what the
    /// other tabs measure).
    pub on_route: bool,
    pub location: PermissionState,
    /// A `permissions.ftl` message explaining what is hidden and why, when the network's name is.
    pub notice: Option<&'static str>,
    /// The Wi-Fi monitor that the history comes from, and whether it is on.
    pub monitor_id: Option<MonitorId>,
    pub monitor_enabled: bool,
}

/// The state's name, as the UI receives it.
fn state_name(read: &WifiRead) -> &'static str {
    match read {
        WifiRead::Associated(_) => "associated",
        WifiRead::NotAssociated => "not-associated",
        WifiRead::Off => "off",
        WifiRead::NoInterface => "no-wifi",
        WifiRead::Failed => "read-failed",
        WifiRead::Unsupported => "not-supported",
    }
}

/// The status of a reading. `location` is the app's Location state, `route` the default
/// route's interface, `in_app` whether this is the app bundle (ADR 005: a CLI cannot hold Location).
pub fn status_of(
    read: &WifiRead,
    location: PermissionState,
    route: Option<&str>,
    in_app: bool,
) -> WifiStatusView {
    let connection = read.connection();
    let ssid_visible = connection.and_then(WifiConnection::ssid_text).is_some();
    let notice = connection
        .filter(|_| cfg!(target_os = "macos"))
        .and_then(|_| platform_permissions::macos_location_notice(location, in_app, ssid_visible))
        .map(|n| n.message_id());
    WifiStatusView {
        demo: false,
        state: state_name(read),
        on_route: connection
            .and_then(|c| c.interface.as_deref())
            .is_some_and(|i| route == Some(i)),
        connection: connection.map(ConnectionView::of),
        location,
        notice,
        monitor_id: None,
        monitor_enabled: false,
    }
}

/// The Wi-Fi monitor to use: the first enabled one, else the first one.
fn wifi_monitor(state: &AppState) -> CommandResult<Option<(MonitorId, bool)>> {
    let monitors = state.db.lock().monitors().map_err(storage)?;
    let wifi: Vec<_> = monitors.iter().filter(|m| m.kind == "wifi").collect();
    Ok(wifi
        .iter()
        .find(|m| m.enabled)
        .or(wifi.first())
        .map(|m| (m.id, m.enabled)))
}

fn storage(e: impl ToString) -> CommandError {
    CommandError::with_detail("storage-failed", e)
}

fn is_demo(state: &AppState) -> bool {
    state
        .db
        .lock()
        .kv_get(seed::SYNTHETIC_KEY)
        .ok()
        .flatten()
        .is_some()
}

/// The Wi-Fi connection now. Sends nothing.
#[tauri::command]
pub async fn wifi_status(
    app: AppHandle,
    state: State<'_, AppState>,
) -> CommandResult<WifiStatusView> {
    let location = permissions::location_state(&app).await;
    let mut view = if is_demo(&state) {
        demo::status()
    } else {
        tauri::async_runtime::spawn_blocking(move || {
            let read = wifi::read();
            let route = lagtrail_platform::local::interfaces::read()
                .1
                .map(|r| r.interface);
            status_of(
                &read,
                location,
                route.as_deref(),
                lagtrail_platform::report::in_app_bundle(),
            )
        })
        .await
        .map_err(|e| CommandError::with_detail("check-failed", e))?
    };
    if let Some((id, enabled)) = wifi_monitor(&state)? {
        view.monitor_id = Some(id);
        view.monitor_enabled = enabled;
    }
    Ok(view)
}

/// What `wifi_history` returns.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryView {
    pub monitor_id: Option<MonitorId>,
    #[serde(flatten)]
    pub history: History,
}

/// Thins `points` to at most `max`, keeping the weakest signal of each slice (a dip is what the
/// chart must not lose).
pub fn thin(history: &mut History, max: usize) {
    let n = history.points.len();
    if n <= max || max == 0 {
        return;
    }
    let slice = n.div_ceil(max);
    history.points = history
        .points
        .chunks(slice)
        .filter_map(|c| c.iter().min_by_key(|p| p.rssi_dbm).copied())
        .collect();
}

/// The signal, roaming and disconnects of `[from, to)` (at most 7 days), from the Wi-Fi monitor
/// (`monitor_id`, or the one `wifi_status` names).
#[tauri::command]
pub async fn wifi_history(
    state: State<'_, AppState>,
    from: i64,
    to: i64,
    monitor_id: Option<MonitorId>,
) -> CommandResult<HistoryView> {
    let from = from.max(to - MAX_RANGE_MS);
    let monitor_id = match monitor_id {
        Some(id) => Some(id),
        None => wifi_monitor(&state)?.map(|(id, _)| id),
    };
    let Some(id) = monitor_id else {
        return Ok(HistoryView {
            monitor_id: None,
            history: History::default(),
        });
    };
    let db = state.db.clone();
    let rows = tauri::async_runtime::spawn_blocking(move || db.lock().samples(id, from, to))
        .await
        .map_err(storage)?
        .map_err(storage)?;
    let samples: Vec<StoredSample> = rows
        .into_iter()
        .map(|r| StoredSample {
            t: r.t,
            status: r.status,
            value: r.value_ms,
            meta: r.meta,
        })
        .collect();
    let mut history = wifi::history(&samples);
    thin(&mut history, MAX_POINTS);
    Ok(HistoryView {
        monitor_id: Some(id),
        history,
    })
}

/// Turns the Wi-Fi monitor on (every 10 s), creating it if there is none. It sends nothing, so
/// it costs nothing of the monitors' packet budget.
#[tauri::command]
pub async fn wifi_start_monitor(
    state: State<'_, AppState>,
    service: State<'_, std::sync::Arc<Monitors>>,
) -> CommandResult<MonitorId> {
    if !wifi::SUPPORTED {
        return Err(CommandError::new("not-supported"));
    }
    let existing = wifi_monitor(&state)?;
    let service = service.inner().clone();
    tauri::async_runtime::spawn_blocking(move || match existing {
        Some((id, true)) => Ok(id),
        Some((id, false)) => service.set_enabled(id, true).map(|v| v.id),
        None => {
            let config = MonitorConfig::Wifi {};
            service
                .create(&MonitorInput {
                    name: String::new(),
                    interval_ms: Some(config.default_interval().as_millis() as u64),
                    config: serde_json::from_str(&config.to_json()).expect("a JSON object"),
                    enabled: true,
                })
                .map(|v| v.id)
        }
    })
    .await
    .map_err(storage)?
}

/// What `wifi_scan` returns.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanView {
    pub demo: bool,
    /// Unix milliseconds.
    pub scanned_at: i64,
    #[serde(flatten)]
    pub environment: Environment,
}

/// Scans the radio environment (B4): nearby networks, how busy each channel is, and a better
/// channel if one is clearly less busy. Takes a few seconds and interrupts the Wi-Fi briefly.
#[tauri::command]
pub async fn wifi_scan(state: State<'_, AppState>) -> CommandResult<ScanView> {
    if is_demo(&state) {
        return Ok(ScanView {
            demo: true,
            scanned_at: now_ms(),
            environment: demo::environment(),
        });
    }
    if !wifi::SUPPORTED {
        return Err(CommandError::new("not-supported"));
    }
    let task = tauri::async_runtime::spawn_blocking(
        || -> Result<(Vec<NearbyNetwork>, WifiRead), String> {
            let found = lagtrail_platform::wifi::scan().map_err(|e| e.to_string())?;
            Ok((found, wifi::read()))
        },
    );
    let (found, read) = tokio::time::timeout(SCAN_LIMIT, task)
        .await
        .map_err(|_| CommandError::with_detail("wifi-scan-failed", "timeout"))?
        .map_err(|e| CommandError::with_detail("wifi-scan-failed", e))?
        .map_err(|e| CommandError::with_detail("wifi-scan-failed", e))?;
    Ok(ScanView {
        demo: false,
        scanned_at: now_ms(),
        environment: wifi::channels(&found, read.connection()),
    })
}
