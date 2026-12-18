//! The "Permission status" screen's data (DESIGN §6, ADR 005, ADR 015).
//!
//! - **Local Network** (macOS): the verdict of the last check. A check sends a few LAN packets,
//!   so it runs only on demand (the screen's button) and as part of a scan (ADR 010); the screen
//!   shows when it was made.
//! - **Location** (macOS): read from a `CLLocationManager` that lives on the main thread for the
//!   rest of the run (ADR 005: the class method is unreliable inside the app). The prompt is
//!   shown only when the user clicks "Continue".
//! - **ICMP without privileges** (Linux `ping_group_range`): opening a socket, nothing sent.
//!
//! System settings open through fixed URLs chosen by an enum, never a URL from the WebView.

use std::sync::Mutex;
use std::time::SystemTime;

use lagtrail_platform::permissions::{self, PermissionState, local_network};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Runtime};

use crate::scan::persist::unix_ms;

/// Where a Local Network state came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    /// The screen's "Check again".
    Check,
    /// The fingerprint of a scan.
    Scan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalNetworkStatus {
    pub state: PermissionState,
    /// Unix milliseconds.
    pub checked_at: i64,
    pub source: Source,
}

/// Everything the screen shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionsStatus {
    /// `macos`, `windows` or `linux`: which rows and texts apply.
    pub os: &'static str,
    /// `None` until the first check or scan of this session.
    pub local_network: Option<LocalNetworkStatus>,
    pub location: PermissionState,
    pub icmp: PermissionState,
}

/// A system settings pane the screen can open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SettingsPane {
    LocalNetwork,
    Location,
}

/// The settings URL of `pane` on this OS, if it has one.
pub fn settings_url(pane: SettingsPane) -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        Some(match pane {
            // macOS 27 ignores this anchor (checked in S11; the newer
            // `com.apple.settings.PrivacySecurity.extension` form too) and shows Privacy &
            // Security, one click from Local Network; the message names that path.
            SettingsPane::LocalNetwork => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork"
            }
            SettingsPane::Location => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
            }
        })
    } else if cfg!(target_os = "windows") {
        match pane {
            SettingsPane::Location => Some("ms-settings:privacy-location"),
            SettingsPane::LocalNetwork => None,
        }
    } else {
        None
    }
}

/// Opens `pane` in the system settings. `false` if this OS has no such pane.
pub fn open_settings(pane: SettingsPane) -> std::io::Result<bool> {
    let Some(url) = settings_url(pane) else {
        return Ok(false);
    };
    #[cfg(target_os = "macos")]
    std::process::Command::new("/usr/bin/open")
        .arg(url)
        .spawn()?;
    // `explorer` exits with 1 even when it opened the page, so only the spawn counts.
    #[cfg(target_os = "windows")]
    std::process::Command::new("explorer.exe")
        .arg(url)
        .spawn()?;
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let _ = url;
    Ok(true)
}

pub fn os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// The last Local Network verdict of this session.
#[derive(Default)]
pub struct Permissions {
    local_network: Mutex<Option<LocalNetworkStatus>>,
}

impl Permissions {
    pub fn local_network(&self) -> Option<LocalNetworkStatus> {
        *self.local_network.lock().expect("permissions lock")
    }

    pub fn record_local_network(&self, state: PermissionState, source: Source) {
        *self.local_network.lock().expect("permissions lock") = Some(LocalNetworkStatus {
            state,
            checked_at: unix_ms(SystemTime::now()),
            source,
        });
    }

    /// Runs the Local Network check (blocking, up to about 4 s) and records it.
    pub fn check_local_network(&self) -> LocalNetworkStatus {
        let state = local_network::check().verdict.permission_state();
        self.record_local_network(state, Source::Check);
        self.local_network().expect("just recorded")
    }

    pub async fn status<R: Runtime>(&self, app: &AppHandle<R>) -> PermissionsStatus {
        PermissionsStatus {
            os: os(),
            local_network: self.local_network(),
            location: location_state(app).await,
            icmp: permissions::icmp_state(),
        }
    }
}

#[cfg(target_os = "macos")]
mod location {
    use std::cell::RefCell;
    use std::time::Duration;

    use lagtrail_platform::permissions::PermissionState;
    use lagtrail_platform::permissions::location::{
        LocationAuthorizer, map_status, services_enabled,
    };
    use tauri::{AppHandle, Runtime};
    use tokio::sync::oneshot;

    thread_local! {
        // Main thread only; kept for the rest of the run so the prompt and its answer arrive.
        static AUTHORIZER: RefCell<Option<LocationAuthorizer>> = const { RefCell::new(None) };
    }

    /// Runs `f` with the authorizer on the main thread (creating it once).
    async fn with_authorizer<R: Runtime, T: Send + 'static>(
        app: &AppHandle<R>,
        f: impl FnOnce(&LocationAuthorizer) -> T + Send + 'static,
    ) -> Option<T> {
        let (tx, rx) = oneshot::channel();
        app.run_on_main_thread(move || {
            AUTHORIZER.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_none() {
                    *slot = LocationAuthorizer::on_main_thread();
                }
                if let Some(authorizer) = slot.as_ref() {
                    let _ = tx.send(f(authorizer));
                }
            });
        })
        .ok()?;
        tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .ok()?
            .ok()
    }

    pub async fn state<R: Runtime>(app: &AppHandle<R>) -> PermissionState {
        match with_authorizer(app, LocationAuthorizer::status).await {
            Some(status) => map_status(status, services_enabled()),
            None => PermissionState::Unknown,
        }
    }

    /// Shows the system prompt if the user has not decided yet.
    pub async fn request<R: Runtime>(app: &AppHandle<R>) -> bool {
        with_authorizer(app, LocationAuthorizer::request_when_in_use)
            .await
            .is_some()
    }
}

/// Location permission of the app.
pub async fn location_state<R: Runtime>(app: &AppHandle<R>) -> PermissionState {
    #[cfg(target_os = "macos")]
    return location::state(app).await;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        permissions::location_state()
    }
}

/// Asks for Location (macOS). `false` where there is nothing to ask.
pub async fn request_location<R: Runtime>(app: &AppHandle<R>) -> bool {
    #[cfg(target_os = "macos")]
    return location::request(app).await;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pane_has_a_fixed_url_on_macos_and_location_on_windows() {
        let local = settings_url(SettingsPane::LocalNetwork);
        let location = settings_url(SettingsPane::Location);
        if cfg!(target_os = "macos") {
            assert!(local.unwrap().ends_with("Privacy_LocalNetwork"));
            assert!(location.unwrap().ends_with("Privacy_LocationServices"));
        } else if cfg!(target_os = "windows") {
            assert_eq!(local, None);
            assert_eq!(location, Some("ms-settings:privacy-location"));
        } else {
            assert_eq!((local, location), (None, None));
        }
    }

    #[test]
    fn the_pane_comes_from_a_closed_list() {
        let pane: SettingsPane = serde_json::from_str("\"local-network\"").unwrap();
        assert_eq!(pane, SettingsPane::LocalNetwork);
        assert!(serde_json::from_str::<SettingsPane>("\"https://example.com\"").is_err());
    }

    #[test]
    fn a_scan_records_the_local_network_state() {
        let p = Permissions::default();
        assert_eq!(p.local_network(), None);
        p.record_local_network(PermissionState::Denied, Source::Scan);
        let s = p.local_network().unwrap();
        assert_eq!((s.state, s.source), (PermissionState::Denied, Source::Scan));
        let json = serde_json::to_value(s).unwrap();
        assert_eq!(json["state"], "denied");
        assert_eq!(json["source"], "scan");
        assert!(json["checkedAt"].as_i64().unwrap() > 0);
    }
}
