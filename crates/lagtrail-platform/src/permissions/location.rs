//! macOS Location authorization through Core Location (needed for the Wi-Fi SSID and BSSID).
//!
//! Requires an app bundle whose Info.plist has `NSLocationUsageDescription` /
//! `NSLocationWhenInUseUsageDescription` (app/src-tauri/Info.plist). The prompt is shown for the
//! *responsible* process: a CLI tool started from a terminal can neither show it nor hold the
//! authorization itself (ADR 005).

// Core Location calls are `unsafe` in objc2 only because they are not audited.
#![allow(unsafe_code)]

use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2_core_location::{CLAuthorizationStatus, CLLocationManager};

use super::PermissionState;

/// Maps Core Location's status; `services_enabled` is the system-wide Location Services switch.
pub fn map_status(status: CLAuthorizationStatus, services_enabled: bool) -> PermissionState {
    if !services_enabled {
        return PermissionState::ServiceDisabled;
    }
    match status {
        CLAuthorizationStatus::NotDetermined => PermissionState::NotDetermined,
        CLAuthorizationStatus::Restricted => PermissionState::Restricted,
        CLAuthorizationStatus::Denied => PermissionState::Denied,
        CLAuthorizationStatus::AuthorizedAlways | CLAuthorizationStatus::AuthorizedWhenInUse => {
            PermissionState::Granted
        }
        _ => PermissionState::Unknown,
    }
}

/// Whether Location Services are on system-wide. Apple advises against calling this on the
/// main thread (it may block on `locationd`).
pub fn services_enabled() -> bool {
    // SAFETY: class method without preconditions.
    unsafe { CLLocationManager::locationServicesEnabled_class() }
}

/// Authorization of the current process, readable from any thread (class method, deprecated
/// since macOS 11 in favor of the instance property).
///
/// **Unreliable:** on macOS 27.0.1 it answered "not determined" in an app that was authorized
/// (CoreWLAN already returned the SSID). Use [`LocationAuthorizer::status`] in the app; this is
/// kept for CLI tools, which cannot be authorized anyway.
pub fn current_state() -> PermissionState {
    // SAFETY: class method without preconditions.
    #[allow(deprecated)]
    let status = unsafe { CLLocationManager::authorizationStatus_class() };
    map_status(status, services_enabled())
}

/// Owns a `CLLocationManager`. Created on the main thread: the manager reports authorization
/// changes on the run loop of the thread that created it, and Tauri runs the main run loop.
pub struct LocationAuthorizer {
    manager: Retained<CLLocationManager>,
}

impl LocationAuthorizer {
    pub fn new(_main_thread: MainThreadMarker) -> Self {
        // SAFETY: plain allocation and init.
        let manager = unsafe { CLLocationManager::new() };
        LocationAuthorizer { manager }
    }

    /// [`Self::new`] for callers without objc2: `None` when not on the main thread.
    pub fn on_main_thread() -> Option<Self> {
        MainThreadMarker::new().map(Self::new)
    }

    /// Raw status of this manager (does not include the system-wide switch).
    pub fn status(&self) -> CLAuthorizationStatus {
        // SAFETY: property read on a live manager.
        unsafe { self.manager.authorizationStatus() }
    }

    /// Shows the system prompt if the user has not decided yet; otherwise does nothing.
    /// The answer arrives asynchronously: poll [`Self::status`].
    pub fn request_when_in_use(&self) {
        // SAFETY: called on the main thread (the manager was created there, see `new`).
        unsafe { self.manager.requestWhenInUseAuthorization() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_mapping() {
        use CLAuthorizationStatus as S;
        assert_eq!(
            map_status(S::AuthorizedAlways, true),
            PermissionState::Granted
        );
        assert_eq!(
            map_status(S::AuthorizedWhenInUse, true),
            PermissionState::Granted
        );
        assert_eq!(map_status(S::Denied, true), PermissionState::Denied);
        assert_eq!(map_status(S::Restricted, true), PermissionState::Restricted);
        assert_eq!(
            map_status(S::NotDetermined, true),
            PermissionState::NotDetermined
        );
        assert_eq!(
            map_status(S::AuthorizedAlways, false),
            PermissionState::ServiceDisabled
        );
    }
}
