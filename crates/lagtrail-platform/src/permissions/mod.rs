//! OS permissions that hide data or block traffic (DESIGN §6, test A10; ADR 005).
//!
//! The point is to report "blocked by a permission" instead of a false network fault: the
//! macOS Local Network permission makes the router look dead, and a missing location
//! permission hides the Wi-Fi name.

use serde::{Deserialize, Serialize};

pub mod local_network;
#[cfg(target_os = "macos")]
pub mod location;

/// State of one permission, normalized across OSes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionState {
    Granted,
    Denied,
    /// The user has not been asked yet (macOS `notDetermined`, Windows `UserPromptRequired`).
    NotDetermined,
    /// Blocked by policy (MDM, parental controls); the user cannot change it.
    Restricted,
    /// The OS service behind the permission is off for everyone (macOS Location Services).
    ServiceDisabled,
    /// This OS has no such permission.
    NotRequired,
    /// The OS gives no way to read the state; only an indirect check exists.
    Unknown,
}

/// A problem shown to the user, with the Fluent message that explains it
/// (`locales/<lang>/permissions.ftl`). Each message has a `.body` attribute and, where the user
/// can fix it, an `.action` attribute for the button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Notice {
    /// macOS: Location not asked yet; the app explains before triggering the system prompt.
    LocationNotDeterminedMacos,
    /// macOS: Location denied for the app.
    LocationDeniedMacos,
    /// macOS: Location Services off system-wide.
    LocationServicesOffMacos,
    /// macOS: running as a CLI tool, which cannot hold Location authorization itself.
    LocationUnavailableCli,
    /// Windows 11 24H2+: location access off for desktop apps (or for this app).
    LocationDeniedWindows,
    /// Wi-Fi in limited mode: signal and channel shown, network name and access point hidden.
    WifiLimited,
    /// macOS: Local Network access denied; LAN tests are marked as blocked.
    LocalNetworkBlocked,
    /// The Local Network check could not decide (for example, no ARP entry for the gateway).
    LocalNetworkInconclusive,
    /// Status label for a test that did not run because of a permission.
    TestBlocked,
}

impl Notice {
    /// Fluent message id. Literal strings on purpose: `cargo xtask i18n check` looks for them.
    pub fn message_id(self) -> &'static str {
        match self {
            Notice::LocationNotDeterminedMacos => "permissions-location-not-determined-macos",
            Notice::LocationDeniedMacos => "permissions-location-denied-macos",
            Notice::LocationServicesOffMacos => "permissions-location-services-off-macos",
            Notice::LocationUnavailableCli => "permissions-location-unavailable-cli",
            Notice::LocationDeniedWindows => "permissions-location-denied-windows",
            Notice::WifiLimited => "permissions-wifi-limited",
            Notice::LocalNetworkBlocked => "permissions-local-network-blocked",
            Notice::LocalNetworkInconclusive => "permissions-local-network-inconclusive",
            Notice::TestBlocked => "permissions-test-blocked",
        }
    }

    pub const ALL: [Notice; 9] = [
        Notice::LocationNotDeterminedMacos,
        Notice::LocationDeniedMacos,
        Notice::LocationServicesOffMacos,
        Notice::LocationUnavailableCli,
        Notice::LocationDeniedWindows,
        Notice::WifiLimited,
        Notice::LocalNetworkBlocked,
        Notice::LocalNetworkInconclusive,
        Notice::TestBlocked,
    ];
}

/// Location permission of this process, without prompting. On Windows the consent status is
/// recorded in the Wi-Fi reading's `api_calls` (`AppCapability.CheckAccess`) instead.
pub fn location_state() -> PermissionState {
    #[cfg(target_os = "macos")]
    return location::current_state();
    #[cfg(target_os = "linux")]
    return PermissionState::NotRequired;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    return PermissionState::Unknown;
}

/// Whether this process may send ICMP without privileges (DESIGN §6, ADR 004).
///
/// macOS and Linux: opens and closes an ICMP datagram ("ping") socket; nothing is sent. On Linux
/// it fails with `EACCES` when the user's group is outside `net.ipv4.ping_group_range`. Windows
/// uses `IcmpSendEcho2`, which needs no privileges.
pub fn icmp_state() -> PermissionState {
    #[cfg(unix)]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
            Ok(_) => PermissionState::Granted,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => PermissionState::Denied,
            Err(_) => PermissionState::Unknown,
        }
    }
    #[cfg(not(unix))]
    PermissionState::NotRequired
}

/// Which location notice to show on macOS, if any. `ssid_visible` is what CoreWLAN actually
/// returned: R3 says the SSID can be missing even with permission, so both are checked.
pub fn macos_location_notice(
    state: PermissionState,
    is_app_bundle: bool,
    ssid_visible: bool,
) -> Option<Notice> {
    if ssid_visible {
        return None;
    }
    Some(match state {
        _ if !is_app_bundle => Notice::LocationUnavailableCli,
        PermissionState::NotDetermined => Notice::LocationNotDeterminedMacos,
        PermissionState::Denied | PermissionState::Restricted => Notice::LocationDeniedMacos,
        PermissionState::ServiceDisabled => Notice::LocationServicesOffMacos,
        // Granted, but CoreWLAN still hides the SSID: the R3 case.
        _ => Notice::WifiLimited,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `id` is defined in `file` (as a message, not inside a comment), with `.body`.
    fn defined_with_body(file: &str, id: &str) -> bool {
        let mut lines = file
            .lines()
            .skip_while(|l| !l.starts_with(&format!("{id} =")));
        lines.next().is_some()
            && lines
                .take_while(|l| l.starts_with(' ') || l.is_empty())
                .any(|l| l.trim_start().starts_with(".body ="))
    }

    #[test]
    fn every_notice_has_english_and_polish_text() {
        let en = include_str!("../../../../locales/en/permissions.ftl");
        let pl = include_str!("../../../../locales/pl/permissions.ftl");
        for notice in Notice::ALL {
            let id = notice.message_id();
            assert!(defined_with_body(en, id), "en: {id}");
            assert!(defined_with_body(pl, id), "pl: {id}");
        }
    }

    #[test]
    fn icmp_state_is_decided() {
        let state = icmp_state();
        if cfg!(target_os = "macos") {
            // The ICMP datagram socket works without privileges on macOS (ADR 004).
            assert_eq!(state, PermissionState::Granted);
        }
        if cfg!(windows) {
            assert_eq!(state, PermissionState::NotRequired);
        }
    }

    #[test]
    fn location_notice_choice() {
        use PermissionState::*;
        assert_eq!(macos_location_notice(Granted, true, true), None);
        assert_eq!(macos_location_notice(Denied, true, true), None);
        assert_eq!(
            macos_location_notice(NotDetermined, true, false),
            Some(Notice::LocationNotDeterminedMacos)
        );
        assert_eq!(
            macos_location_notice(Denied, true, false),
            Some(Notice::LocationDeniedMacos)
        );
        assert_eq!(
            macos_location_notice(ServiceDisabled, true, false),
            Some(Notice::LocationServicesOffMacos)
        );
        assert_eq!(
            macos_location_notice(Granted, true, false),
            Some(Notice::WifiLimited)
        );
        assert_eq!(
            macos_location_notice(Granted, false, false),
            Some(Notice::LocationUnavailableCli)
        );
    }
}
