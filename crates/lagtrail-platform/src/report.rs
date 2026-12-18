//! Redacted S03 spike report (ADR 005): what each OS returns, without the values.
//!
//! The report records *whether* the SSID, BSSID and gateway were readable, never their values,
//! so it can be pasted into an issue, an ADR or a PR without leaking the user's network.

use serde::Serialize;

use crate::permissions::local_network;
use crate::permissions::{Notice, PermissionState};
use crate::wifi::{self, ApiCall, Band, WifiConnection};

/// What a hidden-or-not field looked like.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "bytes")]
pub enum Field {
    /// A non-empty, non-zero value of this many bytes.
    Present(usize),
    Empty,
    /// All bytes zero (some APIs use `00:00:00:00:00:00` as the "hidden" BSSID).
    Zero,
    Absent,
}

impl Field {
    pub fn of(value: Option<&[u8]>) -> Field {
        match value {
            None => Field::Absent,
            Some([]) => Field::Empty,
            Some(v) if v.iter().all(|b| *b == 0) => Field::Zero,
            Some(v) => Field::Present(v.len()),
        }
    }

    pub fn is_present(self) -> bool {
        matches!(self, Field::Present(_))
    }
}

/// A [`WifiConnection`] with SSID and BSSID reduced to [`Field`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RedactedWifi {
    pub interface: Option<String>,
    pub powered_on: Option<bool>,
    pub ssid: Field,
    pub bssid: Field,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub snr_db: Option<i32>,
    pub channel: Option<u32>,
    pub band: Option<Band>,
    pub channel_width_mhz: Option<u32>,
    pub tx_rate_mbps: Option<f64>,
    pub signal_quality_percent: Option<u32>,
    pub api_calls: Vec<ApiCall>,
}

impl From<&WifiConnection> for RedactedWifi {
    fn from(c: &WifiConnection) -> Self {
        RedactedWifi {
            interface: c.interface.clone(),
            powered_on: c.powered_on,
            ssid: Field::of(c.ssid.as_deref()),
            bssid: Field::of(c.bssid.as_ref().map(|b| &b[..])),
            rssi_dbm: c.rssi_dbm,
            noise_dbm: c.noise_dbm,
            snr_db: c.snr_db(),
            channel: c.channel,
            band: c.band,
            channel_width_mhz: c.channel_width_mhz,
            tx_rate_mbps: c.tx_rate_mbps,
            signal_quality_percent: c.signal_quality_percent,
            api_calls: c.api_calls.clone(),
        }
    }
}

/// One Wi-Fi reading, redacted.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "result")]
pub enum WifiReading {
    Connection(RedactedWifi),
    NoWifiInterface,
    Error { api: String, message: String },
}

impl WifiReading {
    pub fn read() -> WifiReading {
        match wifi::read_current() {
            Ok(Some(c)) => WifiReading::Connection(RedactedWifi::from(&c)),
            Ok(None) => WifiReading::NoWifiInterface,
            Err(e) => WifiReading::Error {
                api: e.api.into(),
                message: e.message,
            },
        }
    }

    pub fn ssid_visible(&self) -> bool {
        matches!(self, WifiReading::Connection(c) if c.ssid.is_present())
    }
}

/// The whole spike report: one run of the example or of the app with the `wifi-spike` feature.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SpikeReport {
    /// `"example"` (CLI) or `"app"` (bundle).
    pub runner: &'static str,
    pub os: &'static str,
    pub os_version: Option<String>,
    /// Running from an `.app` bundle (macOS), which is what Location and Local Network need.
    pub in_app_bundle: bool,
    pub location_before: PermissionState,
    pub location_after: Option<PermissionState>,
    /// Seconds between the location request and the final state (`None`: not requested).
    pub location_wait_s: Option<f64>,
    pub wifi_before: WifiReading,
    pub wifi_after: Option<WifiReading>,
    pub local_network_before: local_network::Check,
    pub local_network_after: Option<local_network::Check>,
    /// Fluent ids of the messages the app would show.
    pub notices: Vec<&'static str>,
}

impl SpikeReport {
    /// Fills in `notices` from the latest readings.
    pub fn finish(mut self) -> Self {
        let wifi = self.wifi_after.as_ref().unwrap_or(&self.wifi_before);
        let location = self.location_after.unwrap_or(self.location_before);
        let lan = self
            .local_network_after
            .as_ref()
            .unwrap_or(&self.local_network_before);
        let mut notices = Vec::new();
        // Wi-Fi switched off: nothing is hidden, so no permission notice.
        if matches!(wifi, WifiReading::Connection(c) if c.powered_on != Some(false)) {
            let notice = match self.os {
                "macos" => crate::permissions::macos_location_notice(
                    location,
                    self.in_app_bundle,
                    wifi.ssid_visible(),
                ),
                "windows" if !wifi.ssid_visible() => Some(Notice::LocationDeniedWindows),
                _ => None,
            };
            if let Some(n) = notice {
                notices.push(n.message_id());
                if n != Notice::WifiLimited {
                    notices.push(Notice::WifiLimited.message_id());
                }
            }
        }
        if let Some(n) = lan.verdict.notice() {
            notices.push(n.message_id());
            if n == Notice::LocalNetworkBlocked {
                notices.push(Notice::TestBlocked.message_id());
            }
        }
        self.notices = notices;
        self
    }
}

/// OS version string for the report.
pub fn os_version() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let info = objc2_foundation::NSProcessInfo::processInfo();
        Some(info.operatingSystemVersionString().to_string())
    }
    #[cfg(not(target_os = "macos"))]
    None
}

/// Whether the current executable lives inside an `.app` bundle.
pub fn in_app_bundle() -> bool {
    std::env::current_exe().ok().is_some_and(|p| {
        p.components()
            .any(|c| c.as_os_str().to_string_lossy().ends_with(".app"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::local_network::{Check, Evidence, Verdict};

    #[test]
    fn fields_are_redacted() {
        assert_eq!(Field::of(None), Field::Absent);
        assert_eq!(Field::of(Some(&[])), Field::Empty);
        assert_eq!(Field::of(Some(&[0; 6])), Field::Zero);
        assert_eq!(Field::of(Some(b"ExampleNet")), Field::Present(10));

        let c = WifiConnection {
            ssid: Some(b"ExampleNet".to_vec()),
            bssid: Some([0, 0, 0x5e, 0, 0x53, 1]),
            rssi_dbm: Some(-50),
            ..Default::default()
        };
        let json = serde_json::to_string(&RedactedWifi::from(&c)).unwrap();
        assert!(!json.contains("ExampleNet"), "{json}");
        assert!(!json.contains("83"), "{json}"); // 0x53 as a decimal byte
        assert!(
            json.contains(r#""ssid":{"state":"present","bytes":10}"#),
            "{json}"
        );
    }

    fn check(verdict: Verdict) -> Check {
        Check {
            verdict,
            evidence: Evidence {
                gateway_found: true,
                gateway_in_arp: true,
                ..Evidence::none()
            },
        }
    }

    fn report(ssid: Option<&[u8]>, location: PermissionState, lan: Verdict) -> SpikeReport {
        let wifi = WifiConnection {
            ssid: ssid.map(<[u8]>::to_vec),
            ..Default::default()
        };
        SpikeReport {
            runner: "app",
            os: "macos",
            os_version: None,
            in_app_bundle: true,
            location_before: location,
            location_after: None,
            location_wait_s: None,
            wifi_before: WifiReading::Connection(RedactedWifi::from(&wifi)),
            wifi_after: None,
            local_network_before: check(lan),
            local_network_after: None,
            notices: vec![],
        }
        .finish()
    }

    #[test]
    fn notices_follow_the_readings() {
        let r = report(None, PermissionState::Denied, Verdict::Blocked);
        assert_eq!(
            r.notices,
            vec![
                "permissions-location-denied-macos",
                "permissions-wifi-limited",
                "permissions-local-network-blocked",
                "permissions-test-blocked",
            ]
        );
        let r = report(
            Some(b"ExampleNet"),
            PermissionState::Granted,
            Verdict::Allowed,
        );
        assert!(r.notices.is_empty());
    }
}
