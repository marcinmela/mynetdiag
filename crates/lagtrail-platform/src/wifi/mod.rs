//! Current Wi-Fi connection (DESIGN §7 B1–B2): SSID, BSSID, RSSI, noise, channel, band, width.
//!
//! Every field is optional, because each OS hides a different subset when a permission is
//! missing (ADR 005): macOS hides SSID and BSSID without Location authorization, Windows 11 24H2+
//! fails whole WLAN API calls without location consent, Linux (nl80211) needs nothing.

use serde::{Deserialize, Serialize};

pub mod nl80211;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// Wi-Fi frequency band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Band {
    #[serde(rename = "2.4 GHz")]
    Ghz2_4,
    #[serde(rename = "5 GHz")]
    Ghz5,
    #[serde(rename = "6 GHz")]
    Ghz6,
}

impl Band {
    /// Band of a channel center frequency in MHz.
    pub fn from_frequency_mhz(mhz: u32) -> Option<Band> {
        match mhz {
            2400..=2500 => Some(Band::Ghz2_4),
            // 5.9 GHz (channels up to 177) ends at 5925 MHz, where 6 GHz starts.
            4900..=5924 => Some(Band::Ghz5),
            5925..=7125 => Some(Band::Ghz6),
            _ => None,
        }
    }

    /// Channel number for a center frequency in MHz (IEEE 802.11 channel numbering).
    pub fn channel_from_frequency_mhz(mhz: u32) -> Option<u32> {
        match Band::from_frequency_mhz(mhz)? {
            Band::Ghz2_4 if mhz == 2484 => Some(14),
            Band::Ghz2_4 => mhz.checked_sub(2407).map(|d| d / 5),
            Band::Ghz5 => mhz.checked_sub(5000).map(|d| d / 5),
            // Channel 2 is the only 6 GHz channel below the 5950 MHz base.
            Band::Ghz6 if mhz == 5935 => Some(2),
            Band::Ghz6 => mhz.checked_sub(5950).map(|d| d / 5),
        }
    }
}

/// The Wi-Fi generation of the connection (DESIGN §7 B1), from the PHY mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Standard {
    /// 802.11a, b or g.
    Legacy,
    /// 802.11n.
    Wifi4,
    /// 802.11ac.
    Wifi5,
    /// 802.11ax (also on 6 GHz, "Wi-Fi 6E").
    Wifi6,
    /// 802.11be.
    Wifi7,
}

/// The security of the connection (DESIGN §7 B1), simplified to what a user can act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Security {
    Open,
    /// Opportunistic wireless encryption: no password, but encrypted.
    Owe,
    Wep,
    Wpa,
    /// WPA and WPA2 both allowed ("WPA/WPA2 Personal").
    WpaWpa2,
    Wpa2,
    Wpa3,
    /// WPA3 with WPA2 allowed for older devices.
    Wpa3Transition,
    /// 802.1X (company networks).
    Enterprise,
}

/// One call to an OS API made while reading the connection, with its outcome.
///
/// Kept in the result because *which* call failed (and with what code) is the spike's finding,
/// for example `WlanQueryInterface(current_connection)` → `ERROR_ACCESS_DENIED` on Windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiCall {
    pub api: &'static str,
    pub outcome: String,
}

impl ApiCall {
    pub fn ok(api: &'static str) -> Self {
        ApiCall {
            api,
            outcome: "ok".into(),
        }
    }

    pub fn failed(api: &'static str, outcome: impl Into<String>) -> Self {
        ApiCall {
            api,
            outcome: outcome.into(),
        }
    }
}

/// State of the Wi-Fi interface used for the connection. `None` = not available on this OS
/// or hidden by a missing permission.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct WifiConnection {
    pub interface: Option<String>,
    pub powered_on: Option<bool>,
    /// Raw SSID bytes (an SSID is not guaranteed to be UTF-8). `Some(empty)` and `None` differ:
    /// both have been seen as the "hidden by the OS" value.
    pub ssid: Option<Vec<u8>>,
    pub bssid: Option<[u8; 6]>,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub channel: Option<u32>,
    pub band: Option<Band>,
    pub channel_width_mhz: Option<u32>,
    pub tx_rate_mbps: Option<f64>,
    /// Windows only: link quality 0–100 (`wlanSignalQuality`).
    pub signal_quality_percent: Option<u32>,
    pub standard: Option<Standard>,
    pub security: Option<Security>,
    pub api_calls: Vec<ApiCall>,
}

impl WifiConnection {
    /// Signal-to-noise ratio in dB, when both values are known.
    pub fn snr_db(&self) -> Option<i32> {
        Some(self.rssi_dbm? - self.noise_dbm?)
    }

    /// Associated with a network: the radio reports a signal or a channel. Powered on but not
    /// associated is a disconnect (B3), not a missing measurement.
    pub fn associated(&self) -> bool {
        self.powered_on != Some(false) && (self.rssi_dbm.is_some() || self.channel.is_some())
    }

    /// The network name as text (an SSID need not be UTF-8), `None` when hidden or empty.
    pub fn ssid_text(&self) -> Option<String> {
        ssid_text(self.ssid.as_deref())
    }
}

/// An SSID as text, `None` when missing or empty (an empty value is the OS hiding it, never a
/// network name worth keeping).
pub fn ssid_text(ssid: Option<&[u8]>) -> Option<String> {
    let text = String::from_utf8_lossy(ssid?)
        .trim_end_matches('\0')
        .to_owned();
    (!text.is_empty()).then_some(text)
}

/// A network seen by a scan of the radio environment (DESIGN §7 B4).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct NearbyNetwork {
    /// Hidden without Location on macOS, like the connection's.
    pub ssid: Option<Vec<u8>>,
    pub bssid: Option<[u8; 6]>,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub channel: Option<u32>,
    pub band: Option<Band>,
    pub channel_width_mhz: Option<u32>,
}

/// Scans for nearby networks (DESIGN §7 B4). **Takes the radio off its channel for a few
/// seconds**: run it only when the user asks, never from a monitor (latency measured meanwhile
/// would be self-inflicted, DESIGN §8.4). Blocking.
pub fn scan() -> Result<Vec<NearbyNetwork>, WifiError> {
    #[cfg(target_os = "macos")]
    return macos::scan();
    #[cfg(not(target_os = "macos"))]
    return Err(WifiError {
        api: "scan",
        message: "unsupported operating system".into(),
    });
}

/// Reading failed as a whole (no API, no interface list), as opposed to single fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WifiError {
    pub api: &'static str,
    pub message: String,
}

impl std::fmt::Display for WifiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.api, self.message)
    }
}

impl std::error::Error for WifiError {}

/// Reads the current Wi-Fi connection. `Ok(None)`: no Wi-Fi interface.
///
/// Blocking, but bounded: CoreWLAN and the WLAN API answer from the OS's cached state,
/// and the netlink socket on Linux has a receive timeout.
pub fn read_current() -> Result<Option<WifiConnection>, WifiError> {
    #[cfg(target_os = "macos")]
    return macos::read_current();
    #[cfg(windows)]
    return windows::read_current();
    #[cfg(target_os = "linux")]
    return linux::read_current();
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    return Err(WifiError {
        api: "read_current",
        message: "unsupported operating system".into(),
    });
}

/// `aa:bb:cc:dd:ee:ff`: lower case and zero-padded, the one form MACs are stored in (the report's
/// anonymiser finds MACs by this shape).
pub fn format_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// Parses `aa:bb:cc:dd:ee:ff` (CoreWLAN pads with zeros; single digits are accepted too).
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split([':', '-']);
    for byte in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn band_and_channel_from_frequency() {
        assert_eq!(Band::from_frequency_mhz(2412), Some(Band::Ghz2_4));
        assert_eq!(Band::channel_from_frequency_mhz(2412), Some(1));
        assert_eq!(Band::channel_from_frequency_mhz(2472), Some(13));
        assert_eq!(Band::channel_from_frequency_mhz(2484), Some(14));
        assert_eq!(Band::from_frequency_mhz(5180), Some(Band::Ghz5));
        assert_eq!(Band::channel_from_frequency_mhz(5180), Some(36));
        assert_eq!(Band::channel_from_frequency_mhz(5885), Some(177));
        assert_eq!(Band::from_frequency_mhz(5955), Some(Band::Ghz6));
        assert_eq!(Band::channel_from_frequency_mhz(5955), Some(1));
        assert_eq!(Band::channel_from_frequency_mhz(5935), Some(2));
        assert_eq!(Band::channel_from_frequency_mhz(7115), Some(233));
        assert_eq!(Band::from_frequency_mhz(60_480), None);
    }

    #[test]
    fn mac_parsing() {
        assert_eq!(
            parse_mac("00:00:5e:00:53:01"),
            Some([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01])
        );
        assert_eq!(parse_mac("0:0:5e:0:53:1"), parse_mac("00:00:5e:00:53:01"));
        assert_eq!(
            parse_mac("00-00-5E-00-53-01"),
            parse_mac("00:00:5e:00:53:01")
        );
        assert_eq!(parse_mac("00:00:5e:00:53"), None);
        assert_eq!(parse_mac("00:00:5e:00:53:01:02"), None);
        assert_eq!(parse_mac("00::5e:00:53:01"), None);
        assert_eq!(parse_mac(""), None);
    }

    #[test]
    fn macs_are_formatted_padded_and_lower_case() {
        let mac = parse_mac("0:0:5E:0:53:A").unwrap();
        assert_eq!(format_mac(mac), "00:00:5e:00:53:0a");
    }

    #[test]
    fn ssid_text_drops_empty_values() {
        assert_eq!(ssid_text(None), None);
        assert_eq!(ssid_text(Some(b"")), None);
        assert_eq!(ssid_text(Some(b"\0\0")), None);
        assert_eq!(
            ssid_text(Some(b"ExampleNet")).as_deref(),
            Some("ExampleNet")
        );
        // Not UTF-8: kept, with the replacement character.
        assert_eq!(
            ssid_text(Some(b"Ex\xffNet")).as_deref(),
            Some("Ex\u{fffd}Net")
        );
    }

    #[test]
    fn association_needs_a_signal_or_a_channel() {
        assert!(!WifiConnection::default().associated());
        let on = WifiConnection {
            powered_on: Some(true),
            rssi_dbm: Some(-60),
            ..Default::default()
        };
        assert!(on.associated());
        let off = WifiConnection {
            powered_on: Some(false),
            ..on.clone()
        };
        assert!(!off.associated());
    }

    #[test]
    fn snr() {
        let c = WifiConnection {
            rssi_dbm: Some(-55),
            noise_dbm: Some(-92),
            ..Default::default()
        };
        assert_eq!(c.snr_db(), Some(37));
        assert_eq!(WifiConnection::default().snr_db(), None);
    }
}
