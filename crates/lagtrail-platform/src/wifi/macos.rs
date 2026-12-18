//! macOS: CoreWLAN (`CWWiFiClient.sharedWiFiClient().interface()`).
//!
//! Since macOS 14, `ssid`/`ssidData`/`bssid` return nil unless the *responsible* process (the app,
//! not a CLI tool run from a terminal) has Location authorization (ADR 005). Signal, noise and
//! channel do not need it.

// CoreWLAN getters are `unsafe` in objc2 only because they are not audited; they are plain
// property reads without preconditions.
#![allow(unsafe_code)]

use objc2_core_wlan::{
    CWChannel, CWChannelBand, CWChannelWidth, CWPHYMode, CWSecurity, CWWiFiClient,
};

use super::{
    ApiCall, Band, NearbyNetwork, Security, Standard, WifiConnection, WifiError, parse_mac,
};

/// Band and width of a channel; its number when positive.
fn channel_info(channel: &CWChannel) -> (Option<u32>, Option<Band>, Option<u32>) {
    // SAFETY (all three): property getters on a live CWChannel.
    let number = unsafe { channel.channelNumber() };
    let band = match unsafe { channel.channelBand() } {
        CWChannelBand::Band2GHz => Some(Band::Ghz2_4),
        CWChannelBand::Band5GHz => Some(Band::Ghz5),
        CWChannelBand::Band6GHz => Some(Band::Ghz6),
        _ => None,
    };
    let width = match unsafe { channel.channelWidth() } {
        CWChannelWidth::Width20MHz => Some(20),
        CWChannelWidth::Width40MHz => Some(40),
        CWChannelWidth::Width80MHz => Some(80),
        CWChannelWidth::Width160MHz => Some(160),
        _ => None,
    };
    (u32::try_from(number).ok().filter(|n| *n > 0), band, width)
}

/// CoreWLAN's PHY mode. 802.11be is not in the SDK's enum this crate was generated from; the
/// next value (7) is taken as 802.11be.
fn standard(mode: CWPHYMode) -> Option<Standard> {
    match mode.0 {
        1..=3 => Some(Standard::Legacy),
        4 => Some(Standard::Wifi4),
        5 => Some(Standard::Wifi5),
        6 => Some(Standard::Wifi6),
        7 => Some(Standard::Wifi7),
        _ => None,
    }
}

fn security(security: CWSecurity) -> Option<Security> {
    Some(match security {
        CWSecurity::None => Security::Open,
        CWSecurity::OWE | CWSecurity::OWETransition => Security::Owe,
        CWSecurity::WEP | CWSecurity::DynamicWEP => Security::Wep,
        CWSecurity::WPAPersonal => Security::Wpa,
        CWSecurity::WPAPersonalMixed => Security::WpaWpa2,
        CWSecurity::WPA2Personal | CWSecurity::Personal => Security::Wpa2,
        CWSecurity::WPA3Personal => Security::Wpa3,
        CWSecurity::WPA3Transition => Security::Wpa3Transition,
        CWSecurity::WPAEnterprise
        | CWSecurity::WPAEnterpriseMixed
        | CWSecurity::WPA2Enterprise
        | CWSecurity::Enterprise
        | CWSecurity::WPA3Enterprise => Security::Enterprise,
        _ => return None,
    })
}

pub(super) fn read_current() -> Result<Option<WifiConnection>, WifiError> {
    // SAFETY: `sharedWiFiClient` returns a process-wide singleton; Apple documents CWWiFiClient
    // and CWInterface property reads as safe from any thread.
    let client = unsafe { CWWiFiClient::sharedWiFiClient() };
    // SAFETY: as above.
    let Some(iface) = (unsafe { client.interface() }) else {
        return Ok(None);
    };

    // SAFETY (all blocks below): property getters on a live CWInterface / CWChannel.
    let mut c = WifiConnection {
        interface: unsafe { iface.interfaceName() }.map(|s| s.to_string()),
        powered_on: Some(unsafe { iface.powerOn() }),
        api_calls: vec![ApiCall::ok("CWWiFiClient.interface")],
        ..WifiConnection::default()
    };

    match unsafe { iface.ssidData() } {
        Some(data) => {
            c.ssid = Some(data.to_vec());
            c.api_calls.push(ApiCall::ok("CWInterface.ssidData"));
        }
        None => c
            .api_calls
            .push(ApiCall::failed("CWInterface.ssidData", "nil")),
    }
    match unsafe { iface.bssid() } {
        Some(text) => {
            let text = text.to_string();
            c.bssid = parse_mac(&text);
            c.api_calls.push(if c.bssid.is_some() {
                ApiCall::ok("CWInterface.bssid")
            } else {
                // Do not echo the value: it may be a real BSSID.
                ApiCall::failed("CWInterface.bssid", "unparsable")
            });
        }
        None => c
            .api_calls
            .push(ApiCall::failed("CWInterface.bssid", "nil")),
    }

    // 0 means "not associated" for both values.
    let rssi = unsafe { iface.rssiValue() };
    let noise = unsafe { iface.noiseMeasurement() };
    c.rssi_dbm = (rssi != 0).then_some(rssi as i32);
    c.noise_dbm = (noise != 0).then_some(noise as i32);
    let rate = unsafe { iface.transmitRate() };
    c.tx_rate_mbps = (rate > 0.0).then_some(rate);

    if let Some(channel) = unsafe { iface.wlanChannel() } {
        (c.channel, c.band, c.channel_width_mhz) = channel_info(&channel);
        c.api_calls.push(ApiCall::ok("CWInterface.wlanChannel"));
    } else {
        c.api_calls
            .push(ApiCall::failed("CWInterface.wlanChannel", "nil"));
    }
    if c.associated() {
        c.standard = standard(unsafe { iface.activePHYMode() });
        c.security = security(unsafe { iface.security() });
    }

    Ok(Some(c))
}

pub(super) fn scan() -> Result<Vec<NearbyNetwork>, WifiError> {
    // SAFETY: as in `read_current`.
    let client = unsafe { CWWiFiClient::sharedWiFiClient() };
    // SAFETY: as above.
    let Some(iface) = (unsafe { client.interface() }) else {
        return Ok(Vec::new());
    };
    // SAFETY: a blocking scan on a live CWInterface; `nil` asks for every network.
    let found = unsafe { iface.scanForNetworksWithName_error(None) }.map_err(|e| WifiError {
        api: "CWInterface.scanForNetworksWithName",
        // The error's code only: its description could name a network.
        message: format!("error {}", e.code()),
    })?;
    let mut out: Vec<NearbyNetwork> = found
        .iter()
        .map(|n| {
            // SAFETY (all blocks): property getters on a live CWNetwork.
            let rssi = unsafe { n.rssiValue() };
            let noise = unsafe { n.noiseMeasurement() };
            let (channel, band, width) = match unsafe { n.wlanChannel() } {
                Some(ch) => channel_info(&ch),
                None => (None, None, None),
            };
            NearbyNetwork {
                ssid: unsafe { n.ssidData() }.map(|d| d.to_vec()),
                bssid: unsafe { n.bssid() }.and_then(|b| parse_mac(&b.to_string())),
                rssi_dbm: (rssi != 0).then_some(rssi as i32),
                noise_dbm: (noise != 0).then_some(noise as i32),
                channel,
                band,
                channel_width_mhz: width,
            }
        })
        .collect();
    out.sort_by_key(|n| std::cmp::Reverse(n.rssi_dbm.unwrap_or(i32::MIN)));
    Ok(out)
}
