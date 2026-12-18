//! The synthetic Wi-Fi of a seeded database (ADR 020, ADR 025): what the tab shows instead of this
//! computer's radio, so it can be developed and pictured without the real network. The names are
//! `ExampleNet-5G`, `ExampleNet` and `Neighbour-n`; the access points are RFC 7042 addresses.

use lagtrail_core::wifi::{self, Environment};
use lagtrail_platform::permissions::PermissionState;
use lagtrail_platform::wifi::{Band, NearbyNetwork, Security, Standard, WifiConnection, parse_mac};

use super::{ConnectionView, WifiStatusView};
use crate::monitors::seed_wifi::ACCESS_POINTS;

fn connection() -> WifiConnection {
    WifiConnection {
        interface: Some("en0".into()),
        powered_on: Some(true),
        ssid: Some(b"ExampleNet-5G".to_vec()),
        bssid: parse_mac(ACCESS_POINTS[0]),
        rssi_dbm: Some(-61),
        noise_dbm: Some(-93),
        channel: Some(36),
        band: Some(Band::Ghz5),
        channel_width_mhz: Some(80),
        tx_rate_mbps: Some(864.6),
        standard: Some(Standard::Wifi6),
        security: Some(Security::Wpa3Transition),
        ..WifiConnection::default()
    }
}

pub fn status() -> WifiStatusView {
    WifiStatusView {
        demo: true,
        state: "associated",
        connection: Some(ConnectionView::of(&connection())),
        on_route: true,
        location: PermissionState::Granted,
        notice: None,
        monitor_id: None,
        monitor_enabled: false,
    }
}

pub fn environment() -> Environment {
    let n = |ssid: Option<&str>, last: u8, rssi: i32, channel: u32, band: Band, width: u32| {
        NearbyNetwork {
            ssid: ssid.map(|s| s.as_bytes().to_vec()),
            bssid: Some([0x00, 0x00, 0x5e, 0x00, 0x53, last]),
            rssi_dbm: Some(rssi),
            noise_dbm: Some(-93),
            channel: Some(channel),
            band: Some(band),
            channel_width_mhz: Some(width),
        }
    };
    let scan = vec![
        n(Some("ExampleNet-5G"), 0x10, -61, 36, Band::Ghz5, 80),
        n(Some("ExampleNet-5G"), 0x11, -74, 149, Band::Ghz5, 80),
        n(Some("ExampleNet"), 0x12, -55, 6, Band::Ghz2_4, 20),
        n(Some("Neighbour-1"), 0x20, -58, 40, Band::Ghz5, 80),
        n(Some("Neighbour-2"), 0x21, -66, 44, Band::Ghz5, 80),
        n(Some("Neighbour-3"), 0x22, -71, 6, Band::Ghz2_4, 20),
        n(Some("Neighbour-4"), 0x23, -63, 7, Band::Ghz2_4, 20),
        n(Some("Neighbour-5"), 0x24, -82, 11, Band::Ghz2_4, 20),
        n(None, 0x25, -77, 1, Band::Ghz2_4, 20),
        n(Some("Neighbour-6"), 0x26, -90, 157, Band::Ghz5, 80),
    ];
    wifi::channels(&scan, Some(&connection()))
}
