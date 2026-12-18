//! Synthetic values only (ADR 007).

use lagtrail_core::wifi::{History, SignalPoint, WifiRead};
use lagtrail_platform::permissions::PermissionState;
use lagtrail_platform::wifi::{Band, WifiConnection};

use super::*;

fn associated(ssid: Option<&str>) -> WifiRead {
    WifiRead::Associated(WifiConnection {
        interface: Some("en0".into()),
        powered_on: Some(true),
        ssid: ssid.map(|s| s.as_bytes().to_vec()),
        bssid: Some([0x00, 0x00, 0x5e, 0x00, 0x53, 0x10]),
        rssi_dbm: Some(-70),
        noise_dbm: Some(-90),
        channel: Some(36),
        band: Some(Band::Ghz5),
        ..WifiConnection::default()
    })
}

#[test]
fn the_status_names_the_state_and_the_route() {
    let v = status_of(
        &associated(Some("ExampleNet")),
        PermissionState::Granted,
        Some("en0"),
        true,
    );
    assert_eq!(v.state, "associated");
    assert!(v.on_route);
    assert_eq!(v.notice, None);
    let c = v.connection.unwrap();
    assert_eq!(c.ssid.as_deref(), Some("ExampleNet"));
    assert_eq!(c.bssid.as_deref(), Some("00:00:5e:00:53:10"));
    assert_eq!((c.snr_db, c.quality), (Some(20), Some(Quality::Fair)));

    // The route over a cable: the Wi-Fi is not what is measured.
    let v = status_of(
        &associated(Some("ExampleNet")),
        PermissionState::Granted,
        Some("en9"),
        true,
    );
    assert!(!v.on_route);

    for (read, name) in [
        (WifiRead::Off, "off"),
        (WifiRead::NoInterface, "no-wifi"),
        (WifiRead::NotAssociated, "not-associated"),
        (WifiRead::Unsupported, "not-supported"),
        (WifiRead::Failed, "read-failed"),
    ] {
        let v = status_of(&read, PermissionState::Granted, None, true);
        assert_eq!((v.state, v.connection, v.notice), (name, None, None));
    }
}

#[test]
fn a_hidden_name_comes_with_the_location_notice() {
    let hidden = associated(None);
    let notice = |location, in_app| status_of(&hidden, location, Some("en0"), in_app).notice;
    if cfg!(target_os = "macos") {
        assert_eq!(
            notice(PermissionState::NotDetermined, true),
            Some("permissions-location-not-determined-macos")
        );
        assert_eq!(
            notice(PermissionState::Denied, true),
            Some("permissions-location-denied-macos")
        );
        assert_eq!(
            notice(PermissionState::ServiceDisabled, true),
            Some("permissions-location-services-off-macos")
        );
        assert_eq!(
            notice(PermissionState::Granted, false),
            Some("permissions-location-unavailable-cli")
        );
        // Granted, yet hidden (R3): limited mode.
        assert_eq!(
            notice(PermissionState::Granted, true),
            Some("permissions-wifi-limited")
        );
    } else {
        assert_eq!(notice(PermissionState::Denied, true), None);
    }
}

#[test]
fn thinning_keeps_the_dips() {
    let mut h = History {
        points: (0..10)
            .map(|i| SignalPoint {
                t: i,
                rssi_dbm: if i == 7 { -85 } else { -60 },
                noise_dbm: None,
                tx_rate_mbps: None,
                channel: None,
                band: None,
            })
            .collect(),
        events: Vec::new(),
    };
    thin(&mut h, 4);
    assert_eq!(h.points.len(), 4);
    assert!(h.points.iter().any(|p| p.rssi_dbm == -85));
    thin(&mut h, 100);
    assert_eq!(h.points.len(), 4);
}

#[test]
fn the_demo_is_synthetic_and_suggests_a_channel() {
    let status = demo::status();
    assert!(status.demo);
    let ssid = status.connection.unwrap().ssid.unwrap();
    assert_eq!(ssid, "ExampleNet-5G");
    let env = demo::environment();
    assert!(env.networks.iter().any(|n| n.current));
    assert!(
        env.networks
            .iter()
            .filter_map(|n| n.bssid.as_deref())
            .all(|b| b.starts_with("00:00:5e:00:53:"))
    );
    // The own channel 36 shares its 80 MHz block with two neighbours.
    let now = env.current.unwrap();
    assert_eq!((now.channel, now.networks), (36, 2));
    let better = env.suggestion.expect("a quieter channel");
    assert_eq!(better.band, Band::Ghz5);
    assert!(better.channel >= 149);
    let json = serde_json::to_value(&env).unwrap();
    assert!(json["networks"][0]["channelWidthMhz"].is_number());
}
