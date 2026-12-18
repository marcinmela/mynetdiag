//! Synthetic values only (ADR 007): network names like `ExampleNet` and `Neighbour-1`, BSSIDs from
//! RFC 7042 (`00:00:5e:00:53:xx`). No test reads the real radio.

use lagtrail_platform::wifi::{Band, NearbyNetwork, Standard, WifiConnection, parse_mac};
use lagtrail_store::SampleStatus;

use super::*;

fn mac(last: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x53, last]
}

fn connection(rssi: i32, channel: u32, bssid: Option<u8>) -> WifiConnection {
    WifiConnection {
        interface: Some("en0".into()),
        powered_on: Some(true),
        ssid: Some(b"ExampleNet".to_vec()),
        bssid: bssid.map(mac),
        rssi_dbm: Some(rssi),
        noise_dbm: Some(-92),
        channel: Some(channel),
        band: Some(if channel > 14 {
            Band::Ghz5
        } else {
            Band::Ghz2_4
        }),
        channel_width_mhz: Some(if channel > 14 { 80 } else { 20 }),
        tx_rate_mbps: Some(866.66),
        standard: Some(Standard::Wifi6),
        ..WifiConnection::default()
    }
}

#[test]
fn reads_say_why_nothing_was_measured() {
    assert_eq!(WifiRead::from_result(Ok(None)), WifiRead::NoInterface);
    let off = WifiConnection {
        powered_on: Some(false),
        ..WifiConnection::default()
    };
    assert_eq!(WifiRead::from_result(Ok(Some(off))), WifiRead::Off);
    let idle = WifiConnection {
        powered_on: Some(true),
        ..WifiConnection::default()
    };
    assert_eq!(
        WifiRead::from_result(Ok(Some(idle))),
        WifiRead::NotAssociated
    );
    let err = Err(lagtrail_platform::wifi::WifiError {
        api: "test",
        message: "failed".into(),
    });
    assert_eq!(WifiRead::from_result(err), WifiRead::Failed);
    let on = connection(-55, 36, Some(1));
    assert!(WifiRead::from_result(Ok(Some(on))).connection().is_some());
}

#[test]
fn signal_quality_takes_the_worse_of_rssi_and_snr() {
    assert_eq!(quality(None, Some(40)), None);
    assert_eq!(quality(Some(-55), Some(37)), Some(Quality::Good));
    assert_eq!(quality(Some(-55), None), Some(Quality::Good));
    assert_eq!(quality(Some(-70), Some(30)), Some(Quality::Fair));
    assert_eq!(quality(Some(-55), Some(20)), Some(Quality::Fair));
    assert_eq!(quality(Some(-78), Some(30)), Some(Quality::Weak));
    assert_eq!(quality(Some(-60), Some(12)), Some(Quality::Weak));
    // The thresholds themselves are the better side.
    assert_eq!(quality(Some(-67), Some(25)), Some(Quality::Good));
    assert_eq!(quality(Some(-75), Some(15)), Some(Quality::Fair));
}

#[test]
fn a_sample_keeps_the_rssi_as_value_and_the_rest_in_meta() {
    let m = measurement(&WifiRead::Associated(connection(-61, 36, Some(0x10))), 1000);
    assert_eq!(
        (m.status, m.value_ms, m.t),
        (SampleStatus::Ok, Some(-61.0), 1000)
    );
    let meta = SampleMeta::parse(m.meta.as_deref());
    assert_eq!(meta.noise, Some(-92));
    assert_eq!(meta.rate, Some(866.7));
    assert_eq!(meta.ch, Some(36));
    assert_eq!(meta.band, Some(Band::Ghz5));
    assert_eq!(meta.width, Some(80));
    assert_eq!(meta.std, Some(Standard::Wifi6));
    assert_eq!(meta.bssid.as_deref(), Some("00:00:5e:00:53:10"));
    // The name of the network is never in a sample.
    assert!(!m.meta.unwrap().contains("ExampleNet"));
}

#[test]
fn nothing_to_measure_is_skipped_not_failed() {
    for (read, reason) in [
        (WifiRead::Unsupported, "not-supported"),
        (WifiRead::NoInterface, "no-wifi"),
        (WifiRead::Off, "wifi-off"),
        (WifiRead::NotAssociated, "not-associated"),
        (WifiRead::Failed, "read-failed"),
    ] {
        let m = measurement(&read, 5);
        assert_eq!(m.status, SampleStatus::Skipped, "{reason}");
        assert_eq!(m.value_ms, None);
        assert_eq!(
            SampleMeta::parse(m.meta.as_deref()).reason.as_deref(),
            Some(reason)
        );
    }
    let no_signal = WifiConnection {
        rssi_dbm: None,
        ..connection(-50, 36, None)
    };
    let m = measurement(&WifiRead::Associated(no_signal), 5);
    assert_eq!(m.status, SampleStatus::Skipped);
}

#[test]
fn runs_report_the_weaker_reading() {
    let start = Radio::of(&connection(-60, 36, None));
    let mut run = RunWifi {
        start,
        end: None,
        roamed: None,
    };
    assert_eq!((run.worst_rssi(), run.worst_snr()), (Some(-60), Some(32)));
    run.end = Some(Radio::of(&connection(-72, 36, None)));
    assert_eq!((run.worst_rssi(), run.worst_snr()), (Some(-72), Some(20)));
    // Old reports without the field still parse; an empty one serializes small.
    let json = serde_json::to_string(&RunWifi {
        start: Radio::default(),
        end: None,
        roamed: None,
    })
    .unwrap();
    assert_eq!(json, r#"{"start":{}}"#);
}

// ---- History ----

fn sample(t: i64, read: &WifiRead) -> StoredSample {
    let m = measurement(read, t);
    StoredSample {
        t,
        status: m.status,
        value: m.value_ms,
        meta: m.meta,
    }
}

#[test]
fn history_finds_roaming_disconnects_and_channel_changes() {
    let a = WifiRead::Associated(connection(-70, 36, Some(1)));
    let b = WifiRead::Associated(connection(-52, 149, Some(2)));
    let samples = vec![
        sample(0, &a),
        sample(10_000, &a),
        // Roams to the other access point.
        sample(20_000, &b),
        // Disconnected for 20 s.
        sample(30_000, &WifiRead::NotAssociated),
        sample(40_000, &WifiRead::NotAssociated),
        sample(50_000, &b),
    ];
    let h = history(&samples);
    assert_eq!(h.points.len(), 4);
    assert_eq!(h.points[2].rssi_dbm, -52);
    assert_eq!(h.points[2].channel, Some(149));
    assert_eq!(
        h.events,
        vec![
            WifiEvent::Roamed {
                t: 20_000,
                from_bssid: "00:00:5e:00:53:01".into(),
                to_bssid: "00:00:5e:00:53:02".into(),
                from_channel: Some(36),
                to_channel: Some(149),
                from_rssi_dbm: Some(-70),
                to_rssi_dbm: Some(-52),
            },
            WifiEvent::Disconnected {
                t: 30_000,
                end: Some(50_000),
                duration_ms: Some(20_000),
            },
        ]
    );

    // Without BSSIDs (no Location), only the channel change is seen.
    let a = WifiRead::Associated(connection(-70, 36, None));
    let b = WifiRead::Associated(connection(-60, 44, None));
    let h = history(&[sample(0, &a), sample(10_000, &b)]);
    assert_eq!(
        h.events,
        vec![WifiEvent::ChannelChanged {
            t: 10_000,
            from_channel: 36,
            to_channel: 44
        }]
    );
}

#[test]
fn history_does_not_invent_events_across_gaps_or_while_off() {
    let a = WifiRead::Associated(connection(-60, 36, Some(1)));
    let b = WifiRead::Associated(connection(-60, 149, Some(2)));
    // A sleep between two access points: a reconnection, not roaming.
    let h = history(&[sample(0, &a), sample(MAX_GAP_MS + 1, &b)]);
    assert!(h.events.is_empty());
    // The radio switched off is not a disconnect; nor is a start without a network.
    let h = history(&[
        sample(0, &WifiRead::NotAssociated),
        sample(10_000, &a),
        sample(20_000, &WifiRead::Off),
        sample(30_000, &a),
    ]);
    assert!(h.events.is_empty());
    // A disconnect still going at the end has no length yet.
    let h = history(&[sample(0, &a), sample(10_000, &WifiRead::NotAssociated)]);
    assert_eq!(
        h.events,
        vec![WifiEvent::Disconnected {
            t: 10_000,
            end: None,
            duration_ms: None
        }]
    );
}

// ---- Channels ----

fn neighbour(rssi: i32, channel: u32, band: Band, width: u32, bssid: Option<u8>) -> NearbyNetwork {
    NearbyNetwork {
        ssid: Some(b"Neighbour-1".to_vec()),
        bssid: bssid.map(mac),
        rssi_dbm: Some(rssi),
        noise_dbm: Some(-95),
        channel: Some(channel),
        band: Some(band),
        channel_width_mhz: Some(width),
    }
}

#[test]
fn a_crowded_2_4_ghz_channel_gets_a_suggestion() {
    let me = connection(-55, 6, Some(1));
    let scan = vec![
        neighbour(-55, 6, Band::Ghz2_4, 20, Some(1)),
        neighbour(-50, 6, Band::Ghz2_4, 20, Some(0x20)),
        neighbour(-58, 7, Band::Ghz2_4, 20, Some(0x21)),
        neighbour(-85, 1, Band::Ghz2_4, 20, Some(0x22)),
    ];
    let env = channels(&scan, Some(&me));
    assert!(env.networks[0].current);
    assert!(!env.networks[1].current);
    let now = env.current.unwrap();
    assert_eq!((now.channel, now.networks), (6, 2));
    // Channel 7 overlaps channel 6 by three quarters.
    assert!((now.load - 1.75).abs() < 0.01, "{now:?}");
    let best = env.suggestion.unwrap();
    assert_eq!(best.channel, 11);
    assert_eq!(best.networks, 0);
    assert_eq!(
        env.channels.iter().map(|c| c.channel).collect::<Vec<_>>(),
        [1, 6, 11]
    );
}

#[test]
fn no_suggestion_when_the_channel_is_quiet_enough() {
    let me = connection(-55, 36, Some(1));
    let scan = vec![
        neighbour(-55, 36, Band::Ghz5, 80, Some(1)),
        neighbour(-88, 44, Band::Ghz5, 80, Some(0x20)),
    ];
    let env = channels(&scan, Some(&me));
    let now = env.current.unwrap();
    // The 80 MHz neighbour on 44 shares the 36–48 block, but it is faint.
    assert_eq!(now.networks, 1);
    assert!(now.load < SUGGESTION_MARGIN);
    assert_eq!(env.suggestion, None);
}

#[test]
fn without_bssids_the_own_access_point_is_found_by_signal() {
    let me = connection(-60, 36, None);
    let scan = vec![
        neighbour(-45, 36, Band::Ghz5, 80, None),
        neighbour(-62, 36, Band::Ghz5, 80, None),
    ];
    let env = channels(&scan, Some(&me));
    assert_eq!(
        env.networks.iter().map(|n| n.current).collect::<Vec<_>>(),
        [false, true]
    );
    assert_eq!(env.current.unwrap().networks, 1);
}

#[test]
fn wide_5_ghz_channels_cover_their_block() {
    assert_eq!(block(Band::Ghz5, 44, 80), [36, 40, 44, 48]);
    assert_eq!(block(Band::Ghz5, 157, 80), [149, 153, 157, 161]);
    assert_eq!(block(Band::Ghz5, 40, 40), [36, 40]);
    assert_eq!(block(Band::Ghz5, 100, 160).len(), 8);
    assert_eq!(block(Band::Ghz6, 5, 80), [1, 5, 9, 13]);
    assert_eq!(overlap(Band::Ghz2_4, 1, 20, 6), 0.0);
    assert_eq!(overlap(Band::Ghz2_4, 6, 20, 6), 1.0);
    assert_eq!(overlap(Band::Ghz2_4, 3, 20, 1), 0.5);
    assert_eq!(parse_mac("00:00:5e:00:53:01"), Some(mac(1)));
}
