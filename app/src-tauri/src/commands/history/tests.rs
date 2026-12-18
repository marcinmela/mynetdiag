//! Tests of the timeline (S17). Synthetic data only: documentation addresses.

use super::*;
use crate::commands::i18n::builtin;
use lagtrail_store::{ALERT_EVENT, GapReason, NewMonitor, NewRun, SampleRow, Store};

const T0: i64 = 1_700_000_000_000 - 1_700_000_000_000 % 3_600_000;
const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;

fn public_ip_sample(monitor_id: i64, t: i64, address: &str) -> SampleRow {
    SampleRow {
        monitor_id,
        t,
        seq: 0,
        value_ms: None,
        status: SampleStatus::Ok,
        late_ms: 0,
        meta: Some(format!(r#"{{"address":"{address}","asn":64500}}"#)),
        network_id: None,
    }
}

fn seeded() -> Store {
    let mut store = Store::open_in_memory().unwrap();
    let ip = store
        .create_monitor(
            &NewMonitor {
                name: "",
                kind: "publicIp",
                config: r#"{"kind":"publicIp"}"#,
                interval_ms: HOUR,
                enabled: true,
            },
            T0,
        )
        .unwrap()
        .id;
    store
        .insert_samples(&[
            public_ip_sample(ip, T0 - 2 * HOUR, "203.0.113.7"),
            public_ip_sample(ip, T0 + HOUR, "203.0.113.7"),
            public_ip_sample(ip, T0 + 2 * HOUR, "203.0.113.70"),
        ])
        .unwrap();
    store
        .insert_event(
            T0 + 30 * MIN,
            ALERT_EVENT,
            Some(&format!(
                r#"{{"ruleId":1,"monitorId":{ip},"metric":"failures","threshold":5.0,"trigger":3,"peak":47.25,"end":{}}}"#,
                T0 + 50 * MIN
            )),
            None,
        )
        .unwrap();
    store
        .add_annotation(
            &NewAnnotation {
                t: T0 + 3 * HOUR,
                end: None,
                text: "Restart routera",
                network_id: None,
            },
            T0,
        )
        .unwrap();
    store
        .insert_gap(T0 + 4 * HOUR, T0 + 5 * HOUR, GapReason::Sleep)
        .unwrap();
    store
        .start_run(&NewRun {
            suite: "quick_scan",
            started: T0 + 6 * HOUR,
            label: None,
        })
        .unwrap();
    store
}

#[test]
fn the_timeline_holds_every_kind_in_time_order() {
    let store = seeded();
    let t = timeline(&store, T0, T0 + 10 * HOUR).unwrap();
    let kinds: Vec<&str> = t.entries.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["alert", "public-ip", "annotation", "gap", "run"]);
    let alert = &t.entries[0];
    assert_eq!(alert.end, Some(T0 + 50 * MIN));
    assert_eq!(alert.data["eventId"], json!(1));
    let ip = &t.entries[1];
    assert_eq!(ip.start, T0 + 2 * HOUR);
    assert_eq!(ip.data["previous"], "203.0.113.7");
    assert_eq!(ip.data["address"], "203.0.113.70");
    assert_eq!(t.entries[2].data["text"], "Restart routera");
    assert_eq!(t.entries[3].data["reason"], "sleep");
    assert_eq!(t.entries[4].data["state"], "running");
    // A range after the change: the change is not repeated.
    let later = timeline(&store, T0 + 3 * HOUR, T0 + 10 * HOUR).unwrap();
    assert!(later.entries.iter().all(|e| e.kind != "public-ip"));
}

#[test]
fn entries_are_described_in_the_ui_language() {
    let store = seeded();
    let t = timeline(&store, T0, T0 + 10 * HOUR).unwrap();
    let pl = Localizer::new(builtin(), "pl");
    let alert = describe(&pl, &t.entries[0]);
    assert!(alert.contains("5"), "{alert}");
    assert!(alert.contains("47 %"), "{alert}");
    assert_eq!(describe(&pl, &t.entries[2]), "Restart routera");
    let en = Localizer::new(builtin(), "en");
    assert_eq!(describe(&en, &t.entries[3]), "The computer was asleep");
    assert_eq!(
        describe(&en, &t.entries[1]),
        "Public address changed: 203.0.113.7 → 203.0.113.70"
    );
}

#[test]
fn annotations_are_checked() {
    let ok = AnnotationInput {
        t: T0,
        end: Some(T0 + MIN),
        text: "  Wizyta technika  ".into(),
    };
    assert_eq!(checked(&ok).unwrap(), "Wizyta technika");
    let empty = AnnotationInput {
        text: "   ".into(),
        ..ok.clone()
    };
    assert_eq!(checked(&empty).unwrap_err().code, "annotation-invalid");
    let long = AnnotationInput {
        text: "ż".repeat(MAX_TEXT + 1),
        ..ok.clone()
    };
    assert!(checked(&long).is_err());
    let backwards = AnnotationInput {
        end: Some(T0 - 1),
        ..ok
    };
    assert_eq!(
        checked(&backwards).unwrap_err().detail.as_deref(),
        Some("end")
    );
}
