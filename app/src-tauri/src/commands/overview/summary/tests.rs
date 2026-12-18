//! The Overview summary on the S10 fixture (`fixtures/original-session.json`): no network.

use super::*;

fn fixture() -> ScanReport {
    let json = include_str!("../../../../../../fixtures/original-session.json");
    serde_json::from_str(json).expect("fixture parses")
}

fn last() -> LastRun {
    let report = fixture();
    let diagnosis = lagtrail_diagnosis::diagnose(&report);
    LastRun {
        id: 7,
        started: unix_ms(report.started_at),
        outcome: OutcomeKind::of(&report.outcome),
        findings: diagnosis.findings,
        main: diagnosis.main,
        report,
    }
}

fn live() -> Live {
    Live {
        os: "macos".into(),
        os_version: Some("27.0".into()),
        interface: Some("en0".into()),
        kind: Some(InterfaceKind::WiFi),
        speed_bps: Some(1_000_000_000),
        duplex: None,
        errors: Some(0),
    }
}

fn node<'a>(summary: &'a OverviewSummary, segment: &str) -> &'a PathNode {
    summary
        .path
        .iter()
        .find(|n| serde_json::to_value(n).unwrap()["segment"] == segment)
        .unwrap()
}

#[test]
fn the_fixture_scan_feeds_the_path_and_the_figures() {
    let last = last();
    let current = last.report.fingerprint.clone().unwrap();
    let s = summarize(&live(), &current, None, Some(&last), vec![]);

    assert!(s.recognizable);
    assert_eq!(
        s.origin,
        Some(Origin {
            asn: 64500,
            name: Some("ExampleNet".into())
        })
    );
    assert_eq!(
        s.run,
        Some(RunRef {
            id: 7,
            started: last.started,
            outcome: OutcomeKind::Completed,
            same_network: Some(true),
        })
    );
    let main = s.main.as_ref().unwrap();
    assert_eq!(main.id, "flow_dependent_loss");
    assert_eq!(main.kind, Some(Kind::Problem));
    assert_eq!(main.title_id, Some("diag-flow-dependent-loss"));
    assert_eq!(main.level_id, Some("diag-level-certain"));

    let segments: Vec<String> = s
        .path
        .iter()
        .map(|n| {
            serde_json::to_value(n).unwrap()["segment"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        segments,
        ["computer", "connection", "router", "isp", "internet", "dns"]
    );

    // The gateway was not probed (Local Network blocked), but the main finding still blames
    // the router or the ISP.
    let PathNode::Router {
        health,
        gateway,
        stats,
        skipped,
    } = node(&s, "router")
    else {
        unreachable!()
    };
    assert_eq!(*health, Health::Problem);
    assert_eq!(*gateway, Some("192.168.50.1".parse().unwrap()));
    assert_eq!(*stats, None);
    assert_eq!(*skipped, Some(SkipReason::LocalNetworkBlocked));

    let PathNode::Isp {
        health,
        hop,
        hop_rtt_ms,
        asn,
        ..
    } = node(&s, "isp")
    else {
        unreachable!()
    };
    assert_eq!(*health, Health::Problem);
    assert_eq!(*hop, Some("198.51.100.1".parse().unwrap()));
    assert!(hop_rtt_ms.is_some());
    assert_eq!(*asn, Some(64500));

    // Three ping targets, one of them silent: 10 of 30 lost.
    let PathNode::Internet { targets, stats, .. } = node(&s, "internet") else {
        unreachable!()
    };
    assert_eq!(*targets, 3);
    let stats = stats.as_ref().unwrap();
    assert_eq!((stats.sent, stats.answered, stats.lost), (30, 20, 10));
    assert!(stats.median_ms.is_some() && stats.p95_ms >= stats.median_ms);
    assert!(stats.jitter_ms.is_some());

    let PathNode::Dns { servers, stats, .. } = node(&s, "dns") else {
        unreachable!()
    };
    assert_eq!(servers, &["192.0.2.1", "192.0.2.2"]);
    let stats = stats.as_ref().unwrap();
    assert_eq!((stats.sent, stats.lost), (10, 5));

    let PathNode::Connection {
        kind, speed_bps, ..
    } = node(&s, "connection")
    else {
        unreachable!()
    };
    assert_eq!(*kind, Some(InterfaceKind::WiFi));
    assert_eq!(*speed_bps, Some(1_000_000_000));

    // The chart: one point per round, a gap where nothing answered.
    let chart = s.chart.as_ref().unwrap();
    assert!(chart.gateway.is_empty(), "the gateway was skipped");
    assert_eq!(chart.internet.len(), 10);
    assert!(chart.internet.iter().all(|(_, v)| v.is_some()));
    assert_eq!(chart.dns.len(), 5);
    assert_eq!(
        chart.dns[2].1, None,
        "both DNS servers timed out in round 3"
    );
    assert_eq!(chart.loss.len(), 10);
    let lost = 100.0 / 3.0;
    assert!(
        chart
            .loss
            .iter()
            .all(|(_, v)| (v.unwrap() - lost).abs() < 1e-9)
    );
}

#[test]
fn without_a_scan_nothing_is_measured() {
    let current = last().report.fingerprint.unwrap();
    let s = summarize(&live(), &current, None, None, vec![]);
    assert_eq!(s.run, None);
    assert_eq!(s.main, None);
    assert_eq!(s.chart, None);
    for node in &s.path {
        let health = serde_json::to_value(node).unwrap()["health"].clone();
        assert_eq!(health, "unknown", "{node:?}");
    }
    let PathNode::Router { gateway, .. } = node(&s, "router") else {
        unreachable!()
    };
    assert!(gateway.is_some(), "the gateway is known without a scan");
}

#[test]
fn a_scan_from_another_network_is_marked() {
    let last = last();
    let mut elsewhere = last.report.fingerprint.clone().unwrap();
    let e = &mut elsewhere;
    e.local.gateways = vec!["10.44.0.1".parse().unwrap()];
    let s = summarize(&live(), &elsewhere, None, Some(&last), vec![]);
    assert_eq!(s.run.unwrap().same_network, Some(false));

    let mut offline = elsewhere;
    let o = &mut offline;
    o.local.gateways.clear();
    let s = summarize(&live(), &offline, None, Some(&last), vec![]);
    assert_eq!(s.run.unwrap().same_network, None);
    assert!(!s.recognizable);
}

#[test]
fn finding_refs_carry_their_message_ids() {
    let healthy = FindingRef::new("no_problem_found", "strong");
    assert_eq!(healthy.kind, Some(Kind::Healthy));
    assert_eq!(healthy.title_id, Some("diag-no-problem-found"));
    assert_eq!(healthy.level_id, Some("diag-level-strong"));
    let unknown = FindingRef::new("from_a_newer_version", "odd");
    assert_eq!(
        (unknown.kind, unknown.title_id, unknown.level_id),
        (None, None, None)
    );
}

#[test]
fn percentiles_and_medians() {
    assert_eq!(percentile(&[], 95.0), None);
    let values: Vec<f64> = (1..=20).map(f64::from).collect();
    assert_eq!(percentile(&values, 95.0), Some(19.0));
    assert_eq!(percentile(&values, 100.0), Some(20.0));
    assert_eq!(percentile(&[4.0], 95.0), Some(4.0));
    assert_eq!(median(&mut [3.0, 1.0, 2.0]), Some(2.0));
    assert_eq!(median(&mut [4.0, 1.0, 3.0, 2.0]), Some(2.5));
    assert_eq!(median(&mut []), None);
}

#[test]
fn health_follows_the_strongest_blame() {
    let findings = last().findings;
    assert_eq!(
        segment_health(&findings, &[Segment::Isp], true),
        Health::Problem
    );
    assert_eq!(segment_health(&[], &[Segment::Isp], true), Health::Ok);
    assert_eq!(segment_health(&[], &[Segment::Isp], false), Health::Unknown);
}

#[test]
fn os_versions_keep_only_the_number() {
    assert_eq!(version_number("Version 27.0.1 (Build 25A123)"), "27.0.1");
    assert_eq!(version_number("27.0"), "27.0");
    assert_eq!(version_number("Sonoma"), "Sonoma");
}
