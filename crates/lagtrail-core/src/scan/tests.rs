//! Whole runs of the Quick scan on the fake network, on tokio's paused clock: no packet is
//! sent, and minutes of probing take milliseconds.

use std::net::IpAddr;
use std::time::Duration;

use lagtrail_platform::local::events::{Change, InterfaceRef};
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_platform::permissions::PermissionState;
use lagtrail_probe::CancellationToken;
use lagtrail_probe::direction::LossDirection;
use lagtrail_probe::flow::GroupVerdict;
use tokio::sync::mpsc;

use super::*;
use crate::fingerprint::{Dhcp, Lookup};
use crate::suite::{self, quick_scan};
use crate::testnet::{self, FakeEnv, FakeNet, Model};

async fn scan(net: &FakeNet, env: &FakeEnv, suite: &Suite) -> ScanReport {
    let (_tx, rx) = mpsc::unbounded_channel();
    run(
        net,
        env,
        suite,
        ScanOptions::default(),
        rx,
        &CancellationToken::new(),
        |_| {},
    )
    .await
}

fn healthy() -> (FakeNet, FakeEnv) {
    let net = FakeNet::new(Model::default());
    let env = FakeEnv::new(&net, vec![testnet::local(PermissionState::Granted)]);
    (net, env)
}

fn kinds<'a>(report: &'a ScanReport, f: impl Fn(&StepKind) -> bool + 'a) -> Vec<&'a StepReport> {
    report.steps.iter().filter(|s| f(&s.step.kind)).collect()
}

fn series_of(step: &StepReport) -> &[Series] {
    match &step.result {
        Some(StepResult::Series { series }) => series,
        other => panic!("not a series: {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn quick_scan_on_a_healthy_network() {
    let (net, env) = healthy();
    let suite = quick_scan();
    let mut stages = Vec::new();
    let (_tx, rx) = mpsc::unbounded_channel();
    let report = run(
        &net,
        &env,
        &suite,
        ScanOptions::default(),
        rx,
        &CancellationToken::new(),
        |p| stages.push(p),
    )
    .await;
    assert_eq!(report.outcome, ScanOutcome::Completed);
    assert!(
        report.duration <= suite.worst_case_duration(),
        "{:?}",
        report.duration
    );
    assert_eq!(stages.first(), Some(&Progress::Fingerprint));
    assert_eq!(stages.last(), Some(&Progress::FinalCheck));

    // Fingerprint: the local part as read, the public part looked up, the first public hop
    // from the traceroute (past the private gateway and the private second hop).
    let f = report.fingerprint.as_ref().unwrap();
    assert_eq!(f.local, testnet::local(PermissionState::Granted));
    assert_eq!(
        f.public.address,
        Lookup::Found {
            value: testnet::PUBLIC_ADDRESS.parse().unwrap()
        }
    );
    assert_eq!(f.public.first_public_hop, Some(testnet::FIRST_PUBLIC));

    let steps: usize = suite.stages.iter().map(|s| s.steps.len()).sum();
    assert_eq!(report.steps.len(), steps);

    // Gateway pings: 10 answered.
    let gateway = kinds(&report, |k| {
        matches!(
            k,
            StepKind::Series {
                target: Target::Gateway,
                ..
            }
        )
    });
    let s = &series_of(gateway[0])[0];
    assert_eq!(s.target, testnet::GATEWAY);
    assert_eq!(
        (s.summary.sent, s.summary.answered, s.summary.lost),
        (10, 10, 0)
    );
    assert!(s.summary.rtt.is_some() && s.summary.statuses.is_empty());

    // System DNS: one server (the link-local one is left out).
    let dns = kinds(&report, |k| {
        matches!(
            k,
            StepKind::Series {
                target: Target::SystemDns,
                ..
            }
        )
    });
    let servers: Vec<IpAddr> = series_of(dns[0]).iter().map(|s| s.target).collect();
    assert_eq!(servers, [testnet::LAN_DNS]);

    // Flow test: no loss in any group.
    let flow = kinds(&report, |k| matches!(k, StepKind::FlowTest { .. }));
    let Some(StepResult::FlowTest { report: flow }) = &flow[0].result else {
        panic!("no flow test");
    };
    assert_eq!(flow.overall.verdict, GroupVerdict::NoLoss);
    assert_eq!(flow.groups.len(), if cfg!(windows) { 2 } else { 3 });
    assert!(flow.groups.iter().all(|g| g.stats.flows == 10));

    // Traceroute and MTR reach the destination; no dead flows, so D4 and D5 are skipped.
    for step in kinds(&report, |k| matches!(k, StepKind::Trace { .. })) {
        assert_eq!(step.status, StepStatus::Done);
        let Some(StepResult::Trace { trace }) = &step.result else {
            panic!("no trace");
        };
        assert_eq!(trace.analysis.destination_ttl, Some(5));
    }
    for step in kinds(&report, |k| {
        matches!(k, StepKind::DeadFlowPath { .. } | StepKind::LossDirection)
    }) {
        assert_eq!(step.status, StepStatus::Skipped(SkipReason::NoDeadFlows));
    }
    // D6 from the two sweeps to 1.1.1.1: one path.
    assert_eq!(
        report.multipath,
        [Multipath {
            destination: suite::CLOUDFLARE,
            sweeps: 2,
            ttls: vec![]
        }]
    );
    // The local fingerprint was read at the start and again at the end.
    assert_eq!(env.reads.load(std::sync::atomic::Ordering::Relaxed), 2);
}

#[tokio::test(start_paused = true)]
async fn dead_flows_get_a_path_and_a_direction() {
    let net = FakeNet::new(Model {
        half_of_flows_dead: true,
        ..Model::default()
    });
    let env = FakeEnv::new(&net, vec![testnet::local(PermissionState::Granted)]);
    let report = scan(&net, &env, &quick_scan()).await;
    assert_eq!(report.outcome, ScanOutcome::Completed);

    let flow = kinds(&report, |k| matches!(k, StepKind::FlowTest { .. }));
    let Some(StepResult::FlowTest { report: flow }) = &flow[0].result else {
        panic!("no flow test");
    };
    // DNS and TCP: half of the flows dead.
    for g in &flow.groups[..2] {
        assert_eq!((g.stats.dead, g.stats.alive), (5, 5), "{:?}", g.template);
        assert_eq!(g.stats.verdict, GroupVerdict::FlowDependent);
    }

    // D4 on the DNS group (preferred over TCP): the dead flow stops after hop 3.
    let path = kinds(&report, |k| matches!(k, StepKind::DeadFlowPath { .. }));
    assert_eq!(path[0].status, StepStatus::Done);
    let Some(StepResult::DeadFlowPath { group, path }) = &path[0].result else {
        panic!("no dead-flow path");
    };
    assert_eq!(*group, 0);
    assert_eq!(path.comparison.stops_after, Some(3));

    // D5: the counter does not grow for the dead flows; with the path, the loss is after hop 3.
    let dir = kinds(&report, |k| matches!(k, StepKind::LossDirection));
    assert_eq!(dir[0].status, StepStatus::Done);
    let Some(StepResult::LossDirection { direction, .. }) = &dir[0].result else {
        panic!("no loss direction");
    };
    assert_eq!(*direction, LossDirection::PathEndsAfter { ttl: 3 });
    assert!(
        report.duration <= Duration::from_secs(180),
        "{:?}",
        report.duration
    );
}

fn primary_change() -> Change {
    Change::PrimaryInterface {
        from: Some(InterfaceRef {
            name: "en9".into(),
            kind: InterfaceKind::Ethernet,
        }),
        to: Some(InterfaceRef {
            name: "en0".into(),
            kind: InterfaceKind::WiFi,
        }),
    }
}

#[tokio::test(start_paused = true)]
async fn a_path_change_during_the_scan_invalidates_it_at_once() {
    let (net, env) = healthy();
    let (tx, rx) = mpsc::unbounded_channel();
    // A DNS-only change first: not a reason to stop.
    let send = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        tx.send(Change::DnsServers {
            from: vec![],
            to: vec![],
        })
        .unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        tx.send(primary_change()).unwrap();
        tx
    });
    let start = tokio::time::Instant::now();
    let report = run(
        &net,
        &env,
        &quick_scan(),
        ScanOptions::default(),
        rx,
        &CancellationToken::new(),
        |_| {},
    )
    .await;
    let _tx = send.await.unwrap();
    assert_eq!(
        report.outcome,
        ScanOutcome::Invalidated {
            reason: Invalidation::NetworkChange {
                change: primary_change()
            }
        }
    );
    // Stopped right after the change at 4 s, not at the end of the stage (about 10 s).
    assert!(
        start.elapsed() < Duration::from_millis(4100),
        "{:?}",
        start.elapsed()
    );
    // No measurements are kept; the network it started on is.
    assert!(report.steps.is_empty() && report.multipath.is_empty());
    assert!(report.fingerprint.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_change_while_the_fingerprint_is_read_is_caught() {
    let (net, env) = healthy();
    let (tx, rx) = mpsc::unbounded_channel();
    tx.send(primary_change()).unwrap();
    let report = run(
        &net,
        &env,
        &quick_scan(),
        ScanOptions::default(),
        rx,
        &CancellationToken::new(),
        |_| {},
    )
    .await;
    assert!(report.invalidated());
    assert!(report.duration < Duration::from_secs(1));
}

/// `local` on Wi-Fi (`en0`), network `ssid`, access point `00:00:5e:00:53:<ap>`; and the radio.
fn on_wifi(ssid: &str, ap: u8, rssi: i32) -> (LocalFingerprint, crate::wifi::WifiRead) {
    use lagtrail_platform::wifi::{Band, WifiConnection};
    let mut local = testnet::local(PermissionState::Granted);
    local.interface = Some(InterfaceRef {
        name: "en0".into(),
        kind: InterfaceKind::WiFi,
    });
    let radio = WifiConnection {
        interface: Some("en0".into()),
        powered_on: Some(true),
        ssid: Some(ssid.as_bytes().to_vec()),
        bssid: Some([0x00, 0x00, 0x5e, 0x00, 0x53, ap]),
        rssi_dbm: Some(rssi),
        noise_dbm: Some(-90),
        channel: Some(36),
        band: Some(Band::Ghz5),
        ..WifiConnection::default()
    };
    local.add_wifi(Some(&radio));
    (local, crate::wifi::WifiRead::Associated(radio))
}

#[tokio::test(start_paused = true)]
async fn a_run_over_wifi_keeps_the_radio_and_notices_roaming() {
    let net = FakeNet::new(Model::default());
    let (before, start) = on_wifi("ExampleNet", 0x10, -62);
    let (after, end) = on_wifi("ExampleNet", 0x11, -71);
    assert_eq!(before.ssids, ["ExampleNet"]);
    assert_eq!(before.bssid.as_deref(), Some("00:00:5e:00:53:10"));
    let env = FakeEnv::new(&net, vec![before.clone(), after]);
    *env.wifi.lock().unwrap() = vec![start, end];
    let report = scan(&net, &env, &quick_scan()).await;
    // Roaming within one network does not invalidate the run.
    assert_eq!(report.outcome, ScanOutcome::Completed);
    let wifi = report.wifi.unwrap();
    assert_eq!(wifi.start.rssi_dbm, Some(-62));
    assert_eq!(wifi.end.unwrap().rssi_dbm, Some(-71));
    assert_eq!(wifi.roamed, Some(true));
    // The report's radio part holds no identifiers.
    let json = serde_json::to_string(&wifi).unwrap();
    assert!(
        !json.contains("ExampleNet") && !json.contains("00:00:5e"),
        "{json}"
    );

    // Another Wi-Fi network at the end does.
    let (other, radio) = on_wifi("Neighbour-1", 0x20, -60);
    let env = FakeEnv::new(&net, vec![before, other]);
    *env.wifi.lock().unwrap() = vec![radio];
    let report = scan(&net, &env, &quick_scan()).await;
    assert_eq!(
        report.outcome,
        ScanOutcome::Invalidated {
            reason: Invalidation::FingerprintChanged {
                fields: vec![FingerprintField::WifiNetwork]
            }
        }
    );

    // On a cable, an associated radio is not recorded.
    let (net, env) = healthy();
    *env.wifi.lock().unwrap() = vec![on_wifi("ExampleNet", 0x10, -62).1];
    let report = scan(&net, &env, &quick_scan()).await;
    assert_eq!(report.wifi, None);
}

#[tokio::test(start_paused = true)]
async fn a_different_fingerprint_at_the_end_invalidates_the_run() {
    let net = FakeNet::new(Model::default());
    let before = testnet::local(PermissionState::Granted);
    let mut after = before.clone();
    after.gateways = vec!["10.44.0.1".parse().unwrap()];
    let env = FakeEnv::new(&net, vec![before.clone(), after]);
    let report = scan(&net, &env, &quick_scan()).await;
    assert_eq!(
        report.outcome,
        ScanOutcome::Invalidated {
            reason: Invalidation::FingerprintChanged {
                fields: vec![FingerprintField::Gateway]
            }
        }
    );
    assert!(report.steps.is_empty());

    // A MAC that disappears from the neighbor table, or DHCP that could not be read, is not a
    // change of network.
    let mut unknown = before.clone();
    unknown.gateway_mac = None;
    unknown.dhcp = Dhcp::Unknown;
    let env = FakeEnv::new(&net, vec![before, unknown]);
    let report = scan(&net, &env, &quick_scan()).await;
    assert_eq!(report.outcome, ScanOutcome::Completed);
}

#[tokio::test(start_paused = true)]
async fn a_blocked_local_network_skips_the_gateway_but_not_dns() {
    let net = FakeNet::new(Model::default());
    // The gateway is not a DNS server here: blocked.
    let mut blocked = testnet::local(PermissionState::Denied);
    blocked.dns_servers = vec!["192.0.2.53".into()];
    let env = FakeEnv::new(&net, vec![blocked]);
    let report = scan(&net, &env, &quick_scan()).await;
    let gateway = kinds(&report, |k| {
        matches!(
            k,
            StepKind::Series {
                target: Target::Gateway,
                ..
            }
        )
    });
    assert_eq!(
        gateway[0].status,
        StepStatus::Skipped(SkipReason::LocalNetworkBlocked)
    );
    let dns = kinds(&report, |k| {
        matches!(
            k,
            StepKind::Series {
                target: Target::SystemDns,
                ..
            }
        )
    });
    assert_eq!(dns[0].status, StepStatus::Done);

    // A gateway that is also the DNS server is exempt from the permission, so it is probed.
    let env = FakeEnv::new(&net, vec![testnet::local(PermissionState::Denied)]);
    let report = scan(&net, &env, &quick_scan()).await;
    let gateway = kinds(&report, |k| {
        matches!(
            k,
            StepKind::Series {
                target: Target::Gateway,
                ..
            }
        )
    });
    assert_eq!(gateway[0].status, StepStatus::Done);
    assert_eq!(series_of(gateway[0])[0].summary.answered, 10);

    // No gateway at all.
    let mut offline = testnet::local(PermissionState::Granted);
    offline.gateways.clear();
    offline.dns_servers.clear();
    let env = FakeEnv::new(&net, vec![offline]);
    let report = scan(&net, &env, &quick_scan()).await;
    let skips: Vec<StepStatus> = kinds(&report, |k| {
        matches!(
            k,
            StepKind::Series {
                target: Target::Gateway | Target::SystemDns,
                ..
            }
        )
    })
    .iter()
    .map(|s| s.status)
    .collect();
    assert_eq!(
        skips,
        [
            StepStatus::Skipped(SkipReason::NoGateway),
            StepStatus::Skipped(SkipReason::NoDnsServers)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_silent_gateway_is_measured_as_lost() {
    let net = FakeNet::new(Model {
        silent_targets: [testnet::GATEWAY].into(),
        ..Model::default()
    });
    let env = FakeEnv::new(&net, vec![testnet::local(PermissionState::Granted)]);
    let report = scan(&net, &env, &quick_scan()).await;
    let gateway = kinds(&report, |k| {
        matches!(
            k,
            StepKind::Series {
                target: Target::Gateway,
                ..
            }
        )
    });
    let s = &series_of(gateway[0])[0].summary;
    assert_eq!((s.sent, s.answered, s.lost), (10, 0, 10));
    assert_eq!(
        s.statuses,
        [StatusCount {
            status: lagtrail_probe::ProbeStatus::Timeout,
            count: 10
        }]
    );
    assert_eq!(s.rtt, None);
}

#[tokio::test(start_paused = true)]
async fn the_time_limits_keep_what_was_measured() {
    let (net, env) = healthy();
    // A step limit shorter than the series: the step stops and keeps its probes.
    let mut suite = quick_scan();
    suite.stages[0].steps.truncate(1);
    suite.stages[0].steps[0].time_limit = Duration::from_millis(900);
    let report = scan(&net, &env, &suite).await;
    let first = &report.steps[0];
    assert_eq!(first.status, StepStatus::TimeLimit);
    let sent = series_of(first)[0].summary.sent;
    assert!((4..10).contains(&sent), "{sent}");

    // The run's limit: the stage running at that moment is cancelled, later ones not reached.
    let mut suite = quick_scan();
    suite.time_limit = Duration::from_secs(5);
    let report = scan(&net, &env, &suite).await;
    assert_eq!(report.outcome, ScanOutcome::TimeLimit);
    assert!(
        report.duration <= Duration::from_secs(6),
        "{:?}",
        report.duration
    );
    let statuses: Vec<StepStatus> = report.steps.iter().map(|s| s.status).collect();
    assert!(statuses.contains(&StepStatus::Cancelled), "{statuses:?}");
    assert_eq!(
        statuses.last(),
        Some(&StepStatus::Skipped(SkipReason::NotReached))
    );
}

#[tokio::test(start_paused = true)]
async fn public_lookups_can_be_turned_off() {
    let (net, env) = healthy();
    let (_tx, rx) = mpsc::unbounded_channel();
    let options = ScanOptions {
        public_lookup: false,
        ..ScanOptions::default()
    };
    let report = run(
        &net,
        &env,
        &quick_scan(),
        options,
        rx,
        &CancellationToken::new(),
        |_| {},
    )
    .await;
    assert_eq!(report.outcome, ScanOutcome::Completed);
    let public = &report.fingerprint.as_ref().unwrap().public;
    assert_eq!(
        (&public.address, &public.origin),
        (&Lookup::Disabled, &Lookup::Disabled)
    );
    // Nothing went to Cloudflare's whoami or to Team Cymru; the scan's own DNS probes did run.
    let asked = net.asked.lock().unwrap();
    assert!(!asked.is_empty());
    assert!(
        asked
            .iter()
            .all(|n| !n.contains("whoami") && !n.contains("cymru")),
        "{asked:?}"
    );
    // The first public hop comes from the traceroute, not from a lookup service.
    assert_eq!(public.first_public_hop, Some(testnet::FIRST_PUBLIC));
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_network_state_is_not_a_completed_scan() {
    let net = FakeNet::new(Model {
        local_unreadable: true,
        ..Model::default()
    });
    let env = FakeEnv::new(&net, vec![testnet::local(PermissionState::Granted)]);
    let report = scan(&net, &env, &quick_scan()).await;
    assert_eq!(report.outcome, ScanOutcome::NoFingerprint);
    assert!(report.fingerprint.is_none() && report.steps.is_empty());
    assert_eq!(net.sent.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn a_flow_test_that_cannot_start_is_a_failed_step() {
    let (net, env) = healthy();
    let mut suite = quick_scan();
    for step in &mut suite.stages[0].steps {
        if let StepKind::FlowTest { flows, .. } = &mut step.kind {
            *flows = 0;
        }
    }
    let report = scan(&net, &env, &suite).await;
    let flow = kinds(&report, |k| matches!(k, StepKind::FlowTest { .. }));
    assert_eq!(
        flow[0].status,
        StepStatus::Failed(StepFailure::InvalidFlowTest)
    );
    assert!(flow[0].result.is_none());
    assert_eq!(report.outcome, ScanOutcome::Completed);
}

#[tokio::test(start_paused = true)]
async fn cancelling_returns_what_was_measured() {
    let (net, env) = healthy();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        stop.cancel();
    });
    let (_tx, rx) = mpsc::unbounded_channel();
    let report = run(
        &net,
        &env,
        &quick_scan(),
        ScanOptions::default(),
        rx,
        &cancel,
        |_| {},
    )
    .await;
    assert_eq!(report.outcome, ScanOutcome::Cancelled);
    assert!(report.duration < Duration::from_secs(11));
    assert!(!report.steps.is_empty());
}

#[tokio::test(start_paused = true)]
async fn reports_round_trip_through_json() {
    let net = FakeNet::new(Model {
        half_of_flows_dead: true,
        ..Model::default()
    });
    let env = FakeEnv::new(&net, vec![testnet::local(PermissionState::Granted)]);
    let report = scan(&net, &env, &quick_scan()).await;
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains(r#""outcome":"completed""#), "{json}");
    let back: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);

    let invalid = ScanOutcome::Invalidated {
        reason: Invalidation::NetworkChange {
            change: primary_change(),
        },
    };
    let json = serde_json::to_value(&invalid).unwrap();
    assert_eq!(json["outcome"], "invalidated");
    assert_eq!(json["reason"]["reason"], "network_change");
    assert_eq!(json["reason"]["change"]["change"], "primary-interface");
}

#[test]
fn series_summary_counts_statuses() {
    use lagtrail_probe::{ErrorCode, Permission, ProbeSpec, ProbeStatus};
    let spec = ProbeSpec::icmp_echo(testnet::GATEWAY);
    let mut ok = testnet::result(&spec, ProbeStatus::Ok);
    ok.rtt = Some(Duration::from_millis(4));
    let mut late = testnet::result(&spec, ProbeStatus::Timeout);
    late.late = Some(Duration::from_millis(1500));
    let results = vec![
        ok.clone(),
        ok,
        late,
        testnet::result(&spec, ProbeStatus::Timeout),
        testnet::result(&spec, ProbeStatus::Error(ErrorCode::HostUnreachable)),
        testnet::result(&spec, ProbeStatus::Error(ErrorCode::HostUnreachable)),
        testnet::result(&spec, ProbeStatus::Blocked(Permission::IcmpSocket)),
    ];
    let s = SeriesSummary::from_results(&results);
    assert_eq!(
        (s.sent, s.answered, s.late, s.lost, s.errors, s.not_measured),
        (6, 2, 1, 1, 2, 1)
    );
    assert_eq!(s.statuses.len(), 3);
    assert_eq!(s.statuses[1].count, 2);
    assert_eq!(s.rtt.unwrap().avg, Duration::from_millis(4));
}
