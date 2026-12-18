//! Rendering tests on a hand-built report (documentation addresses, AS 64496, ADR 007).

use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use lagtrail_core::fingerprint::{
    AsOrigin, Dhcp, Fingerprint, LocalFingerprint, Lookup, PublicFingerprint, Vpn,
};
use lagtrail_core::scan::{
    Multipath, ScanReport, Series, SeriesSummary, StepReport, StepResult, StepStatus,
};
use lagtrail_core::suite::{SuiteId, quick_scan};
use lagtrail_i18n::Catalog;
use lagtrail_platform::local::events::{Change, InterfaceRef};
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_platform::permissions::PermissionState;
use lagtrail_probe::flow::{Attempt, FlowGroup, FlowTestReport};
use lagtrail_probe::trace::analysis::{HopAnswer, HopRecord, HopSample, analyze, compare_paths};
use lagtrail_probe::{ProbeResult, ProbeSpec, SkipReason as ProbeSkip};

use super::*;

fn l10n(code: &str) -> Localizer {
    Localizer::new(&Catalog::builtin().unwrap(), code)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn result(spec: &ProbeSpec, status: ProbeStatus, rtt_ms: Option<u64>) -> ProbeResult {
    ProbeResult {
        protocol: spec.protocol(),
        status,
        started_at: SystemTime::UNIX_EPOCH,
        queued: Duration::ZERO,
        rtt: rtt_ms.map(Duration::from_millis),
        elapsed: Duration::from_millis(rtt_ms.unwrap_or(1000)),
        local_addr: None,
        reply: None,
        icmp: None,
        late: None,
        stale_replies: 0,
        watchdog_fired: false,
    }
}

fn fingerprint() -> Fingerprint {
    Fingerprint {
        local: LocalFingerprint {
            interface: Some(InterfaceRef {
                name: "en9".into(),
                kind: InterfaceKind::Ethernet,
            }),
            gateways: vec![ip("192.168.50.1")],
            gateway_mac: Some("00:00:5e:00:53:01".into()),
            dhcp: Dhcp::Server {
                address: ip("192.168.50.1"),
            },
            dns_servers: vec!["192.168.50.1".into()],
            vpn: Some(Vpn {
                active: false,
                full_tunnel: false,
            }),
            proxy: Some(false),
            local_network: PermissionState::Granted,
            ssids: Vec::new(),
            bssid: None,
        },
        public: PublicFingerprint {
            address: Lookup::Found {
                value: ip("203.0.113.7"),
            },
            origin: Lookup::Found {
                value: AsOrigin {
                    asn: 64496,
                    other_asns: vec![],
                    prefix: "203.0.113.0/24".into(),
                    country: "ZZ".into(),
                    registry: "ripencc".into(),
                    name: Some("EXAMPLENET - ExampleNet, ZZ".into()),
                },
            },
            first_public_hop: Some(ip("198.51.100.1")),
        },
    }
}

fn hops(dead: bool) -> Vec<HopRecord> {
    let routers = ["192.168.50.1", "10.44.0.1", "198.51.100.1", "203.0.113.1"];
    let mut records: Vec<HopRecord> = routers
        .iter()
        .enumerate()
        .map(|(i, r)| HopRecord {
            ttl: i as u8 + 1,
            samples: (0..3)
                .map(|round| {
                    let silent = (dead && i >= 3) || i == 1;
                    HopSample {
                        round,
                        answer: if silent {
                            HopAnswer::NoAnswer
                        } else {
                            HopAnswer::Hop(Some(ip(r)))
                        },
                        rtt: (!silent).then(|| Duration::from_millis(i as u64 * 3 + 1)),
                    }
                })
                .collect(),
        })
        .collect();
    records.push(HopRecord {
        ttl: 5,
        samples: (0..3)
            .map(|round| HopSample {
                round,
                answer: if dead {
                    HopAnswer::NoAnswer
                } else {
                    HopAnswer::Destination
                },
                rtt: (!dead).then(|| Duration::from_millis(15)),
            })
            .collect(),
    });
    records
}

fn trace(spec: &ProbeSpec, dead: bool) -> PathTrace {
    let hops = hops(dead);
    PathTrace {
        flow: spec.clone(),
        analysis: analyze(&hops),
        hops,
        rounds: 3,
        stopped: None,
        cancelled: false,
    }
}

/// A report with one result of every kind, steps in the Quick scan's order.
fn report() -> ScanReport {
    let suite = quick_scan();
    let dns = ProbeSpec::dns(
        ip("1.1.1.1"),
        "example.com",
        lagtrail_probe::DnsRecordType::A,
    );
    let mut steps = Vec::new();
    for step in suite.stages.iter().flat_map(|s| s.steps.clone()) {
        let (status, result) = match &step.kind {
            StepKind::DnsChecks { .. } | StepKind::NetChecks { .. } => {
                unreachable!("not in the Quick scan")
            }
            StepKind::Series { target, .. } => {
                let address = match target {
                    Target::Address { address } => *address,
                    _ => ip("192.168.50.1"),
                };
                let spec = ProbeSpec::icmp_echo(address);
                let mut late = result(&spec, ProbeStatus::Timeout, None);
                late.late = Some(Duration::from_millis(1400));
                let results = vec![
                    result(&spec, ProbeStatus::Ok, Some(4)),
                    result(&spec, ProbeStatus::Ok, Some(6)),
                    late,
                    result(&spec, ProbeStatus::Timeout, None),
                    result(
                        &spec,
                        ProbeStatus::Error(ErrorCode::HostUnreachable),
                        Some(3),
                    ),
                ];
                let series = Series {
                    target: address,
                    summary: SeriesSummary::from_results(&results),
                    results,
                };
                (
                    StepStatus::Done,
                    Some(StepResult::Series {
                        series: vec![series],
                    }),
                )
            }
            StepKind::FlowTest { .. } => {
                let group = FlowGroup {
                    template: dns.clone(),
                    source_ports: (40000..40008).collect(),
                    targets: vec![],
                };
                let attempts = (0..8)
                    .map(|f| {
                        vec![
                            if f % 2 == 0 {
                                Attempt::Answered
                            } else {
                                Attempt::Lost
                            };
                            6
                        ]
                    })
                    .collect();
                let report = FlowTestReport::from_attempts(&[group], vec![attempts]);
                (StepStatus::Done, Some(StepResult::FlowTest { report }))
            }
            StepKind::Trace { .. } => (
                StepStatus::TimeLimit,
                Some(StepResult::Trace {
                    trace: trace(&dns, false),
                }),
            ),
            StepKind::DeadFlowPath { .. } => {
                let (dead, alive) = (trace(&dns, true), trace(&dns, false));
                let comparison = compare_paths(&dead.analysis, &alive.analysis);
                (
                    StepStatus::Done,
                    Some(StepResult::DeadFlowPath {
                        group: 0,
                        path: DeadFlowPath {
                            dead,
                            alive,
                            comparison,
                        },
                    }),
                )
            }
            StepKind::LossDirection => (StepStatus::Skipped(SkipReason::NoDeadFlows), None),
        };
        steps.push(StepReport {
            step,
            status,
            result,
        });
    }
    ScanReport {
        suite: SuiteId::QuickScan,
        started_at: SystemTime::UNIX_EPOCH,
        duration: Duration::from_secs(74),
        outcome: ScanOutcome::Completed,
        fingerprint: Some(fingerprint()),
        steps,
        multipath: vec![Multipath {
            destination: ip("1.1.1.1"),
            sweeps: 2,
            ttls: vec![3],
        }],
        watchdog_overruns: Some(1),
        wifi: None,
    }
}

/// No message id leaks into the text (an id is printed when a message is missing).
fn assert_translated(lines: &[String], code: &str) {
    for line in lines {
        assert!(
            !line.contains("cli-") && !line.contains("diag-") && !line.contains("{$"),
            "{code}: untranslated message in {line:?}"
        );
    }
}

#[test]
fn a_completed_scan_renders_in_both_languages() {
    for code in ["en", "pl"] {
        let lines = render(&l10n(code), &report());
        assert_translated(&lines, code);
        let text = lines.join("\n");
        for expected in [
            "203.0.113.7",
            "64496",
            "ExampleNet",
            "198.51.100.1",
            "00:00:5e:00:53:01",
            "1.1.1.1",
        ] {
            assert!(
                text.contains(expected),
                "{code}: {expected} missing:\n{text}"
            );
        }
        // Hop table: a silent hop is shown with an asterisk.
        assert!(
            lines.iter().any(|l| l.trim_start().starts_with("2  *")),
            "{code}:\n{text}"
        );
    }
    let en = render(&l10n("en"), &report()).join("\n");
    for expected in [
        "Quick scan",
        "gateway 192.168.50.1, ping: 2 of 5 answered",
        "one answer arrived late",
        "1 × no answer",
        "1 × host unreachable",
        "loss depends on the flow",
        "of 8 flows 4 alive, 4 dead, 0 mixed",
        "destination reached in 5 hops",
        "silent (unknown, not loss)",
        "stopped at its time limit",
        "it gets no further than hop 3, which a working flow passes",
        "Loss direction: skipped: there are no dead flows",
        "several routers answer at hops 3",
        "Scan finished in 74 s.",
        "One probe overran",
        "Diagnosis",
    ] {
        assert!(en.contains(expected), "{expected} missing:\n{en}");
    }

    // A skipped gateway step names the gateway.
    let mut r = report();
    r.steps[0].status = StepStatus::Skipped(SkipReason::LocalNetworkBlocked);
    r.steps[0].result = None;
    let en = render(&l10n("en"), &r).join("\n");
    assert!(
        en.contains("gateway 192.168.50.1, ping: skipped: macOS does not allow"),
        "{en}"
    );
}

#[test]
fn an_invalidated_scan_shows_the_change_and_no_measurements() {
    let mut r = report();
    r.outcome = ScanOutcome::Invalidated {
        reason: Invalidation::NetworkChange {
            change: Change::PrimaryInterface {
                from: Some(InterfaceRef {
                    name: "en9".into(),
                    kind: InterfaceKind::Ethernet,
                }),
                to: Some(InterfaceRef {
                    name: "en0".into(),
                    kind: InterfaceKind::WiFi,
                }),
            },
        },
    };
    r.steps.clear();
    for code in ["en", "pl"] {
        let lines = render(&l10n(code), &r);
        assert_translated(&lines, code);
        assert!(!lines.iter().any(|l| l.contains("1.1.1.1")), "{code}");
    }
    let en = render(&l10n("en"), &r).join("\n");
    assert!(
        en.contains(
            "The scan was stopped because the network changed. The connection moved from en9 \
             (Ethernet) to en0 (Wi-Fi). The results are discarded"
        ),
        "{en}"
    );
    assert_eq!(exit_status(&r.outcome), 3);

    r.outcome = ScanOutcome::Invalidated {
        reason: Invalidation::FingerprintChanged {
            fields: vec![FingerprintField::Gateway, FingerprintField::DhcpServer],
        },
    };
    let en = render(&l10n("en"), &r).join("\n");
    assert!(
        en.contains("At the end of the scan, these differ from the start: gateway, DHCP server."),
        "{en}"
    );
}

#[test]
fn exit_statuses() {
    assert_eq!(exit_status(&ScanOutcome::Completed), 0);
    assert_eq!(exit_status(&ScanOutcome::TimeLimit), 1);
    assert_eq!(exit_status(&ScanOutcome::Cancelled), 130);
    assert_eq!(exit_status(&ScanOutcome::NoFingerprint), 4);

    // Lookups turned off: both lines say so, in both languages.
    let mut r = report();
    r.fingerprint.as_mut().unwrap().public.address = Lookup::Disabled;
    r.fingerprint.as_mut().unwrap().public.origin = Lookup::Disabled;
    for code in ["en", "pl"] {
        assert_translated(&render(&l10n(code), &r), code);
    }
    let en = render(&l10n("en"), &r).join("\n");
    assert!(
        en.contains("Public address: unknown (turned off with --no-public-lookup)"),
        "{en}"
    );
    assert!(
        en.contains("Network operator: unknown (turned off with --no-public-lookup)"),
        "{en}"
    );
    let mut r = report();
    r.outcome = ScanOutcome::NoFingerprint;
    r.fingerprint = None;
    r.steps.clear();
    let en = render(&l10n("en"), &r).join("\n");
    assert!(en.contains("The network could not be read"), "{en}");
}

#[test]
fn every_status_verdict_and_reason_has_text() {
    let statuses = [
        ProbeStatus::Ok,
        ProbeStatus::Timeout,
        ProbeStatus::Skipped(ProbeSkip::Cancelled),
        ProbeStatus::Skipped(ProbeSkip::Unsupported(Feature::IcmpV6Echo)),
        ProbeStatus::Skipped(ProbeSkip::Unsupported(Feature::IcmpEcho)),
        ProbeStatus::Skipped(ProbeSkip::Unsupported(Feature::IcmpTtl)),
        ProbeStatus::Blocked(Permission::IcmpSocket),
        ProbeStatus::Blocked(Permission::Os(1)),
        ProbeStatus::Error(ErrorCode::ConnectionRefused),
        ProbeStatus::Error(ErrorCode::PortUnreachable),
        ProbeStatus::Error(ErrorCode::HostUnreachable),
        ProbeStatus::Error(ErrorCode::NetworkUnreachable),
        ProbeStatus::Error(ErrorCode::AdminProhibited),
        ProbeStatus::Error(ErrorCode::Unreachable(4)),
        ProbeStatus::Error(ErrorCode::TimeExceeded),
        ProbeStatus::Error(ErrorCode::AddrInUse),
        ProbeStatus::Error(ErrorCode::AddrNotAvailable),
        ProbeStatus::Error(ErrorCode::NetworkDown),
        ProbeStatus::Error(ErrorCode::MalformedReply),
        ProbeStatus::Error(ErrorCode::InvalidSpec(lagtrail_probe::SpecError::Port)),
        ProbeStatus::Error(ErrorCode::Os(5)),
    ];
    for code in ["en", "pl"] {
        let l = l10n(code);
        let mut texts: Vec<String> = statuses.iter().map(|st| status(&l, *st)).collect();
        texts.extend(
            [
                GroupVerdict::NoLoss,
                GroupVerdict::RandomLoss,
                GroupVerdict::FlowDependent,
                GroupVerdict::AllFlowsDead,
                GroupVerdict::Inconclusive,
            ]
            .map(|v| group_verdict(&l, v)),
        );
        texts.extend(
            [
                HopVerdict::Responding,
                HopVerdict::Silent,
                HopVerdict::RateLimited,
                HopVerdict::Lossy,
                HopVerdict::Destination,
                HopVerdict::Inconclusive,
                HopVerdict::BeyondReach,
            ]
            .map(|v| hop_verdict(&l, v)),
        );
        texts.extend(
            [
                RxVerdict::RepliesReachInterface,
                RxVerdict::NoRepliesReachInterface,
                RxVerdict::Inconclusive(RxInconclusive::CounterUnavailable),
                RxVerdict::Inconclusive(RxInconclusive::NoFlows),
                RxVerdict::Inconclusive(RxInconclusive::Cancelled),
                RxVerdict::Inconclusive(RxInconclusive::GoodFlowsSilent),
                RxVerdict::Inconclusive(RxInconclusive::CounterMissesReplies),
                RxVerdict::Inconclusive(RxInconclusive::TooNoisy),
                RxVerdict::Inconclusive(RxInconclusive::DeadFlowsAnswer),
                RxVerdict::Inconclusive(RxInconclusive::Partial),
            ]
            .map(|v| rx_verdict(&l, v)),
        );
        texts.extend(
            [
                LossDirection::OnThisComputer,
                LossDirection::RepliesLost,
                LossDirection::PathEndsAfter { ttl: 4 },
                LossDirection::BeforeThisComputer,
                LossDirection::Undetermined,
            ]
            .map(|d| loss_direction(&l, d)),
        );
        texts.extend(
            [
                SkipReason::NoGateway,
                SkipReason::LocalNetworkBlocked,
                SkipReason::NoDnsServers,
                SkipReason::NoDeadFlows,
                SkipReason::NotReached,
            ]
            .map(|r| skip_reason(&l, r)),
        );
        texts.extend(
            [
                StepStatus::TimeLimit,
                StepStatus::Cancelled,
                StepStatus::Skipped(SkipReason::NoGateway),
                StepStatus::Failed(StepFailure::NoFreeSourcePorts),
                StepStatus::Failed(StepFailure::InvalidFlowTest),
            ]
            .map(|st| step_note(&l, st).unwrap()),
        );
        texts.extend(
            [
                FingerprintField::Interface,
                FingerprintField::Gateway,
                FingerprintField::GatewayMac,
                FingerprintField::DhcpServer,
                FingerprintField::Vpn,
                FingerprintField::WifiNetwork,
            ]
            .map(|f| field(&l, f)),
        );
        texts.extend(
            [
                Progress::Fingerprint,
                Progress::Stage {
                    index: 0,
                    of: 3,
                    limit: Duration::from_secs(60),
                },
                Progress::FinalCheck,
            ]
            .map(|p| progress(&l, p)),
        );
        texts.extend([
            target(&l, &Target::Gateway, None),
            target(&l, &Target::SystemDns, None),
        ]);
        assert_translated(&texts, code);
        assert!(texts.iter().all(|t| !t.is_empty()), "{code}");
    }
    // Polish plural forms.
    let pl = l10n("pl");
    assert_eq!(
        m(&pl, "cli-scan-series-late", vec![("count", n(3u64))]),
        "3 odpowiedzi przyszły za późno"
    );
    assert_eq!(
        m(&pl, "cli-scan-series-late", vec![("count", n(5u64))]),
        "5 odpowiedzi przyszło za późno"
    );
}

#[test]
fn the_original_session_prints_its_findings_with_their_level() {
    let report = lagtrail_diagnosis::fixture::original_session();
    for (code, expected) in [
        (
            "en",
            [
                "! Flow-dependent loss (certain)",
                "Where: router (internet side, NAT), internet provider",
                "Not the cause: services (DNS)",
                "Why do we think so?",
                "Share of dead flows: 47%",
                "Router or internet provider: cannot be told apart from here (cannot be determined from here)",
                "macOS blocks this app's access to the local network",
            ],
        ),
        (
            "pl",
            [
                "! Straty zależne od przepływu (pewne)",
                "Gdzie: router (strona internetu, NAT), dostawca internetu",
                "To nie jest przyczyna: usługi (DNS)",
                "Skąd to wiemy?",
                "Udział martwych przepływów: 47%",
                "nie do ustalenia z tego komputera",
                "macOS blokuje tej aplikacji dostęp do sieci lokalnej",
            ],
        ),
    ] {
        let lines = render(&l10n(code), &report);
        assert_translated(&lines, code);
        let text = lines.join("\n");
        for e in expected {
            assert!(text.contains(e), "{code}: {e} missing:\n{text}");
        }
        // The main finding comes first in the diagnosis.
        let at = lines
            .iter()
            .position(|l| l.trim() == l10n(code).format("cli-diag-title", None));
        let first = &lines[at.expect("a diagnosis section") + 1];
        assert!(first.contains("!"), "{code}: {first}");
    }
}

#[test]
fn json_output_is_the_report_plus_the_diagnosis() {
    let report = lagtrail_diagnosis::fixture::original_session();
    let diagnosis = lagtrail_diagnosis::diagnose(&report);
    let json = serde_json::to_string(&JsonOutput {
        report: &report,
        diagnosis: &diagnosis,
    })
    .unwrap();
    // ADR 013: the output still reads back as a report.
    let back: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.steps.len(), report.steps.len());
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        value["diagnosis"]["findings"][value["diagnosis"]["main"].as_u64().unwrap() as usize]["id"],
        "flow_dependent_loss"
    );
}
