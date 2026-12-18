//! The diagnosis engine in the fault lab (S10, ADR 014).
//!
//! Each test builds a fresh lab with one scenario, runs the Quick scan on the lab's computer
//! (`lab-scan`: the real probe engine and the real network state, with the lab's servers as
//! targets) and checks the findings of `lagtrail_diagnosis::diagnose`. Expected findings per
//! scenario are listed in ADR 014.
//!
//! - **Acceptance 2:** every scenario gives its expected findings; on `dead-flows` the flow
//!   test meets the S07 criteria against the lab's own list of hashed-out flows (ADR 011).
//! - **Acceptance 3 (R4):** with only the replies dropped, the loss direction is "replies are
//!   lost"; the request-drop control shows what the method can and cannot tell.
//! - **Acceptance 4:** an ICMP rate limit on a hop gives no loss finding.
//!
//! Set `LAGTRAIL_LAB_DUMP=<dir>` to keep each report and diagnosis as JSON. Like the scenario
//! tests, these need Linux, passwordless sudo and the tools in `lab/README.md`, so they are
//! ignored by default; `lab/run-tests.sh` runs them.

use std::collections::BTreeSet;
use std::net::IpAddr;

use lagtrail_core::scan::{ScanReport, StepResult};
use lagtrail_core::suite::{
    QuickScanTargets, StepKind, Suite, full_diagnostics_with, quick_scan_with,
};
use lagtrail_diagnosis::{Diagnosis, Fact, FindingId, Kind, Level, Segment, Value, diagnose};
use lagtrail_lab::{
    Direction, Lab, LabFlow, Node, Scenario, lab_dns_targets, lab_net_targets, lab_targets,
};
use lagtrail_probe::ProbeKind;
use lagtrail_probe::dig::Transport;
use lagtrail_probe::direction::RxVerdict;
use lagtrail_probe::flow::{FlowTestReport, FlowVerdict};
use lagtrail_probe::trace::HopVerdict;

const SCAN_BIN: &str = env!("CARGO_BIN_EXE_lab-scan");

/// The Quick scan against the lab's servers.
fn suite() -> Suite {
    quick_scan_with(&lab_targets())
}

/// The Full diagnostics against the lab's servers: the Quick scan and the DNS tests (S21).
fn full() -> Suite {
    full_diagnostics_with(&lab_targets(), &lab_dns_targets(), &lab_net_targets())
}

/// The Quick scan with `flows` flows per flow-test group. 16 flows make a share of dead flows
/// outside 15–85 % rare (ADR 011: the hash decides which flows die).
fn suite_with_flows(flows: u16) -> Suite {
    let mut suite = suite();
    for step in suite.stages.iter_mut().flat_map(|s| &mut s.steps) {
        if let StepKind::FlowTest { flows: f, .. } = &mut step.kind {
            *f = flows;
        }
    }
    suite
}

struct Run {
    lab: Lab,
    report: ScanReport,
    diagnosis: Diagnosis,
}

impl Run {
    fn has(&self, id: FindingId) -> bool {
        self.diagnosis.finding(id).is_some()
    }

    fn level(&self, id: FindingId) -> Option<Level> {
        self.diagnosis.finding(id).map(|f| f.level)
    }

    /// The findings, for assertion messages.
    fn summary(&self) -> String {
        self.diagnosis
            .findings
            .iter()
            .map(|f| format!("{:?} ({:?}, {:?}) {:?}", f.id, f.kind, f.level, f.suspects))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn problems(&self) -> Vec<FindingId> {
        self.diagnosis
            .findings
            .iter()
            .filter(|f| matches!(f.kind, Kind::Problem | Kind::Location))
            .map(|f| f.id)
            .collect()
    }

    fn main(&self) -> Option<FindingId> {
        self.diagnosis.main_finding().map(|f| f.id)
    }

    fn flow_test(&self) -> &FlowTestReport {
        self.report
            .steps
            .iter()
            .find_map(|s| match &s.result {
                Some(StepResult::FlowTest { report }) => Some(report),
                _ => None,
            })
            .expect("a flow test")
    }

    /// No problem and the healthy verdict: no false alarm.
    fn assert_no_problem(&self) {
        assert!(self.problems().is_empty(), "{}", self.summary());
        assert_eq!(
            self.main(),
            Some(FindingId::NoProblemFound),
            "{}",
            self.summary()
        );
    }
}

fn scan(name: &str, scenario: Scenario, suite: &Suite) -> Run {
    let lab = Lab::start(&scenario).unwrap_or_else(|e| panic!("starting {scenario:?}: {e}"));
    let report = lab.scan(SCAN_BIN, suite).expect("lab-scan");
    let diagnosis = diagnose(&report);
    if let Ok(dir) = std::env::var("LAGTRAIL_LAB_DUMP") {
        let dir = std::path::Path::new(&dir);
        let write = |suffix: &str, json: String| {
            std::fs::write(dir.join(format!("{name}.{suffix}.json")), json).expect("dump");
        };
        write("report", serde_json::to_string_pretty(&report).unwrap());
        write(
            "diagnosis",
            serde_json::to_string_pretty(&diagnosis).unwrap(),
        );
    }
    let run = Run {
        lab,
        report,
        diagnosis,
    };
    eprintln!("{name}: {}", run.summary());
    run
}

fn dead_flows(direction: Direction) -> Scenario {
    Scenario::DeadFlows {
        percent: 50,
        seed: 1,
        direction,
    }
}

/// The flow-test flows the lab hashed out, as (target, IP protocol, source port, port).
fn reference(lab: &Lab) -> BTreeSet<LabFlow> {
    lab.dead_flows()
        .expect("the lab's dead-flow sets")
        .into_iter()
        .collect()
}

/// The IP protocol and destination port of a flow-test template; `None` for ICMP, which the
/// scenario does not hash.
fn hashed(kind: &ProbeKind) -> Option<(u8, u16)> {
    match kind {
        ProbeKind::Dns { port, .. } => Some((17, *port)),
        ProbeKind::Udp { port, .. } => Some((17, *port)),
        ProbeKind::TcpConnect { port } => Some((6, *port)),
        ProbeKind::IcmpEcho { .. } => None,
    }
}

/// Acceptance 2 on `dead-flows`: the flow test's verdict on every flow matches the lab's own
/// list, and the S07 criteria hold (consistency ≥ 90 %, p < 10⁻⁶). The share of dead flows is
/// compared with the lab's share, not with a fixed 40–60 % (ADR 011: the hash draws it).
/// Returns the lab's share of dead flows over the hashed groups and the groups with dead flows.
fn assert_flow_test_matches_the_lab(run: &Run) -> (f64, u32) {
    let lab_dead = reference(&run.lab);
    let flow = run.flow_test();
    let (mut dead, mut total, mut groups_with_dead) = (0u32, 0u32, 0u32);
    for group in &flow.groups {
        let Some((protocol, port)) = hashed(&group.template.kind) else {
            // ICMP is not hashed: no flow may die.
            assert_eq!(group.stats.dead, 0, "ICMP: {:?}", group.stats);
            continue;
        };
        let mut group_dead = 0;
        for f in &group.flows {
            let in_lab = lab_dead.contains(&LabFlow {
                destination: f.target,
                protocol,
                source_port: f.source_port,
                destination_port: port,
            });
            let expected = if in_lab {
                FlowVerdict::Dead
            } else {
                FlowVerdict::Alive
            };
            assert_eq!(
                f.verdict, expected,
                "flow {}:{} (protocol {protocol}) against the lab's list",
                f.target, f.source_port
            );
            group_dead += u32::from(in_lab);
        }
        assert_eq!(group.stats.dead, group_dead, "{:?}", group.stats);
        dead += group_dead;
        total += group.flows.len() as u32;
        groups_with_dead += u32::from(group_dead > 0 && group_dead < group.flows.len() as u32);
    }
    let o = &flow.overall;
    assert!(o.consistency.unwrap() >= 0.9, "{o:?}");
    assert!(o.p_value.unwrap() < 1e-6, "{o:?}");
    (f64::from(dead) / f64::from(total), groups_with_dead)
}

/// The flow-dependent loss finding expected from the lab's own count: certain when the lab
/// killed 15–85 % of the hashed flows in both protocols (DESIGN §8.1), at least strong anyway.
fn assert_certain_flow_dependent_loss(run: &Run, lab_share: f64, protocols: u32) {
    let finding = run
        .diagnosis
        .finding(FindingId::FlowDependentLoss)
        .unwrap_or_else(|| panic!("no flow-dependent loss: {}", run.summary()));
    // Over every flow-test group (ICMP has none dead), as the engine sees it.
    let engine_share = match finding.evidence_value(Fact::FlowDeadShare) {
        Some(Value::Share(x)) => x,
        other => panic!("dead share: {other:?}"),
    };
    let hashed_groups = 2.0;
    let groups = run.flow_test().groups.len() as f64;
    let expected_share = lab_share * hashed_groups / groups;
    let certain = (0.15..=0.85).contains(&expected_share) && protocols >= 2;
    if certain {
        assert_eq!(finding.level, Level::Certain, "{}", run.summary());
    } else {
        assert!(finding.level <= Level::Strong, "{}", run.summary());
    }
    assert!(
        (engine_share - expected_share).abs() < 1e-9,
        "{engine_share} vs {expected_share}"
    );
    assert_eq!(
        finding.suspects,
        [Segment::RouterWanNat, Segment::Isp],
        "{}",
        run.summary()
    );
    assert_eq!(run.main(), Some(FindingId::FlowDependentLoss));
    assert_eq!(
        run.level(FindingId::RouterOrIsp),
        Some(Level::CannotDetermine)
    );
    // DNS failing along with everything else is a symptom.
    assert!(!run.has(FindingId::SystemDnsFailing), "{}", run.summary());
    assert!(!run.has(FindingId::RandomLoss), "{}", run.summary());
}

fn rx_verdict(run: &Run) -> Option<RxVerdict> {
    run.report.steps.iter().find_map(|s| match &s.result {
        Some(StepResult::LossDirection { measurement, .. }) => Some(measurement.analysis.verdict),
        _ => None,
    })
}

// --- No fault ------------------------------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn baseline_has_no_problem() {
    let run = scan("baseline", Scenario::Baseline, &suite());
    run.assert_no_problem();
    assert_eq!(run.diagnosis.findings.len(), 1, "{}", run.summary());
}

// --- Dead flows (acceptance 2 and 3) ---------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn dead_flows_are_certain_flow_dependent_loss() {
    let run = scan(
        "dead-flows-both",
        dead_flows(Direction::Both),
        &suite_with_flows(16),
    );
    let (share, protocols) = assert_flow_test_matches_the_lab(&run);
    assert_certain_flow_dependent_loss(&run, share, protocols);
    // The counters see no replies for the dead flows.
    assert_eq!(
        rx_verdict(&run),
        Some(RxVerdict::NoRepliesReachInterface),
        "{}",
        run.summary()
    );
    assert!(!run.has(FindingId::LossOnThisComputer));
}

/// R4: only the replies of dead flows are dropped (the requests reach the server).
#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn dropped_replies_are_reported_as_lost_replies() {
    let run = scan(
        "dead-flows-down",
        dead_flows(Direction::Down),
        &suite_with_flows(16),
    );
    let (share, protocols) = assert_flow_test_matches_the_lab(&run);
    assert_certain_flow_dependent_loss(&run, share, protocols);
    assert_eq!(rx_verdict(&run), Some(RxVerdict::NoRepliesReachInterface));
    assert_eq!(
        run.level(FindingId::RepliesLost),
        Some(Level::Circumstantial),
        "{}",
        run.summary()
    );
    // The lab confirms it: the server answered, and the answers were dropped.
    assert!(run.lab.counter(Node::Isp, "dead_down").unwrap() > 0);
}

/// R4 control: only the requests of dead flows are dropped. The counters still see no
/// replies. The ISP's router answers the traceroute before it filters (Linux checks the TTL
/// before the forward hook), so the dead flow reaches the last hop before the server as it
/// does when replies are dropped: from this computer the two cannot be told apart, which is why
/// "replies lost" is only circumstantial and its text names both (ADR 014).
#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn dropped_requests_look_the_same_from_here() {
    let run = scan(
        "dead-flows-up",
        dead_flows(Direction::Up),
        &suite_with_flows(16),
    );
    let (share, protocols) = assert_flow_test_matches_the_lab(&run);
    assert_certain_flow_dependent_loss(&run, share, protocols);
    assert_eq!(rx_verdict(&run), Some(RxVerdict::NoRepliesReachInterface));
    assert_eq!(
        run.level(FindingId::RepliesLost),
        Some(Level::Circumstantial),
        "{}",
        run.summary()
    );
    // Nothing came back from the server: the requests never reached it.
    assert_eq!(run.lab.counter(Node::Isp, "dead_down").unwrap(), 0);
}

// --- False alarms (acceptance 4 and §8.4) ----------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn an_icmp_rate_limit_on_a_hop_is_not_loss() {
    let run = scan(
        "icmp-ratelimit",
        Scenario::IcmpRateLimitPerMinute {
            per_minute: 10,
            burst: 1,
        },
        &suite(),
    );
    // The limit really bit: the ISP dropped some of its Time Exceeded messages, and the hop
    // was classified as rate-limited.
    assert!(run.lab.counter(Node::Isp, "icmp_limited").unwrap() > 0);
    let limited = run.report.steps.iter().any(|s| match &s.result {
        Some(StepResult::Trace { trace }) => trace
            .analysis
            .hops
            .iter()
            .any(|h| h.ttl == 2 && h.verdict == HopVerdict::RateLimited),
        _ => false,
    });
    assert!(limited, "no rate-limited hop 2: {}", run.summary());
    assert!(run.has(FindingId::HopRateLimited), "{}", run.summary());
    run.assert_no_problem();
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn blocked_icmp_is_not_an_outage() {
    let run = scan("icmp-block", Scenario::IcmpBlock, &suite());
    assert!(run.has(FindingId::IcmpFiltered), "{}", run.summary());
    run.assert_no_problem();
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_path_mtu_black_hole_raises_no_false_alarm() {
    // The Quick scan sends small packets only; path MTU discovery (D7) arrives in S21.
    let run = scan(
        "mtu-blackhole",
        Scenario::MtuBlackhole {
            mtu: 1280,
            allow_icmp: false,
        },
        &suite(),
    );
    run.assert_no_problem();
}

// --- Other faults ------------------------------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn random_loss_is_random_and_after_the_router() {
    let run = scan(
        "netem-loss",
        Scenario::Netem {
            delay_ms: 0,
            jitter_ms: 0,
            loss_percent: 10,
            direction: Direction::Both,
        },
        &suite(),
    );
    assert_eq!(run.main(), Some(FindingId::RandomLoss), "{}", run.summary());
    assert!(!run.has(FindingId::FlowDependentLoss), "{}", run.summary());
    // The loss sits on the router–ISP link. When the MTR locates it, it is after the router.
    if let Some(at) = run.diagnosis.finding(FindingId::LossStartsAtHop) {
        assert!(
            !at.suspects.contains(&Segment::LocalLink)
                && !at.suspects.contains(&Segment::RouterLan),
            "{}",
            run.summary()
        );
    }
    assert!(!run.has(FindingId::GatewayLoss), "{}", run.summary());
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn dns_interception_by_the_router_is_found() {
    let run = scan("dns-intercept", Scenario::DnsIntercept, &suite());
    let finding = run
        .diagnosis
        .finding(FindingId::DnsIntercepted)
        .unwrap_or_else(|| panic!("{}", run.summary()));
    assert_eq!(finding.suspects, [Segment::RouterLan]);
    assert_eq!(
        finding.evidence_value(Fact::DnsAnsweredAtHop),
        Some(Value::Hop(1))
    );
    assert_eq!(
        run.problems(),
        [FindingId::DnsIntercepted],
        "{}",
        run.summary()
    );
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_captive_portal_shows_as_restricted_access() {
    // Captive-portal detection proper (G4, an HTTP probe) is not part of the Quick scan. What
    // the scan sees is DNS working and connections refused; it must not blame loss or DNS.
    let run = scan("captive-portal", Scenario::CaptivePortal, &suite());
    assert_eq!(
        run.problems(),
        [FindingId::TrafficRestricted],
        "{}",
        run.summary()
    );
}

// --- The Full diagnostics' DNS tests (S21, ADR 026) -------------------------------------------

impl Run {
    fn fact(&self, fact: Fact) -> Option<Value> {
        self.diagnosis.facts.value(fact)
    }

    fn dns_checks(&self) -> &lagtrail_probe::dns_checks::DnsCheckReport {
        self.report
            .steps
            .iter()
            .find_map(|s| match &s.result {
                Some(StepResult::DnsChecks { report }) => Some(report),
                _ => None,
            })
            .expect("the DNS tests ran")
    }

    fn assert_problems(&self, expected: &[FindingId]) {
        assert_eq!(self.problems(), expected, "{}", self.summary());
    }
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn full_diagnostics_baseline_has_no_problem() {
    let run = scan("full-baseline", Scenario::Baseline, &full());
    run.assert_no_problem();
    let notes: Vec<_> = run
        .diagnosis
        .findings
        .iter()
        .filter(|f| f.kind == Kind::Note)
        .map(|f| f.id)
        .collect();
    assert!(notes.is_empty(), "{}", run.summary());
    // Every DNS test was judged, and found nothing.
    for fact in [
        Fact::DnsPlainBlocked,
        Fact::DnsEncryptedBlocked,
        Fact::DnsTcpFailing,
        Fact::SystemDnsLate,
        Fact::DnsRedirected,
        Fact::DnsIdentityPlainFailed,
        Fact::SystemDnsNxdomainRewritten,
        Fact::SystemDnsNotValidating,
        Fact::DnsLargeUdpLost,
        Fact::DnsTcpFallbackBroken,
    ] {
        assert_eq!(
            run.fact(fact),
            Some(Value::Count(0)),
            "{fact:?}: {}",
            run.summary()
        );
    }
    assert_eq!(run.fact(Fact::PublicDnsValidating), Some(Value::Count(1)));
    // Every network test was judged, and found nothing (S21 part 2).
    for fact in [
        Fact::HttpsCertificateRejected,
        Fact::QuicBlocked,
        Fact::PortsFiltered,
    ] {
        assert_eq!(
            run.fact(fact),
            Some(Value::Count(0)),
            "{fact:?}: {}",
            run.summary()
        );
    }
    for (fact, value) in [
        (Fact::CaptivePortal, false),
        (Fact::LargeTransferStalled, false),
        (Fact::TraceCgnatHop, false),
        (Fact::Ipv6Route, true),
    ] {
        assert_eq!(
            run.fact(fact),
            Some(Value::Flag(value)),
            "{fact:?}: {}",
            run.summary()
        );
    }
    assert_eq!(run.fact(Fact::Ipv6Answered), Some(Value::Count(5)));
    // The lab's router runs no DNS server of its own and answers no UPnP: nothing to judge.
    assert_eq!(run.fact(Fact::RouterDnsAnswered), None);
    assert_eq!(run.fact(Fact::RouterWanCgnat), None);
    let public = run
        .dns_checks()
        .servers
        .iter()
        .find(|s| s.transports.len() == Transport::ALL.len())
        .expect("the public resolver");
    for t in &public.transports {
        assert_eq!(t.works(), Some(true), "{t:?}");
    }
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn blocked_port_53_with_encrypted_dns_working_is_found() {
    let run = scan(
        "dns-block-plain",
        Scenario::DnsBlock {
            transports: vec![Transport::Udp, Transport::Tcp],
        },
        &full(),
    );
    assert_eq!(
        run.level(FindingId::DnsPlainBlocked),
        Some(Level::Strong),
        "{}",
        run.summary()
    );
    // The Quick scan sees no DNS at all; the DNS tests add that encrypted DNS works.
    run.assert_problems(&[FindingId::DnsBlocked, FindingId::DnsPlainBlocked]);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn blocked_encrypted_dns_is_a_note() {
    let run = scan(
        "dns-block-encrypted",
        Scenario::DnsBlock {
            transports: vec![Transport::Dot, Transport::Doh, Transport::Doq],
        },
        &full(),
    );
    assert!(run.has(FindingId::DnsEncryptedBlocked), "{}", run.summary());
    run.assert_no_problem();
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn late_answers_of_the_resolver_are_found() {
    let run = scan(
        "dns-slow-late",
        Scenario::DnsSlow {
            delay_ms: 1500,
            uncached_delay_ms: 0,
        },
        &full(),
    );
    assert_eq!(
        run.level(FindingId::DnsAnswersLate),
        Some(Level::Strong),
        "{}",
        run.summary()
    );
    for wrong in [
        FindingId::FlowDependentLoss,
        FindingId::DnsRedirected,
        FindingId::DnsPlainBlocked,
        FindingId::NxdomainRewritten,
    ] {
        assert!(!run.has(wrong), "{wrong:?}: {}", run.summary());
    }
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn slow_lookups_of_new_names_are_found() {
    let run = scan(
        "dns-slow-uncached",
        Scenario::DnsSlow {
            delay_ms: 0,
            uncached_delay_ms: 400,
        },
        &full(),
    );
    run.assert_problems(&[FindingId::DnsUncachedSlow]);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn nxdomain_rewriting_is_certain() {
    let run = scan("nxdomain-hijack", Scenario::NxdomainHijack, &full());
    assert_eq!(
        run.level(FindingId::NxdomainRewritten),
        Some(Level::Certain),
        "{}",
        run.summary()
    );
    run.assert_problems(&[FindingId::NxdomainRewritten]);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_resolver_without_dnssec_is_a_note() {
    let run = scan("dnssec-off", Scenario::DnssecOff, &full());
    assert!(run.has(FindingId::DnssecNotValidated), "{}", run.summary());
    run.assert_no_problem();
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn lost_large_answers_are_found() {
    let run = scan("dns-fragments", Scenario::DnsFragments, &full());
    run.assert_problems(&[FindingId::DnsLargeAnswersLost]);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn dns_interception_is_shown_by_the_encrypted_answer() {
    let run = scan("dns-intercept-full", Scenario::DnsIntercept, &full());
    // The router's resolver refuses the identity question that the public resolver answers
    // over TLS (as a home router's forwarder does with `whoami.cloudflare`).
    assert_eq!(
        run.level(FindingId::DnsRedirected),
        Some(Level::Strong),
        "{}",
        run.summary()
    );
    assert_eq!(
        run.fact(Fact::DnsIdentityPlainFailed),
        Some(Value::Count(1)),
        "{}",
        run.summary()
    );
    run.assert_problems(&[FindingId::DnsIntercepted, FindingId::DnsRedirected]);
}

// --- The Full diagnostics' network tests (S21 part 2) ---------------------------------------

impl Run {
    fn notes(&self) -> Vec<FindingId> {
        self.diagnosis
            .findings
            .iter()
            .filter(|f| f.kind == Kind::Note)
            .map(|f| f.id)
            .collect()
    }
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_shared_wan_address_is_carrier_grade_nat() {
    let wan = std::net::Ipv4Addr::new(100, 64, 0, 1);
    let run = scan("router-igd-cgnat", Scenario::RouterIgd { wan }, &full());
    assert_eq!(
        run.level(FindingId::Cgnat),
        Some(Level::Strong),
        "{}",
        run.summary()
    );
    run.assert_no_problem();
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_private_wan_address_is_double_nat() {
    let wan = std::net::Ipv4Addr::new(10, 44, 0, 1);
    let run = scan("router-igd-double", Scenario::RouterIgd { wan }, &full());
    assert!(run.has(FindingId::DoubleNat), "{}", run.summary());
    assert!(!run.has(FindingId::Cgnat), "{}", run.summary());
    run.assert_no_problem();
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_router_reporting_its_real_wan_address_raises_nothing() {
    let wan = lagtrail_lab::addr::ROUTER_WAN4;
    let run = scan("router-igd", Scenario::RouterIgd { wan }, &full());
    assert_eq!(run.fact(Fact::RouterWanCgnat), Some(Value::Flag(false)));
    assert_eq!(run.fact(Fact::RouterWanPrivate), Some(Value::Flag(false)));
    run.assert_no_problem();
    assert!(run.notes().is_empty(), "{}", run.summary());
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_slow_router_dns_is_found() {
    let run = scan("router-dns", Scenario::RouterDns { delay_ms: 300 }, &full());
    run.assert_problems(&[FindingId::RouterDnsSlow]);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn intercepted_tls_is_found() {
    let run = scan("tls-intercept", Scenario::TlsIntercept, &full());
    run.assert_problems(&[FindingId::TlsIntercepted]);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn blocked_quic_and_ports_are_notes() {
    let run = scan(
        "port-block",
        Scenario::PortBlock {
            tcp: vec![853],
            udp: vec![443],
        },
        &full(),
    );
    let notes = run.notes();
    assert!(
        notes.contains(&FindingId::QuicBlocked) && notes.contains(&FindingId::PortsBlocked),
        "{}",
        run.summary()
    );
    run.assert_no_problem();
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn broken_ipv6_is_found() {
    let run = scan("ipv6-broken", Scenario::Ipv6Broken, &full());
    assert!(run.has(FindingId::Ipv6Broken), "{}", run.summary());
    for wrong in [
        FindingId::FlowDependentLoss,
        FindingId::RandomLoss,
        FindingId::PmtuBlackHole,
    ] {
        assert!(!run.has(wrong), "{wrong:?}: {}", run.summary());
    }
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_path_mtu_black_hole_is_found_by_the_full_diagnostics() {
    let blackhole = Scenario::MtuBlackhole {
        mtu: 1400,
        allow_icmp: false,
    };
    let run = scan("mtu-blackhole-full", blackhole, &full());
    assert!(run.has(FindingId::PmtuBlackHole), "{}", run.summary());
    assert!(!run.has(FindingId::FlowDependentLoss), "{}", run.summary());
}

#[test]
#[ignore = "needs the Linux fault lab (lab/run-tests.sh)"]
fn a_captive_portal_is_named_by_the_full_diagnostics() {
    let run = scan("captive-portal-full", Scenario::CaptivePortal, &full());
    assert_eq!(
        run.main(),
        Some(FindingId::CaptivePortal),
        "{}",
        run.summary()
    );
    assert!(run.has(FindingId::TrafficRestricted), "{}", run.summary());
}

/// The lab's targets are what the tests above assume.
#[test]
fn lab_targets_are_lab_addresses() {
    let QuickScanTargets {
        primary, others, ..
    } = lab_targets();
    let in_lab = |a: IpAddr| {
        a.to_string().starts_with("192.0.2.") || a.to_string().starts_with("203.0.113.")
    };
    assert!(in_lab(primary) && others.iter().all(|a| in_lab(*a)));
}
