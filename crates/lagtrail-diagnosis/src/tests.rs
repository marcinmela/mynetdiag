use fluent_bundle::{FluentArgs, FluentValue};
use lagtrail_core::scan::{Invalidation, ScanOutcome, ScanReport};
use lagtrail_i18n::{Catalog, Localizer};

use super::*;
use crate::engine::evaluate_builtin;
use crate::rules::{Cond, RULES};
use Fact::*;
use Value::*;

const FIXTURE: &str = include_str!("../../../fixtures/original-session.json");
const WEAK_WIFI: &str = include_str!("../../../fixtures/weak-wifi-session.json");

fn ids(d: &Diagnosis) -> Vec<FindingId> {
    d.findings.iter().map(|f| f.id).collect()
}

fn has(d: &Diagnosis, id: FindingId) -> bool {
    d.finding(id).is_some()
}

/// A healthy Quick scan, as facts.
fn healthy() -> Facts {
    Facts::default()
        .with(RunIncomplete, Flag(false))
        .with(WatchdogOverruns, Count(0))
        .with(HasInterface, Flag(true))
        .with(HasGateway, Flag(true))
        .with(LocalNetworkDenied, Flag(false))
        .with(ProbesBlocked, Count(0))
        .with(GatewaySent, Count(10))
        .with(GatewayAnswered, Count(10))
        .with(GatewayLoss, Share(0.0))
        .with(InternetTargets, Count(3))
        .with(InternetTargetsReached, Count(3))
        .with(InternetSent, Count(45))
        .with(InternetLoss, Share(0.0))
        .with(IcmpSilentTargets, Count(0))
        .with(IcmpFilteredTargets, Count(0))
        .with(TcpAnswered, Count(5))
        .with(TcpRefused, Count(0))
        .with(PathBeyondGateway, Flag(true))
        .with(SystemDnsServers, Count(1))
        .with(SystemDnsFailing, Count(0))
        .with(SystemDnsAllFailing, Flag(false))
        .with(PublicDnsAnswered, Count(10))
        .with(FlowFlows, Count(30))
        .with(FlowDead, Count(0))
        .with(FlowDeadShare, Share(0.0))
        .with(FlowConsistency, Share(1.0))
        .with(FlowPValue, PValue(1.0))
        .with(FlowProtocols, Count(0))
        .with(FlowDependent, Flag(false))
        .with(FlowRandom, Flag(false))
        .with(DestinationLoss, Share(0.0))
        .with(RateLimitedHops, Count(0))
        .with(SilentHops, Count(0))
}

/// Flow-dependent loss as in the original session: 14 of 30 flows dead over three protocols.
fn flow_dependent() -> Facts {
    healthy()
        .with(InternetLoss, Share(0.45))
        .with(FlowDead, Count(14))
        .with(FlowDeadShare, Share(14.0 / 30.0))
        .with(FlowPValue, PValue(3e-44))
        .with(FlowProtocols, Count(3))
        .with(FlowDependent, Flag(true))
        .with(DirectionRepliesLost, Flag(true))
        .with(DeadFlowReach, Hop(5))
}

// --- The fixture (acceptance criterion 1) ---------------------------------------------------

#[test]
fn the_original_session_is_certain_flow_dependent_loss_in_the_router_or_the_isp() {
    let d = diagnose(&fixture::original_session());
    let main = d.main_finding().expect("a main finding");
    assert_eq!(main.id, FindingId::FlowDependentLoss, "{:?}", ids(&d));
    assert_eq!(main.level, Level::Certain);
    assert_eq!(main.suspects, [Segment::RouterWanNat, Segment::Isp]);
    // DNS "losing" queries is a symptom (DESIGN §2).
    assert_eq!(main.cleared, [Segment::Services]);
    assert!(!has(&d, FindingId::SystemDnsFailing));
    assert!(!has(&d, FindingId::OneDnsServerFailing));
    // DESIGN §8.5: the router's NAT and the ISP cannot be told apart from here.
    let limit = d.finding(FindingId::RouterOrIsp).expect("router or ISP");
    assert_eq!(limit.level, Level::CannotDetermine);
    assert!(limit.next.contains(&Next::BypassRouter));
    // §8.4: the permission block, the rate limit and the ICMP split are not faults.
    assert_eq!(
        d.finding(FindingId::LocalNetworkBlocked).map(|f| f.kind),
        Some(Kind::Warning)
    );
    assert!(!has(&d, FindingId::GatewayUnreachable));
    assert_eq!(
        d.finding(FindingId::HopRateLimited).map(|f| f.kind),
        Some(Kind::Note)
    );
    assert!(has(&d, FindingId::IcmpSplitIntoFlows));
    assert!(!has(&d, FindingId::RandomLoss));
    // The dead flow gets no answer past the router.
    assert_eq!(
        d.finding(FindingId::PathEndsAfterHop)
            .and_then(|f| f.evidence_value(DirectionPathEndsAfter)),
        Some(Hop(1))
    );
    // "Why do we think so?": the §8.1 criteria, each with the step it comes from.
    let why: Vec<Fact> = main.evidence.iter().map(|e| e.fact).collect();
    for fact in [
        FlowDeadShare,
        FlowConsistency,
        FlowProtocols,
        FlowPValue,
        SystemDnsLoss,
    ] {
        assert!(why.contains(&fact), "{fact:?} in {why:?}");
    }
    assert!(main.evidence.iter().all(|e| e.step.is_some()));
    assert_eq!(
        d.segments()
            .into_iter()
            .find(|(s, _)| *s == Segment::Isp)
            .map(|(_, st)| st),
        Some(SegmentState::Suspect(Level::Certain))
    );
}

#[test]
fn the_committed_fixture_is_the_builders_output() {
    // Text, not values: serde_json's default float parsing may be one unit off in the last
    // place, and the text comparison also keeps the file's formatting stable.
    let built = serde_json::to_string_pretty(&fixture::original_session()).unwrap() + "\n";
    assert!(
        built == FIXTURE,
        "regenerate: cargo run -p lagtrail-diagnosis --example original_session > \
         fixtures/original-session.json"
    );
    let committed: ScanReport = serde_json::from_str(FIXTURE).expect("fixture parses");
    assert_eq!(
        diagnose(&committed).main_finding().map(|f| (f.id, f.level)),
        Some((FindingId::FlowDependentLoss, Level::Certain))
    );
}

#[test]
fn the_fixture_uses_documentation_addresses_only() {
    let json = serde_json::to_string(&fixture::original_session()).unwrap();
    // Every IPv4 address in the JSON is in a documentation range or the synthetic LAN.
    let allowed = ["192.0.2.", "198.51.100.", "203.0.113.", "192.168.50."];
    let mut rest = json.as_str();
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(tail.len());
        let token = &tail[..end];
        if token.split('.').count() == 4 && token.parse::<std::net::Ipv4Addr>().is_ok() {
            assert!(
                allowed.iter().any(|p| token.starts_with(p)),
                "{token} is not a documentation address"
            );
        }
        rest = &tail[end..];
    }
}

// --- The rule table ----------------------------------------------------------------------------

#[test]
fn every_finding_has_a_rule_and_ladders_only_get_weaker() {
    for id in FindingId::ALL {
        let levels: Vec<Level> = RULES
            .iter()
            .filter(|r| r.finding == id)
            .map(|r| r.level)
            .collect();
        assert!(!levels.is_empty(), "{id:?} has no rule");
        assert!(
            levels.windows(2).all(|w| w[0] <= w[1]),
            "{id:?}: a later rule is stronger: {levels:?}"
        );
    }
}

#[test]
fn found_conditions_point_backwards() {
    for (i, rule) in RULES.iter().enumerate() {
        for cond in rule.when {
            if let Cond::Found(id) = cond {
                let first = RULES.iter().position(|r| r.finding == *id).unwrap();
                assert!(
                    first < i,
                    "rule {i} ({:?}) needs {id:?} first",
                    rule.finding
                );
                assert!(id.stage() <= rule.finding.stage());
            }
        }
        assert!(!rule.when.is_empty(), "rule {i} has no condition");
    }
}

#[test]
fn rules_are_data() {
    let json = serde_json::to_string(RULES).unwrap();
    assert!(
        json.contains(r#""finding":"flow_dependent_loss""#),
        "{json}"
    );
    assert!(json.contains(r#""op":"between""#), "{json}");
}

// --- The decision tree (§8.2) -----------------------------------------------------------------

#[test]
fn a_healthy_network_has_no_problem() {
    let d = evaluate_builtin(&healthy());
    assert_eq!(ids(&d), [FindingId::NoProblemFound]);
    assert_eq!(d.main_finding().unwrap().next, [Next::EnableMonitoring]);
}

#[test]
fn a_run_cut_short_is_not_called_healthy() {
    let d = evaluate_builtin(&healthy().with(RunIncomplete, Flag(true)));
    assert_eq!(ids(&d), [FindingId::RunIncomplete]);
    assert_eq!(d.main, None);
}

#[test]
fn no_gateway_stops_the_walk() {
    let facts = healthy()
        .with(HasGateway, Flag(false))
        .with(InternetTargetsReached, Count(0))
        .with(InternetLoss, Share(1.0));
    let d = evaluate_builtin(&facts);
    assert_eq!(ids(&d), [FindingId::NoConnection]);
}

#[test]
fn a_silent_gateway_without_internet_is_the_local_link_or_the_router() {
    let facts = healthy()
        .with(GatewayAnswered, Count(0))
        .with(GatewayLoss, Share(1.0))
        .with(InternetTargetsReached, Count(0));
    let d = evaluate_builtin(&facts);
    assert_eq!(ids(&d), [FindingId::GatewayUnreachable]);
    assert_eq!(
        d.findings[0].suspects,
        [Segment::LocalLink, Segment::RouterLan]
    );
}

#[test]
fn a_gateway_that_ignores_pings_is_not_a_fault() {
    let facts = healthy()
        .with(GatewayAnswered, Count(0))
        .with(GatewayLoss, Share(1.0));
    let d = evaluate_builtin(&facts);
    assert_eq!(
        ids(&d),
        [FindingId::GatewayIgnoresPing, FindingId::NoProblemFound]
    );
}

// --- The radio segment (S20, ADR 025) --------------------------------------------------------

/// A healthy run over Wi-Fi with a good signal and a fast router.
fn on_wifi() -> Facts {
    healthy()
        .with(OnWifi, Flag(true))
        .with(WifiRssi, Measure(-58.0))
        .with(WifiSnr, Measure(34.0))
        .with(WifiRoamed, Flag(false))
        .with(GatewayRttMin, Measure(1.8))
        .with(GatewayRttMedian, Measure(3.1))
        .with(GatewayRttMax, Measure(6.0))
        .with(GatewaySlowShare, Share(0.0))
}

#[test]
fn the_original_session_over_wifi_has_a_good_signal() {
    let d = diagnose(&fixture::original_session());
    assert_eq!(d.facts.value(OnWifi), Some(Flag(true)));
    assert_eq!(d.facts.value(WifiRssi), Some(Measure(-60.0)));
    for id in [
        FindingId::WeakWifiSignal,
        FindingId::LossOnWifiLink,
        FindingId::SlowWifiLink,
        FindingId::WifiPowerSave,
        FindingId::WifiRoamedDuringRun,
    ] {
        assert!(!has(&d, id), "{id:?}");
    }
}

#[test]
fn the_weak_wifi_fixture_is_loss_on_the_radio() {
    let built = serde_json::to_string_pretty(&fixture::weak_wifi_session()).unwrap() + "\n";
    assert!(
        built == WEAK_WIFI,
        "regenerate: cargo run -p lagtrail-diagnosis --example weak_wifi_session > \
         fixtures/weak-wifi-session.json"
    );
    let committed: ScanReport = serde_json::from_str(WEAK_WIFI).expect("fixture parses");
    let d = diagnose(&committed);
    let main = d.main_finding().unwrap();
    assert_eq!(
        (main.id, main.level),
        (FindingId::GatewayLoss, Level::Circumstantial),
        "{:?}",
        ids(&d)
    );
    assert_eq!(
        d.finding(FindingId::WeakWifiSignal).map(|f| f.level),
        Some(Level::Strong)
    );
    let radio = d.finding(FindingId::LossOnWifiLink).expect("on the radio");
    assert_eq!(radio.level, Level::Strong);
    assert_eq!(d.facts.value(WifiRssi), Some(Measure(-80.0)));
    assert_eq!(d.facts.value(WifiSnr), Some(Measure(10.0)));
    assert_eq!(d.facts.value(GatewayRttMin), Some(Measure(6.0)));
    assert!(!has(&d, FindingId::NoProblemFound));
    assert!(!has(&d, FindingId::SlowWifiLink));
}

#[test]
fn a_good_wifi_run_is_healthy() {
    let d = evaluate_builtin(&on_wifi());
    assert_eq!(ids(&d), [FindingId::NoProblemFound]);
}

#[test]
fn a_weak_signal_alone_is_the_main_finding_and_its_level_follows_the_evidence() {
    let weak = on_wifi()
        .with(WifiRssi, Measure(-80.0))
        .with(WifiSnr, Measure(11.0));
    let d = evaluate_builtin(&weak);
    let main = d.main_finding().unwrap();
    assert_eq!(
        (main.id, main.level),
        (FindingId::WeakWifiSignal, Level::Strong)
    );
    assert_eq!(main.suspects, [Segment::LocalLink]);
    assert!(main.next.contains(&Next::MoveCloser));
    assert!(!has(&d, FindingId::NoProblemFound));

    // One of the two: circumstantial. Neither: nothing.
    let d = evaluate_builtin(&on_wifi().with(WifiRssi, Measure(-78.0)));
    assert_eq!(
        d.finding(FindingId::WeakWifiSignal).map(|f| f.level),
        Some(Level::Circumstantial)
    );
    let d = evaluate_builtin(&on_wifi().with(WifiSnr, Measure(12.0)).without(WifiRssi));
    assert_eq!(
        d.finding(FindingId::WeakWifiSignal).map(|f| f.level),
        Some(Level::Circumstantial)
    );
    let d = evaluate_builtin(&on_wifi().with(WifiRssi, Measure(-75.0)));
    assert!(!has(&d, FindingId::WeakWifiSignal));
    // Not over Wi-Fi (the radio was not read), or not measured: nothing.
    let d = evaluate_builtin(&weak.clone().with(OnWifi, Flag(false)));
    assert!(!has(&d, FindingId::WeakWifiSignal));
}

#[test]
fn a_weak_signal_never_hides_a_problem_further_on_the_path() {
    let facts = flow_dependent()
        .with(OnWifi, Flag(true))
        .with(WifiRssi, Measure(-80.0))
        .with(WifiSnr, Measure(11.0));
    let d = evaluate_builtin(&facts);
    assert_eq!(d.main_finding().unwrap().id, FindingId::FlowDependentLoss);
    assert!(has(&d, FindingId::WeakWifiSignal));
}

#[test]
fn loss_to_the_router_over_a_weak_signal_points_at_the_radio() {
    let facts = on_wifi()
        .with(WifiRssi, Measure(-81.0))
        .with(WifiSnr, Measure(9.0))
        .with(GatewayAnswered, Count(4))
        .with(GatewayLoss, Share(0.6));
    let d = evaluate_builtin(&facts);
    assert_eq!(d.main_finding().unwrap().id, FindingId::GatewayLoss);
    let radio = d.finding(FindingId::LossOnWifiLink).expect("located");
    assert_eq!((radio.kind, radio.level), (Kind::Location, Level::Strong));
    assert_eq!(radio.suspects, [Segment::LocalLink]);
    assert!(radio.next.contains(&Next::TryCable));
    // With a good signal the loss stays the router's or the link's, unlocated.
    let d = evaluate_builtin(
        &on_wifi()
            .with(GatewayAnswered, Count(4))
            .with(GatewayLoss, Share(0.6)),
    );
    assert!(!has(&d, FindingId::LossOnWifiLink));
}

#[test]
fn power_save_and_a_slow_link_are_notes() {
    // B6: fast minimum, many pings around a beacon interval, nothing lost.
    let power_save = on_wifi()
        .with(GatewayRttMin, Measure(2.1))
        .with(GatewayRttMedian, Measure(41.0))
        .with(GatewayRttMax, Measure(98.0))
        .with(GatewaySlowShare, Share(0.6));
    let d = evaluate_builtin(&power_save);
    let note = d.finding(FindingId::WifiPowerSave).expect("power save");
    assert_eq!((note.kind, note.level), (Kind::Note, Level::Circumstantial));
    assert_eq!(d.main_finding().unwrap().id, FindingId::NoProblemFound);
    assert!(!has(&d, FindingId::SlowWifiLink));
    // Over a cable the same pattern is not power save.
    let d = evaluate_builtin(&power_save.with(OnWifi, Flag(false)));
    assert!(!has(&d, FindingId::WifiPowerSave));

    // B5: even the fastest ping is slow.
    let slow = on_wifi()
        .with(GatewayRttMin, Measure(14.0))
        .with(GatewayRttMedian, Measure(38.0))
        .with(GatewayRttMax, Measure(120.0))
        .with(GatewaySlowShare, Share(0.9));
    let d = evaluate_builtin(&slow);
    let note = d.finding(FindingId::SlowWifiLink).expect("a slow link");
    assert_eq!((note.kind, note.level), (Kind::Note, Level::Circumstantial));
    assert!(note.next.contains(&Next::TryCable));
    // A router slow to answer pings is not a fault on its own (§8.4).
    assert_eq!(d.main_finding().unwrap().id, FindingId::NoProblemFound);
    assert!(!has(&d, FindingId::WifiPowerSave));
}

#[test]
fn roaming_during_a_run_is_noted() {
    let d = evaluate_builtin(&on_wifi().with(WifiRoamed, Flag(true)));
    let note = d.finding(FindingId::WifiRoamedDuringRun).unwrap();
    assert_eq!((note.kind, note.level), (Kind::Note, Level::Certain));
    assert_eq!(d.main_finding().unwrap().id, FindingId::NoProblemFound);
}

#[test]
fn measures_display_in_whole_units_or_one_decimal() {
    assert_eq!(Measure(-72.0).display(), "-72");
    assert_eq!(Measure(35.46).display(), "35");
    assert_eq!(Measure(2.44).display(), "2.4");
}

#[test]
fn gateway_loss_needs_more_than_one_lost_ping() {
    let d = evaluate_builtin(
        &healthy()
            .with(GatewayAnswered, Count(9))
            .with(GatewayLoss, Share(0.1)),
    );
    assert!(!has(&d, FindingId::GatewayLoss));
    let d = evaluate_builtin(
        &healthy()
            .with(GatewayAnswered, Count(6))
            .with(GatewayLoss, Share(0.4)),
    );
    assert_eq!(
        d.finding(FindingId::GatewayLoss).map(|f| f.level),
        Some(Level::Circumstantial)
    );
}

#[test]
fn no_internet_with_a_router_answering_beyond_the_gateway_is_inside_the_isp() {
    let down = healthy()
        .with(InternetTargetsReached, Count(0))
        .with(PathBeyondGateway, Flag(true));
    let d = evaluate_builtin(&down);
    assert_eq!(ids(&d), [FindingId::InternetUnreachable]);
    assert_eq!(d.findings[0].suspects, [Segment::Isp, Segment::Internet]);
    let d = evaluate_builtin(&down.with(PathBeyondGateway, Flag(false)));
    assert_eq!(
        d.findings[0].suspects,
        [Segment::RouterWanNat, Segment::Isp]
    );
}

#[test]
fn flow_dependent_loss_with_two_protocols_and_enough_flows_is_certain() {
    let d = evaluate_builtin(&flow_dependent());
    let main = d.main_finding().unwrap();
    assert_eq!(
        (main.id, main.level),
        (FindingId::FlowDependentLoss, Level::Certain)
    );
    assert!(has(&d, FindingId::RepliesLost));
    assert!(has(&d, FindingId::RouterOrIsp));
    assert!(!has(&d, FindingId::RandomLoss), "{:?}", ids(&d));
}

#[test]
fn the_evidence_level_follows_the_strength_of_the_test() {
    let level = |facts: Facts| {
        evaluate_builtin(&facts)
            .finding(FindingId::FlowDependentLoss)
            .map(|f| f.level)
    };
    // §8.4 "sample too small": 10 flows decide, but not with certainty.
    assert_eq!(
        level(flow_dependent().with(FlowFlows, Count(10))),
        Some(Level::Strong)
    );
    // One protocol only.
    assert_eq!(
        level(flow_dependent().with(FlowProtocols, Count(1))),
        Some(Level::Strong)
    );
    // Dead flows outside the 15–85 % band of §8.1.
    assert_eq!(
        level(flow_dependent().with(FlowDeadShare, Share(0.9))),
        Some(Level::Strong)
    );
    // Only the flow test's own threshold.
    assert_eq!(
        level(flow_dependent().with(FlowPValue, PValue(1e-4))),
        Some(Level::Circumstantial)
    );
    assert_eq!(
        level(flow_dependent().with(FlowDependent, Flag(false))),
        None
    );
}

#[test]
fn replies_reaching_the_interface_put_the_loss_on_this_computer() {
    let facts = flow_dependent()
        .with(DirectionRepliesLost, Flag(false))
        .with(DirectionOnThisComputer, Flag(true));
    let d = evaluate_builtin(&facts);
    let main = d.main_finding().unwrap();
    assert_eq!(main.level, Level::Certain);
    assert_eq!(main.suspects, [Segment::Computer]);
    assert!(has(&d, FindingId::LossOnThisComputer));
    assert!(!has(&d, FindingId::RouterOrIsp));
}

#[test]
fn a_watchdog_overrun_makes_nothing_certain() {
    let d = evaluate_builtin(&flow_dependent().with(WatchdogOverruns, Count(2)));
    assert_eq!(d.findings[0].id, FindingId::WatchdogFired);
    assert_eq!(d.main_finding().unwrap().level, Level::Strong);
    // The honest limit stays what it is.
    assert_eq!(
        d.finding(FindingId::RouterOrIsp).map(|f| f.level),
        Some(Level::CannotDetermine)
    );
}

#[test]
fn random_loss_is_located_by_the_mtr() {
    let facts = healthy()
        .with(InternetLoss, Share(0.18))
        .with(FlowRandom, Flag(true))
        .with(FlowLoss, Share(0.2))
        .with(DestinationLoss, Share(0.2))
        .with(LossFromHop, Hop(2));
    let d = evaluate_builtin(&facts);
    let main = d.main_finding().unwrap();
    assert_eq!(
        (main.id, main.level),
        (FindingId::RandomLoss, Level::Strong)
    );
    let at = d.finding(FindingId::LossStartsAtHop).unwrap();
    assert_eq!(at.suspects, [Segment::RouterWanNat, Segment::Isp]);
    assert!(main.next.contains(&Next::CheckBufferbloat));
}

#[test]
fn dns_failing_alone_is_the_resolver_but_with_dead_flows_a_symptom() {
    let failing = healthy()
        .with(SystemDnsFailing, Count(1))
        .with(SystemDnsAllFailing, Flag(true));
    let d = evaluate_builtin(&failing);
    assert_eq!(ids(&d), [FindingId::SystemDnsFailing]);
    assert_eq!(d.findings[0].suspects, [Segment::Services]);
    let d = evaluate_builtin(
        &flow_dependent()
            .with(SystemDnsFailing, Count(1))
            .with(SystemDnsAllFailing, Flag(true)),
    );
    assert!(!has(&d, FindingId::SystemDnsFailing));
    let d = evaluate_builtin(&failing.with(PublicDnsAnswered, Count(0)));
    assert_eq!(ids(&d), [FindingId::DnsBlocked]);
}

#[test]
fn dns_answered_by_the_first_hop_is_intercepted_by_the_router() {
    let facts = healthy()
        .with(DnsHopsShorter, Count(7))
        .with(DnsAnsweredAtHop, Hop(1));
    let d = evaluate_builtin(&facts);
    assert_eq!(ids(&d), [FindingId::DnsIntercepted]);
    assert_eq!(d.findings[0].suspects, [Segment::RouterLan]);
    // One hop shorter further on is within what a different route explains.
    let d = evaluate_builtin(
        &healthy()
            .with(DnsHopsShorter, Count(1))
            .with(DnsAnsweredAtHop, Hop(7)),
    );
    assert!(!has(&d, FindingId::DnsIntercepted));
}

// --- The Full diagnostics' DNS tests (E2–E8, S21) ---------------------------------------------

/// A healthy Full diagnostics: the Quick scan's facts and DNS tests that found nothing.
fn healthy_full() -> Facts {
    healthy()
        .with(DnsPlainBlocked, Count(0))
        .with(DnsEncryptedBlocked, Count(0))
        .with(DnsTcpFailing, Count(0))
        .with(SystemDnsCachedMs, Millis(4))
        .with(SystemDnsUncachedMs, Millis(40))
        .with(SystemDnsUncachedExtraMs, Millis(36))
        .with(SystemDnsLate, Count(0))
        .with(SystemDnsLateShare, Share(0.0))
        .with(DnsRedirected, Count(0))
        .with(DnsIdentityPlainFailed, Count(0))
        .with(SystemDnsNxdomainRewritten, Count(0))
        .with(PublicDnsNxdomainKept, Count(4))
        .with(SystemDnsNotValidating, Count(0))
        .with(PublicDnsValidating, Count(2))
        .with(DnsLargeUdpLost, Count(0))
        .with(DnsTcpFallbackBroken, Count(0))
}

#[test]
fn a_healthy_full_diagnostics_has_no_problem() {
    let d = evaluate_builtin(&healthy_full());
    assert_eq!(ids(&d), [FindingId::NoProblemFound]);
}

#[test]
fn plain_dns_blocked_with_encrypted_dns_working() {
    let d = evaluate_builtin(&healthy_full().with(DnsPlainBlocked, Count(2)));
    let f = d.finding(FindingId::DnsPlainBlocked).unwrap();
    assert_eq!(f.level, Level::Certain);
    assert_eq!(f.suspects, [Segment::RouterWanNat, Segment::Isp]);
    assert!(f.next.contains(&Next::UseEncryptedDns));
    let d = evaluate_builtin(&healthy_full().with(DnsPlainBlocked, Count(1)));
    assert_eq!(
        d.finding(FindingId::DnsPlainBlocked).unwrap().level,
        Level::Strong
    );
}

#[test]
fn blocked_encrypted_dns_and_no_dnssec_are_notes() {
    let d = evaluate_builtin(
        &healthy_full()
            .with(DnsEncryptedBlocked, Count(1))
            .with(SystemDnsNotValidating, Count(1)),
    );
    assert_eq!(
        ids(&d),
        [
            FindingId::DnsEncryptedBlocked,
            FindingId::DnssecNotValidated,
            FindingId::NoProblemFound
        ]
    );
    assert_eq!(FindingId::DnssecNotValidated.kind(), Kind::Note);
}

#[test]
fn an_identity_that_differs_or_fails_only_over_port_53_is_redirection() {
    let d = evaluate_builtin(&healthy_full().with(DnsRedirected, Count(1)));
    let f = d.finding(FindingId::DnsRedirected).unwrap();
    // Strong, not certain: an answer naming the asker can differ between flows (pooled NAT).
    assert_eq!(f.level, Level::Strong);
    assert_eq!(d.main_finding().unwrap().id, FindingId::DnsRedirected);
    let d = evaluate_builtin(&healthy_full().with(DnsIdentityPlainFailed, Count(1)));
    assert_eq!(
        d.finding(FindingId::DnsRedirected).map(|f| f.level),
        Some(Level::Strong)
    );
}

#[test]
fn nxdomain_rewriting_is_certain_only_against_an_honest_public_resolver() {
    let d = evaluate_builtin(&healthy_full().with(SystemDnsNxdomainRewritten, Count(4)));
    assert_eq!(
        d.finding(FindingId::NxdomainRewritten).unwrap().level,
        Level::Certain
    );
    let d = evaluate_builtin(
        &healthy_full()
            .with(SystemDnsNxdomainRewritten, Count(4))
            .without(PublicDnsNxdomainKept),
    );
    assert_eq!(
        d.finding(FindingId::NxdomainRewritten).unwrap().level,
        Level::Strong
    );
}

#[test]
fn late_and_slow_uncached_answers() {
    let d = evaluate_builtin(
        &healthy_full()
            .with(SystemDnsLate, Count(5))
            .with(SystemDnsLateShare, Share(0.5)),
    );
    assert_eq!(
        d.finding(FindingId::DnsAnswersLate).unwrap().level,
        Level::Strong
    );
    let d = evaluate_builtin(
        &healthy_full()
            .with(SystemDnsLate, Count(2))
            .with(SystemDnsLateShare, Share(0.2)),
    );
    assert_eq!(
        d.finding(FindingId::DnsAnswersLate).unwrap().level,
        Level::Circumstantial
    );
    // One late answer in ten is not a finding (§8.4).
    let d = evaluate_builtin(
        &healthy_full()
            .with(SystemDnsLate, Count(1))
            .with(SystemDnsLateShare, Share(0.1)),
    );
    assert!(!has(&d, FindingId::DnsAnswersLate));
    let d = evaluate_builtin(
        &healthy_full()
            .with(SystemDnsUncachedMs, Millis(450))
            .with(SystemDnsUncachedExtraMs, Millis(446)),
    );
    assert!(has(&d, FindingId::DnsUncachedSlow));
    // 250 ms more for a new name is ordinary recursion.
    let d = evaluate_builtin(&healthy_full().with(SystemDnsUncachedExtraMs, Millis(250)));
    assert!(!has(&d, FindingId::DnsUncachedSlow));
}

#[test]
fn large_answers_lost_and_a_broken_tcp_fallback() {
    let d = evaluate_builtin(
        &healthy_full()
            .with(DnsLargeUdpLost, Count(2))
            .with(DnsTcpFallbackBroken, Count(1)),
    );
    assert!(has(&d, FindingId::DnsLargeAnswersLost));
    assert!(has(&d, FindingId::DnsTcpFallbackBroken));
    assert!(!has(&d, FindingId::NoProblemFound));
}

#[test]
fn a_quick_scan_makes_no_extended_dns_finding() {
    let d = evaluate_builtin(&healthy());
    assert_eq!(ids(&d), [FindingId::NoProblemFound]);
}

// --- The Full diagnostics' network tests (S21 part 2) -------------------------------------------

#[test]
fn a_captive_portal_is_the_main_finding() {
    let d = evaluate_builtin(
        &healthy_full()
            .with(CaptivePortal, Flag(true))
            .with(TcpRefused, Count(5)),
    );
    let main = d.main_finding().unwrap();
    assert_eq!(
        (main.id, main.level),
        (FindingId::CaptivePortal, Level::Certain)
    );
    assert!(!has(
        &evaluate_builtin(&healthy_full().with(CaptivePortal, Flag(false))),
        FindingId::CaptivePortal
    ));
}

#[test]
fn ipv6_that_carries_nothing_is_a_problem_and_a_slower_one_a_note() {
    let broken = healthy_full()
        .with(Ipv6Route, Flag(true))
        .with(Ipv4Answered, Count(5))
        .with(Ipv6Answered, Count(0));
    assert!(has(&evaluate_builtin(&broken), FindingId::Ipv6Broken));
    // Without an IPv6 route nothing is expected over IPv6.
    assert!(!has(
        &evaluate_builtin(&broken.clone().with(Ipv6Route, Flag(false))),
        FindingId::Ipv6Broken
    ));
    let slower = healthy_full()
        .with(Ipv6Answered, Count(5))
        .with(Ipv6SlowerMs, Millis(80));
    let d = evaluate_builtin(&slower);
    assert!(has(&d, FindingId::Ipv6Slower) && has(&d, FindingId::NoProblemFound));
}

#[test]
fn shared_and_private_wan_addresses_are_notes() {
    let d = evaluate_builtin(&healthy_full().with(RouterWanCgnat, Flag(true)));
    assert_eq!(
        d.finding(FindingId::Cgnat).map(|f| f.level),
        Some(Level::Strong)
    );
    assert!(has(&d, FindingId::NoProblemFound));
    let d = evaluate_builtin(&healthy_full().with(TraceCgnatHop, Flag(true)));
    assert_eq!(
        d.finding(FindingId::Cgnat).map(|f| f.level),
        Some(Level::Circumstantial)
    );
    let d = evaluate_builtin(&healthy_full().with(RouterWanPrivate, Flag(true)));
    assert!(has(&d, FindingId::DoubleNat));
}

#[test]
fn the_routers_own_dns_slow_or_losing_queries() {
    let slow = healthy_full()
        .with(RouterDnsAnswered, Count(7))
        .with(RouterDnsLost, Count(0))
        .with(RouterDnsMs, Millis(300))
        .with(RouterDnsSlowerMs, Millis(290))
        .with(RouterDnsRatio, Ratio(30.0));
    assert!(has(&evaluate_builtin(&slow), FindingId::RouterDnsSlow));
    let fine = slow
        .clone()
        .with(RouterDnsSlowerMs, Millis(20))
        .with(RouterDnsRatio, Ratio(2.0));
    assert!(!has(&evaluate_builtin(&fine), FindingId::RouterDnsSlow));
    let losing = fine.with(RouterDnsLost, Count(4));
    assert!(has(&evaluate_builtin(&losing), FindingId::RouterDnsFailing));
}

#[test]
fn services_tls_interception_black_hole_and_filters() {
    let d = evaluate_builtin(
        &healthy_full()
            .with(HttpsCertificateRejected, Count(3))
            .with(LargeTransferStalled, Flag(true)),
    );
    assert!(has(&d, FindingId::TlsIntercepted) && has(&d, FindingId::PmtuBlackHole));
    let d = evaluate_builtin(
        &healthy_full()
            .with(QuicBlocked, Count(1))
            .with(PortsFiltered, Count(2)),
    );
    assert!(has(&d, FindingId::QuicBlocked) && has(&d, FindingId::PortsBlocked));
    assert!(has(&d, FindingId::NoProblemFound), "filters are notes");
}

// --- Safeguards against false alarms (§8.4) ---------------------------------------------------

#[test]
fn rate_limited_and_silent_hops_are_notes_not_loss() {
    let facts = healthy()
        .with(RateLimitedHops, Count(1))
        .with(SilentHops, Count(2));
    let d = evaluate_builtin(&facts);
    assert_eq!(
        ids(&d),
        [
            FindingId::HopRateLimited,
            FindingId::SilentHops,
            FindingId::NoProblemFound
        ]
    );
}

#[test]
fn icmp_blocked_to_a_reachable_target_is_not_an_outage() {
    // Pings to all three targets lost; TCP and DNS answered. The lost pings are left out of
    // the internet loss (the series got no answer at all).
    let facts = healthy()
        .with(IcmpSilentTargets, Count(3))
        .with(IcmpFilteredTargets, Count(2))
        .with(FlowAllDeadGroups, Count(1));
    let d = evaluate_builtin(&facts);
    assert_eq!(
        ids(&d),
        [FindingId::IcmpFiltered, FindingId::NoProblemFound]
    );
}

#[test]
fn a_blocked_permission_is_a_warning_and_skipped_tests_are_not_failures() {
    let facts = healthy()
        .with(LocalNetworkDenied, Flag(true))
        .with(GatewaySkippedForPermission, Flag(true))
        .without(GatewaySent)
        .without(GatewayAnswered)
        .without(GatewayLoss);
    let d = evaluate_builtin(&facts);
    assert_eq!(
        ids(&d),
        [FindingId::LocalNetworkBlocked, FindingId::NoProblemFound]
    );
}

#[test]
fn an_invalidated_run_says_nothing_else() {
    let mut report = fixture::original_session();
    report.outcome = ScanOutcome::Invalidated {
        reason: Invalidation::FingerprintChanged { fields: vec![] },
    };
    let d = diagnose(&report);
    assert_eq!(ids(&d), [FindingId::RunInvalidated]);
    assert_eq!(d.main, None);
    report.outcome = ScanOutcome::NoFingerprint;
    assert_eq!(ids(&diagnose(&report)), [FindingId::NoMeasurements]);
}

#[test]
fn missing_facts_are_not_evidence() {
    // Nothing measured: no rule may fire except the ones about the run.
    let d = evaluate_builtin(&Facts::default());
    assert!(d.findings.is_empty(), "{:?}", ids(&d));
}

#[test]
fn p_values_and_shares_display_without_locale() {
    assert_eq!(PValue(2.4e-24).display(), "2·10⁻²⁴");
    assert_eq!(PValue(1e-6).display(), "10⁻⁶");
    assert_eq!(PValue(9.7e-7).display(), "10⁻⁶");
    assert_eq!(PValue(0.04).display(), "0.04");
    assert_eq!(Share(0.466).display(), "47%");
    assert_eq!(Hop(3).display(), "3");
}

// --- Messages (ADR 001) -------------------------------------------------------------------------

#[test]
fn every_message_exists_in_english_and_polish() {
    let catalog = Catalog::builtin().unwrap();
    for code in ["en", "pl"] {
        let l10n = Localizer::new(&catalog, code);
        let mut args = FluentArgs::new();
        for fact in Fact::ALL {
            args.set(messages::fact_arg(fact), FluentValue::from("1"));
        }
        let check = |id: &str, args: Option<&FluentArgs>| {
            let text = l10n.format(id, args);
            assert_ne!(text, id, "{code}: {id} is missing");
            assert!(
                !text.contains("{$"),
                "{code}: {id} misses an argument: {text}"
            );
        };
        for id in FindingId::ALL {
            let (title, detail) = messages::finding(id);
            check(title, Some(&args));
            check(detail, Some(&args));
        }
        for fact in Fact::ALL {
            let mut a = FluentArgs::new();
            a.set("value", FluentValue::from("1"));
            check(messages::fact(fact), Some(&a));
        }
        for level in [
            Level::Certain,
            Level::Strong,
            Level::Circumstantial,
            Level::CannotDetermine,
        ] {
            check(messages::level(level), None);
        }
        for segment in Segment::ALL {
            check(messages::segment(segment), None);
        }
        for next in Next::ALL {
            check(messages::next(next), None);
        }
    }
}

#[test]
fn finding_texts_use_only_facts_their_rules_guarantee() {
    // A rule that fires has every fact of its positive conditions; the texts of its finding may
    // use those and no other.
    let catalog = Catalog::builtin().unwrap();
    for code in ["en", "pl"] {
        let l10n = Localizer::new(&catalog, code);
        for (i, rule) in RULES.iter().enumerate() {
            let mut args = FluentArgs::new();
            for cond in rule.when {
                if let Some(fact) = cond.fact()
                    && !matches!(cond, Cond::NotTrue(_))
                {
                    args.set(messages::fact_arg(fact), FluentValue::from(1));
                }
            }
            let (title, detail) = messages::finding(rule.finding);
            for id in [title, detail] {
                let text = l10n.format(id, Some(&args));
                assert!(!text.contains("{$"), "{code}, rule {i}: {id}: {text}");
            }
        }
    }
}

// --- Latency under load (S22, ADR 027) ---------------------------------------------------------

const SPEED_FIXTURE: &str = include_str!("../../../fixtures/speed-tests.json");

#[test]
fn the_committed_speed_fixture_is_the_builders_output() {
    let built = serde_json::to_string_pretty(&fixture::speed_reports()).unwrap() + "\n";
    assert!(
        built == SPEED_FIXTURE,
        "regenerate: cargo run -p lagtrail-diagnosis --example speed_tests > \
         fixtures/speed-tests.json"
    );
    let parsed: Vec<(fixture::LoadScenario, lagtrail_core::speed::SpeedReport)> =
        serde_json::from_str(SPEED_FIXTURE).expect("fixture parses");
    assert_eq!(parsed.len(), fixture::LoadScenario::ALL.len());
    // Documentation addresses and names only.
    assert!(!SPEED_FIXTURE.contains("access_token"));
    for (_, report) in &parsed {
        assert_eq!(report.latency_target, "192.0.2.10");
        assert_eq!(report.server.machine.as_deref(), Some("ndt.example.com"));
    }
}

fn load(scenario: fixture::LoadScenario) -> Diagnosis {
    crate::diagnose_load(&fixture::speed_report(scenario))
}

#[test]
fn a_bloated_uplink_is_strong_bufferbloat_in_the_router_or_the_isp() {
    let d = load(fixture::LoadScenario::BloatedUpload);
    let f = d.main_finding().unwrap();
    assert_eq!((f.id, f.level), (FindingId::Bufferbloat, Level::Strong));
    assert_eq!(f.suspects, [Segment::RouterWanNat, Segment::Isp]);
    assert_eq!(f.next[0], Next::EnableSqm);
    assert_eq!(
        f.evidence_value(Fact::LoadIncrease),
        Some(Value::Millis(380))
    );
    assert_eq!(
        f.evidence_value(Fact::LoadUpIncrease),
        Some(Value::Millis(380))
    );
    assert_eq!(
        f.evidence_value(Fact::LoadDownRate),
        Some(Value::Mbps(95.0))
    );
    assert!(!has(&d, FindingId::LossUnderLoad));
    assert!(!has(&d, FindingId::LowLatencyUnderLoad));
    // Nothing from the scan's stages: their facts are absent.
    assert!(d.findings.iter().all(|f| f.id.stage() == Stage::Load));
}

#[test]
fn loss_only_under_load_is_congestion_and_a_c_is_circumstantial_bufferbloat() {
    let d = load(fixture::LoadScenario::LossUnderLoad);
    assert_eq!(ids(&d), [FindingId::Bufferbloat, FindingId::LossUnderLoad]);
    assert_eq!(
        d.finding(FindingId::Bufferbloat).unwrap().level,
        Level::Circumstantial
    );
    let loss = d.finding(FindingId::LossUnderLoad).unwrap();
    assert_eq!(loss.level, Level::Strong);
    assert_eq!(loss.evidence_value(Fact::LoadLoss), Some(Value::Share(0.1)));
}

#[test]
fn a_clean_line_is_healthy_and_an_unanswered_test_is_not_graded() {
    let d = load(fixture::LoadScenario::Clean);
    assert_eq!(ids(&d), [FindingId::LowLatencyUnderLoad]);
    assert_eq!(d.main_finding().unwrap().kind, Kind::Healthy);
    let d = load(fixture::LoadScenario::Unanswered);
    assert_eq!(ids(&d), [FindingId::LoadNotMeasured]);
    assert_eq!(d.findings[0].kind, Kind::Warning);
    // No grade, so no "healthy" either.
    assert!(d.main_finding().is_none());
}

#[test]
fn the_increase_thresholds_follow_the_grades() {
    let base = || {
        Facts::default()
            .with(Fact::LoadAnswered, Value::Count(100))
            .with(Fact::LoadLoss, Value::Share(0.0))
            .with(Fact::LoadIdleLoss, Value::Share(0.0))
    };
    for (ms, expect) in [
        (29, Some(FindingId::LowLatencyUnderLoad)),
        (45, None),
        (60, Some(FindingId::Bufferbloat)),
        (250, Some(FindingId::Bufferbloat)),
    ] {
        let d = engine::evaluate_builtin(&base().with(Fact::LoadIncrease, Value::Millis(ms)));
        assert_eq!(d.findings.first().map(|f| f.id), expect, "{ms} ms");
    }
    let strong = engine::evaluate_builtin(&base().with(Fact::LoadIncrease, Value::Millis(250)));
    assert_eq!(strong.findings[0].level, Level::Strong);
    // A thin sample never gives a strong finding (§8.4).
    let thin = engine::evaluate_builtin(
        &base()
            .with(Fact::LoadAnswered, Value::Count(12))
            .with(Fact::LoadIncrease, Value::Millis(250)),
    );
    assert_eq!(thin.findings[0].level, Level::Circumstantial);
}

#[test]
fn a_scan_with_random_loss_and_a_speed_test_answers_the_load_branch() {
    // DESIGN §8.2: random loss → "loss grows under load?" → bufferbloat / congestion.
    let scan = fixture::original_session();
    let d = crate::diagnose_with_load(
        &scan,
        &fixture::speed_report(fixture::LoadScenario::LossUnderLoad),
    );
    assert!(has(&d, FindingId::FlowDependentLoss));
    assert!(has(&d, FindingId::LossUnderLoad));
    // Without the speed test, the scan's diagnosis is unchanged.
    assert!(!has(&diagnose(&scan), FindingId::LossUnderLoad));
}

#[test]
fn milliseconds_and_rates_display_without_locale() {
    assert_eq!(Value::Millis(380).display(), "380 ms");
    // Load facts are whole milliseconds rounded down, so the rules' whole-millisecond thresholds
    // split them exactly where the speed test's grade does (A below 30, B below 60).
    assert_eq!(crate::facts::whole_ms(29.9), 29);
    assert_eq!(crate::facts::whole_ms(59.99), 59);
    assert_eq!(crate::facts::whole_ms(60.0), 60);
    assert_eq!(crate::facts::whole_ms(-3.0), 0);
    assert_eq!(Value::Mbps(95.04).display(), "95 Mbit/s");
    assert_eq!(Value::Mbps(4.25).display(), "4.2 Mbit/s");
}
