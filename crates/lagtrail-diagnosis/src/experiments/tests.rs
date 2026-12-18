use super::ConclusionId::*;
use super::*;
use crate::{diagnose, fixture};

const FIXTURE: &str = include_str!("../../../../fixtures/original-experiment.json");

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The fixture compared as the app compares stored runs.
fn fixture_comparison() -> (Experiment, Comparison) {
    let experiment = fixture::original_experiment();
    let diagnoses: Vec<_> = experiment
        .runs
        .iter()
        .map(|r| diagnose(&r.report))
        .collect();
    let inputs: Vec<RunInput> = experiment
        .runs
        .iter()
        .zip(&diagnoses)
        .map(|(r, d)| RunInput {
            change: r.change,
            report: Some(&r.report),
            main: d.main_finding(),
        })
        .collect();
    let comparison = compare(&inputs);
    (experiment, comparison)
}

// --- The fixture (acceptance) ----------------------------------------------------------------

#[test]
fn the_fixture_has_the_fault_before_the_restart_and_none_after() {
    let experiment = fixture::original_experiment();
    let mains: Vec<_> = experiment
        .runs
        .iter()
        .map(|r| diagnose(&r.report).main_finding().map(|f| (f.id, f.level)))
        .collect();
    use crate::model::Level;
    let fault = Some((FindingId::FlowDependentLoss, Level::Certain));
    let healthy = diagnose(&experiment.runs[2].report)
        .main_finding()
        .map(|f| (f.id, f.level));
    assert_eq!(healthy.map(|h| h.0), Some(FindingId::NoProblemFound));
    assert_eq!(mains, vec![fault, fault, healthy, healthy, healthy]);
    // Run B is the S10 fixture.
    assert_eq!(experiment.runs[1].report, fixture::original_session());
}

#[test]
fn the_fixture_gives_the_matrix_of_mockup_04() {
    let (_, c) = fixture_comparison();
    let cols = &c.columns;
    use NetworkRelation::{Different, Same};
    assert_eq!(
        cols.iter().map(|c| c.network).collect::<Vec<_>>(),
        [Same, Same, Different, Same, Same]
    );
    assert_eq!(
        cols.iter()
            .map(|c| c.unexpected_network)
            .collect::<Vec<_>>(),
        [false, false, true, false, false]
    );
    assert_eq!(
        cols.iter().map(|c| c.after_restart).collect::<Vec<_>>(),
        [false, false, false, true, true]
    );
    assert_eq!(
        cols.iter().map(|c| c.verdict).collect::<Vec<_>>(),
        [
            Verdict::Fault,
            Verdict::Fault,
            Verdict::Ok,
            Verdict::Ok,
            Verdict::Ok
        ]
    );
    let gw: Vec<_> = cols
        .iter()
        .map(|c| (c.measures.gateway, c.measures.interface.clone().unwrap()))
        .collect();
    let home = Some(ip("192.168.50.1"));
    assert_eq!(
        gw,
        [
            (home, "en5".into()),
            (home, "en0".into()),
            (Some(ip("10.44.0.1")), "en0".into()),
            (home, "en0".into()),
            (home, "en5".into()),
        ]
    );
    let hops: Vec<_> = cols.iter().map(|c| c.measures.first_public_hop).collect();
    assert_eq!(hops[2], Some(ip("198.51.100.200")));
    assert!(
        hops.iter()
            .enumerate()
            .all(|(i, h)| i == 2 || *h == Some(ip("198.51.100.1")))
    );
    let part = |p, w| Some(Part { part: p, whole: w });
    let b = &cols[1].measures;
    assert_eq!(b.dns_flows, part(5, 10));
    assert_eq!(b.tcp_flows, part(6, 10));
    assert_eq!(b.icmp_flows, part(5, 10));
    assert_eq!(b.ping_targets, part(2, 3));
    assert_eq!(b.dead_flows, part(14, 30));
    assert_eq!(b.system_dns, part(5, 10));
    let e = &cols[4].measures;
    assert_eq!(e.dns_flows, part(10, 10));
    assert_eq!(e.ping_targets, part(3, 3));
    assert_eq!(e.dead_flows, part(0, 30));
    assert_eq!(cols[2].measures.asn, Some(64501));
    assert_eq!(cols[2].measures.system_dns, part(5, 5));
}

#[test]
fn the_fixture_gives_the_conclusions_of_mockup_04() {
    let (_, c) = fixture_comparison();
    let got: Vec<_> = c
        .conclusions
        .iter()
        .map(|c| (c.id, c.runs.clone(), c.others.clone()))
        .collect();
    assert_eq!(
        got,
        vec![
            (LinkRuledOut, vec![0, 1], vec![]),
            (ComputerRuledOut, vec![2], vec![0, 1]),
            (OtherNetworkSaysNothing, vec![2], vec![]),
            (ClearedByRestart, vec![3, 4], vec![0, 1]),
            (RouterOrIspSession, vec![], vec![]),
            (IfItReturns, vec![], vec![]),
        ]
    );
}

#[test]
fn the_committed_fixture_is_the_builders_output() {
    let built = serde_json::to_string_pretty(&fixture::original_experiment()).unwrap() + "\n";
    assert!(
        built == FIXTURE,
        "regenerate: cargo run -p lagtrail-diagnosis --example original_experiment > \
         fixtures/original-experiment.json"
    );
}

#[test]
fn the_experiment_fixture_uses_documentation_addresses_only() {
    let json = serde_json::to_string(&fixture::original_experiment()).unwrap();
    let allowed = ["192.0.2.", "198.51.100.", "203.0.113.", "192.168.50."];
    let mut rest = json.as_str();
    let mut seen_other = false;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(tail.len());
        let token = &tail[..end];
        if token.split('.').count() == 4 && token.parse::<std::net::Ipv4Addr>().is_ok() {
            // The other network's gateway is the allowlisted placeholder, nothing else of it.
            seen_other |= token == "10.44.0.1";
            assert!(
                token == "10.44.0.1" || allowed.iter().any(|p| token.starts_with(p)),
                "{token} is not a documentation address"
            );
        }
        rest = &tail[end..];
    }
    assert!(seen_other);
    for asn in ["64500", "64501"] {
        assert!(json.contains(asn));
    }
}

// --- Conclusions on hand-made columns --------------------------------------------------------

use InterfaceKind::{Ethernet as Cable, WiFi};
use NetworkRelation::{Different, Same, Unknown};

fn col(change: Change, network: NetworkRelation, kind: InterfaceKind, verdict: Verdict) -> Column {
    Column {
        change,
        network,
        unexpected_network: false,
        unexpected_interface: false,
        after_restart: false,
        verdict,
        main_finding: match verdict {
            Verdict::Fault => Some(FindingId::FlowDependentLoss),
            Verdict::Ok => Some(FindingId::NoProblemFound),
            Verdict::NotUsable => None,
        },
        measures: Measures {
            interface_kind: Some(kind),
            ..Measures::default()
        },
    }
}

fn ids(columns: &[Column]) -> Vec<ConclusionId> {
    conclude(columns).iter().map(|c| c.id).collect()
}

const F: Verdict = Verdict::Fault;
const OK: Verdict = Verdict::Ok;

#[test]
fn a_different_network_never_counts_as_the_fault_clearing() {
    // B faulty at home; the restart run lands on another network and works: that says nothing
    // about the restart.
    let columns = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::RouterRestart, Different, WiFi, OK),
    ];
    let got = ids(&columns);
    assert!(!got.contains(&ClearedByRestart), "{got:?}");
    assert!(!got.contains(&RouterOrIspSession));
    // Nor about this computer: after the restart nobody knows whether home still fails.
    assert_eq!(got, [OtherNetworkSaysNothing]);
    // An unknown network (no gateway) is not home either.
    let columns = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::RouterRestart, Unknown, WiFi, OK),
    ];
    assert_eq!(ids(&columns), Vec::<ConclusionId>::new());
}

#[test]
fn a_restart_that_does_not_help() {
    let columns = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::RouterRestart, Same, WiFi, F),
    ];
    let c = conclude(&columns);
    assert_eq!(c[0].id, RestartDidNotHelp);
    assert_eq!((c[0].runs.clone(), c[0].others.clone()), (vec![1], vec![0]));
}

#[test]
fn another_fault_after_a_restart_is_not_the_old_one_remaining() {
    // Right after the restart the router's internet side is still coming up: a different
    // finding, neither "cleared" nor "did not help".
    let mut after = col(Change::RouterRestart, Same, WiFi, F);
    after.main_finding = Some(FindingId::InternetUnreachable);
    let columns = [col(Change::Baseline, Same, WiFi, F), after];
    let got = ids(&columns);
    assert!(!got.contains(&RestartDidNotHelp), "{got:?}");
    assert!(!got.contains(&ClearedByRestart), "{got:?}");
}

#[test]
fn bypassing_the_router_tells_router_from_isp() {
    let fixed = [
        col(Change::Baseline, Same, Cable, F),
        col(Change::BypassRouter, Different, Cable, OK),
    ];
    assert_eq!(ids(&fixed), [RouterIsCause]);
    let still = [
        col(Change::Baseline, Same, Cable, F),
        col(Change::BypassRouter, Different, Cable, F),
    ];
    assert_eq!(ids(&still), [BeyondRouter]);
    // After a restart that cleared it, bypassing settles what the restart could not.
    let both = [
        col(Change::Baseline, Same, Cable, F),
        col(Change::BypassRouter, Different, Cable, OK),
        col(Change::RouterRestart, Same, Cable, OK),
    ];
    assert_eq!(ids(&both), [ClearedByRestart, RouterIsCause]);
}

#[test]
fn only_one_kind_of_link_fails() {
    let wifi = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::ToCable, Same, Cable, OK),
    ];
    assert_eq!(ids(&wifi), [OnlyWifi]);
    let cable = [
        col(Change::Baseline, Same, Cable, F),
        col(Change::ToWifi, Same, WiFi, OK),
    ];
    assert_eq!(ids(&cable), [OnlyCable]);
}

#[test]
fn a_fault_on_another_network_too_points_at_this_computer() {
    let columns = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::OtherNetwork, Different, WiFi, F),
    ];
    assert_eq!(
        ids(&columns),
        [FaultFollowsComputer, OtherNetworkSaysNothing]
    );
}

#[test]
fn changes_without_a_restart() {
    let columns = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::Repeat, Same, WiFi, OK),
    ];
    assert_eq!(ids(&columns), [Intermittent]);
    let columns = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::SoftwareOff, Same, WiFi, OK),
    ];
    let c = conclude(&columns);
    assert_eq!(c[0].id, ClearedByChange);
    assert_eq!(c[0].change, Some(Change::SoftwareOff));
}

#[test]
fn unusable_runs_and_too_few_runs() {
    let columns = [
        col(Change::Baseline, Same, WiFi, F),
        col(Change::ToCable, Same, Cable, Verdict::NotUsable),
    ];
    assert_eq!(ids(&columns), [NotUsable, NeedMoreRuns]);
    let columns = [
        col(Change::Baseline, Same, WiFi, OK),
        col(Change::ToCable, Same, Cable, OK),
    ];
    assert_eq!(ids(&columns), [NoFault]);
}

#[test]
fn unexpected_networks_and_interfaces_are_marked() {
    let (experiment, _) = fixture_comparison();
    let diagnoses: Vec<_> = experiment
        .runs
        .iter()
        .map(|r| diagnose(&r.report))
        .collect();
    // E expected a cable; pretend it was Wi-Fi.
    let inputs: Vec<RunInput> = experiment
        .runs
        .iter()
        .zip(&diagnoses)
        .map(|(r, d)| RunInput {
            change: if r.change == Change::ToCable {
                Change::ToWifi
            } else {
                r.change
            },
            report: Some(&r.report),
            main: d.main_finding(),
        })
        .collect();
    let c = compare(&inputs);
    assert!(c.columns[4].unexpected_interface);
    assert!(!c.columns[3].unexpected_interface);
    // A run without a report is not usable.
    let missing = [RunInput {
        change: Change::Baseline,
        report: None,
        main: None,
    }];
    assert_eq!(compare(&missing).columns[0].verdict, Verdict::NotUsable);
    assert_eq!(compare(&missing).columns[0].network, Unknown);
}

#[test]
fn the_catalog_and_the_next_steps() {
    for change in Change::ALL {
        assert_eq!(
            Change::CATALOG.contains(&change),
            change != Change::Baseline,
            "{change:?}"
        );
    }
    assert_eq!(Change::of_next(Next::TryCable), Some(Change::ToCable));
    assert_eq!(
        Change::of_next(Next::RestartRouter),
        Some(Change::RouterRestart)
    );
    assert_eq!(Change::of_next(Next::ContactIsp), None);
    assert!(Change::RouterRestart.wipes_state());
    assert!(!Change::Repeat.waits_for_network());
    assert_eq!(
        Change::OtherNetwork.expect(),
        Some(Expect::DifferentNetwork)
    );
}

#[test]
fn letters() {
    assert_eq!(letter(0), "A");
    assert_eq!(letter(4), "E");
    assert_eq!(letter(25), "Z");
    assert_eq!(letter(26), "AA");
    assert_eq!(letter(27), "AB");
}

#[test]
fn the_check_before_a_run() {
    let experiment = fixture::original_experiment();
    let fp = |i: usize| experiment.runs[i].report.fingerprint.clone().unwrap();
    let home = fp(0);
    // Wi-Fi on the same router: as expected for "to Wi-Fi".
    let c = check(Change::ToWifi, Some(&home), &fp(1));
    assert!(c.as_expected());
    assert_eq!(c.relation, Same);
    // The same, for "to cable": the network is right, the connection is not.
    let c = check(Change::ToCable, Some(&home), &fp(1));
    assert!(c.network_ok && !c.interface_ok);
    // Run C: expected the same network, found another one.
    let c = check(Change::Repeat, Some(&home), &fp(2));
    assert_eq!(c.relation, Different);
    assert!(!c.network_ok);
    assert_eq!(c.gateway, Some(ip("10.44.0.1")));
    // "Another network" wants exactly that.
    assert!(check(Change::OtherNetwork, Some(&home), &fp(2)).as_expected());
    assert!(!check(Change::OtherNetwork, Some(&home), &fp(3)).network_ok);
    // The first run takes any network with a gateway, none without.
    assert!(check(Change::Baseline, None, &fp(2)).as_expected());
    let offline = without_gateway(fp(1));
    assert!(!check(Change::Baseline, None, &offline).network_ok);
    assert!(!check(Change::Repeat, Some(&home), &offline).network_ok);
}

/// `f` without a gateway (offline).
fn without_gateway(mut f: Fingerprint) -> Fingerprint {
    f.local.gateways.clear();
    f
}
