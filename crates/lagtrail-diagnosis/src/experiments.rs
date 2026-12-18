//! Guided experiments and the comparison matrix (DESIGN §9.2, mockup 04; ADR 021).
//!
//! An experiment is a series of runs of **the same test suite**, each made after one change the
//! user carried out: a cable instead of Wi-Fi, a router restart, another network. This module
//! is pure, like the rest of the crate:
//!
//! - [`Change`]: the catalog of changes, with what each expects of the network;
//! - [`Measures::of`]: the matrix rows of one run, read from its report (next to
//!   [`crate::facts::extract`], the other reader of the report's layout);
//! - [`compare`]: the columns of the matrix, each marked "same network" or "different network"
//!   with S12's identity rule ([`lagtrail_core::network`]), and the automatic conclusions.
//!
//! **A run from a different network never feeds a same-network conclusion.** It can only say
//! something about this computer (it works, or fails, elsewhere) and is marked in the matrix.

use std::net::IpAddr;

use lagtrail_core::fingerprint::{Fingerprint, Lookup};
use lagtrail_core::network;
use lagtrail_core::scan::{ScanOutcome, ScanReport, StepResult};
use lagtrail_core::suite::{Probe, StepKind, Target};
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_probe::ProbeKind;
use serde::{Deserialize, Serialize};

use crate::model::{Finding, FindingId, Kind, Next};

pub mod messages;

/// What the user changed before a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// The first run: the state as it is. It defines the home network.
    Baseline,
    /// Nothing: the same test suite again.
    Repeat,
    /// Connect by cable instead of Wi-Fi (same router).
    ToCable,
    /// Connect over Wi-Fi instead of a cable (same router).
    ToWifi,
    /// Move the Wi-Fi to another channel or band (same router).
    WifiBand,
    /// Turn off the VPN, antivirus or filter on this computer.
    SoftwareOff,
    /// Use another DNS server.
    OtherDns,
    /// Restart the router. Changes the router's state and the ISP session at once.
    RouterRestart,
    /// Connect the computer straight to the modem or ONT, without the router.
    BypassRouter,
    /// Put another router in place of this one.
    OtherRouter,
    /// Join another network (a phone hotspot, a neighbour's network).
    OtherNetwork,
}

/// The network a change should leave the computer on, relative to the home network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    SameNetwork,
    DifferentNetwork,
}

impl Change {
    pub const ALL: [Change; 11] = [
        Change::Baseline,
        Change::Repeat,
        Change::ToCable,
        Change::ToWifi,
        Change::WifiBand,
        Change::SoftwareOff,
        Change::OtherDns,
        Change::RouterRestart,
        Change::BypassRouter,
        Change::OtherRouter,
        Change::OtherNetwork,
    ];

    /// The changes the user can pick after the first run, ordered by the most information
    /// for the least effort (DESIGN §9.2). The restart comes after the cheap ones: it wipes
    /// the state that shows the fault, and changes two things at once.
    pub const CATALOG: [Change; 10] = [
        Change::Repeat,
        Change::ToCable,
        Change::ToWifi,
        Change::OtherNetwork,
        Change::SoftwareOff,
        Change::OtherDns,
        Change::WifiBand,
        Change::RouterRestart,
        Change::BypassRouter,
        Change::OtherRouter,
    ];

    /// What the network should be after the change. `None` for the first run.
    pub fn expect(self) -> Option<Expect> {
        match self {
            Change::Baseline => None,
            Change::BypassRouter | Change::OtherRouter | Change::OtherNetwork => {
                Some(Expect::DifferentNetwork)
            }
            _ => Some(Expect::SameNetwork),
        }
    }

    /// The connection kind the change should leave, if it sets one.
    pub fn expect_interface(self) -> Option<InterfaceKind> {
        match self {
            Change::ToCable => Some(InterfaceKind::Ethernet),
            Change::ToWifi | Change::WifiBand => Some(InterfaceKind::WiFi),
            _ => None,
        }
    }

    /// Whether the app waits for the system to report a network change before it checks the
    /// network (the user can always click "Done" instead).
    pub fn waits_for_network(self) -> bool {
        !matches!(
            self,
            Change::Baseline | Change::Repeat | Change::SoftwareOff | Change::OtherDns
        )
    }

    /// Whether the change wipes the state that shows the fault, so the evidence should be
    /// saved first (DESIGN §9.2, "Save evidence").
    pub fn wipes_state(self) -> bool {
        matches!(self, Change::RouterRestart)
    }

    /// The guided experiment behind a next step of the diagnosis, if there is one.
    pub fn of_next(next: Next) -> Option<Change> {
        match next {
            Next::TryCable => Some(Change::ToCable),
            Next::RestartRouter => Some(Change::RouterRestart),
            Next::BypassRouter => Some(Change::BypassRouter),
            Next::TryOtherNetwork => Some(Change::OtherNetwork),
            Next::ChangeDnsServer => Some(Change::OtherDns),
            Next::CheckThisComputer => Some(Change::SoftwareOff),
            Next::RepeatScan => Some(Change::Repeat),
            _ => None,
        }
    }
}

/// An experiment as a whole, for fixtures and demo mode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Experiment {
    pub name: String,
    pub runs: Vec<ExperimentRun>,
}

/// One run of an experiment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExperimentRun {
    pub change: Change,
    pub report: ScanReport,
}

/// A part of a whole, e.g. good flows of all flows (shown as a share or as "6 / 13").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub part: u32,
    pub whole: u32,
}

impl Part {
    fn of(part: u32, whole: u32) -> Option<Part> {
        (whole > 0).then_some(Part { part, whole })
    }

    fn add(a: Option<Part>, part: u32, whole: u32) -> Option<Part> {
        let (p, w) = a.map_or((0, 0), |a| (a.part, a.whole));
        Part::of(p + part, w + whole)
    }
}

/// The rows of the comparison matrix for one run. A value that was not measured is `None`,
/// never zero (DESIGN §5.3).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Measures {
    pub interface: Option<String>,
    pub interface_kind: Option<InterfaceKind>,
    pub gateway: Option<IpAddr>,
    pub first_public_hop: Option<IpAddr>,
    pub asn: Option<u32>,
    pub as_name: Option<String>,
    /// Flows of the DNS (UDP/53) flow test groups that always worked.
    pub dns_flows: Option<Part>,
    /// Flows of the TCP 443 groups whose connects always succeeded.
    pub tcp_flows: Option<Part>,
    /// Flows of the ICMP groups that always got an echo reply.
    pub icmp_flows: Option<Part>,
    /// Addresses that answered at least one ping, of those pinged.
    pub ping_targets: Option<Part>,
    /// Queries to the system DNS servers answered in time, of those sent.
    pub system_dns: Option<Part>,
    /// Dead flows (never worked) of the flows with a verdict, over all groups.
    pub dead_flows: Option<Part>,
}

impl Measures {
    /// Reads the matrix rows of `report`. Runs that discarded their measurements (a network
    /// change during the run) give only the fingerprint.
    pub fn of(report: &ScanReport) -> Measures {
        let mut m = Measures::default();
        if let Some(f) = &report.fingerprint {
            if let Some(i) = &f.local.interface {
                m.interface = Some(i.name.clone());
                m.interface_kind = Some(i.kind);
            }
            m.gateway = f.local.gateway();
            m.first_public_hop = f.public.first_public_hop;
            if let Lookup::Found { value } = &f.public.origin {
                m.asn = Some(value.asn);
                m.as_name.clone_from(&value.name);
            }
        }
        if matches!(
            report.outcome,
            ScanOutcome::Invalidated { .. } | ScanOutcome::NoFingerprint
        ) {
            return m;
        }
        for step in &report.steps {
            match (&step.step.kind, &step.result) {
                (_, Some(StepResult::FlowTest { report: flow })) => {
                    let (mut dead, mut judged) = (0, 0);
                    for g in &flow.groups {
                        let s = &g.stats;
                        let with_verdict = s.alive + s.dead + s.mixed;
                        dead += s.dead;
                        judged += with_verdict;
                        let slot = match g.template.kind {
                            ProbeKind::Dns { .. } => &mut m.dns_flows,
                            ProbeKind::TcpConnect { port: 443 } => &mut m.tcp_flows,
                            ProbeKind::IcmpEcho { .. } => &mut m.icmp_flows,
                            _ => continue,
                        };
                        *slot = Part::add(*slot, s.alive, with_verdict);
                    }
                    m.dead_flows = Part::of(dead, judged);
                }
                (
                    StepKind::Series {
                        target: Target::Address { .. },
                        probe: Probe::IcmpEcho,
                        ..
                    },
                    Some(StepResult::Series { series }),
                ) => {
                    for s in series {
                        let measured = s.summary.sent > s.summary.not_measured;
                        if measured {
                            let answered = u32::from(s.summary.answered + s.summary.late > 0);
                            m.ping_targets = Part::add(m.ping_targets, answered, 1);
                        }
                    }
                }
                (
                    StepKind::Series {
                        target: Target::SystemDns,
                        ..
                    },
                    Some(StepResult::Series { series }),
                ) => {
                    for s in series {
                        let sent = s.summary.sent.saturating_sub(s.summary.not_measured);
                        m.system_dns = Part::add(m.system_dns, s.summary.answered, sent);
                    }
                }
                _ => {}
            }
        }
        m
    }
}

/// Where a run was made, relative to the experiment's home network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkRelation {
    /// The home network (the first run's), by S12's identity rule.
    Same,
    /// Another network: its runs say nothing about the home router.
    Different,
    /// Cannot tell: no fingerprint or no gateway.
    Unknown,
}

/// What a run says about the fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The main finding is a problem.
    Fault,
    /// Nothing wrong was found.
    Ok,
    /// Nothing usable: the run was invalidated, measured nothing, or did not finish.
    NotUsable,
}

impl Verdict {
    fn of(main: Option<&Finding>) -> Verdict {
        match main.map(|f| (f.id, f.kind)) {
            Some((FindingId::RunInvalidated | FindingId::NoMeasurements, _)) => Verdict::NotUsable,
            Some((_, Kind::Problem | Kind::Location)) => Verdict::Fault,
            Some((_, Kind::Healthy)) => Verdict::Ok,
            _ => Verdict::NotUsable,
        }
    }
}

/// One run as [`compare`] takes it: the change before it, its report (none if it did not
/// finish) and its main finding as stored.
#[derive(Debug, Clone, Copy)]
pub struct RunInput<'a> {
    pub change: Change,
    pub report: Option<&'a ScanReport>,
    pub main: Option<&'a Finding>,
}

/// One column of the matrix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Column {
    pub change: Change,
    pub network: NetworkRelation,
    /// The change expected the other kind of network (e.g. a run "without a change" that
    /// landed on another network).
    pub unexpected_network: bool,
    /// The change set a connection kind and the run used another one.
    pub unexpected_interface: bool,
    /// A router restart came before this run (in this experiment).
    pub after_restart: bool,
    pub verdict: Verdict,
    pub main_finding: Option<FindingId>,
    pub measures: Measures,
}

/// What a conclusion says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConclusionId {
    /// The same fault over cable and Wi-Fi: the cable, port, dock and network card are not
    /// the cause.
    LinkRuledOut,
    /// The fault only over Wi-Fi.
    OnlyWifi,
    /// The fault only over the cable.
    OnlyCable,
    /// This computer works on another network.
    ComputerRuledOut,
    /// The fault also on another network: this computer or its software.
    FaultFollowsComputer,
    /// A run on another network says nothing about the home router.
    OtherNetworkSaysNothing,
    /// A change on this computer or the Wi-Fi cleared the fault, without a restart.
    ClearedByChange,
    /// The fault came or went without any change.
    Intermittent,
    /// The fault cleared after the router restart.
    ClearedByRestart,
    /// The fault stayed after the router restart.
    RestartDidNotHelp,
    /// Without this router the fault is gone: the router is the cause.
    RouterIsCause,
    /// Without this router the fault stays: the cause is beyond it.
    BeyondRouter,
    /// The restart changed the router and the ISP session at once: they cannot be told apart.
    RouterOrIspSession,
    /// If the fault returns: save evidence first, then bypass the router.
    IfItReturns,
    /// Runs that could not be used.
    NotUsable,
    /// Not enough usable runs to compare.
    NeedMoreRuns,
    /// No fault in any run.
    NoFault,
}

/// How a conclusion is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConclusionKind {
    /// Something is ruled out.
    RuledOut,
    /// Where the cause is (or that it cannot be told).
    Cause,
    /// A caution about reading the matrix.
    Note,
    /// What to do next.
    Advice,
}

/// One automatic conclusion. `runs` and `others` are column indexes; the texts name them by
/// letter (A, B, …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conclusion {
    pub id: ConclusionId,
    pub kind: ConclusionKind,
    pub runs: Vec<usize>,
    pub others: Vec<usize>,
    /// The change the conclusion is about, if one.
    pub change: Option<Change>,
}

impl ConclusionId {
    pub fn kind(self) -> ConclusionKind {
        use ConclusionId::*;
        match self {
            LinkRuledOut | ComputerRuledOut => ConclusionKind::RuledOut,
            OnlyWifi | OnlyCable | FaultFollowsComputer | ClearedByChange | ClearedByRestart
            | RestartDidNotHelp | RouterIsCause | BeyondRouter | RouterOrIspSession => {
                ConclusionKind::Cause
            }
            OtherNetworkSaysNothing | Intermittent | NotUsable | NeedMoreRuns | NoFault => {
                ConclusionKind::Note
            }
            IfItReturns => ConclusionKind::Advice,
        }
    }
}

/// The comparison of an experiment's runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    /// The home network: the first run's fingerprint, merged with the later runs on it.
    pub home: Option<Fingerprint>,
    pub columns: Vec<Column>,
    pub conclusions: Vec<Conclusion>,
}

/// The fingerprint of a run, if the run read one.
fn fingerprint<'a>(run: &RunInput<'a>) -> Option<&'a Fingerprint> {
    run.report.and_then(|r| r.fingerprint.as_ref())
}

/// The relation of `fp` to the home network `home`.
pub fn relation(home: Option<&Fingerprint>, fp: Option<&Fingerprint>) -> NetworkRelation {
    match (home, fp) {
        (Some(h), Some(f)) if h.local.gateway().is_some() && f.local.gateway().is_some() => {
            if network::same_network(h, f) {
                NetworkRelation::Same
            } else {
                NetworkRelation::Different
            }
        }
        _ => NetworkRelation::Unknown,
    }
}

/// The network check before a run (DESIGN §9.2 step 3): where the computer is now, against
/// what the change expects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    pub relation: NetworkRelation,
    pub expect: Option<Expect>,
    pub interface: Option<String>,
    pub interface_kind: Option<InterfaceKind>,
    pub gateway: Option<IpAddr>,
    /// The network is what the change expects (always true for the first run).
    pub network_ok: bool,
    /// The connection kind is what the change expects (true if it sets none).
    pub interface_ok: bool,
}

impl Check {
    /// Whether the run can start without asking.
    pub fn as_expected(&self) -> bool {
        self.network_ok && self.interface_ok
    }
}

/// Checks `current` against the home network `home` for `change`. Without a home network (an
/// empty experiment) any network with a gateway will do.
pub fn check(change: Change, home: Option<&Fingerprint>, current: &Fingerprint) -> Check {
    let Fingerprint { local: l, .. } = current;
    let gateway = l.gateway();
    let relation = relation(home, Some(current));
    let network_ok = match (change.expect(), home, relation) {
        (_, _, _) if gateway.is_none() => false,
        (None, _, _) | (_, None, _) => true,
        (Some(Expect::SameNetwork), _, NetworkRelation::Same)
        | (Some(Expect::DifferentNetwork), _, NetworkRelation::Different) => true,
        _ => false,
    };
    let interface_kind = l.interface.as_ref().map(|i| i.kind);
    let interface_ok = match change.expect_interface() {
        Some(want) => interface_kind == Some(want),
        None => true,
    };
    Check {
        relation,
        expect: change.expect(),
        interface: l.interface.as_ref().map(|i| i.name.clone()),
        interface_kind,
        gateway,
        network_ok,
        interface_ok,
    }
}

/// Builds the matrix and its conclusions. Runs are in the order they were made.
pub fn compare(runs: &[RunInput]) -> Comparison {
    // The home network: the first run with a gateway; later runs on it fill in what it lacked
    // (a MAC seen only over cable, the AS from a scan).
    let mut home: Option<Fingerprint> = None;
    for run in runs {
        let Some(fp) = fingerprint(run).filter(|f| f.local.gateway().is_some()) else {
            continue;
        };
        home = match home {
            None => Some(fp.clone()),
            Some(h) if network::same_network(&h, fp) => Some(network::merge(&h, fp)),
            keep => keep,
        };
    }

    let mut after_restart = false;
    let columns: Vec<Column> = runs
        .iter()
        .map(|run| {
            after_restart |= run.change == Change::RouterRestart;
            let network = relation(home.as_ref(), fingerprint(run));
            let measures = run.report.map(Measures::of).unwrap_or_default();
            let unexpected_network = matches!(
                (run.change.expect(), network),
                (Some(Expect::SameNetwork), NetworkRelation::Different)
                    | (Some(Expect::DifferentNetwork), NetworkRelation::Same)
            );
            let unexpected_interface =
                match (run.change.expect_interface(), measures.interface_kind) {
                    (Some(want), Some(got)) => want != got,
                    _ => false,
                };
            Column {
                change: run.change,
                network,
                unexpected_network,
                unexpected_interface,
                after_restart,
                verdict: if run.report.is_some() {
                    Verdict::of(run.main)
                } else {
                    Verdict::NotUsable
                },
                main_finding: run.main.map(|f| f.id),
                measures,
            }
        })
        .collect();
    let conclusions = conclude(&columns);
    Comparison {
        home,
        columns,
        conclusions,
    }
}

fn conclusion(id: ConclusionId, runs: Vec<usize>, others: Vec<usize>) -> Conclusion {
    Conclusion {
        id,
        kind: id.kind(),
        runs,
        others,
        change: None,
    }
}

/// The automatic conclusions over the columns, in the order they are read: what is ruled out,
/// what another network says, what the changes did, then where the cause is and what to do.
pub fn conclude(columns: &[Column]) -> Vec<Conclusion> {
    use ConclusionId::*;
    let mut out = Vec::new();
    let usable = |c: &Column| c.verdict != Verdict::NotUsable;
    let home: Vec<usize> = (0..columns.len())
        .filter(|&i| columns[i].network == NetworkRelation::Same && usable(&columns[i]))
        .collect();
    let elsewhere: Vec<usize> = (0..columns.len())
        .filter(|&i| columns[i].network == NetworkRelation::Different && usable(&columns[i]))
        .collect();
    let fault = |i: usize| columns[i].verdict == Verdict::Fault;
    let ok = |i: usize| columns[i].verdict == Verdict::Ok;
    let kind = |i: usize| columns[i].measures.interface_kind;
    // Home runs between two restarts compare like with like.
    let epochs: Vec<Vec<usize>> = {
        let mut epochs: Vec<Vec<usize>> = vec![Vec::new()];
        for (i, c) in columns.iter().enumerate() {
            if c.change == Change::RouterRestart && !epochs.last().is_some_and(Vec::is_empty) {
                epochs.push(Vec::new());
            }
            if home.contains(&i) {
                epochs.last_mut().expect("one epoch").push(i);
            }
        }
        epochs
    };

    // Cable against Wi-Fi on the home network, in the same state of the router.
    for epoch in &epochs {
        let cable: Vec<usize> = epoch
            .iter()
            .copied()
            .filter(|&i| kind(i) == Some(InterfaceKind::Ethernet))
            .collect();
        let wifi: Vec<usize> = epoch
            .iter()
            .copied()
            .filter(|&i| kind(i) == Some(InterfaceKind::WiFi))
            .collect();
        let same_fault = cable.iter().find_map(|&c| {
            wifi.iter()
                .find(|&&w| {
                    fault(c) && fault(w) && columns[c].main_finding == columns[w].main_finding
                })
                .map(|&w| (c, w))
        });
        if let Some((c, w)) = same_fault {
            let mut runs = vec![c, w];
            runs.sort_unstable();
            out.push(conclusion(LinkRuledOut, runs, Vec::new()));
        } else if let (Some(&w), Some(&c)) = (
            wifi.iter().find(|&&w| fault(w)),
            cable.iter().find(|&&c| ok(c)),
        ) {
            out.push(conclusion(OnlyWifi, vec![w], vec![c]));
        } else if let (Some(&c), Some(&w)) = (
            cable.iter().find(|&&c| fault(c)),
            wifi.iter().find(|&&w| ok(w)),
        ) {
            out.push(conclusion(OnlyCable, vec![c], vec![w]));
        }
    }

    // Another network says something about this computer only, and only while the home
    // network shows the fault (in the same state of the router).
    let epoch_of = |i: usize| {
        columns[..=i]
            .iter()
            .filter(|c| c.change == Change::RouterRestart)
            .count()
    };
    let home_fault_near = |i: usize| -> Vec<usize> {
        home.iter()
            .copied()
            .filter(|&h| fault(h) && epoch_of(h) == epoch_of(i))
            .collect()
    };
    let router_swap = |i: usize| {
        matches!(
            columns[i].change,
            Change::BypassRouter | Change::OtherRouter
        )
    };
    let other_ok: Vec<usize> = elsewhere
        .iter()
        .copied()
        .filter(|&i| !router_swap(i) && ok(i) && !home_fault_near(i).is_empty())
        .collect();
    if !other_ok.is_empty() {
        let mut faulty: Vec<usize> = other_ok.iter().flat_map(|&i| home_fault_near(i)).collect();
        faulty.sort_unstable();
        faulty.dedup();
        out.push(conclusion(ComputerRuledOut, other_ok, faulty));
    }
    let other_fault: Vec<usize> = elsewhere
        .iter()
        .copied()
        .filter(|&i| {
            !router_swap(i)
                && fault(i)
                && home_fault_near(i)
                    .iter()
                    .any(|&h| columns[h].main_finding == columns[i].main_finding)
        })
        .collect();
    if !other_fault.is_empty() {
        out.push(conclusion(FaultFollowsComputer, other_fault, Vec::new()));
    }
    let different: Vec<usize> = (0..columns.len())
        .filter(|&i| columns[i].network == NetworkRelation::Different && !router_swap(i))
        .collect();
    if !different.is_empty() {
        out.push(conclusion(OtherNetworkSaysNothing, different, Vec::new()));
    }

    // Changes on the home network, run against the home run before them.
    for (pos, &i) in home.iter().enumerate() {
        let Some(&prev) = pos.checked_sub(1).and_then(|p| home.get(p)) else {
            continue;
        };
        let change = columns[i].change;
        match change {
            Change::Repeat if columns[prev].verdict != columns[i].verdict => {
                out.push(conclusion(Intermittent, vec![prev, i], Vec::new()));
            }
            Change::SoftwareOff | Change::OtherDns | Change::WifiBand if fault(prev) && ok(i) => {
                out.push(Conclusion {
                    change: Some(change),
                    ..conclusion(ClearedByChange, vec![i], vec![prev])
                });
            }
            _ => {}
        }
    }

    // The router restart: the home runs right before it against those after it, up to the
    // next restart.
    let mut cleared_by_restart = false;
    for (n, epoch) in epochs.iter().enumerate().skip(1) {
        let Some(&last_before) = epochs[..n].iter().rev().find_map(|e| e.last()) else {
            continue;
        };
        if epoch.is_empty() || !fault(last_before) {
            continue;
        }
        let before: Vec<usize> = epochs[n - 1]
            .iter()
            .copied()
            .filter(|&i| fault(i))
            .collect();
        let before = if before.is_empty() {
            vec![last_before]
        } else {
            before
        };
        let faulty: Vec<usize> = epoch.iter().copied().filter(|&i| fault(i)).collect();
        // "Did not help" only for the same fault: right after a restart the router's internet
        // side may still be coming up, which is another finding, not the old one remaining.
        let still: Vec<usize> = faulty
            .iter()
            .copied()
            .filter(|&i| {
                before
                    .iter()
                    .any(|&b| columns[b].main_finding == columns[i].main_finding)
            })
            .collect();
        if faulty.is_empty() {
            cleared_by_restart = true;
            out.push(conclusion(ClearedByRestart, epoch.clone(), before));
        } else if !still.is_empty() {
            out.push(conclusion(RestartDidNotHelp, still, before));
        }
    }

    // Without the router: another router, or straight to the modem.
    let mut router_tested = false;
    for &i in &elsewhere {
        if !router_swap(i) {
            continue;
        }
        let faulty = home_fault_near(i);
        if faulty.is_empty() {
            continue;
        }
        router_tested = true;
        let id = if ok(i) { RouterIsCause } else { BeyondRouter };
        out.push(Conclusion {
            change: Some(columns[i].change),
            ..conclusion(id, vec![i], faulty)
        });
    }

    if cleared_by_restart && !router_tested {
        out.push(conclusion(RouterOrIspSession, Vec::new(), Vec::new()));
        out.push(conclusion(IfItReturns, Vec::new(), Vec::new()));
    }

    let unusable: Vec<usize> = (0..columns.len())
        .filter(|&i| !usable(&columns[i]))
        .collect();
    if !unusable.is_empty() {
        out.push(conclusion(NotUsable, unusable, Vec::new()));
    }
    let usable_count = columns.iter().filter(|c| usable(c)).count();
    if usable_count < 2 {
        out.push(conclusion(NeedMoreRuns, Vec::new(), Vec::new()));
    } else if columns.iter().all(|c| c.verdict != Verdict::Fault) {
        out.push(conclusion(NoFault, Vec::new(), Vec::new()));
    }
    out
}

/// The letter of column `index`: A, B, …, Z, then AA, AB, ….
pub fn letter(index: usize) -> String {
    let mut n = index;
    let mut s = String::new();
    loop {
        s.insert(0, char::from(b'A' + (n % 26) as u8));
        if n < 26 {
            break;
        }
        n = n / 26 - 1;
    }
    s
}

#[cfg(test)]
mod tests;
