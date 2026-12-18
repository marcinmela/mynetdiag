//! What the Diagnostics tab shows of one run (mockup 02, ADR 017), built from its report and
//! findings by a pure function.
//!
//! The view carries Fluent message ids from `lagtrail_diagnosis::messages` (literals there,
//! ADR 001) and the finding texts' arguments already formatted as the CLI formats them, so
//! the UI never reads the report's layout and never formats a p-value itself. Labels that
//! belong to the tab only (segment names, wizard steps, step states) are chosen in TypeScript
//! from the enums sent here.

use std::collections::BTreeMap;

use lagtrail_core::scan::{ScanOutcome, ScanReport, StepResult, StepStatus};
use lagtrail_core::suite::StepKind;
use lagtrail_diagnosis::{
    Diagnosis, Finding, FindingId, Kind, Level, Next, Segment, SegmentState, Value, diagnose,
    facts, messages,
};
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_probe::ProbeKind;
use lagtrail_probe::flow::{
    Attempt, FlowStats, FlowTestReport, FlowVerdict, GroupReport, GroupVerdict,
};
use lagtrail_store::RunId;
use serde::Serialize;

use crate::scan::{OutcomeKind, RunDetail, persist};

/// A Fluent argument: counts and hop numbers as numbers (for plural forms), everything else
/// already formatted (`40%`, `2·10⁻¹⁵`, `true`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Arg {
    Number(u64),
    Text(String),
}

impl Arg {
    pub(crate) fn of(value: Value) -> Arg {
        match value {
            Value::Count(n) => Arg::Number(n),
            Value::Hop(h) => Arg::Number(u64::from(h)),
            other => Arg::Text(other.display()),
        }
    }
}

/// One line of "Why do we think so?".
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceView {
    pub fact_id: &'static str,
    /// The fact's value, as the message's `$value`.
    pub value: Arg,
    /// The report step it comes from.
    pub step: Option<usize>,
}

/// A next step of a finding.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NextView {
    pub next: Next,
    pub text_id: &'static str,
    /// A guided experiment (DESIGN §9.2, S18), not a plain instruction.
    pub experiment: bool,
}

/// One finding with its texts.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingView {
    pub id: FindingId,
    pub kind: Kind,
    pub level: Level,
    pub title_id: &'static str,
    pub detail_id: &'static str,
    pub level_id: &'static str,
    pub suspects: Vec<Segment>,
    pub suspect_ids: Vec<&'static str>,
    pub cleared: Vec<Segment>,
    pub cleared_ids: Vec<&'static str>,
    pub next: Vec<NextView>,
    pub evidence: Vec<EvidenceView>,
}

impl FindingView {
    pub(crate) fn of(f: &Finding) -> FindingView {
        let (title_id, detail_id) = messages::finding(f.id);
        FindingView {
            id: f.id,
            kind: f.kind,
            level: f.level,
            title_id,
            detail_id,
            level_id: messages::level(f.level),
            suspects: f.suspects.clone(),
            suspect_ids: f.suspects.iter().map(|s| messages::segment(*s)).collect(),
            cleared: f.cleared.clone(),
            cleared_ids: f.cleared.iter().map(|s| messages::segment(*s)).collect(),
            next: f.next.iter().map(|n| next_view(*n)).collect(),
            evidence: f
                .evidence
                .iter()
                .map(|e| EvidenceView {
                    fact_id: messages::fact(e.fact),
                    value: Arg::of(e.value),
                    step: e.step,
                })
                .collect(),
        }
    }
}

fn next_view(next: Next) -> NextView {
    NextView {
        next,
        text_id: messages::next(next),
        experiment: matches!(
            next,
            Next::TryCable | Next::RestartRouter | Next::BypassRouter | Next::TryOtherNetwork
        ),
    }
}

/// The order of next steps in "Suggested next steps": the most information for the least
/// effort first (DESIGN §9.2). Fixing the measurement comes before experiments; changing two
/// things at once (a router restart) and leaving the router out come late; reporting to the
/// ISP and long-term monitoring come last. Moving closer to the access point is the cheapest
/// radio experiment; checking the Wi-Fi channel needs the router's settings, so it follows the
/// cable.
const EFFORT: [Next; 19] = [
    Next::GrantLocalNetwork,
    Next::AllowIcmp,
    Next::RepeatScan,
    Next::CheckConnection,
    Next::LogInToNetwork,
    Next::MoveCloser,
    Next::TryCable,
    Next::CheckWifiChannel,
    Next::CheckThisComputer,
    Next::ChangeDnsServer,
    Next::UseEncryptedDns,
    Next::TryOtherNetwork,
    Next::RestartRouter,
    Next::BypassRouter,
    Next::CheckBufferbloat,
    Next::RepeatSpeedTest,
    Next::EnableSqm,
    Next::ContactIsp,
    Next::EnableMonitoring,
];

/// What a segment row says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentStatus {
    /// A problem or location finding blames it.
    Suspect,
    /// The evidence clears it (e.g. DNS when DNS is only a symptom).
    Cleared,
    /// Nothing points at it. Not "healthy": it may not have been tested.
    NotImplicated,
}

/// One row of "Path segments".
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SegmentRow {
    pub segment: Segment,
    pub status: SegmentStatus,
    /// For a suspect, the strongest level blaming it (`Diagnosis::segments`). For a cleared
    /// segment, the level of the strongest finding that clears it. None otherwise: the engine
    /// gives no level to "nothing points here".
    pub level: Option<Level>,
    pub level_id: Option<&'static str>,
    /// The title of that finding.
    pub finding_title_id: Option<&'static str>,
}

/// The steps of the wizard (mockup 02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WizardStepId {
    QuickScan,
    PathSegments,
    FlowTest,
    LossDirection,
    Experiments,
    IspReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Done,
    /// Stopped by a time limit or cancelled: it holds part of its results.
    Partial,
    /// Not run: its precondition was missing (no gateway, the permission).
    Skipped,
    /// Could not start, or its results were discarded (network change).
    Failed,
    /// Not run because nothing called for it (no dead flows, no experiment to suggest).
    NotNeeded,
    /// What the user does next.
    Current,
    /// Not yet.
    Pending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WizardStep {
    pub id: WizardStepId,
    pub state: StepState,
}

/// The protocol of a flow-test group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Dns,
    Udp,
    Tcp,
    Icmp,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowStatsView {
    pub flows: u32,
    pub alive: u32,
    pub dead: u32,
    pub mixed: u32,
    pub insufficient: u32,
    pub attempts: u32,
    pub failed: u32,
    /// Formatted like the finding texts (`2·10⁻¹⁵`).
    pub p_value: Option<String>,
    pub verdict: GroupVerdict,
}

impl FlowStatsView {
    fn of(s: &FlowStats) -> FlowStatsView {
        FlowStatsView {
            flows: s.flows,
            alive: s.alive,
            dead: s.dead,
            mixed: s.mixed,
            insufficient: s.insufficient,
            attempts: s.attempts,
            failed: s.failed,
            p_value: s.p_value.map(|p| Value::PValue(p).display()),
            verdict: s.verdict,
        }
    }
}

/// One row of the heat map: a flow and its attempts in order.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowRow {
    /// The source port (the echo identifier for ICMP): what makes the flow.
    pub source_port: u16,
    pub target: String,
    pub attempts: Vec<Attempt>,
    pub verdict: FlowVerdict,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowGroupView {
    pub protocol: Protocol,
    /// None for ICMP.
    pub port: Option<u16>,
    /// Destinations in the order the flows use them.
    pub targets: Vec<String>,
    /// The most attempts of a flow (the heat map's columns).
    pub repetitions: usize,
    pub stats: FlowStatsView,
    pub flows: Vec<FlowRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowTestView {
    pub groups: Vec<FlowGroupView>,
    /// Over all groups, stratified.
    pub overall: FlowStatsView,
    pub flow_dependent_groups: u32,
    pub cancelled: bool,
    /// The group to show first: the first flow-dependent one.
    pub initial: usize,
}

/// Did the network stay the same during the run?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintCheck {
    /// The final check matched the start (a completed run).
    Match,
    /// It changed: the results were discarded.
    Changed,
    /// The run ended before the final check.
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceView {
    pub name: String,
    pub kind: InterfaceKind,
}

/// Everything the Diagnostics tab shows of one run.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsView {
    /// None in demo mode.
    pub run_id: Option<RunId>,
    pub demo: bool,
    /// Unix milliseconds.
    pub started: i64,
    pub duration_ms: Option<i64>,
    /// None while the run is in progress.
    pub outcome: Option<OutcomeKind>,
    pub interface: Option<InterfaceView>,
    /// Probes sent by the run's steps (series, flow-test attempts, traceroute samples,
    /// loss-direction windows). None without a report.
    pub probes_sent: Option<u64>,
    pub fingerprint: FingerprintCheck,
    pub wizard: Vec<WizardStep>,
    pub segments: Vec<SegmentRow>,
    pub flow_test: Option<FlowTestView>,
    /// The DNS tests of the Full diagnostics (S21); `None` for a Quick scan.
    pub dns_tests: Option<super::dns_tests::DnsTestsView>,
    /// The network tests of the Full diagnostics (S21 part 2); `None` for a Quick scan.
    pub net_tests: Option<super::net_tests::NetTestsView>,
    pub main: Option<FindingView>,
    /// Other problems, in the order of the decision tree.
    pub problems: Vec<FindingView>,
    /// Where or in which direction the problem sits (and what cannot be told from here).
    pub locations: Vec<FindingView>,
    /// About the measurement itself, e.g. the Local Network permission.
    pub warnings: Vec<FindingView>,
    /// Observations that are not faults (DESIGN §8.4).
    pub notes: Vec<FindingView>,
    /// Next steps of the problems and locations, most information for least effort first.
    pub next_steps: Vec<NextView>,
    /// Arguments of the finding texts: every fact of the report, by its Fluent name.
    pub args: BTreeMap<&'static str, Arg>,
}

/// The demo: `report` (the S10 fixture) diagnosed now.
pub fn demo(report: &ScanReport) -> DiagnosticsView {
    let diagnosis = diagnose(report);
    build(
        None,
        unix_ms(report),
        i64::try_from(report.duration.as_millis()).ok(),
        Some(OutcomeKind::of(&report.outcome)),
        Some(report),
        diagnosis,
    )
}

/// A stored run: its saved findings, and the facts of its report for the texts.
pub fn of_run(run: &RunDetail) -> DiagnosticsView {
    let report = run.report.as_ref();
    let diagnosis = Diagnosis {
        findings: run.findings.clone(),
        main: run.main.filter(|i| *i < run.findings.len()),
        facts: report.map(facts::extract).unwrap_or_default(),
    };
    build(
        Some(run.summary.id),
        run.summary.started,
        run.summary.duration_ms,
        run.summary.outcome,
        report,
        diagnosis,
    )
}

fn unix_ms(report: &ScanReport) -> i64 {
    persist::unix_ms(report.started_at)
}

fn build(
    run_id: Option<RunId>,
    started: i64,
    duration_ms: Option<i64>,
    outcome: Option<OutcomeKind>,
    report: Option<&ScanReport>,
    diagnosis: Diagnosis,
) -> DiagnosticsView {
    let main = diagnosis.main_finding().map(FindingView::of);
    let others = |kind: Kind| -> Vec<FindingView> {
        diagnosis
            .findings
            .iter()
            .enumerate()
            .filter(|(i, f)| Some(*i) != diagnosis.main && f.kind == kind)
            .map(|(_, f)| FindingView::of(f))
            .collect()
    };
    let problems = others(Kind::Problem);
    let locations = others(Kind::Location);
    let next_steps = next_steps(main.iter().chain(&problems).chain(&locations));
    let args = diagnosis
        .facts
        .iter()
        .map(|(fact, v)| (messages::fact_arg(fact), Arg::of(v.value)))
        .collect();
    DiagnosticsView {
        run_id,
        demo: run_id.is_none(),
        started,
        duration_ms,
        outcome,
        interface: report
            .and_then(|r| r.fingerprint.as_ref())
            .and_then(|f| f.local.interface.as_ref())
            .map(|i| InterfaceView {
                name: i.name.clone(),
                kind: i.kind,
            }),
        probes_sent: report.map(probes_sent),
        fingerprint: match report.map(|r| &r.outcome) {
            Some(ScanOutcome::Completed) => FingerprintCheck::Match,
            Some(ScanOutcome::Invalidated { .. }) => FingerprintCheck::Changed,
            _ => FingerprintCheck::NotChecked,
        },
        wizard: wizard(outcome, report, !next_steps.is_empty()),
        segments: segments(&diagnosis),
        flow_test: report.and_then(flow_test),
        dns_tests: report.and_then(super::dns_tests::of),
        net_tests: report.and_then(super::net_tests::of),
        main,
        problems,
        locations,
        warnings: others(Kind::Warning),
        notes: others(Kind::Note),
        next_steps,
        args,
    }
}

/// The next steps of `findings`, once each, in [`EFFORT`] order.
fn next_steps<'a>(findings: impl Iterator<Item = &'a FindingView>) -> Vec<NextView> {
    let mut all: Vec<Next> = findings
        .flat_map(|f| f.next.iter().map(|n| n.next))
        .collect();
    all.sort_by_key(|n| EFFORT.iter().position(|e| e == n));
    all.dedup();
    all.into_iter().map(next_view).collect()
}

fn segments(diagnosis: &Diagnosis) -> Vec<SegmentRow> {
    let strongest = |pick: &dyn Fn(&Finding) -> bool| {
        diagnosis
            .findings
            .iter()
            .filter(|f| pick(f))
            .min_by_key(|f| f.level)
    };
    diagnosis
        .segments()
        .into_iter()
        .map(|(segment, state)| {
            let (status, finding) = match state {
                SegmentState::Suspect(_) => (
                    SegmentStatus::Suspect,
                    strongest(&|f| {
                        matches!(f.kind, Kind::Problem | Kind::Location)
                            && f.suspects.contains(&segment)
                    }),
                ),
                SegmentState::Cleared => (
                    SegmentStatus::Cleared,
                    strongest(&|f| f.cleared.contains(&segment)),
                ),
                SegmentState::NotImplicated => (SegmentStatus::NotImplicated, None),
            };
            SegmentRow {
                segment,
                status,
                level: finding.map(|f| f.level),
                level_id: finding.map(|f| messages::level(f.level)),
                finding_title_id: finding.map(|f| messages::finding(f.id).0),
            }
        })
        .collect()
}

/// The combined state of the report steps that `pick` selects.
fn steps_state(report: &ScanReport, pick: impl Fn(&StepKind) -> bool) -> StepState {
    let states: Vec<StepState> = report
        .steps
        .iter()
        .filter(|s| pick(&s.step.kind))
        .map(|s| match s.status {
            StepStatus::Done => StepState::Done,
            StepStatus::TimeLimit | StepStatus::Cancelled => StepState::Partial,
            StepStatus::Skipped(lagtrail_core::scan::SkipReason::NoDeadFlows) => {
                StepState::NotNeeded
            }
            StepStatus::Skipped(_) => StepState::Skipped,
            StepStatus::Failed(_) => StepState::Failed,
        })
        .collect();
    let any = |s: StepState| states.contains(&s);
    // A step skipped next to others that ran (the gateway, for the permission) does not make
    // the whole part skipped: the measurement warnings say what is missing.
    if states.is_empty() {
        StepState::Pending
    } else if any(StepState::Partial) {
        StepState::Partial
    } else if any(StepState::Done) {
        StepState::Done
    } else if any(StepState::Failed) {
        StepState::Failed
    } else if states.iter().all(|s| *s == StepState::NotNeeded) {
        StepState::NotNeeded
    } else {
        StepState::Skipped
    }
}

fn wizard(
    outcome: Option<OutcomeKind>,
    report: Option<&ScanReport>,
    has_next_steps: bool,
) -> Vec<WizardStep> {
    use WizardStepId::*;
    let step = |id, state| WizardStep { id, state };
    let usable = matches!(
        outcome,
        Some(OutcomeKind::Completed | OutcomeKind::TimeLimit | OutcomeKind::Cancelled)
    );
    let (Some(report), true) = (report, usable) else {
        let first = match outcome {
            None => StepState::Current,
            Some(_) => StepState::Failed,
        };
        return vec![
            step(QuickScan, first),
            step(PathSegments, StepState::Pending),
            step(FlowTest, StepState::Pending),
            step(LossDirection, StepState::Pending),
            step(Experiments, StepState::Pending),
            step(IspReport, StepState::Pending),
        ];
    };
    let scan = if outcome == Some(OutcomeKind::Completed) {
        StepState::Done
    } else {
        StepState::Partial
    };
    vec![
        step(QuickScan, scan),
        step(
            PathSegments,
            steps_state(report, |k| {
                matches!(k, StepKind::Series { .. } | StepKind::Trace { .. })
            }),
        ),
        step(
            FlowTest,
            steps_state(report, |k| matches!(k, StepKind::FlowTest { .. })),
        ),
        step(
            LossDirection,
            steps_state(report, |k| {
                matches!(k, StepKind::DeadFlowPath { .. } | StepKind::LossDirection)
            }),
        ),
        step(
            Experiments,
            if has_next_steps {
                StepState::Current
            } else {
                StepState::NotNeeded
            },
        ),
        // The report for the provider arrives with S19.
        step(IspReport, StepState::Pending),
    ]
}

/// Probes the steps sent: one per series probe, measured flow-test attempt, traceroute sample
/// and loss-direction probe.
fn probes_sent(report: &ScanReport) -> u64 {
    let hops = |t: &lagtrail_probe::trace::PathTrace| -> u64 {
        t.hops.iter().map(|h| h.sent() as u64).sum()
    };
    report
        .steps
        .iter()
        .filter_map(|s| s.result.as_ref())
        .map(|r| match r {
            StepResult::Series { series } => series.iter().map(|s| u64::from(s.summary.sent)).sum(),
            StepResult::FlowTest { report } => report
                .groups
                .iter()
                .flat_map(|g| &g.flows)
                .flat_map(|f| &f.attempts)
                .filter(|a| **a != Attempt::NotMeasured)
                .count() as u64,
            StepResult::Trace { trace } => hops(trace),
            StepResult::DeadFlowPath { path, .. } => hops(&path.dead) + hops(&path.alive),
            StepResult::LossDirection { measurement, .. } => {
                measurement.windows.iter().map(|w| u64::from(w.sent)).sum()
            }
            StepResult::NetChecks { report } => {
                let ports: u64 = report.ports.len() as u64 * 2;
                let ipv6 = report.ipv6.map_or(0, |f| u64::from(f.v4.sent + f.v6.sent));
                ports + ipv6 + 2 * report.quic.len() as u64
            }
            StepResult::DnsChecks { report } => report
                .servers
                .iter()
                .map(|s| {
                    let transports: u64 = s.transports.iter().map(|t| u64::from(t.attempts)).sum();
                    let late = s.late.as_ref().map_or(0, |l| u64::from(l.sent));
                    transports + late
                })
                .sum(),
        })
        .sum()
}

fn flow_test(report: &ScanReport) -> Option<FlowTestView> {
    let flow = report.steps.iter().find_map(|s| match &s.result {
        Some(StepResult::FlowTest { report }) => Some(report),
        _ => None,
    })?;
    Some(flow_view(flow))
}

fn flow_view(report: &FlowTestReport) -> FlowTestView {
    let groups: Vec<FlowGroupView> = report.groups.iter().map(group_view).collect();
    let initial = groups
        .iter()
        .position(|g| g.stats.verdict == GroupVerdict::FlowDependent)
        .or_else(|| groups.iter().position(|g| g.stats.dead > 0))
        .unwrap_or(0);
    FlowTestView {
        groups,
        overall: FlowStatsView::of(&report.overall),
        flow_dependent_groups: report.flow_dependent_groups,
        cancelled: report.cancelled,
        initial,
    }
}

fn group_view(group: &GroupReport) -> FlowGroupView {
    let (protocol, port) = match &group.template.kind {
        ProbeKind::IcmpEcho { .. } => (Protocol::Icmp, None),
        ProbeKind::Udp { port, .. } => (Protocol::Udp, Some(*port)),
        ProbeKind::TcpConnect { port } => (Protocol::Tcp, Some(*port)),
        ProbeKind::Dns { port, .. } => (Protocol::Dns, Some(*port)),
    };
    let mut targets: Vec<String> = Vec::new();
    for f in &group.flows {
        let t = f.target.to_string();
        if !targets.contains(&t) {
            targets.push(t);
        }
    }
    FlowGroupView {
        protocol,
        port,
        targets,
        repetitions: group
            .flows
            .iter()
            .map(|f| f.attempts.len())
            .max()
            .unwrap_or(0),
        stats: FlowStatsView::of(&group.stats),
        flows: group
            .flows
            .iter()
            .map(|f| FlowRow {
                source_port: f.source_port,
                target: f.target.to_string(),
                attempts: f.attempts.clone(),
                verdict: f.verdict,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;
