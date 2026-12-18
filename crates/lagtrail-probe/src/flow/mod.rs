//! The flow test (DESIGN §7 D3; ADR 011): N source ports × M repetitions × protocols. A **flow**
//! is one probe template (protocol, target, destination port) from one fixed source port (for
//! ICMP echo: one echo identifier). A group may also spread its flows over several targets
//! ("ICMP to multiple addresses"). Every flow is probed M times; a flow whose attempts all fail
//! is dead. [`stats`] turns the attempts into the share of dead flows, consistency and a p-value
//! against random loss.
//!
//! Scheduling (ADR 011):
//! - each flow runs its attempts one after another, never two at once (a second socket on the
//!   same source port would fail with `AddrInUse`), and every flow has its own source port, also
//!   across groups;
//! - consecutive attempts on one flow are at least [`FlowTestConfig::spacing`] apart, measured
//!   from the end of the previous attempt (default 1 s). This settles the macOS same-flow TCP
//!   reuse problem of ADR 009 by spacing, so no timeout has to be discarded;
//! - flows run concurrently; the prober's packet budget paces them.

pub mod stats;

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::result::{ErrorCode, ProbeResult, ProbeStatus};
use crate::runner::{ProbeRunner, sleep_until};
use crate::spec::{ProbeKind, ProbeSpec, Protocol};

pub use stats::{
    FLOW_DEPENDENCE_ALPHA, FlowCounts, FlowStats, FlowVerdict, GroupVerdict, MAX_ATTEMPTS,
    MIN_ATTEMPTS, MIN_FLOWS,
};

/// Default number of source ports (flows) per group.
pub const DEFAULT_FLOWS: usize = 16;
/// Default number of attempts per flow. 16 × 6 = 96 packets per group (DESIGN §15: 100–200
/// packets per run for two groups); half of 16 flows dead then gives p ≈ 2·10⁻²⁴.
pub const DEFAULT_REPETITIONS: u16 = 6;
/// Default pause between two attempts on the same flow, from the end of one to the start of
/// the next (ADR 009, ADR 011).
pub const DEFAULT_SPACING: Duration = Duration::from_secs(1);
/// Shortest allowed spacing.
pub const MIN_SPACING: Duration = Duration::from_secs(1);
/// Most flows per group.
pub const MAX_FLOWS: usize = 64;
/// Most attempts per flow.
pub const MAX_REPETITIONS: u16 = 16;

/// What one attempt on a flow showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attempt {
    /// The target answered: `ok`, a TCP RST, or ICMP port unreachable. The flow works.
    Answered,
    /// The answer came after the timeout (DESIGN §7 E4). The flow works, slowly.
    Late,
    /// Nothing came back.
    Lost,
    /// An ICMP error other than port unreachable (a router refused or the TTL ran out).
    Rejected,
    /// Nothing was measured: skipped, blocked, a local error, or the watchdog fired.
    NotMeasured,
}

impl Attempt {
    pub fn from_result(result: &ProbeResult) -> Self {
        if result.watchdog_fired {
            return Attempt::NotMeasured;
        }
        match result.status {
            ProbeStatus::Ok => Attempt::Answered,
            ProbeStatus::Timeout if result.late.is_some() => Attempt::Late,
            ProbeStatus::Timeout => Attempt::Lost,
            ProbeStatus::Error(code) => match code {
                ErrorCode::ConnectionRefused
                | ErrorCode::PortUnreachable
                | ErrorCode::MalformedReply
                // An answer from the server, even if it refused the encrypted session.
                | ErrorCode::Certificate
                | ErrorCode::Tls
                | ErrorCode::HttpStatus(_) => Attempt::Answered,
                ErrorCode::HostUnreachable
                | ErrorCode::NetworkUnreachable
                | ErrorCode::AdminProhibited
                | ErrorCode::Unreachable(_)
                | ErrorCode::TimeExceeded => Attempt::Rejected,
                ErrorCode::AddrInUse
                | ErrorCode::AddrNotAvailable
                | ErrorCode::NetworkDown
                | ErrorCode::InvalidSpec(_)
                | ErrorCode::Os(_) => Attempt::NotMeasured,
            },
            ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_) => Attempt::NotMeasured,
        }
    }

    /// `Some(true)` if the flow worked, `Some(false)` if it failed, `None` if not measured.
    pub fn works(self) -> Option<bool> {
        match self {
            Attempt::Answered | Attempt::Late => Some(true),
            Attempt::Lost | Attempt::Rejected => Some(false),
            Attempt::NotMeasured => None,
        }
    }
}

/// One group of flows: a probe template and the source ports to send it from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowGroup {
    /// The probe; its `source_port` and `ttl` are ignored.
    pub template: ProbeSpec,
    pub source_ports: Vec<u16>,
    /// Destinations to spread the flows over, in turn (flow `i` goes to `targets[i % len]`),
    /// e.g. ICMP echo to several addresses (D3, §8.4 "ICMP split into flows"). Empty: every
    /// flow goes to the template's target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<IpAddr>,
}

impl FlowGroup {
    /// The destination of flow `index`.
    pub fn target(&self, index: usize) -> IpAddr {
        if self.targets.is_empty() {
            self.template.target
        } else {
            self.targets[index % self.targets.len()]
        }
    }

    /// The probe of flow `index`.
    pub fn spec(&self, index: usize) -> ProbeSpec {
        let mut spec = self.template.clone();
        spec.target = self.target(index);
        spec.source_port = self.source_ports.get(index).copied();
        spec.ttl = None;
        spec
    }

    /// Spreads the flows over `targets` (same address family as the template).
    pub fn with_targets(mut self, targets: Vec<IpAddr>) -> Self {
        self.targets = targets;
        self
    }

    /// Groups for `templates`, each with `flows` source ports that are free right now (for UDP
    /// and TCP on the unspecified address of the target's family), all different.
    pub fn plan(templates: Vec<ProbeSpec>, flows: usize) -> io::Result<Vec<FlowGroup>> {
        let mut taken = HashSet::new();
        templates
            .into_iter()
            .map(|template| {
                let source_ports = free_ports(template.target, flows, &mut taken)?;
                Ok(FlowGroup {
                    template,
                    source_ports,
                    targets: Vec::new(),
                })
            })
            .collect()
    }
}

/// `count` source ports, not in `taken`, that are free for both UDP and TCP right now. They
/// are released before returning, so another program may take one in the meantime; the probe
/// then reports `AddrInUse` and the attempt counts as not measured.
pub fn free_ports(target: IpAddr, count: usize, taken: &mut HashSet<u16>) -> io::Result<Vec<u16>> {
    let any = match target {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let mut held = Vec::new();
    let mut ports = Vec::new();
    let mut tries = 0;
    while ports.len() < count {
        tries += 1;
        if tries > count * 20 + 20 {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "no free source ports",
            ));
        }
        let udp = std::net::UdpSocket::bind(SocketAddr::new(any, 0))?;
        let port = udp.local_addr()?.port();
        if taken.contains(&port) {
            held.push((udp, None));
            continue;
        }
        let Ok(tcp) = std::net::TcpListener::bind(SocketAddr::new(any, port)) else {
            held.push((udp, None));
            continue;
        };
        held.push((udp, Some(tcp)));
        taken.insert(port);
        ports.push(port);
    }
    Ok(ports)
}

/// Settings of [`run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowTestConfig {
    /// Attempts per flow (M).
    pub repetitions: u16,
    /// Pause between two attempts on one flow, from the end of one to the start of the next.
    pub spacing: Duration,
}

impl Default for FlowTestConfig {
    fn default() -> Self {
        Self {
            repetitions: DEFAULT_REPETITIONS,
            spacing: DEFAULT_SPACING,
        }
    }
}

/// Why [`run`] refused to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowTestError {
    /// No groups, or a group without source ports.
    Empty,
    /// More than [`MAX_FLOWS`] flows in a group.
    TooManyFlows,
    /// Zero or more than [`MAX_REPETITIONS`] attempts.
    Repetitions,
    /// Spacing below [`MIN_SPACING`].
    Spacing,
    /// Two flows of the same protocol family share a source port.
    SharedSourcePort,
    /// A template fails [`ProbeSpec::validate`], or a target is of another address family.
    InvalidTemplate,
}

/// One flow and its attempts, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRecord {
    pub source_port: u16,
    pub target: IpAddr,
    pub attempts: Vec<Attempt>,
    pub verdict: FlowVerdict,
}

impl FlowRecord {
    pub fn counts(&self) -> FlowCounts {
        let measured: Vec<bool> = self.attempts.iter().filter_map(|a| a.works()).collect();
        let failed = measured.iter().filter(|w| !**w).count();
        FlowCounts::new(measured.len() as u32, failed as u32)
    }

    /// Attempts answered after the timeout.
    pub fn late(&self) -> usize {
        self.attempts
            .iter()
            .filter(|a| **a == Attempt::Late)
            .count()
    }
}

/// The result of one group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupReport {
    pub template: ProbeSpec,
    pub flows: Vec<FlowRecord>,
    pub stats: FlowStats,
}

impl GroupReport {
    /// The probes of the flows with `verdict`, e.g. the dead flows for D4 and D5.
    pub fn specs(&self, verdict: FlowVerdict) -> Vec<ProbeSpec> {
        self.flows
            .iter()
            .filter(|f| f.verdict == verdict)
            .map(|f| {
                let mut spec = self.template.clone();
                spec.target = f.target;
                spec.source_port = Some(f.source_port);
                spec.ttl = None;
                spec
            })
            .collect()
    }
}

/// The result of a flow test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowTestReport {
    pub groups: Vec<GroupReport>,
    /// Over all groups, stratified (never pooled).
    pub overall: FlowStats,
    /// Groups judged flow-dependent (DESIGN §8.1: `protocols_affected`).
    pub flow_dependent_groups: u32,
    /// The test was cancelled; the statistics cover what was measured.
    pub cancelled: bool,
}

impl FlowTestReport {
    /// Builds the report from the attempts of each flow (`groups[i]` pairs with `attempts[i]`).
    pub fn from_attempts(groups: &[FlowGroup], attempts: Vec<Vec<Vec<Attempt>>>) -> Self {
        let reports: Vec<GroupReport> = groups
            .iter()
            .zip(attempts)
            .map(|(group, flows)| {
                let flows: Vec<FlowRecord> = group
                    .source_ports
                    .iter()
                    .zip(flows)
                    .enumerate()
                    .map(|(i, (&source_port, attempts))| {
                        let mut record = FlowRecord {
                            source_port,
                            target: group.target(i),
                            attempts,
                            verdict: FlowVerdict::Insufficient,
                        };
                        record.verdict = record.counts().verdict();
                        record
                    })
                    .collect();
                let counts: Vec<FlowCounts> = flows.iter().map(FlowRecord::counts).collect();
                GroupReport {
                    template: group.template.clone(),
                    stats: stats::group_stats(&counts),
                    flows,
                }
            })
            .collect();
        let counts: Vec<Vec<FlowCounts>> = reports
            .iter()
            .map(|g| g.flows.iter().map(FlowRecord::counts).collect())
            .collect();
        let slices: Vec<&[FlowCounts]> = counts.iter().map(Vec::as_slice).collect();
        let overall = stats::stratified_stats(&slices);
        let flow_dependent_groups = reports
            .iter()
            .filter(|g| g.stats.verdict == GroupVerdict::FlowDependent)
            .count() as u32;
        FlowTestReport {
            groups: reports,
            overall,
            flow_dependent_groups,
            cancelled: false,
        }
    }
}

fn validate(groups: &[FlowGroup], config: &FlowTestConfig) -> Result<(), FlowTestError> {
    if groups.is_empty() || groups.iter().any(|g| g.source_ports.is_empty()) {
        return Err(FlowTestError::Empty);
    }
    if groups.iter().any(|g| g.source_ports.len() > MAX_FLOWS) {
        return Err(FlowTestError::TooManyFlows);
    }
    if config.repetitions == 0 || config.repetitions > MAX_REPETITIONS {
        return Err(FlowTestError::Repetitions);
    }
    if config.spacing < MIN_SPACING {
        return Err(FlowTestError::Spacing);
    }
    if groups.iter().any(|g| {
        g.template.validate().is_err()
            || g.targets
                .iter()
                .any(|t| t.is_ipv4() != g.template.target.is_ipv4())
    }) {
        return Err(FlowTestError::InvalidTemplate);
    }
    let mut seen = HashSet::new();
    for g in groups {
        let family = match g.template.kind {
            ProbeKind::Udp { .. } | ProbeKind::Dns { .. } => Protocol::Udp,
            ProbeKind::TcpConnect { .. } => Protocol::TcpConnect,
            ProbeKind::IcmpEcho { .. } => Protocol::IcmpEcho,
        };
        for &port in &g.source_ports {
            if !seen.insert((family, port)) {
                return Err(FlowTestError::SharedSourcePort);
            }
        }
    }
    Ok(())
}

/// Runs the flow test: every flow of every group, `config.repetitions` times.
///
/// The longest a flow takes is `repetitions × (timeout + late_window + watchdog grace) +
/// (repetitions − 1) × spacing`, plus waiting for the packet budget; cancelling returns at once
/// with the attempts measured so far.
pub async fn run<R: ProbeRunner>(
    runner: &R,
    groups: &[FlowGroup],
    config: &FlowTestConfig,
    cancel: &CancellationToken,
) -> Result<FlowTestReport, FlowTestError> {
    validate(groups, config)?;
    let mut tasks = JoinSet::new();
    for (g, group) in groups.iter().enumerate() {
        for f in 0..group.source_ports.len() {
            let runner = runner.clone();
            let spec = group.spec(f);
            let cancel = cancel.clone();
            let config = *config;
            tasks.spawn(async move {
                let attempts = run_flow(&runner, &spec, &config, &cancel).await;
                (g, f, attempts)
            });
        }
    }
    let mut attempts: Vec<Vec<Vec<Attempt>>> = groups
        .iter()
        .map(|g| vec![Vec::new(); g.source_ports.len()])
        .collect();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((g, f, flow)) = joined {
            attempts[g][f] = flow;
        }
    }
    let mut report = FlowTestReport::from_attempts(groups, attempts);
    report.cancelled = cancel.is_cancelled();
    Ok(report)
}

async fn run_flow<R: ProbeRunner>(
    runner: &R,
    spec: &ProbeSpec,
    config: &FlowTestConfig,
    cancel: &CancellationToken,
) -> Vec<Attempt> {
    let mut attempts = Vec::with_capacity(usize::from(config.repetitions));
    for i in 0..config.repetitions {
        if i > 0 && !sleep_until(Instant::now() + config.spacing, cancel).await {
            break;
        }
        let result = runner.run(spec, cancel).await;
        if result.status == ProbeStatus::Skipped(crate::result::SkipReason::Cancelled) {
            break;
        }
        attempts.push(Attempt::from_result(&result));
    }
    attempts
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sim::{DeadDrop, SimNet};
    use std::net::Ipv4Addr;

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

    fn groups() -> Vec<FlowGroup> {
        vec![
            FlowGroup {
                template: ProbeSpec::dns(TARGET, "example.com", crate::DnsRecordType::A),
                source_ports: (40_000..40_016).collect(),
                targets: vec![],
            },
            FlowGroup {
                template: ProbeSpec::tcp_connect(TARGET, 443),
                source_ports: (41_000..41_016).collect(),
                targets: vec![],
            },
        ]
    }

    #[tokio::test(start_paused = true)]
    async fn dead_flows_are_found_and_attempts_are_spaced() {
        let net = SimNet::builder(TARGET)
            .hops(4)
            .dead_ports(
                (40_000..40_016)
                    .step_by(2)
                    .chain((41_001..41_016).step_by(2)),
            )
            .dead_drop(DeadDrop::Return)
            .build();
        let report = run(
            &net,
            &groups(),
            &FlowTestConfig::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        for g in &report.groups {
            assert_eq!(g.stats.dead, 8, "{:?}", g.stats);
            assert_eq!(g.stats.alive, 8);
            assert_eq!(g.stats.verdict, GroupVerdict::FlowDependent);
        }
        assert_eq!(report.flow_dependent_groups, 2);
        assert!(report.overall.p_value.unwrap() < 1e-30);
        assert_eq!(report.groups[0].specs(FlowVerdict::Dead).len(), 8);
        // No two attempts on one flow overlap, and each follows the previous one's end by ≥ 1 s.
        for (port, gaps) in net.gaps_per_flow() {
            assert!(gaps.iter().all(|g| *g >= MIN_SPACING), "{port}: {gaps:?}");
        }
        assert_eq!(net.sent(), 2 * 16 * 6);
    }

    #[tokio::test(start_paused = true)]
    async fn random_loss_is_not_flow_dependent() {
        let net = SimNet::builder(TARGET)
            .hops(4)
            .random_loss(0.3)
            .seed(3)
            .build();
        let report = run(
            &net,
            &groups(),
            &FlowTestConfig::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(report.flow_dependent_groups, 0, "{:?}", report.overall);
        assert_eq!(report.overall.verdict, GroupVerdict::RandomLoss);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_returns_what_was_measured() {
        let net = SimNet::builder(TARGET).hops(4).build();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(2_500)).await;
            stop.cancel();
        });
        let started = Instant::now();
        let report = run(&net, &groups(), &FlowTestConfig::default(), &cancel)
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(report.cancelled);
        let attempts: usize = report.groups[0]
            .flows
            .iter()
            .map(|f| f.attempts.len())
            .sum();
        assert!(attempts > 0 && attempts < 16 * 6, "{attempts}");
    }

    #[tokio::test(start_paused = true)]
    async fn icmp_to_several_addresses_finds_the_address_that_never_answers() {
        // §2 / §8.4: ping to some addresses always fails, to others always works.
        let quiet = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let net = SimNet::builder(TARGET).hops(3).dead_target(quiet).build();
        let targets = vec![
            TARGET,
            quiet,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)),
        ];
        let group = FlowGroup {
            template: ProbeSpec::icmp_echo(TARGET),
            source_ports: (42_000..42_016).collect(),
            targets: vec![],
        }
        .with_targets(targets);
        let report = run(
            &net,
            &[group],
            &FlowTestConfig::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let g = &report.groups[0];
        assert_eq!(g.stats.dead, 4, "{:?}", g.stats);
        assert!(
            g.flows
                .iter()
                .filter(|f| f.verdict == FlowVerdict::Dead)
                .all(|f| f.target == quiet)
        );
        assert_eq!(g.stats.verdict, GroupVerdict::FlowDependent);
        assert!(g.specs(FlowVerdict::Dead).iter().all(|s| s.target == quiet));
    }

    #[test]
    fn attempts_classify_statuses() {
        use crate::result::{Permission, SkipReason};
        let mut r = crate::sim::result_for(&ProbeSpec::tcp_connect(TARGET, 443), ProbeStatus::Ok);
        assert_eq!(Attempt::from_result(&r), Attempt::Answered);
        r.status = ProbeStatus::Error(ErrorCode::ConnectionRefused);
        assert_eq!(Attempt::from_result(&r), Attempt::Answered);
        r.status = ProbeStatus::Timeout;
        assert_eq!(Attempt::from_result(&r), Attempt::Lost);
        r.late = Some(Duration::from_millis(2_300));
        assert_eq!(Attempt::from_result(&r), Attempt::Late);
        r.late = None;
        r.watchdog_fired = true;
        assert_eq!(Attempt::from_result(&r), Attempt::NotMeasured);
        r.watchdog_fired = false;
        r.status = ProbeStatus::Error(ErrorCode::AdminProhibited);
        assert_eq!(Attempt::from_result(&r), Attempt::Rejected);
        r.status = ProbeStatus::Error(ErrorCode::AddrInUse);
        assert_eq!(Attempt::from_result(&r), Attempt::NotMeasured);
        r.status = ProbeStatus::Blocked(Permission::IcmpSocket);
        assert_eq!(Attempt::from_result(&r), Attempt::NotMeasured);
        r.status = ProbeStatus::Skipped(SkipReason::Cancelled);
        assert_eq!(Attempt::from_result(&r), Attempt::NotMeasured);
    }

    #[test]
    fn invalid_plans_are_refused() {
        let ok = groups();
        let config = FlowTestConfig::default();
        assert_eq!(validate(&ok, &config), Ok(()));
        assert_eq!(validate(&[], &config), Err(FlowTestError::Empty));
        let mut shared = ok.clone();
        shared.push(FlowGroup {
            template: ProbeSpec::udp(TARGET, 9, b"x".to_vec()),
            source_ports: vec![40_003],
            targets: vec![],
        });
        let mut mixed_family = ok.clone();
        mixed_family[0].targets = vec!["2001:db8::53".parse().unwrap()];
        assert_eq!(
            validate(&mixed_family, &config),
            Err(FlowTestError::InvalidTemplate)
        );
        assert_eq!(
            validate(&shared, &config),
            Err(FlowTestError::SharedSourcePort)
        );
        // TCP and UDP may share a port number: they are different flows and sockets.
        let mut cross = ok.clone();
        cross[1].source_ports = (40_000..40_016).collect();
        assert_eq!(validate(&cross, &config), Ok(()));
        let fast = FlowTestConfig {
            spacing: Duration::from_millis(200),
            ..config
        };
        assert_eq!(validate(&ok, &fast), Err(FlowTestError::Spacing));
        let many = FlowTestConfig {
            repetitions: 40,
            ..config
        };
        assert_eq!(validate(&ok, &many), Err(FlowTestError::Repetitions));
    }

    #[test]
    fn free_ports_are_distinct_and_bindable() {
        let mut taken = HashSet::new();
        let ports = free_ports(TARGET, 8, &mut taken).unwrap();
        assert_eq!(ports.iter().collect::<HashSet<_>>().len(), 8);
        for port in ports {
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
        }
    }
}
