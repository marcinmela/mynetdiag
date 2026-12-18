//! Running a suite (ADR 013): the fingerprint, the stages, the end-of-run check, and aborting a
//! run when the network changes.
//!
//! [`run`] is generic over [`ProbeRunner`] and [`ScanEnv`], so the unit tests run whole suites on
//! a fake network on tokio's paused clock. The CLI and the app pass the real [`Prober`] and
//! [`SystemEnv`], plus the path changes from `lagtrail-platform`'s change watcher.
//!
//! **Invalidation.** A change that affects the path ([`Change::affects_path`]: the primary
//! interface or the gateway) cancels the run at once. At the end, the local fingerprint is read
//! again and compared ([`fingerprint::compare`]), which catches a change the watcher missed. An
//! invalidated run keeps no measurements: what was measured may belong to two networks, and
//! probes that failed while the network switched are not loss.
//!
//! [`Prober`]: lagtrail_probe::Prober

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use lagtrail_platform::local::events::Change;
use lagtrail_platform::permissions::PermissionState;
use lagtrail_probe::direction::{
    self, DirectionConfig, LossDirection, RxCounter, RxMeasurement, RxReading,
};
use lagtrail_probe::dns_checks::{self, DnsCheckConfig, DnsCheckReport, DnsServer, ServerRole};
use lagtrail_probe::flow::{self, FlowGroup, FlowTestConfig, FlowTestReport, FlowVerdict};
use lagtrail_probe::net_checks::{self, NetCheckConfig, NetCheckReport};
use lagtrail_probe::trace::{
    self, DeadFlowPath, HopPacer, PathAnalysis, PathTrace, RttStats, TraceConfig,
};
use lagtrail_probe::{
    CancellationToken, ProbeKind, ProbeResult, ProbeRunner, ProbeSpec, ProbeStatus,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::Instant;

use crate::fingerprint::{self, Fingerprint, FingerprintField, LocalFingerprint};
use crate::suite::{
    DnsServerDecl, FINAL_CHECK_LIMIT, FINGERPRINT_LIMIT, MAX_SYSTEM_DNS, NetCheckTargets, Step,
    StepKind, Suite, SuiteId, Target,
};
use crate::wifi::{self, Radio, RunWifi, WifiRead};

/// How long reading the Wi-Fi radio may take (CoreWLAN answers in milliseconds).
const WIFI_READ_LIMIT: Duration = Duration::from_secs(2);

/// What a run needs from the computer besides sending probes.
pub trait ScanEnv: Clone + Send + Sync + 'static {
    /// Reads the local fingerprint (blocking: the snapshot runs system tools, and the Local
    /// Network check takes up to 4 s).
    fn local_fingerprint(&self, local_network_check: bool) -> LocalFingerprint;
    /// A receive counter of `interface` for the loss direction, if it can be read.
    fn rx_counter(&self, interface: &str) -> Option<Box<dyn RxCounter>>;
    /// Reads the Wi-Fi (blocking, S20). The default reads nothing, so test networks have none.
    fn wifi(&self) -> WifiRead {
        WifiRead::Unsupported
    }
}

/// The real computer, through `lagtrail-platform`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEnv;

impl ScanEnv for SystemEnv {
    fn local_fingerprint(&self, local_network_check: bool) -> LocalFingerprint {
        use lagtrail_platform::local;
        let snapshot = local::snapshot(local::Options {
            local_network_check,
        });
        let dhcp = match snapshot.default_route.ok().and_then(Option::as_ref) {
            Some(d) => local::dhcp::server(&d.interface),
            None => local::Section::Ok { value: None },
        };
        let mut local = LocalFingerprint::from_snapshot(&snapshot, &dhcp);
        local.add_wifi(wifi::read().connection());
        local
    }

    fn wifi(&self) -> WifiRead {
        wifi::read()
    }

    fn rx_counter(&self, interface: &str) -> Option<Box<dyn RxCounter>> {
        Some(Box::new(InterfaceCounter {
            interface: interface.to_owned(),
        }))
    }
}

/// Receive counters of one interface (S06), read-only.
struct InterfaceCounter {
    interface: String,
}

impl RxCounter for InterfaceCounter {
    fn read(&mut self) -> Option<RxReading> {
        use lagtrail_platform::local::{counters, interfaces};
        let (_, _, raw) = interfaces::read();
        let c = counters::read(&raw)
            .ok()?
            .into_iter()
            .find(|c| c.interface == self.interface)?;
        Some(RxReading {
            packets: c.rx_packets,
            bytes: c.rx_bytes,
        })
    }
}

/// `direction::measure` takes a sized counter.
struct BoxedCounter(Box<dyn RxCounter>);

impl RxCounter for BoxedCounter {
    fn read(&mut self) -> Option<RxReading> {
        self.0.read()
    }
}

/// Settings of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    /// Run the macOS Local Network check while reading the fingerprint (1–4 s, a few LAN
    /// packets). Without it, gateway probes run even where the permission blocks them.
    pub local_network_check: bool,
    /// Look up the public address and its AS (Cloudflare `whoami`, Team Cymru). Off: nothing
    /// is sent to those services and both are reported as `disabled` (DESIGN §15).
    pub public_lookup: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            local_network_check: true,
            public_lookup: true,
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ScanOutcome {
    /// Every stage ran (single steps may have hit their own limit or been skipped).
    Completed,
    /// The suite's overall time limit stopped the run; the results so far are kept.
    TimeLimit,
    /// The caller cancelled the run (Ctrl+C); the results so far are kept.
    Cancelled,
    /// The local network state could not be read in time, so nothing was measured.
    NoFingerprint,
    /// The network changed: the results are discarded.
    Invalidated { reason: Invalidation },
}

/// Why a run was invalidated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Invalidation {
    /// The change watcher reported a change of the path.
    NetworkChange { change: Change },
    /// The local fingerprint at the end differs from the one at the start.
    FingerprintChanged { fields: Vec<FingerprintField> },
}

/// Why a step did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// No default gateway (offline, or a tunnel without a next hop).
    NoGateway,
    /// macOS blocks this app's traffic to the local network (DESIGN §6): the gateway is not
    /// probed, so a blocked permission is not reported as a dead router. A gateway that is
    /// also a DNS server is probed anyway: the permission exempts DNS servers (ADR 005).
    LocalNetworkBlocked,
    /// The system has no DNS server that can be probed.
    NoDnsServers,
    /// The flow test found no group with both dead and live flows to one target.
    NoDeadFlows,
    /// An earlier stage was stopped by the run's time limit or a cancellation.
    NotReached,
}

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum StepStatus {
    Done,
    /// The step's own time limit stopped it; the result holds what was measured.
    TimeLimit,
    /// The run was stopped while the step ran.
    Cancelled,
    Skipped(SkipReason),
    /// The step could not start.
    Failed(StepFailure),
}

/// Why a step could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepFailure {
    /// No free source ports for the flow test.
    NoFreeSourcePorts,
    /// The flow test's settings were rejected (ADR 011 limits).
    InvalidFlowTest,
}

/// Counts of a probe series.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeriesSummary {
    pub sent: u32,
    /// Answered within the timeout.
    pub answered: u32,
    /// Answered after the timeout (DESIGN §7 E4): not loss.
    pub late: u32,
    /// Nothing came back.
    pub lost: u32,
    /// A definite negative answer or a local error.
    pub errors: u32,
    /// Skipped or blocked: no measurement (DESIGN §5.3).
    pub not_measured: u32,
    /// Every status other than `ok`, with counts, in first-seen order.
    pub statuses: Vec<StatusCount>,
    /// Round-trip times of the answers within the timeout.
    pub rtt: Option<RttStats>,
}

/// A status and how often it occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCount {
    pub status: ProbeStatus,
    pub count: u32,
}

impl SeriesSummary {
    pub fn from_results(results: &[ProbeResult]) -> Self {
        let mut s = SeriesSummary {
            sent: 0,
            answered: 0,
            late: 0,
            lost: 0,
            errors: 0,
            not_measured: 0,
            statuses: Vec::new(),
            rtt: None,
        };
        let mut rtts = Vec::new();
        for r in results {
            match r.status {
                ProbeStatus::Ok => {
                    s.answered += 1;
                    rtts.extend(r.rtt);
                }
                ProbeStatus::Timeout if r.late.is_some() => s.late += 1,
                ProbeStatus::Timeout => s.lost += 1,
                ProbeStatus::Error(_) => s.errors += 1,
                ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_) => s.not_measured += 1,
            }
            if !matches!(r.status, ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_)) {
                s.sent += 1;
            }
            if r.status != ProbeStatus::Ok {
                match s.statuses.iter_mut().find(|c| c.status == r.status) {
                    Some(c) => c.count += 1,
                    None => s.statuses.push(StatusCount {
                        status: r.status,
                        count: 1,
                    }),
                }
            }
        }
        s.rtt = RttStats::from_samples(&rtts);
        s
    }
}

/// The probes of a series to one target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Series {
    pub target: IpAddr,
    pub summary: SeriesSummary,
    pub results: Vec<ProbeResult>,
}

/// What a step measured.
// One value per step of a run, never in a hot path: boxing would only complicate matching.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum StepResult {
    Series {
        series: Vec<Series>,
    },
    FlowTest {
        report: FlowTestReport,
    },
    Trace {
        trace: PathTrace,
    },
    DeadFlowPath {
        /// The flow-test group the flows came from.
        group: usize,
        path: DeadFlowPath,
    },
    LossDirection {
        group: usize,
        measurement: RxMeasurement,
        direction: LossDirection,
    },
    /// The extended DNS tests (S21).
    DnsChecks {
        report: DnsCheckReport,
    },
    /// The extended network tests (S21 part 2).
    NetChecks {
        report: NetCheckReport,
    },
}

/// One step of a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepReport {
    pub step: Step,
    pub status: StepStatus,
    pub result: Option<StepResult>,
}

/// TTLs answered by different routers for different flows to one destination (D6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Multipath {
    pub destination: IpAddr,
    /// Sweeps compared (each over another flow).
    pub sweeps: u8,
    pub ttls: Vec<u8>,
}

/// The result of a run. An invalidated run has no steps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub suite: SuiteId,
    pub started_at: SystemTime,
    pub duration: Duration,
    pub outcome: ScanOutcome,
    /// The network the run was made on (at its start).
    pub fingerprint: Option<Fingerprint>,
    pub steps: Vec<StepReport>,
    pub multipath: Vec<Multipath>,
    /// Probes the engine's watchdog had to stop (set by the caller, which owns the engine).
    pub watchdog_overruns: Option<u64>,
    /// The Wi-Fi radio, when the run went over Wi-Fi (S20). No network name or access point:
    /// those are in the fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<RunWifi>,
}

impl ScanReport {
    pub fn invalidated(&self) -> bool {
        matches!(self.outcome, ScanOutcome::Invalidated { .. })
    }
}

/// Where a run is, for progress output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Fingerprint,
    /// Stage `index` (from 0) of `of`, with its longest step limit.
    Stage {
        index: usize,
        of: usize,
        limit: Duration,
    },
    FinalCheck,
}

/// Runs `suite`. Path changes arrive on `changes` (the CLI and the app bridge
/// `lagtrail-platform`'s watcher into it; start the watcher before calling, so a change while
/// the fingerprint is read is caught). `cancel` stops the run early with what it has.
pub async fn run<R: ProbeRunner, E: ScanEnv>(
    runner: &R,
    env: &E,
    suite: &Suite,
    options: ScanOptions,
    mut changes: UnboundedReceiver<Change>,
    cancel: &CancellationToken,
    mut progress: impl FnMut(Progress) + Send,
) -> ScanReport {
    let started_at = SystemTime::now();
    let start = Instant::now();
    let run_cancel = cancel.child_token();
    let deadline = start + suite.time_limit;
    let mut report = ScanReport {
        suite: suite.id,
        started_at,
        duration: Duration::ZERO,
        outcome: ScanOutcome::Completed,
        fingerprint: None,
        steps: Vec::new(),
        multipath: Vec::new(),
        watchdog_overruns: None,
        wifi: None,
    };

    // `body` borrows `report` and `progress` until the end of this block.
    let invalidation = {
        let body = body(
            runner,
            env,
            suite,
            options,
            &run_cancel,
            &mut progress,
            &mut report,
        );
        tokio::pin!(body);
        let mut finished = false;
        let invalidation = tokio::select! {
            biased;
            change = first_path_change(&mut changes) => Some(Invalidation::NetworkChange { change }),
            () = &mut body => {
                finished = true;
                None
            }
            () = tokio::time::sleep_until(deadline) => None,
        };
        if !finished {
            // The deadline passed or the network changed: stop the probes. Every driver returns at
            // once when cancelled; the bound only guards against a bug.
            run_cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), body.as_mut()).await;
        }
        invalidation
    };
    report.outcome = match invalidation {
        Some(reason) => ScanOutcome::Invalidated { reason },
        None if cancel.is_cancelled() => ScanOutcome::Cancelled,
        None if report.fingerprint.is_none() => ScanOutcome::NoFingerprint,
        None if run_cancel.is_cancelled() => ScanOutcome::TimeLimit,
        None => ScanOutcome::Completed,
    };

    if report.outcome != ScanOutcome::NoFingerprint
        && !report.invalidated()
        && let Some(reason) = final_check(env, &mut report, &mut changes, &mut progress).await
    {
        report.outcome = ScanOutcome::Invalidated { reason };
    }
    if report.invalidated() {
        report.steps.clear();
        report.multipath.clear();
    } else {
        report.multipath = multipath(&report.steps);
    }
    report.duration = start.elapsed();
    report
}

/// The first change that affects the path; pending forever once the sender is gone.
async fn first_path_change(changes: &mut UnboundedReceiver<Change>) -> Change {
    loop {
        match changes.recv().await {
            Some(change) if change.affects_path() => return change,
            Some(_) => {}
            None => std::future::pending::<()>().await,
        }
    }
}

/// The Wi-Fi radio, when `local`'s route goes over the Wi-Fi interface that was read.
async fn read_radio<E: ScanEnv>(env: &E, local: &LocalFingerprint) -> Option<Radio> {
    let env = env.clone();
    let task = tokio::task::spawn_blocking(move || env.wifi());
    let read = tokio::time::timeout(WIFI_READ_LIMIT, task)
        .await
        .ok()?
        .ok()?;
    let c = read.connection()?;
    let route = local.interface.as_ref()?;
    (c.interface.as_deref() == Some(route.name.as_str())).then(|| Radio::of(c))
}

/// Reads the local fingerprint on a blocking thread, within `limit`.
async fn read_local<E: ScanEnv>(env: &E, check: bool, limit: Duration) -> Option<LocalFingerprint> {
    let env = env.clone();
    let task = tokio::task::spawn_blocking(move || env.local_fingerprint(check));
    tokio::time::timeout(limit, task).await.ok()?.ok()
}

/// The end-of-run backstop: changes still queued, then the local fingerprint read again. Also
/// reads the Wi-Fi radio again, and whether the computer roamed meanwhile.
async fn final_check<E: ScanEnv>(
    env: &E,
    report: &mut ScanReport,
    changes: &mut UnboundedReceiver<Change>,
    progress: &mut (impl FnMut(Progress) + Send),
) -> Option<Invalidation> {
    let before = &report.fingerprint.as_ref()?.local;
    progress(Progress::FinalCheck);
    let after = read_local(env, false, FINAL_CHECK_LIMIT).await;
    if report.wifi.is_some()
        && let Some(after) = &after
    {
        let end = read_radio(env, after).await;
        let roamed = match (&before.bssid, &after.bssid) {
            (Some(a), Some(b)) => Some(a != b),
            _ => None,
        };
        if let Some(w) = &mut report.wifi {
            w.end = end;
            w.roamed = roamed;
        }
    }
    let before = &report.fingerprint.as_ref()?.local;
    while let Ok(change) = changes.try_recv() {
        if change.affects_path() {
            return Some(Invalidation::NetworkChange { change });
        }
    }
    let fields = fingerprint::compare(before, &after?);
    (!fields.is_empty()).then_some(Invalidation::FingerprintChanged { fields })
}

/// What later steps need from earlier ones.
#[derive(Default)]
struct RunState {
    flow_test: Option<FlowTestReport>,
    flow_groups: Vec<FlowGroup>,
    dead_path: Option<(usize, DeadFlowPath)>,
}

async fn body<R: ProbeRunner, E: ScanEnv>(
    runner: &R,
    env: &E,
    suite: &Suite,
    options: ScanOptions,
    cancel: &CancellationToken,
    progress: &mut (impl FnMut(Progress) + Send),
    report: &mut ScanReport,
) {
    progress(Progress::Fingerprint);
    let fingerprint_deadline = Instant::now() + FINGERPRINT_LIMIT;
    let Some(local) = read_local(env, options.local_network_check, FINGERPRINT_LIMIT).await else {
        return;
    };
    let remaining = fingerprint_deadline.saturating_duration_since(Instant::now());
    let lookup_cancel = cancel.child_token();
    let public = if !options.public_lookup {
        fingerprint::PublicFingerprint {
            address: fingerprint::Lookup::Disabled,
            origin: fingerprint::Lookup::Disabled,
            first_public_hop: None,
        }
    } else {
        tokio::select! {
            public = fingerprint::lookup_public(runner, &lookup_cancel) => public,
            () = tokio::time::sleep(remaining) => {
                lookup_cancel.cancel();
                Default::default()
            }
        }
    };
    report.wifi = read_radio(env, &local).await.map(|start| RunWifi {
        start,
        end: None,
        roamed: None,
    });
    report.fingerprint = Some(Fingerprint {
        local: local.clone(),
        public,
    });

    let pacer = HopPacer::default();
    let mut state = RunState::default();
    let stages = suite.stages.len();
    for (index, stage) in suite.stages.iter().enumerate() {
        if cancel.is_cancelled() {
            report
                .steps
                .extend(stage.steps.iter().map(|step| StepReport {
                    step: step.clone(),
                    status: StepStatus::Skipped(SkipReason::NotReached),
                    result: None,
                }));
            continue;
        }
        progress(Progress::Stage {
            index,
            of: stages,
            limit: stage
                .steps
                .iter()
                .map(|s| s.time_limit)
                .max()
                .unwrap_or_default(),
        });
        let state_ref = &state;
        let runs = stage
            .steps
            .iter()
            .map(|step| run_step(runner, env, step, &local, state_ref, &pacer, cancel));
        let results = futures_join_all(runs).await;
        for (step, (status, result, side)) in stage.steps.iter().zip(results) {
            match side {
                Side::FlowTest(groups, flow_report) => {
                    state.flow_groups = groups;
                    state.flow_test = Some(*flow_report);
                }
                Side::DeadPath(group, path) => state.dead_path = Some((group, *path)),
                Side::None => {}
            }
            report.steps.push(StepReport {
                step: step.clone(),
                status,
                result,
            });
        }
    }
    // The first public hop comes from the first sweep that found one.
    let hop = report.steps.iter().find_map(|s| match &s.result {
        Some(StepResult::Trace { trace }) => fingerprint::first_public_hop(&trace.analysis),
        _ => None,
    });
    if let Some(f) = report.fingerprint.as_mut() {
        f.public.first_public_hop = hop;
    }
}

/// Runs futures concurrently on this task and returns their outputs in order.
async fn futures_join_all<F: Future>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut futures: Vec<_> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if output.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => *output = Some(value),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outputs
        .into_iter()
        .map(|o| o.expect("every future finished"))
        .collect()
}

/// What a step leaves for later stages.
enum Side {
    None,
    FlowTest(Vec<FlowGroup>, Box<FlowTestReport>),
    DeadPath(usize, Box<DeadFlowPath>),
}

type StepOutput = (StepStatus, Option<StepResult>, Side);

fn skipped(reason: SkipReason) -> StepOutput {
    (StepStatus::Skipped(reason), None, Side::None)
}

fn failed(reason: StepFailure) -> StepOutput {
    (StepStatus::Failed(reason), None, Side::None)
}

/// The DNS tests' servers: each declaration resolved, an address tested once (the first
/// declaration of it wins, but the system role and every transport are kept). The gateway is
/// marked (C7).
fn dns_servers(decls: &[DnsServerDecl], local: &LocalFingerprint) -> Vec<DnsServer> {
    let gateway = local.gateway();
    let mut servers: Vec<DnsServer> = Vec::new();
    for decl in decls {
        let Ok(addresses) = resolve(&decl.server, local) else {
            continue;
        };
        for address in addresses {
            if let Some(known) = servers.iter_mut().find(|s| s.address == address) {
                if decl.role == ServerRole::System {
                    known.role = ServerRole::System;
                }
                for t in &decl.transports {
                    if !known.transports.contains(t) {
                        known.transports.push(*t);
                    }
                }
                continue;
            }
            servers.push(DnsServer {
                address,
                role: decl.role,
                transports: decl.transports.clone(),
                tls_name: decl.tls_name.clone(),
                doh_path: decl.doh_path.clone(),
                identity: decl.identity.clone(),
                gateway: gateway == Some(address),
            });
        }
    }
    servers
}

/// The network tests of `targets` on this network: the gateway if it may be asked (IPv4, the
/// Local Network permission), IPv6 only with an IPv6 default route.
fn net_config(targets: &NetCheckTargets, local: &LocalFingerprint) -> (NetCheckConfig, bool) {
    let gateway = if targets.gateway {
        resolve(&Target::Gateway, local)
            .ok()
            .and_then(|g| g.first().copied())
            .and_then(|g| match g {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
    } else {
        None
    };
    let ipv6_route = local.gateways.iter().any(IpAddr::is_ipv6);
    let config = NetCheckConfig {
        gateway,
        https: targets.https.clone(),
        large: targets.large.clone(),
        captive: targets.captive.clone(),
        quic: targets.quic.clone(),
        ports: targets.ports.clone(),
        ipv6: targets.ipv6.filter(|_| ipv6_route),
    };
    (config, ipv6_route)
}

/// The addresses of a symbolic target, or why there are none.
fn resolve(target: &Target, local: &LocalFingerprint) -> Result<Vec<IpAddr>, SkipReason> {
    match target {
        Target::Address { address } => Ok(vec![*address]),
        Target::Gateway => {
            let gateway = local.gateway().ok_or(SkipReason::NoGateway)?;
            // Traffic to the DNS server is exempt from the macOS Local Network permission
            // (ADR 005), and home routers are usually both: such a gateway is still probed.
            let exempt = local.dns_addresses().contains(&gateway);
            if local.local_network == PermissionState::Denied && !exempt {
                return Err(SkipReason::LocalNetworkBlocked);
            }
            Ok(vec![gateway])
        }
        Target::SystemDns => {
            // Traffic to the DNS server is exempt from the macOS Local Network permission
            // (ADR 005), so a blocked permission does not skip it.
            let mut servers = local.dns_addresses();
            servers.dedup();
            servers.truncate(MAX_SYSTEM_DNS);
            if servers.is_empty() {
                Err(SkipReason::NoDnsServers)
            } else {
                Ok(servers)
            }
        }
    }
}

async fn run_step<R: ProbeRunner, E: ScanEnv>(
    runner: &R,
    env: &E,
    step: &Step,
    local: &LocalFingerprint,
    state: &RunState,
    pacer: &HopPacer,
    run_cancel: &CancellationToken,
) -> StepOutput {
    let cancel = run_cancel.child_token();
    let work = step_work(runner, env, step, local, state, pacer, &cancel);
    tokio::pin!(work);
    let finished = tokio::select! {
        biased;
        output = &mut work => Some(output),
        () = tokio::time::sleep(step.time_limit) => None,
    };
    let timed_out = finished.is_none();
    let (status, result, side) = match finished {
        Some(output) => output,
        None => {
            cancel.cancel();
            work.await
        }
    };
    let status = match status {
        StepStatus::Done if run_cancel.is_cancelled() => StepStatus::Cancelled,
        StepStatus::Done if timed_out => StepStatus::TimeLimit,
        other => other,
    };
    (status, result, side)
}

async fn step_work<R: ProbeRunner, E: ScanEnv>(
    runner: &R,
    env: &E,
    step: &Step,
    local: &LocalFingerprint,
    state: &RunState,
    pacer: &HopPacer,
    cancel: &CancellationToken,
) -> StepOutput {
    let done = |result| (StepStatus::Done, Some(result), Side::None);
    match &step.kind {
        StepKind::Series {
            target,
            probe,
            count,
            interval,
            timeout,
        } => {
            let targets = match resolve(target, local) {
                Ok(t) => t,
                Err(reason) => return skipped(reason),
            };
            let all = targets.iter().map(|t| {
                let spec = probe.spec(*t, *timeout, Duration::ZERO);
                series(runner, spec, *count, *interval, cancel)
            });
            let series = futures_join_all(all).await;
            done(StepResult::Series { series })
        }
        StepKind::FlowTest {
            groups,
            flows,
            repetitions,
            timeout,
            late_window,
        } => {
            let templates = groups
                .iter()
                .map(|g| {
                    let first = g
                        .targets
                        .first()
                        .copied()
                        .unwrap_or(crate::suite::CLOUDFLARE);
                    g.probe.spec(first, *timeout, *late_window)
                })
                .collect();
            let Ok(mut planned) = FlowGroup::plan(templates, usize::from(*flows)) else {
                return failed(StepFailure::NoFreeSourcePorts);
            };
            for (plan, decl) in planned.iter_mut().zip(groups) {
                if decl.targets.len() > 1 {
                    plan.targets = decl.targets.clone();
                }
            }
            let config = FlowTestConfig {
                repetitions: *repetitions,
                ..FlowTestConfig::default()
            };
            match flow::run(runner, &planned, &config, cancel).await {
                Ok(report) => (
                    StepStatus::Done,
                    Some(StepResult::FlowTest {
                        report: report.clone(),
                    }),
                    Side::FlowTest(planned, Box::new(report)),
                ),
                Err(_) => failed(StepFailure::InvalidFlowTest),
            }
        }
        StepKind::Trace {
            target,
            probe,
            rounds,
            max_hops,
        } => {
            let targets = match resolve(target, local) {
                Ok(t) => t,
                Err(reason) => return skipped(reason),
            };
            let config = TraceConfig {
                max_hops: *max_hops,
                rounds: *rounds,
                ..TraceConfig::default()
            };
            let spec = probe.spec(targets[0], config.timeout, config.late_window);
            let trace = trace::mtr(runner, &spec, &config, pacer, cancel, |_| {}).await;
            done(StepResult::Trace { trace })
        }
        StepKind::DeadFlowPath { max_hops } => {
            let Some((group, dead, alive)) = state.flow_test.as_ref().and_then(dead_and_alive)
            else {
                return skipped(SkipReason::NoDeadFlows);
            };
            let config = TraceConfig {
                max_hops: *max_hops,
                ..TraceConfig::default()
            };
            let path =
                trace::dead_flow_path(runner, &dead[0], &alive[0], &config, pacer, cancel).await;
            (
                StepStatus::Done,
                Some(StepResult::DeadFlowPath {
                    group,
                    path: path.clone(),
                }),
                Side::DeadPath(group, Box::new(path)),
            )
        }
        StepKind::DnsChecks { servers, names } => {
            let servers = dns_servers(servers, local);
            if servers.is_empty() {
                return skipped(SkipReason::NoDnsServers);
            }
            let config = DnsCheckConfig::new(servers, names.clone());
            let report = dns_checks::run(runner, &config, cancel).await;
            done(StepResult::DnsChecks { report })
        }
        StepKind::NetChecks { targets } => {
            let (config, ipv6_route) = net_config(targets, local);
            let mut report = net_checks::run(runner, &config, cancel).await;
            report.ipv6_route = Some(ipv6_route);
            done(StepResult::NetChecks { report })
        }
        StepKind::LossDirection => {
            let Some((group, dead, alive)) = state.flow_test.as_ref().and_then(dead_and_alive)
            else {
                return skipped(SkipReason::NoDeadFlows);
            };
            let tcp = matches!(dead[0].kind, ProbeKind::TcpConnect { .. });
            let config = DirectionConfig {
                // TCP rounds stretch to 1 s + timeout (ADR 009): 4 rounds keep the 9 windows
                // under a minute.
                rounds: if tcp {
                    4
                } else {
                    DirectionConfig::default().rounds
                },
                ..DirectionConfig::default()
            };
            let counter = local
                .interface
                .as_ref()
                .and_then(|i| env.rx_counter(&i.name));
            let measurement = match counter {
                Some(counter) => {
                    let mut counter = BoxedCounter(counter);
                    direction::measure(runner, &mut counter, &dead, &alive, &config, cancel).await
                }
                None => RxMeasurement {
                    windows: Vec::new(),
                    analysis: direction::analyze_rx(&[], None),
                },
            };
            let comparison = state
                .dead_path
                .as_ref()
                .filter(|(g, _)| *g == group)
                .map(|(_, p)| &p.comparison);
            let direction = direction::infer_direction(measurement.analysis.verdict, comparison);
            done(StepResult::LossDirection {
                group,
                measurement,
                direction,
            })
        }
    }
}

/// The group, and its dead and live flows to one target, for D4 and D5. Groups are preferred
/// in the order DNS, ICMP, TCP: a TCP group makes the loss-direction windows longest
/// (ADR 009 spacing).
fn dead_and_alive(report: &FlowTestReport) -> Option<(usize, Vec<ProbeSpec>, Vec<ProbeSpec>)> {
    let rank = |spec: &ProbeSpec| match spec.kind {
        ProbeKind::Dns { .. } | ProbeKind::Udp { .. } => 0,
        ProbeKind::IcmpEcho { .. } => 1,
        ProbeKind::TcpConnect { .. } => 2,
    };
    let mut order: Vec<usize> = (0..report.groups.len()).collect();
    order.sort_by_key(|&g| rank(&report.groups[g].template));
    order.into_iter().find_map(|g| {
        let group = &report.groups[g];
        let dead = group.specs(FlowVerdict::Dead);
        let alive = group.specs(FlowVerdict::Alive);
        // Flows of one group may go to several targets: compare like with like.
        let target = dead
            .iter()
            .map(|d| d.target)
            .find(|t| alive.iter().any(|a| a.target == *t))?;
        let pick = |specs: Vec<ProbeSpec>| -> Vec<ProbeSpec> {
            specs.into_iter().filter(|s| s.target == target).collect()
        };
        Some((g, pick(dead), pick(alive)))
    })
}

/// `count` probes to one target, one every `interval`, each from a new source port.
async fn series<R: ProbeRunner>(
    runner: &R,
    spec: ProbeSpec,
    count: u16,
    interval: Duration,
    cancel: &CancellationToken,
) -> Series {
    let start = Instant::now();
    let probes = (0..count).map(|i| {
        let spec = spec.clone();
        async move {
            let at = start + interval * u32::from(i);
            tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                () = tokio::time::sleep_until(at) => Some(runner.run(&spec, cancel).await),
            }
        }
    });
    let results: Vec<ProbeResult> = futures_join_all(probes)
        .await
        .into_iter()
        .flatten()
        .collect();
    Series {
        target: spec.target,
        summary: SeriesSummary::from_results(&results),
        results,
    }
}

/// Multipath hops (D6) over the sweeps of a run that share a destination.
fn multipath(steps: &[StepReport]) -> Vec<Multipath> {
    let mut by_destination: BTreeMap<IpAddr, Vec<&PathAnalysis>> = BTreeMap::new();
    for step in steps {
        let traces: Vec<&PathTrace> = match &step.result {
            Some(StepResult::Trace { trace }) => vec![trace],
            Some(StepResult::DeadFlowPath { path, .. }) => vec![&path.dead, &path.alive],
            _ => continue,
        };
        for t in traces {
            by_destination
                .entry(t.flow.target)
                .or_default()
                .push(&t.analysis);
        }
    }
    by_destination
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .map(|(destination, paths)| Multipath {
            destination,
            sweeps: u8::try_from(paths.len()).unwrap_or(u8::MAX),
            ttls: trace::multipath(&paths),
        })
        .collect()
}

#[cfg(test)]
mod tests;
