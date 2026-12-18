//! Facts: the numbers and flags the rules look at, read from a [`ScanReport`].
//!
//! Extraction is the only place that knows the report's layout. The rules see a flat map of
//! [`Fact`] → [`Value`], so a rule test needs only a few facts, and a new suite needs only a
//! new extractor. A fact that could not be measured is **absent**, never zero: "no
//! measurement ≠ loss" (DESIGN §5.3), and every numeric condition is false on a missing fact.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use lagtrail_core::fingerprint::Fingerprint;
use lagtrail_core::scan::{
    ScanOutcome, ScanReport, Series, SkipReason, StepReport, StepResult, StepStatus,
};
use lagtrail_core::suite::{Probe, StepKind, Target};
use lagtrail_platform::permissions::PermissionState;
use std::time::Duration;

use lagtrail_probe::dig::Transport;
use lagtrail_probe::direction::LossDirection;
use lagtrail_probe::dns_checks::{
    DnssecVerdict, IdentityVerdict, LargeVerdict, ServerReport, ServerRole, TransportResult,
};
use lagtrail_probe::flow::{FlowTestReport, FlowVerdict, GroupVerdict};
use lagtrail_probe::http_timing::HttpErrorKind;
use lagtrail_probe::net_checks::{CaptiveVerdict, PortState, TransferVerdict};
use lagtrail_probe::trace::{HopVerdict, PathAnalysis, PathTrace};
use lagtrail_probe::{ErrorCode, ProbeStatus};
use serde::{Deserialize, Serialize};

/// A value of a fact.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Value {
    Flag(bool),
    Count(u64),
    /// A share between 0 and 1 (shown as a percentage).
    Share(f64),
    /// A p-value (shown in scientific notation).
    PValue(f64),
    /// A hop number (TTL).
    Hop(u8),
    /// A plain ratio.
    Ratio(f64),
    /// A measurement in the unit its message names (dBm, dB, ms; S20).
    Measure(f64),
    /// A duration in milliseconds.
    Millis(u64),
    /// Megabits per second (S22).
    Mbps(f64),
}

impl Value {
    /// The value as a number, for comparisons (`true` is 1).
    pub fn number(self) -> f64 {
        match self {
            Value::Flag(b) => f64::from(u8::from(b)),
            Value::Count(n) | Value::Millis(n) => n as f64,
            Value::Share(x)
            | Value::PValue(x)
            | Value::Ratio(x)
            | Value::Measure(x)
            | Value::Mbps(x) => x,
            Value::Hop(h) => f64::from(h),
        }
    }

    /// Locale-neutral text: `40%`, `2·10⁻²⁴`, `0.62`, `3`, `yes`/`no` are left to the caller
    /// for flags (they need a translation).
    pub fn display(self) -> String {
        match self {
            Value::Flag(b) => b.to_string(),
            Value::Count(n) => n.to_string(),
            Value::Hop(h) => h.to_string(),
            Value::Share(x) => format!("{:.0}%", x * 100.0),
            Value::Ratio(x) => format!("{x:.2}"),
            // Whole units from 10 up (−72 dBm, 35 ms), one decimal below (2.4 ms).
            Value::Measure(x) if x.abs() >= 10.0 => format!("{x:.0}"),
            Value::Measure(x) => format!("{x:.1}"),
            Value::PValue(p) => scientific(p),
            Value::Millis(n) => format!("{n} ms"),
            Value::Mbps(x) if x < 10.0 => format!("{x:.1} Mbit/s"),
            Value::Mbps(x) => format!("{x:.0} Mbit/s"),
        }
    }
}

/// `2·10⁻²⁴` for small p-values; `0.04` and `1` for large ones.
fn scientific(p: f64) -> String {
    if p >= 0.001 || p <= 0.0 {
        return format!("{}", (p * 1000.0).round() / 1000.0);
    }
    let exp = p.log10().floor() as i32;
    let mantissa = (p / 10f64.powi(exp)).round() as i32;
    // A mantissa rounded up to 10 moves to the next power.
    let (mantissa, exp) = if mantissa >= 10 {
        (1, exp + 1)
    } else {
        (mantissa, exp)
    };
    let sup: String = exp
        .to_string()
        .chars()
        .map(|c| match c {
            '-' => '⁻',
            '0' => '⁰',
            '1' => '¹',
            '2' => '²',
            '3' => '³',
            '4' => '⁴',
            '5' => '⁵',
            '6' => '⁶',
            '7' => '⁷',
            '8' => '⁸',
            _ => '⁹',
        })
        .collect();
    if mantissa == 1 {
        format!("10{sup}")
    } else {
        format!("{mantissa}·10{sup}")
    }
}

/// Everything a rule can look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fact {
    // The run.
    /// The network changed during the run, so its measurements were discarded.
    RunInvalidated,
    /// The local network state could not be read, so nothing was measured.
    NoFingerprint,
    /// The run was stopped by its time limit or cancelled.
    RunIncomplete,
    /// Probes the engine's watchdog had to stop.
    WatchdogOverruns,
    // Permissions and the local connection.
    /// macOS denies this app the Local Network.
    LocalNetworkDenied,
    /// The gateway was not probed because of the Local Network permission.
    GatewaySkippedForPermission,
    /// Probes the OS refused for lack of a permission (e.g. ICMP sockets on Linux).
    ProbesBlocked,
    HasInterface,
    HasGateway,
    /// A VPN carries all traffic.
    VpnFullTunnel,
    // The gateway (C1, C2).
    GatewaySent,
    GatewayAnswered,
    GatewayLoss,
    // The internet (F1): series to fixed addresses.
    /// Addresses probed.
    InternetTargets,
    /// Addresses that answered at least one probe of any protocol.
    InternetTargetsReached,
    /// Probes sent to the internet in series that got at least one answer.
    InternetSent,
    /// Lost share of those probes. Series that got no answer at all are left out: a target
    /// that ignores one protocol filters it, which is not loss (§8.4).
    InternetLoss,
    /// Addresses that never answered a ping.
    IcmpSilentTargets,
    /// Of those, the addresses that answered TCP or DNS: ICMP is filtered (§8.4).
    IcmpFilteredTargets,
    /// TCP connects to the internet that completed.
    TcpAnswered,
    /// TCP connects to the internet refused with a reset.
    TcpRefused,
    /// A traceroute got an answer from beyond the gateway (TTL 2 or more).
    PathBeyondGateway,
    // DNS (E1).
    SystemDnsServers,
    /// System DNS servers that answered none of their queries.
    SystemDnsFailing,
    /// Every system DNS server that was probed answered nothing.
    SystemDnsAllFailing,
    SystemDnsLoss,
    /// DNS queries to the public resolvers that were answered.
    PublicDnsAnswered,
    PublicDnsLoss,
    // The flow test (D3).
    FlowFlows,
    FlowDead,
    FlowDeadShare,
    FlowConsistency,
    FlowPValue,
    /// Groups (protocols) judged flow-dependent (§8.1 `protocols_affected`).
    FlowProtocols,
    FlowLoss,
    /// The overall verdict is flow-dependent (p < 10⁻³).
    FlowDependent,
    /// The overall verdict is random loss.
    FlowRandom,
    /// Groups in which every flow was dead (a target ignoring the protocol, §8.4).
    FlowAllDeadGroups,
    // Paths (D1, D2).
    /// Lost share of the destination's answers on the sweeps that reached it.
    DestinationLoss,
    /// Where the destination's loss starts (`PathAnalysis::loss_from_ttl`).
    LossFromHop,
    /// Hops that only limit their ICMP answers (§8.4): not loss.
    RateLimitedHops,
    /// Hops that never answer while later ones do (§8.4): neutral.
    SilentHops,
    /// The DNS sweep reached its destination this many hops sooner than the ICMP sweep to
    /// the same address: something on the way answers DNS in its place (E5).
    DnsHopsShorter,
    /// The hop at which the DNS sweep reached "its destination".
    DnsAnsweredAtHop,
    // The dead flow (D4) and the loss direction (D5).
    /// The highest hop the dead flow got an answer from.
    DeadFlowReach,
    /// The receive counter's dead/expected growth.
    RxRatio,
    DirectionOnThisComputer,
    DirectionRepliesLost,
    /// The dead flow stops after this hop.
    DirectionPathEndsAfter,
    DirectionBeforeThisComputer,
    DirectionUndetermined,
    // The radio segment (B2, B3, B5, B6; S20).
    /// The run went over Wi-Fi.
    OnWifi,
    /// The weaker RSSI of the run's two readings, dBm.
    WifiRssi,
    /// The lower signal-to-noise ratio of the two readings, dB.
    WifiSnr,
    /// The computer moved to another access point during the run.
    WifiRoamed,
    /// Round trips of the answered pings to the gateway, ms: the fastest, the median, the slowest.
    GatewayRttMin,
    GatewayRttMedian,
    GatewayRttMax,
    /// Share of the answered pings to the gateway that took 20 ms or more.
    GatewaySlowShare,
    // The extended DNS tests (E2–E8, S21): only in the Full diagnostics.
    /// Public resolvers whose plain DNS (UDP) fails while an encrypted transport works (E2).
    DnsPlainBlocked,
    /// Public resolvers whose plain DNS works while every encrypted transport fails (E2).
    DnsEncryptedBlocked,
    /// Resolvers whose UDP works while TCP fails (E2).
    DnsTcpFailing,
    /// Median time of the system resolver's cached and uncached lookups, and the difference (E3).
    SystemDnsCachedMs,
    SystemDnsUncachedMs,
    SystemDnsUncachedExtraMs,
    /// The system resolvers' answers that came after the timeout, and their share (E4).
    SystemDnsLate,
    SystemDnsLateShare,
    /// Resolvers whose plain DNS is answered by someone else (E5: the identity differs from
    /// the encrypted one's).
    DnsRedirected,
    /// Resolvers that answer ordinary queries over UDP but not the identity question, which
    /// they answer inside TLS (E5: an interceptor that cannot answer it).
    DnsIdentityPlainFailed,
    /// Nonexistent names the system resolvers answered with an address (E6).
    SystemDnsNxdomainRewritten,
    /// Nonexistent names public resolvers answered with NXDOMAIN (E6's control).
    PublicDnsNxdomainKept,
    /// System resolvers that resolve a name with a broken signature (E7).
    SystemDnsNotValidating,
    /// Public resolvers that validate (E7's control).
    PublicDnsValidating,
    /// Resolvers whose large UDP answers are lost while TCP brings them (E8).
    DnsLargeUdpLost,
    /// Resolvers that truncate and cannot be asked over TCP (E8).
    DnsTcpFallbackBroken,
    // The extended network tests (C5–C7, D7, D9, F5–F7, G4; S21 part 2).
    /// The router reports a WAN address in the shared range 100.64.0.0/10 (C6).
    RouterWanCgnat,
    /// The router reports a private WAN address (C6).
    RouterWanPrivate,
    /// A router beyond the gateway answered the traceroute from 100.64.0.0/10 (C6).
    TraceCgnatHop,
    /// Queries the gateway's own resolver answered (C7).
    RouterDnsAnswered,
    /// Queries it did not answer (C7).
    RouterDnsLost,
    /// Its median time (C7).
    RouterDnsMs,
    /// How much slower it is than the fastest public resolver (C7).
    RouterDnsSlowerMs,
    /// Its time divided by the fastest public resolver's (C7).
    RouterDnsRatio,
    /// A large download stalled after the small one arrived (D7).
    LargeTransferStalled,
    /// The computer has an IPv6 default route (D9).
    Ipv6Route,
    /// TCP connects over IPv4 that opened (D9).
    Ipv4Answered,
    /// TCP connects over IPv6 that opened (D9).
    Ipv6Answered,
    /// How much slower IPv6 connects than IPv4 (D9).
    Ipv6SlowerMs,
    /// HTTPS sites whose certificate the system did not accept (F5).
    HttpsCertificateRejected,
    /// QUIC endpoints that did not answer while TCP to them did (F6).
    QuicBlocked,
    /// Ports that got no answer at an address where another port opened (F7).
    PortsFiltered,
    /// The connectivity check got another answer: a login page (G4).
    CaptivePortal,
    // Latency under load (F3, S22): from a speed test, not from a scan.
    /// The median round trip while idle.
    LoadIdleRtt,
    /// Latency added under load: the worse of the two directions.
    LoadIncrease,
    LoadDownIncrease,
    LoadUpIncrease,
    /// Latency probes answered while loaded.
    LoadAnswered,
    /// Share of latency probes lost while loaded, and while idle.
    LoadLoss,
    LoadIdleLoss,
    LoadDownRate,
    LoadUpRate,
}

impl Fact {
    pub const ALL: [Fact; 101] = [
        Fact::RunInvalidated,
        Fact::NoFingerprint,
        Fact::RunIncomplete,
        Fact::WatchdogOverruns,
        Fact::LocalNetworkDenied,
        Fact::GatewaySkippedForPermission,
        Fact::ProbesBlocked,
        Fact::HasInterface,
        Fact::HasGateway,
        Fact::VpnFullTunnel,
        Fact::GatewaySent,
        Fact::GatewayAnswered,
        Fact::GatewayLoss,
        Fact::InternetTargets,
        Fact::InternetTargetsReached,
        Fact::InternetSent,
        Fact::InternetLoss,
        Fact::IcmpSilentTargets,
        Fact::IcmpFilteredTargets,
        Fact::TcpAnswered,
        Fact::TcpRefused,
        Fact::PathBeyondGateway,
        Fact::SystemDnsServers,
        Fact::SystemDnsFailing,
        Fact::SystemDnsAllFailing,
        Fact::SystemDnsLoss,
        Fact::PublicDnsAnswered,
        Fact::PublicDnsLoss,
        Fact::FlowFlows,
        Fact::FlowDead,
        Fact::FlowDeadShare,
        Fact::FlowConsistency,
        Fact::FlowPValue,
        Fact::FlowProtocols,
        Fact::FlowLoss,
        Fact::FlowDependent,
        Fact::FlowRandom,
        Fact::FlowAllDeadGroups,
        Fact::DestinationLoss,
        Fact::LossFromHop,
        Fact::RateLimitedHops,
        Fact::SilentHops,
        Fact::DnsHopsShorter,
        Fact::DnsAnsweredAtHop,
        Fact::DeadFlowReach,
        Fact::RxRatio,
        Fact::DirectionOnThisComputer,
        Fact::DirectionRepliesLost,
        Fact::DirectionPathEndsAfter,
        Fact::DirectionBeforeThisComputer,
        Fact::DirectionUndetermined,
        Fact::OnWifi,
        Fact::WifiRssi,
        Fact::WifiSnr,
        Fact::WifiRoamed,
        Fact::GatewayRttMin,
        Fact::GatewayRttMedian,
        Fact::GatewayRttMax,
        Fact::GatewaySlowShare,
        Fact::DnsPlainBlocked,
        Fact::DnsEncryptedBlocked,
        Fact::DnsTcpFailing,
        Fact::SystemDnsCachedMs,
        Fact::SystemDnsUncachedMs,
        Fact::SystemDnsUncachedExtraMs,
        Fact::SystemDnsLate,
        Fact::SystemDnsLateShare,
        Fact::DnsRedirected,
        Fact::DnsIdentityPlainFailed,
        Fact::SystemDnsNxdomainRewritten,
        Fact::PublicDnsNxdomainKept,
        Fact::SystemDnsNotValidating,
        Fact::PublicDnsValidating,
        Fact::DnsLargeUdpLost,
        Fact::DnsTcpFallbackBroken,
        Fact::RouterWanCgnat,
        Fact::RouterWanPrivate,
        Fact::TraceCgnatHop,
        Fact::RouterDnsAnswered,
        Fact::RouterDnsLost,
        Fact::RouterDnsMs,
        Fact::RouterDnsSlowerMs,
        Fact::RouterDnsRatio,
        Fact::LargeTransferStalled,
        Fact::Ipv6Route,
        Fact::Ipv4Answered,
        Fact::Ipv6Answered,
        Fact::Ipv6SlowerMs,
        Fact::HttpsCertificateRejected,
        Fact::QuicBlocked,
        Fact::PortsFiltered,
        Fact::CaptivePortal,
        Fact::LoadIdleRtt,
        Fact::LoadIncrease,
        Fact::LoadDownIncrease,
        Fact::LoadUpIncrease,
        Fact::LoadAnswered,
        Fact::LoadLoss,
        Fact::LoadIdleLoss,
        Fact::LoadDownRate,
        Fact::LoadUpRate,
    ];
}

/// A fact's value and the report step it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FactValue {
    pub value: Value,
    pub step: Option<usize>,
}

/// The facts of one report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Facts(BTreeMap<Fact, FactValue>);

impl Facts {
    pub fn get(&self, fact: Fact) -> Option<FactValue> {
        self.0.get(&fact).copied()
    }

    pub fn value(&self, fact: Fact) -> Option<Value> {
        self.get(fact).map(|f| f.value)
    }

    /// Sets a fact (for tests and extraction).
    pub fn set(&mut self, fact: Fact, value: Value, step: Option<usize>) {
        self.0.insert(fact, FactValue { value, step });
    }

    /// Builder for tests: `Facts::default().with(Fact::HasGateway, Value::Flag(true))`.
    pub fn with(mut self, fact: Fact, value: Value) -> Self {
        self.set(fact, value, None);
        self
    }

    /// Removes a fact (for tests: "not measured").
    pub fn without(mut self, fact: Fact) -> Self {
        self.0.remove(&fact);
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = (Fact, FactValue)> + '_ {
        self.0.iter().map(|(f, v)| (*f, *v))
    }
}

fn share(part: u64, whole: u64) -> Option<Value> {
    (whole > 0).then(|| Value::Share(part as f64 / whole as f64))
}

/// Reads the facts of `report`.
pub fn extract(report: &ScanReport) -> Facts {
    let mut facts = Facts::default();
    match &report.outcome {
        ScanOutcome::Invalidated { .. } => {
            facts.set(Fact::RunInvalidated, Value::Flag(true), None);
            return facts;
        }
        ScanOutcome::NoFingerprint => {
            facts.set(Fact::NoFingerprint, Value::Flag(true), None);
            return facts;
        }
        ScanOutcome::TimeLimit | ScanOutcome::Cancelled => {
            facts.set(Fact::RunIncomplete, Value::Flag(true), None);
        }
        ScanOutcome::Completed => facts.set(Fact::RunIncomplete, Value::Flag(false), None),
    }
    let Some(Fingerprint { local, .. }) = &report.fingerprint else {
        facts.set(Fact::NoFingerprint, Value::Flag(true), None);
        return facts;
    };
    if let Some(n) = report.watchdog_overruns {
        facts.set(Fact::WatchdogOverruns, Value::Count(n), None);
    }

    facts.set(
        Fact::HasInterface,
        Value::Flag(local.interface.is_some()),
        None,
    );
    facts.set(
        Fact::HasGateway,
        Value::Flag(!local.gateways.is_empty()),
        None,
    );
    facts.set(
        Fact::LocalNetworkDenied,
        Value::Flag(local.local_network == PermissionState::Denied),
        None,
    );
    if let Some(vpn) = local.vpn {
        facts.set(Fact::VpnFullTunnel, Value::Flag(vpn.full_tunnel), None);
    }

    let mut blocked = 0u64;
    for step in &report.steps {
        if let Some(StepResult::Series { series }) = &step.result {
            for s in series {
                blocked += s
                    .results
                    .iter()
                    .filter(|r| matches!(r.status, ProbeStatus::Blocked(_)))
                    .count() as u64;
            }
        }
    }
    facts.set(Fact::ProbesBlocked, Value::Count(blocked), None);

    gateway(report, &mut facts);
    internet(report, &mut facts);
    dns(report, &mut facts);
    flow_test(report, &mut facts);
    paths(report, &mut facts);
    direction(report, &mut facts);
    radio(report, local, &mut facts);
    dns_checks(report, &mut facts);
    router_dns(report, &mut facts);
    net_checks(report, &mut facts);
    facts
}

/// A ping to the gateway this slow or slower counts as slow (power save holds frames for up to
/// a beacon interval, about 100 ms; a wired router answers in about a millisecond).
pub const SLOW_GATEWAY_PING_MS: f64 = 20.0;

/// The radio segment: the Wi-Fi readings, and the round trips to the gateway (B5, B6).
fn radio(
    report: &ScanReport,
    local: &lagtrail_core::fingerprint::LocalFingerprint,
    facts: &mut Facts,
) {
    use lagtrail_platform::local::interfaces::InterfaceKind;
    if let Some(interface) = &local.interface {
        facts.set(
            Fact::OnWifi,
            Value::Flag(interface.kind == InterfaceKind::WiFi),
            None,
        );
    }
    if let Some(w) = &report.wifi {
        if let Some(rssi) = w.worst_rssi() {
            facts.set(Fact::WifiRssi, Value::Measure(f64::from(rssi)), None);
        }
        if let Some(snr) = w.worst_snr() {
            facts.set(Fact::WifiSnr, Value::Measure(f64::from(snr)), None);
        }
        if let Some(roamed) = w.roamed {
            facts.set(Fact::WifiRoamed, Value::Flag(roamed), None);
        }
    }
    for (i, step) in steps(report) {
        let StepKind::Series {
            target: Target::Gateway,
            ..
        } = &step.step.kind
        else {
            continue;
        };
        let mut rtts: Vec<f64> = series_of(step)
            .iter()
            .flat_map(|s| &s.results)
            .filter(|r| r.status == ProbeStatus::Ok)
            .filter_map(|r| r.rtt)
            .map(|d| d.as_secs_f64() * 1000.0)
            .collect();
        if rtts.len() < 5 {
            continue;
        }
        rtts.sort_by(f64::total_cmp);
        let n = rtts.len();
        let median = if n % 2 == 1 {
            rtts[n / 2]
        } else {
            (rtts[n / 2 - 1] + rtts[n / 2]) / 2.0
        };
        let round = |x: f64| (x * 10.0).round() / 10.0;
        let slow = rtts.iter().filter(|&&r| r >= SLOW_GATEWAY_PING_MS).count();
        facts.set(Fact::GatewayRttMin, Value::Measure(round(rtts[0])), Some(i));
        facts.set(
            Fact::GatewayRttMedian,
            Value::Measure(round(median)),
            Some(i),
        );
        facts.set(
            Fact::GatewayRttMax,
            Value::Measure(round(rtts[n - 1])),
            Some(i),
        );
        facts.set(
            Fact::GatewaySlowShare,
            Value::Share(slow as f64 / n as f64),
            Some(i),
        );
    }
}

/// The steps of the report with their index.
fn steps(report: &ScanReport) -> impl Iterator<Item = (usize, &StepReport)> {
    report.steps.iter().enumerate()
}

fn series_of(step: &StepReport) -> &[Series] {
    match &step.result {
        Some(StepResult::Series { series }) => series,
        _ => &[],
    }
}

fn gateway(report: &ScanReport, facts: &mut Facts) {
    for (i, step) in steps(report) {
        let StepKind::Series {
            target: Target::Gateway,
            ..
        } = &step.step.kind
        else {
            continue;
        };
        if step.status == StepStatus::Skipped(SkipReason::LocalNetworkBlocked) {
            facts.set(
                Fact::GatewaySkippedForPermission,
                Value::Flag(true),
                Some(i),
            );
            continue;
        }
        let (sent, answered) = series_of(step).iter().fold((0u64, 0u64), |(s, a), x| {
            (
                s + u64::from(x.summary.sent),
                a + u64::from(x.summary.answered + x.summary.late),
            )
        });
        if sent == 0 {
            continue;
        }
        facts.set(Fact::GatewaySent, Value::Count(sent), Some(i));
        facts.set(Fact::GatewayAnswered, Value::Count(answered), Some(i));
        if let Some(v) = share(sent - answered, sent) {
            facts.set(Fact::GatewayLoss, v, Some(i));
        }
    }
}

/// Per internet address: (answered pings, sent pings, answered other probes).
#[derive(Default)]
struct TargetCounts {
    icmp_sent: u64,
    icmp_answered: u64,
    other_answered: u64,
}

fn internet(report: &ScanReport, facts: &mut Facts) {
    let mut targets: BTreeMap<IpAddr, TargetCounts> = BTreeMap::new();
    let (mut sent, mut lost) = (0u64, 0u64);
    let (mut tcp_answered, mut tcp_refused) = (0u64, 0u64);
    let mut step_of_internet = None;
    for (i, step) in steps(report) {
        let StepKind::Series {
            target: Target::Address { .. },
            probe,
            ..
        } = &step.step.kind
        else {
            continue;
        };
        step_of_internet.get_or_insert(i);
        for s in series_of(step) {
            let m = &s.summary;
            let answered = u64::from(m.answered + m.late);
            let counts = targets.entry(s.target).or_default();
            if matches!(probe, Probe::IcmpEcho) {
                counts.icmp_sent += u64::from(m.sent);
                counts.icmp_answered += answered;
            } else {
                counts.other_answered += answered;
            }
            if matches!(probe, Probe::TcpConnect { .. }) {
                tcp_answered += answered;
                tcp_refused += s
                    .results
                    .iter()
                    .filter(|r| r.status == ProbeStatus::Error(ErrorCode::ConnectionRefused))
                    .count() as u64;
            }
            // A series without a single answer is a target ignoring that protocol (or an
            // outage, which `InternetTargetsReached` shows): not random loss.
            if answered > 0 {
                sent += u64::from(m.sent);
                lost += u64::from(m.lost);
            }
        }
    }
    if targets.is_empty() {
        return;
    }
    let reached = targets
        .values()
        .filter(|c| c.icmp_answered + c.other_answered > 0)
        .count() as u64;
    let silent: Vec<&TargetCounts> = targets
        .values()
        .filter(|c| c.icmp_sent > 0 && c.icmp_answered == 0)
        .collect();
    let filtered = silent.iter().filter(|c| c.other_answered > 0).count() as u64;
    let step = step_of_internet;
    facts.set(
        Fact::InternetTargets,
        Value::Count(targets.len() as u64),
        step,
    );
    facts.set(Fact::InternetTargetsReached, Value::Count(reached), step);
    facts.set(
        Fact::IcmpSilentTargets,
        Value::Count(silent.len() as u64),
        step,
    );
    facts.set(Fact::IcmpFilteredTargets, Value::Count(filtered), step);
    facts.set(Fact::TcpAnswered, Value::Count(tcp_answered), step);
    facts.set(Fact::TcpRefused, Value::Count(tcp_refused), step);
    if sent > 0 {
        facts.set(Fact::InternetSent, Value::Count(sent), step);
        facts.set(
            Fact::InternetLoss,
            Value::Share(lost as f64 / sent as f64),
            step,
        );
    }
}

fn dns(report: &ScanReport, facts: &mut Facts) {
    let (mut servers, mut failing, mut sent, mut lost) = (0u64, 0u64, 0u64, 0u64);
    let (mut public_sent, mut public_answered) = (0u64, 0u64);
    let (mut system_step, mut public_step) = (None, None);
    for (i, step) in steps(report) {
        let StepKind::Series { target, probe, .. } = &step.step.kind else {
            continue;
        };
        if !matches!(probe, Probe::Dns { .. }) {
            continue;
        }
        for s in series_of(step) {
            let m = &s.summary;
            let answered = u64::from(m.answered + m.late);
            match target {
                Target::SystemDns => {
                    system_step.get_or_insert(i);
                    // Fewer than 3 measured queries decide nothing (ADR 004).
                    if m.sent < 3 {
                        continue;
                    }
                    servers += 1;
                    if answered == 0 {
                        failing += 1;
                    }
                    sent += u64::from(m.sent);
                    lost += u64::from(m.sent) - answered;
                }
                Target::Address { .. } => {
                    public_step.get_or_insert(i);
                    public_sent += u64::from(m.sent);
                    public_answered += answered;
                }
                Target::Gateway => {}
            }
        }
    }
    if servers > 0 {
        facts.set(Fact::SystemDnsServers, Value::Count(servers), system_step);
        facts.set(Fact::SystemDnsFailing, Value::Count(failing), system_step);
        facts.set(
            Fact::SystemDnsAllFailing,
            Value::Flag(failing == servers),
            system_step,
        );
        if let Some(v) = share(lost, sent) {
            facts.set(Fact::SystemDnsLoss, v, system_step);
        }
    }
    if public_sent > 0 {
        facts.set(
            Fact::PublicDnsAnswered,
            Value::Count(public_answered),
            public_step,
        );
        if let Some(v) = share(public_sent - public_answered, public_sent) {
            facts.set(Fact::PublicDnsLoss, v, public_step);
        }
    }
}

/// The extended DNS tests (E2–E8). Each count covers the servers on which the test could be
/// judged; a test that measured nothing leaves its facts out.
fn dns_checks(report: &ScanReport, facts: &mut Facts) {
    let Some((i, checks)) = steps(report).find_map(|(i, step)| match &step.result {
        Some(StepResult::DnsChecks { report }) => Some((i, report)),
        _ => None,
    }) else {
        return;
    };
    let step = Some(i);
    let system = || {
        checks
            .servers
            .iter()
            .filter(|s| s.role == ServerRole::System)
    };
    let public = || {
        checks
            .servers
            .iter()
            .filter(|s| s.role == ServerRole::Public)
    };
    let count = |n: usize| Value::Count(n as u64);

    // E2.
    let encrypted = |s: &ServerReport, works: bool| {
        let tried: Vec<_> = s
            .transports
            .iter()
            .filter(|t| t.transport.encrypted())
            .filter_map(TransportResult::works)
            .collect();
        if works {
            tried.contains(&true)
        } else {
            !tried.is_empty() && tried.iter().all(|w| !w)
        }
    };
    let judged: Vec<_> = public().filter(|s| s.udp_works().is_some()).collect();
    if !judged.is_empty() {
        let plain_blocked = judged
            .iter()
            .filter(|s| s.udp_works() == Some(false) && encrypted(s, true))
            .count();
        let encrypted_blocked = judged
            .iter()
            .filter(|s| s.udp_works() == Some(true) && encrypted(s, false))
            .count();
        facts.set(Fact::DnsPlainBlocked, count(plain_blocked), step);
        facts.set(Fact::DnsEncryptedBlocked, count(encrypted_blocked), step);
    }
    let tcp: Vec<_> = checks
        .servers
        .iter()
        .filter(|s| s.udp_works() == Some(true))
        .filter_map(|s| s.transport(Transport::Tcp).and_then(TransportResult::works))
        .collect();
    if !tcp.is_empty() {
        let failing = tcp.iter().filter(|w| !**w).count();
        facts.set(Fact::DnsTcpFailing, count(failing), step);
    }

    // E3: the slowest system resolver decides.
    let caches: Vec<(u64, u64)> = system()
        .filter_map(|s| s.cache.as_ref())
        .filter(|c| c.cached_answered >= 2 && c.uncached_answered >= 2)
        .filter_map(|c| Some((c.cached?.as_millis() as u64, c.uncached?.as_millis() as u64)))
        .collect();
    if let Some(&(cached, uncached)) = caches.iter().max_by_key(|(c, u)| u.saturating_sub(*c)) {
        facts.set(Fact::SystemDnsCachedMs, Value::Millis(cached), step);
        facts.set(Fact::SystemDnsUncachedMs, Value::Millis(uncached), step);
        facts.set(
            Fact::SystemDnsUncachedExtraMs,
            Value::Millis(uncached.saturating_sub(cached)),
            step,
        );
    }

    // E4.
    let (late, sent) = system()
        .filter_map(|s| s.late.as_ref())
        .fold((0u64, 0u64), |(l, n), r| {
            (l + u64::from(r.late), n + u64::from(r.sent))
        });
    if sent > 0 {
        facts.set(Fact::SystemDnsLate, Value::Count(late), step);
        if let Some(v) = share(late, sent) {
            facts.set(Fact::SystemDnsLateShare, v, step);
        }
    }

    // E5. `plain_failed` counts only where ordinary UDP queries work: with port 53 dropped it
    // is E2's finding, not interception.
    let identities: Vec<_> = checks
        .servers
        .iter()
        .filter_map(|s| s.identity.as_ref().map(|i| (s, i)))
        .filter(|(_, i)| i.verdict != IdentityVerdict::Undetermined)
        .collect();
    if !identities.is_empty() {
        let redirected = identities
            .iter()
            .filter(|(_, i)| i.verdict == IdentityVerdict::Different)
            .count();
        let plain_failed = identities
            .iter()
            .filter(|(s, i)| {
                i.verdict == IdentityVerdict::PlainFailed && s.udp_works() == Some(true)
            })
            .count();
        facts.set(Fact::DnsRedirected, count(redirected), step);
        facts.set(Fact::DnsIdentityPlainFailed, count(plain_failed), step);
    }

    // E6.
    let rewritten: Vec<_> = system().filter_map(|s| s.nxdomain.as_ref()).collect();
    if !rewritten.is_empty() {
        let n: u64 = rewritten.iter().map(|r| u64::from(r.rewritten)).sum();
        facts.set(Fact::SystemDnsNxdomainRewritten, Value::Count(n), step);
    }
    let kept: Vec<_> = public().filter_map(|s| s.nxdomain.as_ref()).collect();
    if !kept.is_empty() {
        let n: u64 = kept.iter().map(|r| u64::from(r.nxdomain)).sum();
        facts.set(Fact::PublicDnsNxdomainKept, Value::Count(n), step);
    }

    // E7.
    let verdicts = |servers: Vec<&ServerReport>, verdict: DnssecVerdict| {
        let judged: Vec<_> = servers
            .iter()
            .filter_map(|s| s.dnssec.as_ref())
            .filter(|d| d.verdict != DnssecVerdict::Undetermined)
            .collect();
        (!judged.is_empty()).then(|| judged.iter().filter(|d| d.verdict == verdict).count())
    };
    if let Some(n) = verdicts(system().collect(), DnssecVerdict::NotValidating) {
        facts.set(Fact::SystemDnsNotValidating, count(n), step);
    }
    if let Some(n) = verdicts(public().collect(), DnssecVerdict::Validating) {
        facts.set(Fact::PublicDnsValidating, count(n), step);
    }

    // E8.
    let large: Vec<_> = checks
        .servers
        .iter()
        .filter_map(|s| s.large.as_ref())
        .filter(|l| l.verdict != LargeVerdict::Undetermined)
        .collect();
    if !large.is_empty() {
        let lost = large
            .iter()
            .filter(|l| l.verdict == LargeVerdict::UdpLost)
            .count();
        let broken = large
            .iter()
            .filter(|l| l.verdict == LargeVerdict::TcpFallbackBroken)
            .count();
        facts.set(Fact::DnsLargeUdpLost, count(lost), step);
        facts.set(Fact::DnsTcpFallbackBroken, count(broken), step);
    }
}

/// C7: the gateway's own resolver against the fastest public one, from the DNS tests. Left out
/// when the gateway answered no query (most routers that are not the system's resolver run none).
fn router_dns(report: &ScanReport, facts: &mut Facts) {
    let Some((i, checks)) = steps(report).find_map(|(i, step)| match &step.result {
        Some(StepResult::DnsChecks { report }) => Some((i, report)),
        _ => None,
    }) else {
        return;
    };
    let step = Some(i);
    let Some(router) = checks.servers.iter().find(|s| s.gateway) else {
        return;
    };
    let udp = router.transport(Transport::Udp);
    let late = router.late.as_ref();
    let answered = udp.map_or(0, |t| u64::from(t.answered))
        + late.map_or(0, |l| u64::from(l.answered + l.late));
    if answered == 0 {
        return;
    }
    let lost = udp.map_or(0, |t| u64::from(t.attempts - t.answered - t.not_measured))
        + late.map_or(0, |l| u64::from(l.lost));
    facts.set(Fact::RouterDnsAnswered, Value::Count(answered), step);
    facts.set(Fact::RouterDnsLost, Value::Count(lost), step);
    let ms = |d: Duration| d.as_millis() as u64;
    let Some(router_ms) = udp.and_then(|t| t.rtt).map(ms) else {
        return;
    };
    facts.set(Fact::RouterDnsMs, Value::Millis(router_ms), step);
    let best_public = checks
        .servers
        .iter()
        .filter(|s| s.role == ServerRole::Public && !s.gateway)
        .filter_map(|s| s.transport(Transport::Udp).and_then(|t| t.rtt))
        .map(ms)
        .min();
    if let Some(public_ms) = best_public {
        facts.set(
            Fact::RouterDnsSlowerMs,
            Value::Millis(router_ms.saturating_sub(public_ms)),
            step,
        );
        facts.set(
            Fact::RouterDnsRatio,
            Value::Ratio(router_ms as f64 / public_ms.max(1) as f64),
            step,
        );
    }
}

fn shared_address(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
}

fn private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// C5/C6, D7, D9, F5–F7 and G4, from the network tests and the Quick scan's traceroute.
fn net_checks(report: &ScanReport, facts: &mut Facts) {
    // C6 from the traceroute: a shared (carrier-grade NAT) address beyond the gateway.
    let sweeps = traces(report);
    if let Some(&(first, ..)) = sweeps.first() {
        let cgnat = sweeps.iter().any(|(_, _, t)| {
            t.analysis
                .hops
                .iter()
                .filter(|h| h.ttl >= 2)
                .flat_map(|h| &h.responders)
                .any(|r| shared_address(r.addr))
        });
        facts.set(Fact::TraceCgnatHop, Value::Flag(cgnat), Some(first));
    }
    let Some((i, net)) = steps(report).find_map(|(i, step)| match &step.result {
        Some(StepResult::NetChecks { report }) => Some((i, report)),
        _ => None,
    }) else {
        return;
    };
    let step = Some(i);
    let count = |n: usize| Value::Count(n as u64);
    if let Some(wan) = net.gateway.as_ref().and_then(|g| g.wan_address()) {
        facts.set(Fact::RouterWanCgnat, Value::Flag(shared_address(wan)), step);
        facts.set(
            Fact::RouterWanPrivate,
            Value::Flag(private_address(wan)),
            step,
        );
    }
    if let Some(large) = &net.large
        && large.verdict != TransferVerdict::Undetermined
    {
        facts.set(
            Fact::LargeTransferStalled,
            Value::Flag(large.verdict == TransferVerdict::Stalled),
            step,
        );
    }
    if let Some(route) = net.ipv6_route {
        facts.set(Fact::Ipv6Route, Value::Flag(route), step);
    }
    if let Some(f) = &net.ipv6 {
        facts.set(
            Fact::Ipv4Answered,
            Value::Count(u64::from(f.v4.answered)),
            step,
        );
        facts.set(
            Fact::Ipv6Answered,
            Value::Count(u64::from(f.v6.answered)),
            step,
        );
        if let (Some(v4), Some(v6)) = (f.v4.median, f.v6.median) {
            facts.set(
                Fact::Ipv6SlowerMs,
                Value::Millis(v6.saturating_sub(v4).as_millis() as u64),
                step,
            );
        }
    }
    let judged: Vec<_> = net
        .https
        .iter()
        .filter(|h| h.ok() || h.error.is_some())
        .collect();
    if !judged.is_empty() {
        let rejected = judged
            .iter()
            .filter(|h| {
                h.error
                    .as_ref()
                    .is_some_and(|e| e.kind == HttpErrorKind::Certificate)
            })
            .count();
        facts.set(Fact::HttpsCertificateRejected, count(rejected), step);
    }
    let quic: Vec<_> = net
        .quic
        .iter()
        .filter(|q| q.tcp_answers == Some(true))
        .collect();
    if !quic.is_empty() {
        let blocked = quic
            .iter()
            .filter(|q| q.result.status == ProbeStatus::Timeout)
            .count();
        facts.set(Fact::QuicBlocked, count(blocked), step);
    }
    let reachable: BTreeSet<IpAddr> = net
        .ports
        .iter()
        .filter(|p| matches!(p.state, PortState::Open | PortState::Closed))
        .map(|p| p.target.address)
        .collect();
    if !reachable.is_empty() {
        let filtered = net
            .ports
            .iter()
            .filter(|p| p.state == PortState::Filtered && reachable.contains(&p.target.address))
            .count();
        facts.set(Fact::PortsFiltered, count(filtered), step);
    }
    if let Some(c) = &net.captive
        && c.verdict != CaptiveVerdict::Undetermined
    {
        facts.set(
            Fact::CaptivePortal,
            Value::Flag(c.verdict == CaptiveVerdict::Portal),
            step,
        );
    }
}

fn flow_report(report: &ScanReport) -> Option<(usize, &FlowTestReport)> {
    steps(report).find_map(|(i, step)| match &step.result {
        Some(StepResult::FlowTest { report }) => Some((i, report)),
        _ => None,
    })
}

fn flow_test(report: &ScanReport, facts: &mut Facts) {
    let Some((i, flow)) = flow_report(report) else {
        return;
    };
    let o = &flow.overall;
    let step = Some(i);
    facts.set(Fact::FlowFlows, Value::Count(u64::from(o.flows)), step);
    facts.set(Fact::FlowDead, Value::Count(u64::from(o.dead)), step);
    if let Some(x) = o.dead_share {
        facts.set(Fact::FlowDeadShare, Value::Share(x), step);
    }
    if let Some(x) = o.consistency {
        facts.set(Fact::FlowConsistency, Value::Share(x), step);
    }
    if let Some(x) = o.p_value {
        facts.set(Fact::FlowPValue, Value::PValue(x), step);
    }
    if let Some(x) = o.loss {
        facts.set(Fact::FlowLoss, Value::Share(x), step);
    }
    facts.set(
        Fact::FlowProtocols,
        Value::Count(u64::from(flow.flow_dependent_groups)),
        step,
    );
    facts.set(
        Fact::FlowAllDeadGroups,
        Value::Count(u64::from(o.all_dead_groups)),
        step,
    );
    facts.set(
        Fact::FlowDependent,
        Value::Flag(o.verdict == GroupVerdict::FlowDependent),
        step,
    );
    facts.set(
        Fact::FlowRandom,
        Value::Flag(o.verdict == GroupVerdict::RandomLoss),
        step,
    );
}

/// The sweeps of the report: (step, probe, trace).
fn traces(report: &ScanReport) -> Vec<(usize, &Probe, &PathTrace)> {
    steps(report)
        .filter_map(|(i, step)| match (&step.step.kind, &step.result) {
            (StepKind::Trace { probe, .. }, Some(StepResult::Trace { trace })) => {
                Some((i, probe, trace))
            }
            _ => None,
        })
        .collect()
}

/// The flows the flow test found dead, as (target, source port).
fn dead_flows(report: &ScanReport) -> BTreeSet<(IpAddr, u16)> {
    let Some((_, flow)) = flow_report(report) else {
        return BTreeSet::new();
    };
    flow.groups
        .iter()
        .flat_map(|g| &g.flows)
        .filter(|f| f.verdict == FlowVerdict::Dead)
        .map(|f| (f.target, f.source_port))
        .collect()
}

fn paths(report: &ScanReport, facts: &mut Facts) {
    let sweeps = traces(report);
    let Some(&(first, ..)) = sweeps.first() else {
        return;
    };
    let beyond = sweeps
        .iter()
        .any(|(_, _, t)| t.analysis.reach_ttl.is_some_and(|ttl| ttl >= 2));
    facts.set(Fact::PathBeyondGateway, Value::Flag(beyond), Some(first));
    let max_of = |f: fn(&PathAnalysis) -> u8| {
        sweeps
            .iter()
            .map(|(i, _, t)| (f(&t.analysis), *i))
            .max_by_key(|(n, _)| *n)
    };
    if let Some((n, i)) = max_of(|a| a.rate_limited_hops) {
        facts.set(Fact::RateLimitedHops, Value::Count(u64::from(n)), Some(i));
    }
    if let Some((n, i)) = max_of(|a| a.silent_hops) {
        facts.set(Fact::SilentHops, Value::Count(u64::from(n)), Some(i));
    }
    // The destination's loss: the sweep with the most probes at the destination (the MTR).
    let at_destination = sweeps
        .iter()
        .filter_map(|(i, _, t)| {
            let a = &t.analysis;
            let loss = a.destination_loss?;
            let sent = a
                .hops
                .iter()
                .find(|h| h.verdict == HopVerdict::Destination)
                .map_or(0, |h| h.sent);
            Some((sent, *i, loss, a.loss_from_ttl))
        })
        .max_by_key(|(sent, ..)| *sent);
    if let Some((_, i, loss, from)) = at_destination {
        facts.set(Fact::DestinationLoss, Value::Share(loss), Some(i));
        if let Some(hop) = from {
            facts.set(Fact::LossFromHop, Value::Hop(hop), Some(i));
        }
    }
    // DNS interception (E5): the DNS sweep reaches "the destination" sooner than the ICMP
    // sweep to the same address. A sweep over a dead flow says nothing about that.
    let dead = dead_flows(report);
    for &(i, probe, trace) in &sweeps {
        let target = trace.flow.target;
        let on_dead_flow = trace
            .flow
            .source_port
            .is_some_and(|p| dead.contains(&(target, p)));
        if !matches!(probe, Probe::Dns { .. }) || on_dead_flow {
            continue;
        }
        let Some(dns_ttl) = trace.analysis.destination_ttl else {
            continue;
        };
        let icmp_ttl = sweeps
            .iter()
            .filter(|(_, p, t)| t.flow.target == target && matches!(p, Probe::IcmpEcho))
            .find_map(|(_, _, t)| t.analysis.destination_ttl);
        if let Some(icmp_ttl) = icmp_ttl
            && icmp_ttl > dns_ttl
        {
            facts.set(
                Fact::DnsHopsShorter,
                Value::Count(u64::from(icmp_ttl - dns_ttl)),
                Some(i),
            );
            facts.set(Fact::DnsAnsweredAtHop, Value::Hop(dns_ttl), Some(i));
        }
    }
}

fn direction(report: &ScanReport, facts: &mut Facts) {
    for (i, step) in steps(report) {
        match &step.result {
            Some(StepResult::DeadFlowPath { path, .. }) => {
                if let Some(hop) = path.comparison.dead_reach {
                    facts.set(Fact::DeadFlowReach, Value::Hop(hop), Some(i));
                }
            }
            Some(StepResult::LossDirection {
                measurement,
                direction,
                ..
            }) => {
                if let Some(r) = measurement.analysis.ratio {
                    facts.set(Fact::RxRatio, Value::Ratio(r), Some(i));
                }
                let (fact, value) = match direction {
                    LossDirection::OnThisComputer => {
                        (Fact::DirectionOnThisComputer, Value::Flag(true))
                    }
                    LossDirection::RepliesLost => (Fact::DirectionRepliesLost, Value::Flag(true)),
                    LossDirection::PathEndsAfter { ttl } => {
                        (Fact::DirectionPathEndsAfter, Value::Hop(*ttl))
                    }
                    LossDirection::BeforeThisComputer => {
                        (Fact::DirectionBeforeThisComputer, Value::Flag(true))
                    }
                    LossDirection::Undetermined => (Fact::DirectionUndetermined, Value::Flag(true)),
                };
                facts.set(fact, value, Some(i));
            }
            _ => {}
        }
    }
}

/// Whole milliseconds, rounded down: the rules' thresholds are whole milliseconds, so `x < 30`
/// holds exactly when `whole_ms(x) < 30` and the findings agree with the speed test's grade.
pub(crate) fn whole_ms(ms: f64) -> u64 {
    ms.max(0.0).floor() as u64
}

/// Reads the facts of a speed test (latency under load, F3; S22, ADR 027). A direction that did
/// not run, or too few answered probes for a comparison, leaves its facts out.
pub fn extract_load(report: &lagtrail_core::speed::SpeedReport) -> Facts {
    use lagtrail_core::speed::grade::{LatencyStats, MIN_ANSWERED};
    let mut facts = Facts::default();
    let idle = report.idle;
    let answered = |s: &LatencyStats| s.sent - s.lost;
    if answered(&idle) >= MIN_ANSWERED {
        if let Some(v) = idle.p50_ms {
            facts.set(Fact::LoadIdleRtt, Value::Millis(whole_ms(v)), None);
        }
        facts.set(Fact::LoadIdleLoss, Value::Share(idle.loss()), None);
    }
    let mut loaded_sent = 0u32;
    let mut loaded_lost = 0u32;
    for (phase, increase, rate) in [
        (
            report.download.as_ref(),
            Fact::LoadDownIncrease,
            Fact::LoadDownRate,
        ),
        (
            report.upload.as_ref(),
            Fact::LoadUpIncrease,
            Fact::LoadUpRate,
        ),
    ] {
        let Some(phase) = phase else { continue };
        loaded_sent += phase.latency.sent;
        loaded_lost += phase.latency.lost;
        if let Some(v) = phase.increase_ms {
            facts.set(increase, Value::Millis(whole_ms(v)), None);
        }
        if let Some(bps) = phase.bps {
            facts.set(rate, Value::Mbps(bps / 1e6), None);
        }
    }
    if let Some(v) = report.increase_ms {
        facts.set(Fact::LoadIncrease, Value::Millis(whole_ms(v)), None);
    }
    if loaded_sent > 0 {
        facts.set(
            Fact::LoadAnswered,
            Value::Count(u64::from(loaded_sent - loaded_lost)),
            None,
        );
        facts.set(
            Fact::LoadLoss,
            Value::Share(f64::from(loaded_lost) / f64::from(loaded_sent)),
            None,
        );
    }
    facts
}
