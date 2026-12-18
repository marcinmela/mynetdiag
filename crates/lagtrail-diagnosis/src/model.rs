//! What a diagnosis says: findings with an evidence level, the path segments they blame or
//! clear, what to do next, and the evidence behind each one (DESIGN §8.1, §8.3).

use serde::{Deserialize, Serialize};

use crate::facts::{Fact, Facts, Value};

/// How sure a finding is (DESIGN §8.3), from the strongest down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Direct, repeatable measurement, robust against the known false alarms.
    Certain,
    /// Several independent tests point to the same thing.
    Strong,
    /// A single test, or an interpretation.
    Circumstantial,
    /// Physically impossible to tell from this computer.
    CannotDetermine,
}

/// A segment of the path from this computer to a service (DESIGN §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Segment {
    Computer,
    /// Wi-Fi or cable between the computer and the router.
    LocalLink,
    /// The router's LAN side: answering, forwarding.
    RouterLan,
    /// The router's WAN side and its NAT.
    RouterWanNat,
    Isp,
    Internet,
    /// Services such as DNS resolvers (DESIGN §8.1's `dns_service`).
    Services,
}

impl Segment {
    pub const ALL: [Segment; 7] = [
        Segment::Computer,
        Segment::LocalLink,
        Segment::RouterLan,
        Segment::RouterWanNat,
        Segment::Isp,
        Segment::Internet,
        Segment::Services,
    ];
}

/// What kind of statement a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Something is wrong.
    Problem,
    /// Where or in which direction a problem sits.
    Location,
    /// A neutral observation that is **not** a fault, kept so nobody reads it as one
    /// (DESIGN §8.4: rate limits, silent hops, filtered ICMP).
    Note,
    /// Something about the measurement itself (a blocked permission, an incomplete run).
    Warning,
    /// Nothing wrong was found.
    Healthy,
}

/// Steps of the decision tree (DESIGN §8.2), in the order the engine walks them. A finding
/// that [`FindingId::stops`] ends the walk after its stage: later tests would only repeat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Is the run usable at all (network change, no fingerprint, watchdog)?
    Run,
    /// Permission blocks (A10).
    Permissions,
    /// Interface, address and gateway (A1).
    Local,
    /// Gateway reachable and stable (C1, C2)?
    Gateway,
    /// Internet reachable over several targets (F1, D1)?
    Internet,
    /// Partly: flow-dependent or random loss (D3, D4, D5, D2)?
    Loss,
    /// Does latency or loss grow under load (F3, from a speed test; S22)?
    Load,
    /// DNS (E1, E5; with the Full diagnostics E2–E8 and C7).
    Dns,
    /// Services slow or filtered (F5, F6, F7, D7; the Full diagnostics, S21).
    Services,
    /// The radio segment (B2, B3, B5, B6; S20). After the path stages, so a weak signal is the
    /// main finding only when nothing else is wrong.
    Radio,
    /// Nothing found.
    Verdict,
}

impl Stage {
    pub const ALL: [Stage; 11] = [
        Stage::Run,
        Stage::Permissions,
        Stage::Local,
        Stage::Gateway,
        Stage::Internet,
        Stage::Loss,
        Stage::Load,
        Stage::Dns,
        Stage::Services,
        Stage::Radio,
        Stage::Verdict,
    ];
}

/// Every finding the engine can make. Each has its own messages in `findings.ftl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingId {
    // Run
    RunInvalidated,
    NoMeasurements,
    RunIncomplete,
    WatchdogFired,
    // Permissions
    LocalNetworkBlocked,
    ProbesBlocked,
    // Local
    NoConnection,
    ThroughVpn,
    // Gateway
    GatewayUnreachable,
    GatewayLoss,
    GatewayIgnoresPing,
    // Internet
    InternetUnreachable,
    TrafficRestricted,
    IcmpFiltered,
    // Loss
    FlowDependentLoss,
    LossOnThisComputer,
    RepliesLost,
    PathEndsAfterHop,
    LossBeforeThisComputer,
    DirectionUndetermined,
    RouterOrIsp,
    IcmpSplitIntoFlows,
    RandomLoss,
    LossStartsAtHop,
    HopRateLimited,
    SilentHops,
    // Load (S22)
    Bufferbloat,
    LossUnderLoad,
    LowLatencyUnderLoad,
    LoadNotMeasured,
    // DNS
    SystemDnsFailing,
    OneDnsServerFailing,
    DnsBlocked,
    DnsIntercepted,
    // DNS: the extended tests of the Full diagnostics (E2–E8, S21)
    DnsPlainBlocked,
    DnsEncryptedBlocked,
    DnsRedirected,
    NxdomainRewritten,
    DnsAnswersLate,
    DnsUncachedSlow,
    DnsLargeAnswersLost,
    DnsTcpFallbackBroken,
    DnssecNotValidated,
    // The extended network tests of the Full diagnostics (C5–C7, D7, D9, F5–F7, G4, S21)
    CaptivePortal,
    Ipv6Broken,
    Ipv6Slower,
    Cgnat,
    DoubleNat,
    RouterDnsSlow,
    RouterDnsFailing,
    TlsIntercepted,
    PmtuBlackHole,
    QuicBlocked,
    PortsBlocked,
    // Radio (S20)
    WeakWifiSignal,
    LossOnWifiLink,
    SlowWifiLink,
    WifiPowerSave,
    WifiRoamedDuringRun,
    // Verdict
    NoProblemFound,
}

impl FindingId {
    pub const ALL: [FindingId; 60] = [
        FindingId::RunInvalidated,
        FindingId::NoMeasurements,
        FindingId::RunIncomplete,
        FindingId::WatchdogFired,
        FindingId::LocalNetworkBlocked,
        FindingId::ProbesBlocked,
        FindingId::NoConnection,
        FindingId::ThroughVpn,
        FindingId::GatewayUnreachable,
        FindingId::GatewayLoss,
        FindingId::GatewayIgnoresPing,
        FindingId::InternetUnreachable,
        FindingId::TrafficRestricted,
        FindingId::IcmpFiltered,
        FindingId::FlowDependentLoss,
        FindingId::LossOnThisComputer,
        FindingId::RepliesLost,
        FindingId::PathEndsAfterHop,
        FindingId::LossBeforeThisComputer,
        FindingId::DirectionUndetermined,
        FindingId::RouterOrIsp,
        FindingId::IcmpSplitIntoFlows,
        FindingId::RandomLoss,
        FindingId::LossStartsAtHop,
        FindingId::HopRateLimited,
        FindingId::SilentHops,
        FindingId::Bufferbloat,
        FindingId::LossUnderLoad,
        FindingId::LowLatencyUnderLoad,
        FindingId::LoadNotMeasured,
        FindingId::SystemDnsFailing,
        FindingId::OneDnsServerFailing,
        FindingId::DnsBlocked,
        FindingId::DnsIntercepted,
        FindingId::DnsPlainBlocked,
        FindingId::DnsEncryptedBlocked,
        FindingId::DnsRedirected,
        FindingId::NxdomainRewritten,
        FindingId::DnsAnswersLate,
        FindingId::DnsUncachedSlow,
        FindingId::DnsLargeAnswersLost,
        FindingId::DnsTcpFallbackBroken,
        FindingId::DnssecNotValidated,
        FindingId::CaptivePortal,
        FindingId::Ipv6Broken,
        FindingId::Ipv6Slower,
        FindingId::Cgnat,
        FindingId::DoubleNat,
        FindingId::RouterDnsSlow,
        FindingId::RouterDnsFailing,
        FindingId::TlsIntercepted,
        FindingId::PmtuBlackHole,
        FindingId::QuicBlocked,
        FindingId::PortsBlocked,
        FindingId::WeakWifiSignal,
        FindingId::LossOnWifiLink,
        FindingId::SlowWifiLink,
        FindingId::WifiPowerSave,
        FindingId::WifiRoamedDuringRun,
        FindingId::NoProblemFound,
    ];

    /// The step of the decision tree the finding belongs to.
    pub fn stage(self) -> Stage {
        use FindingId::*;
        match self {
            RunInvalidated | NoMeasurements | RunIncomplete | WatchdogFired => Stage::Run,
            LocalNetworkBlocked | ProbesBlocked => Stage::Permissions,
            NoConnection | ThroughVpn => Stage::Local,
            GatewayUnreachable | GatewayLoss | GatewayIgnoresPing => Stage::Gateway,
            InternetUnreachable | TrafficRestricted | IcmpFiltered | CaptivePortal | Ipv6Broken
            | Ipv6Slower | Cgnat | DoubleNat => Stage::Internet,
            FlowDependentLoss
            | LossOnThisComputer
            | RepliesLost
            | PathEndsAfterHop
            | LossBeforeThisComputer
            | DirectionUndetermined
            | RouterOrIsp
            | IcmpSplitIntoFlows
            | RandomLoss
            | LossStartsAtHop
            | HopRateLimited
            | SilentHops => Stage::Loss,
            SystemDnsFailing | OneDnsServerFailing | DnsBlocked | DnsIntercepted
            | DnsPlainBlocked | DnsEncryptedBlocked | DnsRedirected | NxdomainRewritten
            | DnsAnswersLate | DnsUncachedSlow | DnsLargeAnswersLost | DnsTcpFallbackBroken
            | DnssecNotValidated | RouterDnsSlow | RouterDnsFailing => Stage::Dns,
            TlsIntercepted | PmtuBlackHole | QuicBlocked | PortsBlocked => Stage::Services,
            WeakWifiSignal | LossOnWifiLink | SlowWifiLink | WifiPowerSave
            | WifiRoamedDuringRun => Stage::Radio,
            Bufferbloat | LossUnderLoad | LowLatencyUnderLoad | LoadNotMeasured => Stage::Load,
            NoProblemFound => Stage::Verdict,
        }
    }

    pub fn kind(self) -> Kind {
        use FindingId::*;
        match self {
            RunInvalidated
            | NoMeasurements
            | RunIncomplete
            | WatchdogFired
            | LocalNetworkBlocked
            | ProbesBlocked
            | DirectionUndetermined
            | LoadNotMeasured => Kind::Warning,
            ThroughVpn | GatewayIgnoresPing | IcmpFiltered | IcmpSplitIntoFlows
            | HopRateLimited | SilentHops | DnsEncryptedBlocked | DnssecNotValidated
            | Ipv6Slower | Cgnat | DoubleNat | QuicBlocked | PortsBlocked | WifiPowerSave
            | WifiRoamedDuringRun | SlowWifiLink => Kind::Note,
            LossOnThisComputer
            | RepliesLost
            | PathEndsAfterHop
            | LossBeforeThisComputer
            | RouterOrIsp
            | LossStartsAtHop
            | LossOnWifiLink => Kind::Location,
            NoConnection | GatewayUnreachable | GatewayLoss | InternetUnreachable
            | TrafficRestricted | FlowDependentLoss | RandomLoss | SystemDnsFailing
            | OneDnsServerFailing | DnsBlocked | DnsIntercepted | DnsPlainBlocked
            | DnsRedirected | NxdomainRewritten | DnsAnswersLate | DnsUncachedSlow
            | DnsLargeAnswersLost | DnsTcpFallbackBroken | CaptivePortal | Ipv6Broken
            | RouterDnsSlow | RouterDnsFailing | TlsIntercepted | PmtuBlackHole
            | WeakWifiSignal | Bufferbloat | LossUnderLoad => Kind::Problem,
            NoProblemFound | LowLatencyUnderLoad => Kind::Healthy,
        }
    }

    /// The walk of the decision tree ends after this finding's stage: the run cannot be used
    /// (network change, nothing measured), or a later test cannot add anything (no
    /// connection, no gateway, no internet).
    pub fn stops(self) -> bool {
        matches!(
            self,
            FindingId::RunInvalidated
                | FindingId::NoMeasurements
                | FindingId::NoConnection
                | FindingId::GatewayUnreachable
                | FindingId::InternetUnreachable
        )
    }

    /// The highest level later problems and locations may have while this finding stands: a
    /// probe the watchdog had to stop, or a run cut short, makes nothing certain (§8.4).
    pub fn caps_level(self) -> Option<Level> {
        match self {
            FindingId::WatchdogFired | FindingId::RunIncomplete => Some(Level::Strong),
            _ => None,
        }
    }
}

/// A next step the user (or a later stage of the app) can take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Next {
    /// Run the scan again on a stable network.
    RepeatScan,
    /// Grant the Local Network permission (macOS).
    GrantLocalNetwork,
    /// Let this user open ICMP sockets (Linux `ping_group_range`).
    AllowIcmp,
    /// Check the cable, the Wi-Fi connection and DHCP.
    CheckConnection,
    /// Compare with a cable instead of Wi-Fi (experiment).
    TryCable,
    /// Restart the router, after saving the evidence (experiment).
    RestartRouter,
    /// Connect the computer to the ISP without the router (experiment).
    BypassRouter,
    /// Compare with another network, e.g. a phone hotspot (experiment).
    TryOtherNetwork,
    /// Check the firewall, VPN and security software on this computer.
    CheckThisComputer,
    /// Report to the ISP with the evidence.
    ContactIsp,
    /// Open a web page and log in to the network (captive portal).
    LogInToNetwork,
    /// Use another DNS server.
    ChangeDnsServer,
    /// Use encrypted DNS (DNS over HTTPS or TLS) in the system or the browser (S21).
    UseEncryptedDns,
    /// Measure latency under load (F3, not part of the Quick scan).
    CheckBufferbloat,
    /// Turn on smart queue management (SQM: fq_codel, CAKE) on the router, set a little below
    /// the line's speed (S22).
    EnableSqm,
    /// Repeat the speed test while nothing else uses the connection (S22).
    RepeatSpeedTest,
    /// Keep watching with monitors.
    EnableMonitoring,
    /// Move closer to the router or the access point, or move it (S20).
    MoveCloser,
    /// Look at the Wi-Fi tab: another channel or band (S20).
    CheckWifiChannel,
}

impl Next {
    pub const ALL: [Next; 19] = [
        Next::RepeatScan,
        Next::GrantLocalNetwork,
        Next::AllowIcmp,
        Next::CheckConnection,
        Next::TryCable,
        Next::RestartRouter,
        Next::BypassRouter,
        Next::TryOtherNetwork,
        Next::CheckThisComputer,
        Next::ContactIsp,
        Next::LogInToNetwork,
        Next::ChangeDnsServer,
        Next::UseEncryptedDns,
        Next::CheckBufferbloat,
        Next::EnableSqm,
        Next::RepeatSpeedTest,
        Next::EnableMonitoring,
        Next::MoveCloser,
        Next::CheckWifiChannel,
    ];
}

/// One piece of evidence: a fact and its value, and the step of the report it comes from
/// (DESIGN §8.3, "Why do we think so?").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub fact: Fact,
    pub value: Value,
    /// Index into `ScanReport::steps`, when the fact comes from one step.
    pub step: Option<usize>,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub kind: Kind,
    pub level: Level,
    /// Segments that may be at fault.
    pub suspects: Vec<Segment>,
    /// Segments the evidence clears (e.g. DNS when DNS is only a symptom).
    pub cleared: Vec<Segment>,
    pub next: Vec<Next>,
    /// "Why do we think so?": the facts the rule checked, and the ones it shows.
    pub evidence: Vec<Evidence>,
    /// Index of the rule in [`crate::rules::RULES`] that made the finding.
    pub rule: usize,
}

impl Finding {
    /// The value of `fact` among the evidence.
    pub fn evidence_value(&self, fact: Fact) -> Option<Value> {
        self.evidence
            .iter()
            .find(|e| e.fact == fact)
            .map(|e| e.value)
    }
}

/// What a segment is, according to the findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "level", rename_all = "snake_case")]
pub enum SegmentState {
    /// A problem or location finding blames it, at this level (the strongest one).
    Suspect(Level),
    /// The evidence clears it.
    Cleared,
    /// Nothing points at it.
    NotImplicated,
}

/// The result of [`crate::diagnose`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnosis {
    /// In the order of the decision tree.
    pub findings: Vec<Finding>,
    /// The finding to show first: the first problem, or the healthy verdict.
    pub main: Option<usize>,
    /// Every fact read from the report.
    pub facts: Facts,
}

impl Diagnosis {
    pub fn main_finding(&self) -> Option<&Finding> {
        self.main.map(|i| &self.findings[i])
    }

    pub fn finding(&self, id: FindingId) -> Option<&Finding> {
        self.findings.iter().find(|f| f.id == id)
    }

    /// Every segment and what the findings say about it (for the Diagnostics tab, S13).
    pub fn segments(&self) -> Vec<(Segment, SegmentState)> {
        Segment::ALL
            .iter()
            .map(|&segment| {
                let blamed = self
                    .findings
                    .iter()
                    .filter(|f| matches!(f.kind, Kind::Problem | Kind::Location))
                    .filter(|f| f.suspects.contains(&segment))
                    .map(|f| f.level)
                    .min();
                let state = match blamed {
                    Some(level) => SegmentState::Suspect(level),
                    None if self.findings.iter().any(|f| f.cleared.contains(&segment)) => {
                        SegmentState::Cleared
                    }
                    None => SegmentState::NotImplicated,
                };
                (segment, state)
            })
            .collect()
    }
}
