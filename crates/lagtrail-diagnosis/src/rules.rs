//! The rules (DESIGN §8.1), as data in a small Rust DSL (ADR 014).
//!
//! A [`Rule`] is the pseudocode of DESIGN §8.1 written as a `static`: conditions on facts
//! (`when`), and a conclusion (the finding, its level, the segments it blames and clears, what
//! to do next). The compiler checks every fact and finding name, the Fluent ids stay literal
//! (ADR 001), and no parser is needed.
//!
//! **Order matters.** The engine walks the decision tree's stages in order (DESIGN §8.2) and,
//! within a stage, the rules in table order. For each finding the **first** rule whose
//! conditions hold wins, so the rules of one finding form a ladder from the strongest level
//! down: a smaller sample or a weaker test falls through to a weaker rule (§8.4 "sample too
//! small": the level is never raised on thin evidence).
//!
//! Example, the flow-dependent loss of DESIGN §8.1:
//!
//! ```text
//! Rule {
//!     finding: FlowDependentLoss,
//!     when: &[True(FlowDependent), AtLeast(FlowDead, 1.0),
//!             Between(FlowDeadShare, 0.15, 0.85),
//!             AtLeast(FlowConsistency, 0.9), AtLeast(FlowProtocols, 2.0),
//!             Below(FlowPValue, 1e-6), AtLeast(FlowFlows, 16.0),
//!             NotTrue(DirectionOnThisComputer)],
//!     level: Certain,
//!     suspects: &[RouterWanNat, Isp],
//!     cleared: &[Services],             // DNS is a symptom
//!     next: &[BypassRouter, RestartRouter, ContactIsp],
//!     ..
//! }
//! ```

use serde::Serialize;

use crate::facts::{Fact, Facts};
use crate::model::{FindingId, Level, Next, Segment};

/// A condition on the facts, or on findings already made.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
pub enum Cond {
    /// The fact is a flag and true.
    True(Fact),
    /// The fact is a flag and false (a missing fact is not false).
    False(Fact),
    /// The fact is missing, or a flag that is false.
    NotTrue(Fact),
    /// The fact is at least the value.
    AtLeast(Fact, f64),
    /// The fact is at most the value.
    AtMost(Fact, f64),
    /// The fact is below the value.
    Below(Fact, f64),
    /// The fact lies within the closed range.
    Between(Fact, f64, f64),
    /// An earlier rule made this finding.
    Found(FindingId),
    /// No problem has been found so far.
    NoProblem,
}

impl Cond {
    /// The fact the condition reads, if any.
    pub fn fact(self) -> Option<Fact> {
        match self {
            Cond::True(f)
            | Cond::False(f)
            | Cond::NotTrue(f)
            | Cond::AtLeast(f, _)
            | Cond::AtMost(f, _)
            | Cond::Below(f, _)
            | Cond::Between(f, _, _) => Some(f),
            Cond::Found(_) | Cond::NoProblem => None,
        }
    }

    /// Whether the condition holds. Every numeric test is false on a missing fact: what was not
    /// measured is not evidence (DESIGN §5.3).
    pub fn holds(self, facts: &Facts, found: &dyn Fn(FindingId) -> bool, problem: bool) -> bool {
        let num = |f: Fact| facts.value(f).map(|v| v.number());
        match self {
            Cond::True(f) => num(f) == Some(1.0),
            Cond::False(f) => num(f) == Some(0.0),
            Cond::NotTrue(f) => num(f) != Some(1.0),
            Cond::AtLeast(f, x) => num(f).is_some_and(|v| v >= x),
            Cond::AtMost(f, x) => num(f).is_some_and(|v| v <= x),
            Cond::Below(f, x) => num(f).is_some_and(|v| v < x),
            Cond::Between(f, lo, hi) => num(f).is_some_and(|v| v >= lo && v <= hi),
            Cond::Found(id) => found(id),
            Cond::NoProblem => !problem,
        }
    }
}

/// A rule: when every condition holds, make the finding.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Rule {
    pub finding: FindingId,
    pub when: &'static [Cond],
    pub level: Level,
    pub suspects: &'static [Segment],
    pub cleared: &'static [Segment],
    pub next: &'static [Next],
    /// Facts shown in "Why do we think so?" besides those of the conditions.
    pub show: &'static [Fact],
}

use Cond::*;
use Fact::*;
use FindingId as F;
use Level::*;
use Next as N;
use Segment as S;

const NONE: &[Segment] = &[];

/// The weak-signal thresholds of `lagtrail_core::wifi` (DESIGN §7 B2), as the rules compare.
const WEAK_RSSI: f64 = lagtrail_core::wifi::WEAK_RSSI_DBM as f64;
const WEAK_SNR: f64 = lagtrail_core::wifi::WEAK_SNR_DB as f64;

/// A rule with no suspects, cleared segments, next steps or extra evidence.
const fn rule(finding: FindingId, when: &'static [Cond], level: Level) -> Rule {
    Rule {
        finding,
        when,
        level,
        suspects: NONE,
        cleared: NONE,
        next: &[],
        show: &[],
    }
}

/// The flow-dependent loss conditions of DESIGN §8.1, at the certain level.
const FLOW_CERTAIN: [Cond; 7] = [
    True(FlowDependent),
    AtLeast(FlowDead, 1.0),
    Between(FlowDeadShare, 0.15, 0.85),
    AtLeast(FlowConsistency, 0.9),
    AtLeast(FlowProtocols, 2.0),
    Below(FlowPValue, 1e-6),
    // Sample size (§8.4): a certain finding needs at least 16 flows with a verdict.
    AtLeast(FlowFlows, 16.0),
];

const FLOW_SHOW: &[Fact] = &[FlowDead, FlowFlows, FlowLoss, SystemDnsLoss];
const FLOW_NEXT: &[Next] = &[N::BypassRouter, N::RestartRouter, N::ContactIsp];

/// Every rule, in the order the engine tries them (see the module documentation).
pub static RULES: &[Rule] = &[
    // --- Run: is the run usable? -------------------------------------------------------------
    Rule {
        next: &[N::RepeatScan],
        ..rule(F::RunInvalidated, &[True(RunInvalidated)], Certain)
    },
    Rule {
        next: &[N::RepeatScan],
        ..rule(F::NoMeasurements, &[True(NoFingerprint)], Certain)
    },
    Rule {
        next: &[N::RepeatScan],
        ..rule(F::RunIncomplete, &[True(RunIncomplete)], Certain)
    },
    Rule {
        next: &[N::RepeatScan],
        ..rule(F::WatchdogFired, &[AtLeast(WatchdogOverruns, 1.0)], Certain)
    },
    // --- Permissions (A10): blocked tests are marked, not counted as failures -----------------
    Rule {
        next: &[N::GrantLocalNetwork],
        show: &[GatewaySkippedForPermission],
        ..rule(F::LocalNetworkBlocked, &[True(LocalNetworkDenied)], Certain)
    },
    Rule {
        next: &[N::AllowIcmp],
        ..rule(F::ProbesBlocked, &[AtLeast(ProbesBlocked, 1.0)], Certain)
    },
    // --- Local connection (A1) ----------------------------------------------------------------
    Rule {
        suspects: &[S::Computer, S::LocalLink],
        next: &[N::CheckConnection],
        ..rule(F::NoConnection, &[False(HasInterface)], Certain)
    },
    Rule {
        suspects: &[S::Computer, S::LocalLink],
        next: &[N::CheckConnection],
        ..rule(
            F::NoConnection,
            &[False(HasGateway), AtMost(InternetTargetsReached, 0.0)],
            Certain,
        )
    },
    rule(F::ThroughVpn, &[True(VpnFullTunnel)], Certain),
    // --- Gateway (C1, C2) ---------------------------------------------------------------------
    Rule {
        suspects: &[S::LocalLink, S::RouterLan],
        next: &[N::CheckConnection, N::RestartRouter],
        show: &[GatewaySent],
        ..rule(
            F::GatewayUnreachable,
            &[
                AtLeast(GatewaySent, 5.0),
                AtMost(GatewayAnswered, 0.0),
                AtMost(InternetTargetsReached, 0.0),
            ],
            Strong,
        )
    },
    // A router that ignores pings while the internet works is not a fault.
    rule(
        F::GatewayIgnoresPing,
        &[
            AtLeast(GatewaySent, 5.0),
            AtMost(GatewayAnswered, 0.0),
            AtLeast(InternetTargetsReached, 1.0),
        ],
        Strong,
    ),
    // Ten pings are a small sample: half lost is strong, a third circumstantial, less nothing.
    Rule {
        suspects: &[S::LocalLink, S::RouterLan],
        next: &[N::TryCable, N::EnableMonitoring],
        show: &[GatewaySent, GatewayAnswered],
        ..rule(
            F::GatewayLoss,
            &[
                AtLeast(GatewaySent, 10.0),
                AtLeast(GatewayAnswered, 1.0),
                AtLeast(GatewayLoss, 0.5),
            ],
            Strong,
        )
    },
    Rule {
        suspects: &[S::LocalLink, S::RouterLan],
        next: &[N::TryCable, N::EnableMonitoring],
        show: &[GatewaySent, GatewayAnswered],
        ..rule(
            F::GatewayLoss,
            &[
                AtLeast(GatewaySent, 10.0),
                AtLeast(GatewayAnswered, 1.0),
                AtLeast(GatewayLoss, 0.3),
            ],
            Circumstantial,
        )
    },
    // --- Internet (F1, D1) --------------------------------------------------------------------
    // Nothing answers, but a router beyond the gateway does: further inside the ISP.
    // G4 (S21): the connectivity check gets a login page instead of its own answer. First in
    // its stage, so it becomes the main finding before the restrictions it explains.
    Rule {
        suspects: &[S::RouterLan],
        next: &[N::LogInToNetwork],
        ..rule(F::CaptivePortal, &[True(CaptivePortal)], Certain)
    },
    Rule {
        suspects: &[S::Isp, S::Internet],
        next: &[N::ContactIsp, N::TryOtherNetwork],
        show: &[InternetTargets],
        ..rule(
            F::InternetUnreachable,
            &[
                AtLeast(InternetTargets, 2.0),
                AtMost(InternetTargetsReached, 0.0),
                True(PathBeyondGateway),
            ],
            Strong,
        )
    },
    // Nothing answers beyond the gateway: the router's WAN side, its NAT, or the ISP.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::RestartRouter, N::BypassRouter, N::ContactIsp],
        show: &[InternetTargets, PathBeyondGateway],
        ..rule(
            F::InternetUnreachable,
            &[
                AtLeast(InternetTargets, 2.0),
                AtMost(InternetTargetsReached, 0.0),
            ],
            Strong,
        )
    },
    // DNS works, but HTTPS connections are refused and nothing else completes: a captive
    // portal or a firewall. Captive-portal detection proper (G4) is not part of the Quick scan.
    Rule {
        next: &[N::LogInToNetwork, N::TryOtherNetwork],
        show: &[IcmpSilentTargets, PublicDnsAnswered],
        ..rule(
            F::TrafficRestricted,
            &[
                AtMost(TcpAnswered, 0.0),
                AtLeast(TcpRefused, 3.0),
                AtLeast(PublicDnsAnswered, 1.0),
            ],
            Circumstantial,
        )
    },
    // §8.4: ICMP blocked to a target that answers TCP or DNS. The target is reachable.
    Rule {
        show: &[IcmpSilentTargets],
        ..rule(
            F::IcmpFiltered,
            &[AtLeast(IcmpFilteredTargets, 1.0)],
            Strong,
        )
    },
    // --- Loss (D3, then D4 and D5; or D2 for random loss) ----------------------------------------
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        cleared: &[S::Services],
        next: FLOW_NEXT,
        show: FLOW_SHOW,
        ..rule(
            F::FlowDependentLoss,
            &[
                FLOW_CERTAIN[0],
                FLOW_CERTAIN[1],
                FLOW_CERTAIN[2],
                FLOW_CERTAIN[3],
                FLOW_CERTAIN[4],
                FLOW_CERTAIN[5],
                FLOW_CERTAIN[6],
                NotTrue(DirectionOnThisComputer),
            ],
            Certain,
        )
    },
    Rule {
        suspects: &[S::Computer],
        cleared: &[S::Services],
        next: &[N::CheckThisComputer],
        show: FLOW_SHOW,
        ..rule(
            F::FlowDependentLoss,
            &[
                FLOW_CERTAIN[0],
                FLOW_CERTAIN[1],
                FLOW_CERTAIN[2],
                FLOW_CERTAIN[3],
                FLOW_CERTAIN[4],
                FLOW_CERTAIN[5],
                FLOW_CERTAIN[6],
                True(DirectionOnThisComputer),
            ],
            Certain,
        )
    },
    // Strong: the statistical test alone is decisive, but one protocol, a smaller sample or a
    // share of dead flows outside the usual band.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        cleared: &[S::Services],
        next: FLOW_NEXT,
        show: &[
            FlowDeadShare,
            FlowConsistency,
            FlowProtocols,
            FlowDead,
            FlowFlows,
        ],
        ..rule(
            F::FlowDependentLoss,
            &[
                True(FlowDependent),
                AtLeast(FlowDead, 1.0),
                Below(FlowPValue, 1e-6),
                NotTrue(DirectionOnThisComputer),
            ],
            Strong,
        )
    },
    Rule {
        suspects: &[S::Computer],
        cleared: &[S::Services],
        next: &[N::CheckThisComputer],
        show: &[FlowDeadShare, FlowProtocols, FlowDead, FlowFlows],
        ..rule(
            F::FlowDependentLoss,
            &[
                True(FlowDependent),
                AtLeast(FlowDead, 1.0),
                Below(FlowPValue, 1e-6),
                True(DirectionOnThisComputer),
            ],
            Strong,
        )
    },
    // Circumstantial: flow-dependent at the flow test's own threshold (p < 10⁻³).
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::RepeatScan, N::EnableMonitoring],
        show: &[FlowDeadShare, FlowFlows],
        ..rule(
            F::FlowDependentLoss,
            &[
                True(FlowDependent),
                AtLeast(FlowDead, 1.0),
                Below(FlowPValue, 1e-3),
            ],
            Circumstantial,
        )
    },
    // The loss direction (D5 with D4, ADR 011). Only `on_this_computer` is more than
    // circumstantial: beyond the computer the counters cannot tell requests from replies.
    Rule {
        suspects: &[S::Computer],
        next: &[N::CheckThisComputer],
        show: &[RxRatio],
        ..rule(
            F::LossOnThisComputer,
            &[Found(F::FlowDependentLoss), True(DirectionOnThisComputer)],
            Strong,
        )
    },
    Rule {
        show: &[RxRatio, DeadFlowReach],
        ..rule(
            F::RepliesLost,
            &[Found(F::FlowDependentLoss), True(DirectionRepliesLost)],
            Circumstantial,
        )
    },
    Rule {
        show: &[RxRatio, DeadFlowReach],
        ..rule(
            F::PathEndsAfterHop,
            &[
                Found(F::FlowDependentLoss),
                AtLeast(DirectionPathEndsAfter, 1.0),
            ],
            Circumstantial,
        )
    },
    Rule {
        show: &[RxRatio],
        ..rule(
            F::LossBeforeThisComputer,
            &[
                Found(F::FlowDependentLoss),
                True(DirectionBeforeThisComputer),
            ],
            Circumstantial,
        )
    },
    rule(
        F::DirectionUndetermined,
        &[Found(F::FlowDependentLoss), True(DirectionUndetermined)],
        CannotDetermine,
    ),
    // DESIGN §8.5: the honest limit. Without bypassing the router, its NAT and the ISP look
    // the same from here.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::BypassRouter, N::RestartRouter],
        show: &[DeadFlowReach, FlowProtocols],
        ..rule(
            F::RouterOrIsp,
            &[
                Found(F::FlowDependentLoss),
                NotTrue(DirectionOnThisComputer),
            ],
            CannotDetermine,
        )
    },
    // §8.4: ping always lost to one address and always answered by others is the same
    // flow-dependent loss (ICMP is split into flows too), not a server that is down.
    Rule {
        show: &[InternetTargets],
        ..rule(
            F::IcmpSplitIntoFlows,
            &[Found(F::FlowDependentLoss), AtLeast(IcmpSilentTargets, 1.0)],
            Strong,
        )
    },
    // Random loss: the flow test sees loss without flow dependence. With the MTR seeing the
    // destination lose answers too, two independent tests agree.
    Rule {
        next: &[N::CheckBufferbloat, N::EnableMonitoring],
        show: &[FlowLoss, InternetLoss],
        ..rule(
            F::RandomLoss,
            &[
                True(FlowRandom),
                Between(DestinationLoss, 0.01, 0.99),
                NotTrue(FlowDependent),
            ],
            Strong,
        )
    },
    Rule {
        next: &[N::CheckBufferbloat, N::EnableMonitoring],
        show: &[FlowLoss, InternetLoss, DestinationLoss],
        ..rule(F::RandomLoss, &[True(FlowRandom)], Circumstantial)
    },
    Rule {
        next: &[N::EnableMonitoring],
        show: &[DestinationLoss],
        ..rule(
            F::RandomLoss,
            &[
                AtLeast(InternetSent, 30.0),
                AtLeast(InternetLoss, 0.05),
                NotTrue(FlowDependent),
            ],
            Circumstantial,
        )
    },
    // Where the random loss starts (D2): at the first hop it is the local link or the router;
    // at the second, the router's WAN link or the ISP; further on, inside the ISP or beyond.
    Rule {
        suspects: &[S::LocalLink, S::RouterLan],
        next: &[N::TryCable],
        ..rule(
            F::LossStartsAtHop,
            &[Found(F::RandomLoss), AtMost(LossFromHop, 1.0)],
            Circumstantial,
        )
    },
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::BypassRouter, N::ContactIsp],
        ..rule(
            F::LossStartsAtHop,
            &[Found(F::RandomLoss), Between(LossFromHop, 2.0, 2.0)],
            Circumstantial,
        )
    },
    Rule {
        suspects: &[S::Isp, S::Internet],
        next: &[N::ContactIsp],
        ..rule(
            F::LossStartsAtHop,
            &[Found(F::RandomLoss), AtLeast(LossFromHop, 3.0)],
            Circumstantial,
        )
    },
    // §8.4: a hop that limits its ICMP answers, or never answers, is not loss.
    rule(F::HopRateLimited, &[AtLeast(RateLimitedHops, 1.0)], Strong),
    rule(F::SilentHops, &[AtLeast(SilentHops, 1.0)], Strong),
    // --- Load (F3, from a speed test; S22, ADR 027) --------------------------------------------
    // Latency added under load, with the grade thresholds of `lagtrail_core::speed::grade`:
    // from D (200 ms) the queue is a problem whatever else is going on; C (60 ms) is felt in
    // calls and games. Twenty answered probes under load are enough for a median; ten are thin.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::EnableSqm, N::RepeatSpeedTest],
        show: &[
            LoadIdleRtt,
            LoadDownIncrease,
            LoadUpIncrease,
            LoadDownRate,
            LoadUpRate,
        ],
        ..rule(
            F::Bufferbloat,
            &[AtLeast(LoadIncrease, 200.0), AtLeast(LoadAnswered, 20.0)],
            Strong,
        )
    },
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::EnableSqm, N::RepeatSpeedTest],
        show: &[LoadIdleRtt, LoadDownIncrease, LoadUpIncrease],
        ..rule(
            F::Bufferbloat,
            &[AtLeast(LoadIncrease, 60.0), AtLeast(LoadAnswered, 10.0)],
            Circumstantial,
        )
    },
    // DESIGN §8.2: loss that appears only under load is congestion (a queue that overflows),
    // not random loss on the line.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::EnableSqm, N::ContactIsp],
        show: &[LoadAnswered, LoadIncrease],
        ..rule(
            F::LossUnderLoad,
            &[
                AtLeast(LoadLoss, 0.05),
                AtMost(LoadIdleLoss, 0.01),
                AtLeast(LoadAnswered, 20.0),
            ],
            Strong,
        )
    },
    Rule {
        next: &[N::RepeatSpeedTest],
        show: &[LoadIdleLoss, LoadAnswered],
        ..rule(
            F::LossUnderLoad,
            &[AtLeast(LoadLoss, 0.05), AtMost(LoadIdleLoss, 0.05)],
            Circumstantial,
        )
    },
    Rule {
        show: &[
            LoadIdleRtt,
            LoadDownIncrease,
            LoadUpIncrease,
            LoadDownRate,
            LoadUpRate,
        ],
        ..rule(
            F::LowLatencyUnderLoad,
            &[
                Below(LoadIncrease, 30.0),
                AtLeast(LoadAnswered, 20.0),
                Below(LoadLoss, 0.05),
            ],
            Strong,
        )
    },
    // A test ran but its latency probes went unanswered: the grade is not known, not good.
    Rule {
        next: &[N::RepeatSpeedTest],
        ..rule(F::LoadNotMeasured, &[AtMost(LoadAnswered, 4.0)], Certain)
    },
    // --- DNS (E1, E5) ---------------------------------------------------------------------------
    // With flow-dependent loss, DNS failing is a symptom (DESIGN §2), not a resolver problem.
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        show: &[SystemDnsServers, PublicDnsAnswered],
        ..rule(
            F::SystemDnsFailing,
            &[
                True(SystemDnsAllFailing),
                AtLeast(PublicDnsAnswered, 1.0),
                NotTrue(FlowDependent),
            ],
            Strong,
        )
    },
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        show: &[SystemDnsServers, SystemDnsLoss],
        ..rule(
            F::OneDnsServerFailing,
            &[
                AtLeast(SystemDnsFailing, 1.0),
                NotTrue(SystemDnsAllFailing),
                NotTrue(FlowDependent),
            ],
            Strong,
        )
    },
    Rule {
        suspects: &[S::RouterLan, S::Isp],
        next: &[N::TryOtherNetwork],
        show: &[SystemDnsServers, PublicDnsLoss, InternetTargetsReached],
        ..rule(
            F::DnsBlocked,
            &[
                True(SystemDnsAllFailing),
                AtMost(PublicDnsAnswered, 0.0),
                AtLeast(InternetTargetsReached, 1.0),
                NotTrue(FlowDependent),
            ],
            Strong,
        )
    },
    // E5: the DNS sweep ends sooner than the ICMP sweep to the same address. At the first hop
    // it is the router; further on, something in the ISP's network.
    Rule {
        suspects: &[S::RouterLan],
        next: &[N::TryOtherNetwork],
        ..rule(
            F::DnsIntercepted,
            &[AtLeast(DnsHopsShorter, 1.0), AtMost(DnsAnsweredAtHop, 1.0)],
            Strong,
        )
    },
    Rule {
        suspects: &[S::Isp],
        next: &[N::TryOtherNetwork],
        ..rule(
            F::DnsIntercepted,
            &[AtLeast(DnsHopsShorter, 2.0), AtLeast(DnsAnsweredAtHop, 2.0)],
            Strong,
        )
    },
    // E2–E8: the Full diagnostics' DNS tests (S21, ADR 026). A missing fact (the Quick scan)
    // holds no condition, so none of these can fire on a Quick scan.
    // E2: plain DNS fails where encrypted DNS to the same server works: a filter on port 53.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::UseEncryptedDns, N::TryOtherNetwork],
        show: &[DnsTcpFailing],
        ..rule(
            F::DnsPlainBlocked,
            &[AtLeast(DnsPlainBlocked, 2.0)],
            Certain,
        )
    },
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::UseEncryptedDns, N::TryOtherNetwork],
        show: &[DnsTcpFailing],
        ..rule(F::DnsPlainBlocked, &[AtLeast(DnsPlainBlocked, 1.0)], Strong)
    },
    // E5: the identity question gets another answer over port 53 than inside TLS, or an
    // error while ordinary queries work. Only the server's key could fake the encrypted answer;
    // strong, not certain, because an answer naming the asker can differ between two flows
    // behind a pooled NAT or two uplinks (ADR 026).
    Rule {
        suspects: &[S::RouterLan, S::Isp],
        next: &[N::UseEncryptedDns, N::TryOtherNetwork],
        ..rule(F::DnsRedirected, &[AtLeast(DnsRedirected, 1.0)], Strong)
    },
    Rule {
        suspects: &[S::RouterLan, S::Isp],
        next: &[N::UseEncryptedDns, N::TryOtherNetwork],
        ..rule(
            F::DnsRedirected,
            &[AtLeast(DnsIdentityPlainFailed, 1.0)],
            Strong,
        )
    },
    // E6: names that cannot exist resolve, while a public resolver keeps NXDOMAIN.
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        ..rule(
            F::NxdomainRewritten,
            &[
                AtLeast(SystemDnsNxdomainRewritten, 2.0),
                AtLeast(PublicDnsNxdomainKept, 1.0),
            ],
            Certain,
        )
    },
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        show: &[PublicDnsNxdomainKept],
        ..rule(
            F::NxdomainRewritten,
            &[AtLeast(SystemDnsNxdomainRewritten, 1.0)],
            Strong,
        )
    },
    // E4: the system resolver answers, but after the timeout.
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        ..rule(
            F::DnsAnswersLate,
            &[
                AtLeast(SystemDnsLate, 3.0),
                AtLeast(SystemDnsLateShare, 0.5),
            ],
            Strong,
        )
    },
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        show: &[SystemDnsLateShare],
        // Sample too small (§8.4): one late answer in a handful is not a finding.
        ..rule(
            F::DnsAnswersLate,
            &[AtLeast(SystemDnsLate, 2.0)],
            Circumstantial,
        )
    },
    // E3: names not in the cache take much longer than cached ones.
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        ..rule(
            F::DnsUncachedSlow,
            &[
                AtLeast(SystemDnsUncachedExtraMs, 300.0),
                // Present with the difference; named here because the text quotes them.
                AtLeast(SystemDnsCachedMs, 0.0),
                AtLeast(SystemDnsUncachedMs, 0.0),
            ],
            Circumstantial,
        )
    },
    // E8: large answers lost over UDP (fragments dropped on the way), or not fetchable over TCP.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::TryOtherNetwork, N::ContactIsp],
        ..rule(
            F::DnsLargeAnswersLost,
            &[AtLeast(DnsLargeUdpLost, 1.0)],
            Strong,
        )
    },
    Rule {
        suspects: &[S::Services],
        next: &[N::ChangeDnsServer],
        show: &[DnsTcpFailing],
        ..rule(
            F::DnsTcpFallbackBroken,
            &[AtLeast(DnsTcpFallbackBroken, 1.0)],
            Strong,
        )
    },
    // Notes: encrypted DNS filtered (E2), a resolver that does not validate DNSSEC (E7).
    Rule {
        next: &[N::TryOtherNetwork],
        ..rule(
            F::DnsEncryptedBlocked,
            &[AtLeast(DnsEncryptedBlocked, 1.0)],
            Strong,
        )
    },
    Rule {
        next: &[N::ChangeDnsServer],
        show: &[PublicDnsValidating],
        ..rule(
            F::DnssecNotValidated,
            &[AtLeast(SystemDnsNotValidating, 1.0)],
            Strong,
        )
    },
    // S21 part 2: the network tests of the Full diagnostics.
    // D9: IPv6 is configured but carries nothing, where IPv4 to the same service works.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::RestartRouter, N::ContactIsp],
        show: &[Ipv6Route],
        ..rule(
            F::Ipv6Broken,
            &[
                True(Ipv6Route),
                AtMost(Ipv6Answered, 0.0),
                AtLeast(Ipv4Answered, 3.0),
            ],
            Strong,
        )
    },
    Rule {
        ..rule(
            F::Ipv6Slower,
            &[AtLeast(Ipv6SlowerMs, 50.0), AtLeast(Ipv6Answered, 3.0)],
            Circumstantial,
        )
    },
    // C6: the router's own WAN address is shared (carrier-grade NAT) or private (a second NAT).
    Rule {
        ..rule(F::Cgnat, &[True(RouterWanCgnat)], Strong)
    },
    Rule {
        ..rule(F::Cgnat, &[True(TraceCgnatHop)], Circumstantial)
    },
    Rule {
        ..rule(F::DoubleNat, &[True(RouterWanPrivate)], Strong)
    },
    // C7: the router's own resolver against the fastest public one.
    Rule {
        suspects: &[S::RouterLan],
        next: &[N::ChangeDnsServer, N::RestartRouter],
        show: &[RouterDnsAnswered],
        ..rule(
            F::RouterDnsFailing,
            &[AtLeast(RouterDnsLost, 3.0), AtLeast(RouterDnsAnswered, 1.0)],
            Strong,
        )
    },
    Rule {
        suspects: &[S::RouterLan],
        next: &[N::ChangeDnsServer],
        ..rule(
            F::RouterDnsSlow,
            &[
                AtLeast(RouterDnsSlowerMs, 50.0),
                AtLeast(RouterDnsRatio, 3.0),
                AtLeast(RouterDnsAnswered, 2.0),
                AtLeast(RouterDnsMs, 0.0),
            ],
            Circumstantial,
        )
    },
    // F5: HTTPS certificates the system refuses: something on the way decrypts TLS.
    Rule {
        suspects: &[S::Computer, S::RouterLan],
        next: &[N::CheckThisComputer, N::TryOtherNetwork],
        ..rule(
            F::TlsIntercepted,
            &[AtLeast(HttpsCertificateRejected, 1.0)],
            Strong,
        )
    },
    // D7: a large download stalls after the connection opened and the small one arrived.
    Rule {
        suspects: &[S::RouterWanNat, S::Isp],
        next: &[N::TryOtherNetwork, N::ContactIsp],
        ..rule(F::PmtuBlackHole, &[True(LargeTransferStalled)], Strong)
    },
    // F6, F7: filters that are not faults; browsers and apps fall back to TCP.
    Rule {
        next: &[N::TryOtherNetwork],
        ..rule(F::QuicBlocked, &[AtLeast(QuicBlocked, 1.0)], Strong)
    },
    Rule {
        next: &[N::TryOtherNetwork],
        ..rule(F::PortsBlocked, &[AtLeast(PortsFiltered, 1.0)], Strong)
    },
    // --- Radio (B2, B3, B5, B6; S20) -------------------------------------------------------------
    // After the path stages, so a weak signal is the main finding only when nothing else is wrong.
    // RSSI and noise need no Location, so these rules work in the CLI too.
    // Weak: both the RSSI and the SNR is strong; either alone is circumstantial.
    Rule {
        suspects: &[S::LocalLink],
        next: &[N::MoveCloser, N::CheckWifiChannel, N::TryCable],
        ..rule(
            F::WeakWifiSignal,
            &[
                True(OnWifi),
                Below(WifiRssi, WEAK_RSSI),
                Below(WifiSnr, WEAK_SNR),
            ],
            Strong,
        )
    },
    Rule {
        suspects: &[S::LocalLink],
        next: &[N::MoveCloser, N::CheckWifiChannel, N::TryCable],
        show: &[WifiSnr],
        ..rule(
            F::WeakWifiSignal,
            &[True(OnWifi), Below(WifiRssi, WEAK_RSSI)],
            Circumstantial,
        )
    },
    Rule {
        suspects: &[S::LocalLink],
        next: &[N::MoveCloser, N::CheckWifiChannel, N::TryCable],
        show: &[WifiRssi],
        ..rule(
            F::WeakWifiSignal,
            &[True(OnWifi), Below(WifiSnr, WEAK_SNR)],
            Circumstantial,
        )
    },
    // Loss on the way to the router over a weak signal: the radio is the likely place (§8.2,
    // "Wi-Fi? weak signal → radio segment"). A cable decides it.
    Rule {
        suspects: &[S::LocalLink],
        next: &[N::TryCable, N::MoveCloser],
        show: &[GatewayLoss, WifiRssi, WifiSnr],
        ..rule(
            F::LossOnWifiLink,
            &[
                Found(F::GatewayLoss),
                Found(F::WeakWifiSignal),
                AtLeast(GatewayLoss, 0.3),
            ],
            Strong,
        )
    },
    // B5: even the fastest ping to the router is slow over Wi-Fi. A note, not a problem: many
    // routers answer pings slowly while forwarding traffic fine (§8.4), and ten pings are a small
    // sample. A cable to the same router decides.
    Rule {
        next: &[N::TryCable, N::CheckWifiChannel],
        show: &[GatewayRttMax],
        ..rule(
            F::SlowWifiLink,
            &[
                True(OnWifi),
                AtLeast(GatewayRttMin, 10.0),
                AtLeast(GatewayRttMedian, 30.0),
            ],
            Circumstantial,
        )
    },
    // B6: the router answers fast, but many pings wait up to about a beacon interval (DTIM 3 is
    // about 300 ms): the computer's Wi-Fi power save. Ten pings are a small sample, so never
    // more than circumstantial.
    Rule {
        show: &[GatewayRttMedian],
        ..rule(
            F::WifiPowerSave,
            &[
                True(OnWifi),
                Below(GatewayRttMin, 5.0),
                AtLeast(GatewaySlowShare, 0.3),
                AtMost(GatewayRttMax, 320.0),
                AtMost(GatewayLoss, 0.1),
            ],
            Circumstantial,
        )
    },
    // B3: another access point during the run; seen, so certain.
    rule(F::WifiRoamedDuringRun, &[True(WifiRoamed)], Certain),
    // --- Verdict ---------------------------------------------------------------------------------
    Rule {
        next: &[N::EnableMonitoring],
        show: &[GatewayLoss, InternetLoss, FlowFlows, DestinationLoss],
        ..rule(
            F::NoProblemFound,
            &[
                NoProblem,
                True(HasGateway),
                AtLeast(InternetTargetsReached, 1.0),
                NotTrue(RunIncomplete),
            ],
            Strong,
        )
    },
];
