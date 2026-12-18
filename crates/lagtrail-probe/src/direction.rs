//! Loss direction with the differential method on interface RX counters (DESIGN §7 D5, §18 R4;
//! ADR 011).
//!
//! **What the counters can show.** A probe on a dead flow gets no answer. If the answers still
//! arrive at the network interface and are lost on this computer (a firewall, the stack), the
//! interface's receive counter grows by about one packet per probe, as it does for a live flow.
//! If they never arrive, it grows only by the background traffic. The counters cannot tell a
//! lost request from a lost reply beyond this computer; [`infer_direction`] adds the dead
//! flow's path (D4) for that, as circumstantial evidence.
//!
//! **The method.** Windows of equal length, in rotating order: *idle* (no probes: the
//! baseline), *dead* (one probe per dead flow per round) and *good* (the same on live flows of
//! the same group). The counter is read at the start and end of each window. The answers the
//! good probes saw calibrate how much one reply moves the counter; the idle windows give the
//! noise of the background traffic. The verdict is "inconclusive" whenever the noise could hide
//! the difference.
//!
//! The counter source is a trait ([`RxCounter`]); the app reads `lagtrail-platform`'s
//! interface counters (S06), the tests a simulated interface.

use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::flow::{Attempt, MIN_SPACING};
use crate::result::{ProbeStatus, SkipReason};
use crate::runner::{ProbeRunner, sleep_until};
use crate::spec::{ProbeKind, ProbeSpec};
use crate::trace::PathComparison;

/// Receive counters of the interface the probes leave through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RxReading {
    pub packets: Option<u64>,
    pub bytes: Option<u64>,
}

/// A source of receive counters. `None`: the counters cannot be read (now or on this OS).
pub trait RxCounter: Send {
    fn read(&mut self) -> Option<RxReading>;
}

/// Which counter a measurement used: packets where the OS gives them (macOS), else bytes
/// (Windows and Linux through `netdev`, S06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CounterUnit {
    Packets,
    Bytes,
}

/// Settings of [`measure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectionConfig {
    /// Cycles of (idle, dead, good) windows.
    pub cycles: u16,
    /// Rounds per window; each round sends one probe per flow.
    pub rounds: u16,
    /// Length of a round. Raised to `timeout + 50 ms`, and for TCP flows to 1 s + `timeout`
    /// (same-flow spacing, ADR 009).
    pub round: Duration,
    /// Answer timeout of each probe.
    pub timeout: Duration,
    /// Most flows used from each set.
    pub max_flows: usize,
}

impl Default for DirectionConfig {
    /// 3 cycles of three 2-second windows (18 s); with 8 flows per set, 240 probes.
    fn default() -> Self {
        Self {
            cycles: 3,
            rounds: 5,
            round: Duration::from_millis(400),
            timeout: Duration::from_millis(300),
            max_flows: 8,
        }
    }
}

/// What a window sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    Idle,
    Dead,
    Good,
}

/// One window: how much the counter grew, and what the probes saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RxWindow {
    pub kind: WindowKind,
    pub growth: u64,
    pub sent: u32,
    pub answered: u32,
    pub duration: Duration,
}

/// Why the counters decided nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RxInconclusive {
    /// The counters could not be read.
    CounterUnavailable,
    /// No dead or no live flows to compare.
    NoFlows,
    /// Cancelled before every kind of window was measured.
    Cancelled,
    /// The live flows got no answers in this measurement.
    GoodFlowsSilent,
    /// The live flows' answers did not move the counter (wrong interface, or a counter that
    /// does not see them).
    CounterMissesReplies,
    /// The background traffic varies too much for the expected difference.
    TooNoisy,
    /// The dead flows answered during this measurement.
    DeadFlowsAnswer,
    /// The counter grew for the dead flows, but clearly less than for live ones.
    Partial,
}

/// What the counters show about the dead flows' answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "verdict", content = "reason", rename_all = "snake_case")]
pub enum RxVerdict {
    /// The answers arrive at the interface (the counter grows as for live flows) and are lost
    /// on this computer.
    RepliesReachInterface,
    /// Nothing arrives at the interface for the dead flows: the packets are lost before this
    /// computer, in one direction or the other.
    NoRepliesReachInterface,
    Inconclusive(RxInconclusive),
}

/// Fewest noise widths the expected difference must span for a verdict.
pub const MIN_SIGNAL_TO_NOISE: f64 = 4.0;
/// Dead/expected growth at or above which the replies reach the interface.
pub const REACH_RATIO: f64 = 0.6;
/// Dead/expected growth at or below which nothing reaches the interface.
pub const NO_REACH_RATIO: f64 = 0.25;

/// The numbers behind an [`RxVerdict`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RxAnalysis {
    pub unit: Option<CounterUnit>,
    /// Median growth of the idle windows.
    pub baseline: f64,
    /// Spread of the idle windows (a robust standard deviation, at least 1).
    pub noise: f64,
    /// Median growth above the baseline in good and dead windows.
    pub good_excess: f64,
    pub dead_excess: f64,
    /// Median answers in a good window, and median probes in a dead window.
    pub good_answers: f64,
    pub dead_sent: f64,
    /// Growth a dead window would show if its answers arrived like the good ones.
    pub expected_dead: f64,
    /// `dead_excess / expected_dead`.
    pub ratio: Option<f64>,
    pub verdict: RxVerdict,
}

/// A whole measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RxMeasurement {
    pub windows: Vec<RxWindow>,
    pub analysis: RxAnalysis,
}

/// Judges the windows of a measurement.
pub fn analyze_rx(windows: &[RxWindow], unit: Option<CounterUnit>) -> RxAnalysis {
    let growth = |kind| -> Vec<f64> {
        windows
            .iter()
            .filter(|w| w.kind == kind)
            .map(|w| w.growth as f64)
            .collect()
    };
    let (idle, dead, good) = (
        growth(WindowKind::Idle),
        growth(WindowKind::Dead),
        growth(WindowKind::Good),
    );
    let field = |kind, f: fn(&RxWindow) -> u32| -> Vec<f64> {
        windows
            .iter()
            .filter(|w| w.kind == kind)
            .map(|w| f64::from(f(w)))
            .collect()
    };
    let baseline = median(&idle).unwrap_or(0.0);
    let noise = spread(&idle).max(1.0);
    let good_excess = median(&good).map_or(0.0, |g| g - baseline);
    let dead_excess = median(&dead).map_or(0.0, |d| d - baseline);
    let good_answers = median(&field(WindowKind::Good, |w| w.answered)).unwrap_or(0.0);
    let dead_sent = median(&field(WindowKind::Dead, |w| w.sent)).unwrap_or(0.0);
    let dead_answered: f64 = field(WindowKind::Dead, |w| w.answered).iter().sum();
    let dead_total: f64 = field(WindowKind::Dead, |w| w.sent).iter().sum();
    let per_answer = if good_answers > 0.0 {
        good_excess / good_answers
    } else {
        0.0
    };
    let expected_dead = per_answer.max(0.0) * dead_sent;
    let mut analysis = RxAnalysis {
        unit,
        baseline,
        noise,
        good_excess,
        dead_excess,
        good_answers,
        dead_sent,
        expected_dead,
        ratio: None,
        verdict: RxVerdict::Inconclusive(RxInconclusive::Cancelled),
    };
    let inconclusive = |reason| RxVerdict::Inconclusive(reason);
    // The smallest growth one answer can cause: one packet, or a minimal IPv4 + UDP packet.
    let min_per_answer = match unit {
        Some(CounterUnit::Packets) => 0.5,
        Some(CounterUnit::Bytes) => 28.0 * 0.5,
        None => {
            analysis.verdict = inconclusive(RxInconclusive::CounterUnavailable);
            return analysis;
        }
    };
    analysis.verdict = if idle.is_empty() || dead.is_empty() || good.is_empty() {
        inconclusive(RxInconclusive::Cancelled)
    } else if good_answers < 1.0 {
        inconclusive(RxInconclusive::GoodFlowsSilent)
    } else if dead_total > 0.0 && dead_answered / dead_total > 0.25 {
        inconclusive(RxInconclusive::DeadFlowsAnswer)
    } else if good_excess < MIN_SIGNAL_TO_NOISE * noise {
        // The live flows' answers should have stood out of this little noise.
        if good_answers * min_per_answer >= MIN_SIGNAL_TO_NOISE * noise {
            inconclusive(RxInconclusive::CounterMissesReplies)
        } else {
            inconclusive(RxInconclusive::TooNoisy)
        }
    } else if per_answer < min_per_answer {
        inconclusive(RxInconclusive::CounterMissesReplies)
    } else if expected_dead < MIN_SIGNAL_TO_NOISE * noise {
        inconclusive(RxInconclusive::TooNoisy)
    } else {
        let ratio = dead_excess / expected_dead;
        analysis.ratio = Some(ratio);
        if ratio >= REACH_RATIO {
            RxVerdict::RepliesReachInterface
        } else if ratio <= NO_REACH_RATIO {
            RxVerdict::NoRepliesReachInterface
        } else {
            inconclusive(RxInconclusive::Partial)
        }
    };
    analysis
}

fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let mid = v.len() / 2;
    Some(if v.len().is_multiple_of(2) {
        (v[mid - 1] + v[mid]) / 2.0
    } else {
        v[mid]
    })
}

/// A robust spread: the larger of 1.4826 × MAD and half the range (few windows).
fn spread(values: &[f64]) -> f64 {
    let Some(m) = median(values) else {
        return 0.0;
    };
    let deviations: Vec<f64> = values.iter().map(|v| (v - m).abs()).collect();
    let mad = median(&deviations).unwrap_or(0.0) * 1.4826;
    let (lo, hi) = values
        .iter()
        .fold((f64::MAX, f64::MIN), |(lo, hi), v| (lo.min(*v), hi.max(*v)));
    mad.max((hi - lo) / 2.0)
}

/// Measures the dead flows against live ones (same group, so the answers have the same size).
///
/// Runs `cycles × 3` windows of `rounds × round` each; cancelling returns at once with an
/// inconclusive verdict if a kind of window is missing.
pub async fn measure<R: ProbeRunner, C: RxCounter>(
    runner: &R,
    counter: &mut C,
    dead: &[ProbeSpec],
    good: &[ProbeSpec],
    config: &DirectionConfig,
    cancel: &CancellationToken,
) -> RxMeasurement {
    let prepare = |flows: &[ProbeSpec]| -> Vec<ProbeSpec> {
        flows
            .iter()
            .take(config.max_flows.max(1))
            .map(|f| {
                let mut f = f.clone();
                f.ttl = None;
                f.timeout = config.timeout;
                f.late_window = Duration::ZERO;
                f
            })
            .collect()
    };
    let (dead, good) = (prepare(dead), prepare(good));
    let tcp = dead
        .iter()
        .chain(&good)
        .any(|f| matches!(f.kind, ProbeKind::TcpConnect { .. }));
    let mut round = config.round.max(config.timeout + Duration::from_millis(50));
    if tcp {
        round = round.max(MIN_SPACING + config.timeout);
    }
    let mut windows = Vec::new();
    let unit = match counter.read() {
        Some(RxReading {
            packets: Some(_), ..
        }) => Some(CounterUnit::Packets),
        Some(RxReading { bytes: Some(_), .. }) => Some(CounterUnit::Bytes),
        _ => None,
    };
    if unit.is_none() || dead.is_empty() || good.is_empty() {
        let mut analysis = analyze_rx(&[], unit);
        if unit.is_some() {
            analysis.verdict = RxVerdict::Inconclusive(RxInconclusive::NoFlows);
        }
        return RxMeasurement { windows, analysis };
    }
    let order = [WindowKind::Idle, WindowKind::Dead, WindowKind::Good];
    'cycles: for cycle in 0..config.cycles {
        for i in 0..order.len() {
            let kind = order[(i + usize::from(cycle)) % order.len()];
            let flows: &[ProbeSpec] = match kind {
                WindowKind::Idle => &[],
                WindowKind::Dead => &dead,
                WindowKind::Good => &good,
            };
            match window(
                runner,
                counter,
                unit,
                kind,
                flows,
                config.rounds,
                round,
                cancel,
            )
            .await
            {
                Some(w) => windows.push(w),
                None => break 'cycles,
            }
        }
    }
    let analysis = analyze_rx(&windows, unit);
    RxMeasurement { windows, analysis }
}

fn pick(reading: Option<RxReading>, unit: Option<CounterUnit>) -> Option<u64> {
    let r = reading?;
    match unit? {
        CounterUnit::Packets => r.packets,
        CounterUnit::Bytes => r.bytes,
    }
}

#[allow(clippy::too_many_arguments)]
async fn window<R: ProbeRunner, C: RxCounter>(
    runner: &R,
    counter: &mut C,
    unit: Option<CounterUnit>,
    kind: WindowKind,
    flows: &[ProbeSpec],
    rounds: u16,
    round: Duration,
    cancel: &CancellationToken,
) -> Option<RxWindow> {
    let start = Instant::now();
    let before = pick(counter.read(), unit)?;
    let (mut sent, mut answered) = (0, 0);
    for r in 0..u32::from(rounds) {
        let round_start = start + round * r;
        let mut tasks = JoinSet::new();
        for flow in flows {
            let (runner, flow, cancel) = (runner.clone(), flow.clone(), cancel.clone());
            tasks.spawn(async move { runner.run(&flow, &cancel).await });
        }
        while let Some(done) = tasks.join_next().await {
            let Ok(result) = done else { continue };
            if result.status == ProbeStatus::Skipped(SkipReason::Cancelled) {
                return None;
            }
            match Attempt::from_result(&result).works() {
                Some(true) => {
                    sent += 1;
                    answered += 1;
                }
                Some(false) => sent += 1,
                None => {}
            }
        }
        if !sleep_until(round_start + round, cancel).await {
            return None;
        }
    }
    let after = pick(counter.read(), unit)?;
    Some(RxWindow {
        kind,
        growth: after.saturating_sub(before),
        sent,
        answered,
        duration: start.elapsed(),
    })
}

/// Where a dead flow's packets are lost, from the counters and (if measured) the dead flow's
/// path next to a live one (D4). Everything past "on this computer" is circumstantial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "direction", rename_all = "snake_case")]
pub enum LossDirection {
    /// The answers reach this computer's interface and are lost on this computer.
    OnThisComputer,
    /// Nothing comes back to the interface, while the dead flow's probes demonstrably reach the
    /// last hop before the destination: the replies are lost on the way back (or the
    /// destination ignores this flow).
    RepliesLost,
    /// Nothing comes back to the interface, and the dead flow's probes (or the answers about
    /// them) stop after hop `ttl`, which the live flow passes.
    PathEndsAfter { ttl: u8 },
    /// Nothing comes back to the interface; the path does not say where the loss is.
    BeforeThisComputer,
    /// The counters decided nothing.
    Undetermined,
}

/// Combines the counter verdict with the dead flow's path.
pub fn infer_direction(rx: RxVerdict, path: Option<&PathComparison>) -> LossDirection {
    match rx {
        RxVerdict::RepliesReachInterface => LossDirection::OnThisComputer,
        RxVerdict::Inconclusive(_) => LossDirection::Undetermined,
        RxVerdict::NoRepliesReachInterface => match path {
            Some(PathComparison {
                stops_after: Some(ttl),
                ..
            }) => LossDirection::PathEndsAfter { ttl: *ttl },
            Some(c) if c.reaches_last_hop && !c.dead_reaches_destination => {
                LossDirection::RepliesLost
            }
            _ => LossDirection::BeforeThisComputer,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{DeadDrop, SimNet};
    use crate::trace::{HopPacer, TraceConfig, dead_flow_path};
    use std::net::{IpAddr, Ipv4Addr};

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

    fn w(kind: WindowKind, growth: u64, sent: u32, answered: u32) -> RxWindow {
        RxWindow {
            kind,
            growth,
            sent,
            answered,
            duration: Duration::from_secs(2),
        }
    }

    /// Three cycles; idle windows grow by `idle ± jitter`, the dead ones by `dead_extra` more.
    fn windows(
        idle: [u64; 3],
        dead_extra: u64,
        good_extra: u64,
        dead_answers: u32,
    ) -> Vec<RxWindow> {
        let mut out = Vec::new();
        for (i, base) in idle.into_iter().enumerate() {
            out.push(w(WindowKind::Idle, base, 0, 0));
            out.push(w(
                WindowKind::Dead,
                idle[(i + 1) % 3] + dead_extra,
                40,
                dead_answers,
            ));
            out.push(w(WindowKind::Good, idle[(i + 2) % 3] + good_extra, 40, 40));
        }
        out
    }

    #[test]
    fn nothing_arriving_for_dead_flows() {
        let a = analyze_rx(&windows([30, 34, 27], 0, 40, 0), Some(CounterUnit::Packets));
        assert_eq!(a.verdict, RxVerdict::NoRepliesReachInterface, "{a:?}");
        assert!(a.ratio.unwrap().abs() < 0.2);
    }

    #[test]
    fn replies_arriving_but_dropped_here() {
        let a = analyze_rx(
            &windows([30, 34, 27], 39, 40, 0),
            Some(CounterUnit::Packets),
        );
        assert_eq!(a.verdict, RxVerdict::RepliesReachInterface, "{a:?}");
    }

    #[test]
    fn noisy_background_is_inconclusive() {
        let a = analyze_rx(
            &windows([30, 300, 80], 0, 40, 0),
            Some(CounterUnit::Packets),
        );
        assert_eq!(
            a.verdict,
            RxVerdict::Inconclusive(RxInconclusive::TooNoisy),
            "{a:?}"
        );
    }

    #[test]
    fn other_inconclusive_cases() {
        let silent = analyze_rx(&windows([30, 31, 30], 0, 0, 0), Some(CounterUnit::Packets));
        // Good probes "answered" 40 times but the counter did not move.
        assert_eq!(
            silent.verdict,
            RxVerdict::Inconclusive(RxInconclusive::CounterMissesReplies)
        );
        let mut no_answers = windows([30, 31, 30], 0, 40, 0);
        no_answers.iter_mut().for_each(|w| w.answered = 0);
        assert_eq!(
            analyze_rx(&no_answers, Some(CounterUnit::Packets)).verdict,
            RxVerdict::Inconclusive(RxInconclusive::GoodFlowsSilent)
        );
        assert_eq!(
            analyze_rx(
                &windows([30, 31, 30], 40, 40, 30),
                Some(CounterUnit::Packets)
            )
            .verdict,
            RxVerdict::Inconclusive(RxInconclusive::DeadFlowsAnswer)
        );
        assert_eq!(
            analyze_rx(
                &windows([30, 31, 30], 18, 40, 0),
                Some(CounterUnit::Packets)
            )
            .verdict,
            RxVerdict::Inconclusive(RxInconclusive::Partial)
        );
        assert_eq!(
            analyze_rx(&windows([30, 31, 30], 0, 40, 0), None).verdict,
            RxVerdict::Inconclusive(RxInconclusive::CounterUnavailable)
        );
        assert_eq!(
            analyze_rx(
                &windows([30, 31, 30], 0, 40, 0)[..2],
                Some(CounterUnit::Packets)
            )
            .verdict,
            RxVerdict::Inconclusive(RxInconclusive::Cancelled)
        );
    }

    #[test]
    fn byte_counters_work_too() {
        // 40 answers of ~80 bytes over a background of ~20 kB ± 300 per window.
        let a = analyze_rx(
            &windows([20_000, 20_300, 19_800], 0, 3_200, 0),
            Some(CounterUnit::Bytes),
        );
        assert_eq!(a.verdict, RxVerdict::NoRepliesReachInterface, "{a:?}");
    }

    fn comparison(stops_after: Option<u8>, reaches_last_hop: bool) -> PathComparison {
        PathComparison {
            dead_reach: Some(3),
            alive_destination: Some(6),
            dead_reaches_destination: false,
            stops_after,
            reaches_last_hop,
            divergent_ttls: vec![],
        }
    }

    #[test]
    fn direction_from_counters_and_path() {
        use LossDirection::*;
        let none = RxVerdict::NoRepliesReachInterface;
        assert_eq!(
            infer_direction(RxVerdict::RepliesReachInterface, None),
            OnThisComputer
        );
        assert_eq!(infer_direction(none, None), BeforeThisComputer);
        assert_eq!(
            infer_direction(none, Some(&comparison(Some(2), false))),
            PathEndsAfter { ttl: 2 }
        );
        assert_eq!(
            infer_direction(none, Some(&comparison(None, true))),
            RepliesLost
        );
        assert_eq!(
            infer_direction(none, Some(&comparison(None, false))),
            BeforeThisComputer
        );
        assert_eq!(
            infer_direction(RxVerdict::Inconclusive(RxInconclusive::TooNoisy), None),
            Undetermined
        );
    }

    fn flows(ports: std::ops::Range<u16>) -> Vec<ProbeSpec> {
        ports
            .map(|p| {
                ProbeSpec::dns(TARGET, "example.com", crate::DnsRecordType::A).with_source_port(p)
            })
            .collect()
    }

    async fn direction(drop: DeadDrop) -> (RxMeasurement, LossDirection) {
        let mut net = SimNet::builder(TARGET)
            .hops(4)
            .dead_ports(40_000..40_008)
            .dead_drop(drop)
            .background(15.0, 4)
            .seed(5)
            .build();
        let (dead, good) = (flows(40_000..40_008), flows(41_000..41_008));
        let m = measure(
            &net.clone(),
            &mut net,
            &dead,
            &good,
            &DirectionConfig::default(),
            &CancellationToken::new(),
        )
        .await;
        let path = dead_flow_path(
            &net,
            &dead[0],
            &good[0],
            &TraceConfig::default(),
            &HopPacer::default(),
            &CancellationToken::new(),
        )
        .await;
        let d = infer_direction(m.analysis.verdict, Some(&path.comparison));
        (m, d)
    }

    #[tokio::test(start_paused = true)]
    async fn lost_replies_are_found() {
        // PLAN S10 (R4): the scenario that drops return traffic points to "replies are lost".
        let (m, d) = direction(DeadDrop::Return).await;
        assert_eq!(
            m.analysis.verdict,
            RxVerdict::NoRepliesReachInterface,
            "{:?}",
            m.analysis
        );
        assert_eq!(m.windows.len(), 9);
        assert_eq!(d, LossDirection::RepliesLost);
    }

    #[tokio::test(start_paused = true)]
    async fn replies_dropped_on_this_computer_are_found() {
        let (m, d) = direction(DeadDrop::Local).await;
        assert_eq!(
            m.analysis.verdict,
            RxVerdict::RepliesReachInterface,
            "{:?}",
            m.analysis
        );
        assert_eq!(d, LossDirection::OnThisComputer);
    }

    #[tokio::test(start_paused = true)]
    async fn requests_dropped_on_the_way_out_are_found() {
        let (_, d) = direction(DeadDrop::Forward { after_ttl: 2 }).await;
        assert_eq!(d, LossDirection::PathEndsAfter { ttl: 2 });
    }

    #[tokio::test(start_paused = true)]
    async fn no_counter_no_verdict() {
        struct Missing;
        impl RxCounter for Missing {
            fn read(&mut self) -> Option<RxReading> {
                None
            }
        }
        let net = SimNet::builder(TARGET).hops(2).build();
        let m = measure(
            &net,
            &mut Missing,
            &flows(1..3),
            &flows(3..5),
            &DirectionConfig::default(),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            m.analysis.verdict,
            RxVerdict::Inconclusive(RxInconclusive::CounterUnavailable)
        );
        assert!(m.windows.is_empty());
        assert_eq!(net.sent(), 0);
    }
}
