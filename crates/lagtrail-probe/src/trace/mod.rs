//! Traceroute and MTR over one fixed flow (DESIGN §7 D1, D2, D4; ADR 004, ADR 011).
//!
//! A sweep sends the flow's probe with TTL 1, 2, … and records who answers. The flow stays the
//! same for every TTL and round (same protocol, ports and echo identifier, Paris-traceroute
//! style), so load balancers keep it on one path, and the path of a **dead flow** is the path
//! that flow really takes.
//!
//! - **One probe at a time per sweep.** Every TTL uses the same source port, and a second
//!   socket on it would fail with `AddrInUse`.
//! - **Paced per hop** ([`HopPacer`]): routers rate-limit the ICMP they send to one host, so
//!   all sweeps that share a pacer send at most one probe per TTL per interval (default 1 s, at
//!   least [`MIN_HOP_INTERVAL`]: a few probes per hop per second at most).
//! - **The first round discovers the path**: it stops at the destination, at an ICMP
//!   unreachable, or after [`TraceConfig::gap_limit`] TTLs without an answer. Later rounds probe
//!   up to the destination (or two TTLs past the last answer). A round stops at the first
//!   answer from the destination, so a TCP sweep connects at most once per round, and the pacer
//!   keeps those connects ≥ 1 s apart (ADR 009).
//! - [`traceroute`] runs a few rounds; [`mtr`] runs more and reports after every round.
//!
//! [`analysis`] classifies the hops (silent, rate limited, lossy; §8.4).

pub mod analysis;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::result::{ErrorCode, ProbeResult, ProbeStatus, SkipReason};
use crate::runner::{ProbeRunner, sleep_until};
use crate::spec::ProbeSpec;

pub use analysis::{
    HopAnswer, HopRecord, HopSample, HopSummary, HopVerdict, PathAnalysis, PathComparison,
    RATE_LIMIT_MARGIN, Responder, RttStats, analyze, compare_paths, multipath,
};

/// Default interval between two probes with the same TTL.
pub const DEFAULT_HOP_INTERVAL: Duration = Duration::from_secs(1);
/// Shortest interval between two probes with the same TTL (at most 4 per hop per second).
pub const MIN_HOP_INTERVAL: Duration = Duration::from_millis(250);

/// Spaces TTL-limited probes per TTL, across every sweep that shares it (clones share).
#[derive(Debug, Clone)]
pub struct HopPacer {
    interval: Duration,
    last: Arc<Mutex<HashMap<u8, Instant>>>,
}

impl Default for HopPacer {
    fn default() -> Self {
        Self::new(DEFAULT_HOP_INTERVAL)
    }
}

impl HopPacer {
    /// `interval` is raised to [`MIN_HOP_INTERVAL`] if shorter.
    pub fn new(interval: Duration) -> Self {
        Self {
            interval: interval.max(MIN_HOP_INTERVAL),
            last: Arc::default(),
        }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Waits until a probe with `ttl` may leave and books it; `false` if cancelled first.
    pub async fn acquire(&self, ttl: u8, cancel: &CancellationToken) -> bool {
        loop {
            let wait = {
                let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                match last.get(&ttl) {
                    Some(t) if *t + self.interval > now => *t + self.interval,
                    _ => {
                        last.insert(ttl, now);
                        return true;
                    }
                }
            };
            if !sleep_until(wait, cancel).await {
                return false;
            }
        }
    }
}

/// Settings of a sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceConfig {
    /// Highest TTL.
    pub max_hops: u8,
    /// Rounds over the path (traceroute: 3; MTR: more).
    pub rounds: u16,
    /// The first round stops after this many TTLs in a row without an answer.
    pub gap_limit: u8,
    /// Answer timeout of each probe.
    pub timeout: Duration,
    /// How long after the timeout a late answer is still recorded.
    pub late_window: Duration,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            max_hops: 30,
            rounds: 3,
            gap_limit: 5,
            timeout: Duration::from_secs(1),
            late_window: Duration::from_millis(500),
        }
    }
}

/// The result of a sweep.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathTrace {
    /// The probe of the flow (fixed source port; `ttl` unset).
    pub flow: ProbeSpec,
    /// Samples per TTL, from TTL 1 up.
    pub hops: Vec<HopRecord>,
    /// Rounds completed.
    pub rounds: u16,
    /// Why the sweep could not continue (blocked, unsupported, invalid), if so.
    pub stopped: Option<ProbeStatus>,
    pub cancelled: bool,
    pub analysis: PathAnalysis,
}

impl HopAnswer {
    /// What a TTL-limited probe's result says; `Err` if nothing was measured.
    pub fn from_result(result: &ProbeResult) -> Result<(Self, Option<Duration>), ProbeStatus> {
        if result.watchdog_fired {
            return Err(result.status);
        }
        let from = result.icmp.and_then(|i| i.from);
        let answer = match result.status {
            ProbeStatus::Ok => HopAnswer::Destination,
            ProbeStatus::Timeout if result.late.is_some() => HopAnswer::Late,
            ProbeStatus::Timeout => HopAnswer::NoAnswer,
            ProbeStatus::Error(code) => match code {
                ErrorCode::TimeExceeded => HopAnswer::Hop(from),
                ErrorCode::ConnectionRefused
                | ErrorCode::PortUnreachable
                | ErrorCode::MalformedReply => HopAnswer::Destination,
                ErrorCode::HostUnreachable
                | ErrorCode::NetworkUnreachable
                | ErrorCode::AdminProhibited
                | ErrorCode::Unreachable(_) => HopAnswer::Unreachable(from),
                _ => return Err(result.status),
            },
            ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_) => return Err(result.status),
        };
        Ok((answer, result.rtt))
    }
}

/// A sweep cannot go on after this status (no point in trying the next TTL).
fn fatal(status: ProbeStatus) -> bool {
    matches!(
        status,
        ProbeStatus::Blocked(_)
            | ProbeStatus::Skipped(_)
            | ProbeStatus::Error(ErrorCode::InvalidSpec(_) | ErrorCode::NetworkDown)
    )
}

/// The flow's probe with the sweep's timeouts. A UDP, TCP or DNS flow without a source port
/// gets a free one, and an ICMP flow an echo identifier, so every TTL uses the same flow.
fn sweep_flow(flow: &ProbeSpec, config: &TraceConfig) -> ProbeSpec {
    let mut flow = flow.clone();
    flow.ttl = None;
    flow.timeout = config.timeout;
    flow.late_window = config.late_window;
    if flow.source_port.is_none() {
        flow.source_port = crate::flow::free_ports(flow.target, 1, &mut HashSet::new())
            .ok()
            .and_then(|p| p.first().copied());
    }
    flow
}

/// A traceroute: `config.rounds` rounds over the path of `flow`.
pub async fn traceroute<R: ProbeRunner>(
    runner: &R,
    flow: &ProbeSpec,
    config: &TraceConfig,
    pacer: &HopPacer,
    cancel: &CancellationToken,
) -> PathTrace {
    mtr(runner, flow, config, pacer, cancel, |_| {}).await
}

/// MTR: like [`traceroute`], and `on_round` gets the path so far after every round.
pub async fn mtr<R: ProbeRunner, F: FnMut(&PathTrace) + Send>(
    runner: &R,
    flow: &ProbeSpec,
    config: &TraceConfig,
    pacer: &HopPacer,
    cancel: &CancellationToken,
    mut on_round: F,
) -> PathTrace {
    let flow = sweep_flow(flow, config);
    let max_hops = config.max_hops.max(1);
    let mut samples: BTreeMap<u8, Vec<HopSample>> = BTreeMap::new();
    let mut horizon = max_hops;
    let mut stopped = None;
    let mut rounds = 0;
    'rounds: for round in 0..config.rounds {
        let mut silent_run = 0u8;
        let mut last_answer = None;
        let mut found_end = false;
        // `horizon` only shrinks, right before the loop ends.
        let limit = horizon;
        for ttl in 1..=limit {
            if !pacer.acquire(ttl, cancel).await {
                break 'rounds;
            }
            let result = runner.run(&flow.clone().with_ttl(ttl), cancel).await;
            if result.status == ProbeStatus::Skipped(SkipReason::Cancelled) {
                break 'rounds;
            }
            let (answer, rtt) = match HopAnswer::from_result(&result) {
                Ok(answer) => answer,
                Err(status) if fatal(status) => {
                    stopped = Some(status);
                    break 'rounds;
                }
                Err(_) => continue,
            };
            samples
                .entry(ttl)
                .or_default()
                .push(HopSample { round, answer, rtt });
            match answer {
                HopAnswer::Destination | HopAnswer::Unreachable(_) => {
                    horizon = ttl;
                    found_end = true;
                    break;
                }
                HopAnswer::NoAnswer => {
                    silent_run += 1;
                    if round == 0 && silent_run >= config.gap_limit.max(1) {
                        horizon = ttl;
                        break;
                    }
                }
                HopAnswer::Hop(_) | HopAnswer::Late => {
                    silent_run = 0;
                    last_answer = Some(ttl);
                }
            }
        }
        if round == 0 && !found_end {
            horizon = horizon
                .min(last_answer.unwrap_or(0).saturating_add(2))
                .max(1);
        }
        rounds += 1;
        on_round(&snapshot(&flow, &samples, rounds, stopped, false));
    }
    snapshot(&flow, &samples, rounds, stopped, cancel.is_cancelled())
}

fn snapshot(
    flow: &ProbeSpec,
    samples: &BTreeMap<u8, Vec<HopSample>>,
    rounds: u16,
    stopped: Option<ProbeStatus>,
    cancelled: bool,
) -> PathTrace {
    let hops: Vec<HopRecord> = samples
        .iter()
        .map(|(&ttl, s)| HopRecord {
            ttl,
            samples: s.clone(),
        })
        .collect();
    PathTrace {
        flow: flow.clone(),
        analysis: analyze(&hops),
        hops,
        rounds,
        stopped,
        cancelled,
    }
}

/// The path of a dead flow next to the path of a live flow of the same group (D4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadFlowPath {
    pub dead: PathTrace,
    pub alive: PathTrace,
    pub comparison: PathComparison,
}

/// Sweeps a dead flow and a live control flow (same protocol and destination, other source
/// port) side by side, sharing `pacer`. Without the control, "the dead flow ends at hop k"
/// could not be told from hops that never answer anyone.
pub async fn dead_flow_path<R: ProbeRunner>(
    runner: &R,
    dead: &ProbeSpec,
    alive: &ProbeSpec,
    config: &TraceConfig,
    pacer: &HopPacer,
    cancel: &CancellationToken,
) -> DeadFlowPath {
    let (dead, alive) = tokio::join!(
        traceroute(runner, dead, config, pacer, cancel),
        traceroute(runner, alive, config, pacer, cancel),
    );
    let comparison = compare_paths(&dead.analysis, &alive.analysis);
    DeadFlowPath {
        dead,
        alive,
        comparison,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{DeadDrop, SimNet};
    use std::net::{IpAddr, Ipv4Addr};

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

    fn dns(port: u16) -> ProbeSpec {
        ProbeSpec::dns(TARGET, "example.com", crate::DnsRecordType::A).with_source_port(port)
    }

    #[tokio::test(start_paused = true)]
    async fn traceroute_finds_the_path_and_classifies_hops() {
        // Hop 1 limits ICMP to a burst of 2 then 1 every 3 s; hop 3 never answers.
        let net = SimNet::builder(TARGET)
            .hops(5)
            .silent(3)
            .rate_limit(1, 2, Duration::from_secs(3))
            .build();
        let config = TraceConfig {
            rounds: 8,
            ..TraceConfig::default()
        };
        let trace = traceroute(
            &net,
            &dns(40_000),
            &config,
            &HopPacer::default(),
            &CancellationToken::new(),
        )
        .await;
        let a = &trace.analysis;
        assert_eq!(a.destination_ttl, Some(6));
        assert_eq!(a.destination_loss, Some(0.0));
        let v: Vec<HopVerdict> = a.hops.iter().map(|h| h.verdict).collect();
        use HopVerdict::*;
        assert_eq!(
            v,
            [
                RateLimited,
                Responding,
                Silent,
                Responding,
                Responding,
                Destination
            ]
        );
        assert_eq!(trace.rounds, 8);
        // Never more than one probe per TTL per second, and nothing past the destination
        // after the first round.
        for gaps in net.gaps_per_ttl().values() {
            assert!(gaps.iter().all(|g| *g >= DEFAULT_HOP_INTERVAL), "{gaps:?}");
        }
        assert!(net.ttls_sent().iter().all(|t| *t <= 6));
        // One flow for every probe.
        assert_eq!(net.source_ports(), [40_000].into());
    }

    #[tokio::test(start_paused = true)]
    async fn mtr_reports_every_round_and_real_loss() {
        let net = SimNet::builder(TARGET)
            .hops(3)
            .loss_after(2, 0.3)
            .seed(11)
            .build();
        let config = TraceConfig {
            rounds: 30,
            ..TraceConfig::default()
        };
        let mut seen = 0;
        let trace = mtr(
            &net,
            &dns(40_001),
            &config,
            &HopPacer::default(),
            &CancellationToken::new(),
            |t| {
                seen += 1;
                assert_eq!(t.rounds, seen);
            },
        )
        .await;
        assert_eq!(seen, 30);
        let a = &trace.analysis;
        let loss = a.destination_loss.unwrap();
        assert!(loss > 0.1 && loss < 0.6, "{loss}");
        assert_eq!(a.loss_from_ttl, Some(3), "{a:?}");
        assert_eq!(a.hops[0].verdict, HopVerdict::Responding);
        assert_eq!(a.hops[1].verdict, HopVerdict::Responding);
    }

    #[tokio::test(start_paused = true)]
    async fn dead_flow_path_shows_where_requests_stop() {
        let net = SimNet::builder(TARGET)
            .hops(5)
            .silent(2)
            .dead_ports([40_002])
            .dead_drop(DeadDrop::Forward { after_ttl: 3 })
            .build();
        let path = dead_flow_path(
            &net,
            &dns(40_002),
            &dns(40_003),
            &TraceConfig::default(),
            &HopPacer::default(),
            &CancellationToken::new(),
        )
        .await;
        let c = &path.comparison;
        assert_eq!(c.dead_reach, Some(3));
        assert_eq!(c.stops_after, Some(3));
        assert!(!c.reaches_last_hop);
        assert_eq!(path.alive.analysis.destination_ttl, Some(6));
        // Shared pacer: never two probes with one TTL within a second, across both sweeps.
        for gaps in net.gaps_per_ttl().values() {
            assert!(gaps.iter().all(|g| *g >= DEFAULT_HOP_INTERVAL), "{gaps:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dead_flow_path_with_lost_replies_reaches_the_last_hop() {
        let net = SimNet::builder(TARGET)
            .hops(4)
            .dead_ports([40_004])
            .dead_drop(DeadDrop::Return)
            .build();
        let path = dead_flow_path(
            &net,
            &dns(40_004),
            &dns(40_005),
            &TraceConfig::default(),
            &HopPacer::default(),
            &CancellationToken::new(),
        )
        .await;
        let c = &path.comparison;
        assert!(c.reaches_last_hop, "{c:?}");
        assert_eq!(c.stops_after, None);
        assert!(!c.dead_reaches_destination);
        // The dead sweep stops after the gap limit past the path's end in the first round.
        assert!(path.dead.hops.len() <= 4 + 5);
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_sweep_stops_and_cancel_returns_quickly() {
        let net = SimNet::builder(TARGET).hops(3).blocked().build();
        let trace = traceroute(
            &net,
            &dns(40_006),
            &TraceConfig::default(),
            &HopPacer::default(),
            &CancellationToken::new(),
        )
        .await;
        assert!(matches!(trace.stopped, Some(ProbeStatus::Blocked(_))));
        assert!(trace.hops.is_empty());

        let net = SimNet::builder(TARGET).hops(20).silent_from(2).build();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            stop.cancel();
        });
        let started = Instant::now();
        let config = TraceConfig {
            rounds: 50,
            ..TraceConfig::default()
        };
        let trace = traceroute(&net, &dns(40_007), &config, &HopPacer::default(), &cancel).await;
        assert!(trace.cancelled);
        assert!(started.elapsed() < Duration::from_millis(2_100));
    }

    #[test]
    fn pacer_interval_has_a_floor() {
        assert_eq!(
            HopPacer::new(Duration::from_millis(10)).interval(),
            MIN_HOP_INTERVAL
        );
    }

    #[test]
    fn a_flow_without_a_source_port_gets_one() {
        let flow = sweep_flow(
            &ProbeSpec::tcp_connect(TARGET, 443),
            &TraceConfig::default(),
        );
        assert!(flow.source_port.is_some());
        assert_eq!(flow.timeout, Duration::from_secs(1));
    }
}
