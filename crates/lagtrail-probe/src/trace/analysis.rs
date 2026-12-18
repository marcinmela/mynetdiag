//! What a path sweep shows, hop by hop (DESIGN §8.4; ADR 011). Pure functions over the samples
//! of [`super::PathTrace`], so the rules are tested on synthetic data.
//!
//! - Loss counts only where it **carries on to the end** of the path. A hop that loses answers
//!   while a later hop answers more often is limiting its ICMP replies ("response rate limit"),
//!   not losing packets.
//! - A hop that never answers while a later hop does is **silent**: unknown, never loss.
//! - Hops past the last answer of a path that does not reach its destination are **beyond
//!   reach**: unknown as well (the path of a dead flow ends there, D4).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// How much more often a later hop must answer than this one for this hop's missing answers to
/// count as a rate limit rather than loss.
pub const RATE_LIMIT_MARGIN: f64 = 0.2;
/// Fewest samples at a hop for the alternating-pattern check.
pub const MIN_PATTERN_SAMPLES: usize = 4;

/// What came back for one TTL-limited probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "answer", content = "from", rename_all = "snake_case")]
pub enum HopAnswer {
    /// Nothing within the timeout and the late window.
    NoAnswer,
    /// An answer after the timeout; its kind and sender are not kept.
    Late,
    /// ICMP Time Exceeded from a router (address unknown on some systems).
    Hop(Option<IpAddr>),
    /// The destination itself answered (reply, RST, port unreachable).
    Destination,
    /// A router answered with ICMP destination unreachable: the path ends there.
    Unreachable(Option<IpAddr>),
}

impl HopAnswer {
    pub fn answered(self) -> bool {
        self != HopAnswer::NoAnswer
    }

    fn router(self) -> Option<IpAddr> {
        match self {
            HopAnswer::Hop(addr) | HopAnswer::Unreachable(addr) => addr,
            _ => None,
        }
    }
}

/// One probe at one TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopSample {
    pub round: u16,
    pub answer: HopAnswer,
    /// Round-trip time of an answer within the timeout.
    pub rtt: Option<Duration>,
}

/// The samples of one TTL, in the order they were sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopRecord {
    pub ttl: u8,
    pub samples: Vec<HopSample>,
}

impl HopRecord {
    pub fn sent(&self) -> usize {
        self.samples.len()
    }

    pub fn answered(&self) -> usize {
        self.samples.iter().filter(|s| s.answer.answered()).count()
    }

    fn rate(&self) -> f64 {
        if self.samples.is_empty() {
            0.0
        } else {
            self.answered() as f64 / self.sent() as f64
        }
    }

    fn reached_destination(&self) -> bool {
        self.samples
            .iter()
            .any(|s| s.answer == HopAnswer::Destination)
    }
}

/// The verdict on one hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HopVerdict {
    /// Every probe was answered.
    Responding,
    /// Never answered, while a later hop did: unknown, not loss (§8.4).
    Silent,
    /// Some answers missing, but a later hop answers clearly more often: the router limits its
    /// ICMP replies. Not loss (§8.4).
    RateLimited,
    /// Some answers missing, and the loss carries on to the end of the path.
    Lossy,
    /// The destination (its own loss is [`PathAnalysis::destination_loss`]).
    Destination,
    /// The last hop that answered on a path that does not reach the destination, with answers
    /// missing: nothing later to compare with.
    Inconclusive,
    /// Past the last answer of a path that does not reach the destination: unknown.
    BeyondReach,
}

/// Round-trip times of the answers within the timeout at one hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttStats {
    pub min: Duration,
    pub avg: Duration,
    pub max: Duration,
    pub last: Duration,
    /// Standard deviation.
    pub stdev: Duration,
}

impl RttStats {
    pub fn from_samples(rtts: &[Duration]) -> Option<Self> {
        let last = *rtts.last()?;
        let secs: Vec<f64> = rtts.iter().map(Duration::as_secs_f64).collect();
        let n = secs.len() as f64;
        let mean = secs.iter().sum::<f64>() / n;
        let var = secs.iter().map(|s| (s - mean).powi(2)).sum::<f64>() / n;
        Some(Self {
            min: *rtts.iter().min()?,
            avg: Duration::from_secs_f64(mean),
            max: *rtts.iter().max()?,
            last,
            stdev: Duration::from_secs_f64(var.sqrt()),
        })
    }
}

/// An address that answered at a hop, and how often.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Responder {
    pub addr: IpAddr,
    pub answers: u16,
}

/// One hop, summarised.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HopSummary {
    pub ttl: u8,
    pub sent: u16,
    pub answered: u16,
    /// Missing answers: `1 − answered / sent`. Not loss unless the verdict is `lossy` or this
    /// is the destination.
    pub missing: f64,
    /// Routers that answered (most answers first).
    pub responders: Vec<Responder>,
    pub rtt: Option<RttStats>,
    /// Answers and silences alternate (≥ 75 % of consecutive samples differ): the typical
    /// pattern of an ICMP rate limit.
    pub alternating: bool,
    pub verdict: HopVerdict,
}

/// The whole path, summarised.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathAnalysis {
    pub hops: Vec<HopSummary>,
    /// Lowest TTL at which the destination answered.
    pub destination_ttl: Option<u8>,
    /// Highest TTL with any answer (up to the destination).
    pub reach_ttl: Option<u8>,
    /// Missing answers of the destination: the path's real loss.
    pub destination_loss: Option<f64>,
    /// When the destination loses answers: the lowest TTL of the unbroken run of lossy hops
    /// that ends at the destination (the loss starts at or before this hop, after the previous
    /// answering one).
    pub loss_from_ttl: Option<u8>,
    pub silent_hops: u8,
    pub rate_limited_hops: u8,
    /// TTLs answered by more than one router on this one flow (per-packet balancing or a
    /// route change during the sweep).
    pub multipath_ttls: Vec<u8>,
}

/// Classifies every hop of a sweep. `records` may come in any order; TTLs without samples are
/// left out.
pub fn analyze(records: &[HopRecord]) -> PathAnalysis {
    let mut hops: Vec<&HopRecord> = records.iter().filter(|r| r.sent() > 0).collect();
    hops.sort_by_key(|r| r.ttl);
    let destination_ttl = hops.iter().find(|r| r.reached_destination()).map(|r| r.ttl);
    if let Some(dest) = destination_ttl {
        hops.retain(|r| r.ttl <= dest);
    }
    let reach_ttl = hops.iter().rev().find(|r| r.answered() > 0).map(|r| r.ttl);
    let rate_at = |ttl: u8| hops.iter().find(|r| r.ttl == ttl).map(|r| r.rate());

    let summaries: Vec<HopSummary> = hops
        .iter()
        .map(|r| {
            let rate = r.rate();
            let downstream = hops
                .iter()
                .filter(|h| h.ttl > r.ttl && h.answered() > 0)
                .map(|h| h.rate())
                .fold(None, |m: Option<f64>, x| Some(m.map_or(x, |m| m.max(x))));
            let verdict = if Some(r.ttl) == destination_ttl {
                HopVerdict::Destination
            } else if reach_ttl.is_none_or(|reach| r.ttl > reach) {
                HopVerdict::BeyondReach
            } else if r.answered() == 0 {
                HopVerdict::Silent
            } else if r.answered() == r.sent() {
                HopVerdict::Responding
            } else {
                match downstream {
                    Some(best) if best >= rate + RATE_LIMIT_MARGIN => HopVerdict::RateLimited,
                    Some(_) => HopVerdict::Lossy,
                    None => HopVerdict::Inconclusive,
                }
            };
            summarise(r, verdict)
        })
        .collect();

    let destination_loss = destination_ttl.and_then(rate_at).map(|rate| 1.0 - rate);
    // The path's loss starts at the lowest hop of the unbroken run of lossy (or silent) hops
    // that ends at the destination.
    let loss_from_ttl = match (destination_ttl, destination_loss) {
        (Some(dest), Some(loss)) if loss > 0.0 => {
            let mut start = dest;
            for h in summaries.iter().rev().filter(|h| h.ttl < dest) {
                match h.verdict {
                    HopVerdict::Lossy => start = h.ttl,
                    HopVerdict::Silent => {}
                    _ => break,
                }
            }
            Some(start)
        }
        _ => None,
    };
    let count = |v: HopVerdict| summaries.iter().filter(|h| h.verdict == v).count() as u8;
    PathAnalysis {
        destination_ttl,
        reach_ttl,
        destination_loss,
        loss_from_ttl,
        silent_hops: count(HopVerdict::Silent),
        rate_limited_hops: count(HopVerdict::RateLimited),
        multipath_ttls: summaries
            .iter()
            .filter(|h| h.responders.len() > 1)
            .map(|h| h.ttl)
            .collect(),
        hops: summaries,
    }
}

fn summarise(r: &HopRecord, verdict: HopVerdict) -> HopSummary {
    let mut by_addr: BTreeMap<IpAddr, u16> = BTreeMap::new();
    for s in &r.samples {
        if let Some(addr) = s.answer.router() {
            *by_addr.entry(addr).or_default() += 1;
        }
    }
    let mut responders: Vec<Responder> = by_addr
        .into_iter()
        .map(|(addr, answers)| Responder { addr, answers })
        .collect();
    responders.sort_by_key(|r| std::cmp::Reverse(r.answers));
    let rtts: Vec<Duration> = r.samples.iter().filter_map(|s| s.rtt).collect();
    HopSummary {
        ttl: r.ttl,
        sent: r.sent() as u16,
        answered: r.answered() as u16,
        missing: 1.0 - r.rate(),
        responders,
        rtt: RttStats::from_samples(&rtts),
        alternating: alternating(r),
        verdict,
    }
}

fn alternating(r: &HopRecord) -> bool {
    let pattern: Vec<bool> = r.samples.iter().map(|s| s.answer.answered()).collect();
    if pattern.len() < MIN_PATTERN_SAMPLES
        || pattern.iter().all(|a| *a)
        || pattern.iter().all(|a| !*a)
    {
        return false;
    }
    let changes = pattern.windows(2).filter(|w| w[0] != w[1]).count();
    changes * 4 >= (pattern.len() - 1) * 3
}

/// The comparison of a dead flow's path with a live flow's path to the same destination (D4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathComparison {
    /// Highest TTL at which the dead flow got any answer.
    pub dead_reach: Option<u8>,
    /// The destination's TTL on the live flow.
    pub alive_destination: Option<u8>,
    /// The dead flow reached the destination at least once.
    pub dead_reaches_destination: bool,
    /// Some hop past `dead_reach` answers on the live flow but never on the dead one: the dead
    /// flow's packets demonstrably stop after this TTL (silent hops of the live path are not
    /// counted).
    pub stops_after: Option<u8>,
    /// The dead flow got answers from the last hop before the destination that answers on the
    /// live flow: its packets travel the whole way to the destination's doorstep.
    pub reaches_last_hop: bool,
    /// TTLs where the two flows were answered by different routers (ECMP/LAG, D6).
    pub divergent_ttls: Vec<u8>,
}

/// Compares the paths of a dead flow and a live flow (same protocol and destination).
pub fn compare_paths(dead: &PathAnalysis, alive: &PathAnalysis) -> PathComparison {
    let answers = |p: &PathAnalysis| -> BTreeSet<u8> {
        p.hops
            .iter()
            .filter(|h| h.answered > 0)
            .map(|h| h.ttl)
            .collect()
    };
    let dead_answers = answers(dead);
    let alive_answers = answers(alive);
    let dead_reach = dead_answers.iter().next_back().copied();
    let alive_destination = alive.destination_ttl;
    let before_destination = |ttl: &u8| alive_destination.is_none_or(|dest| *ttl < dest);
    let stops_after = alive_answers
        .iter()
        .filter(|t| before_destination(t))
        .any(|t| dead_reach.is_none_or(|reach| *t > reach))
        .then_some(dead_reach.unwrap_or(0));
    let last_alive_hop = alive_answers.iter().rev().find(|t| before_destination(t));
    let reaches_last_hop = last_alive_hop.is_some_and(|t| dead_answers.contains(t));
    PathComparison {
        dead_reach,
        alive_destination,
        dead_reaches_destination: dead.destination_ttl.is_some(),
        stops_after,
        reaches_last_hop,
        divergent_ttls: multipath(&[dead, alive]),
    }
}

/// TTLs where different flows to the same destination are answered by different routers
/// (ECMP or link aggregation, D6). Each flow's most frequent responder at a TTL is compared.
pub fn multipath(paths: &[&PathAnalysis]) -> Vec<u8> {
    let mut routers: BTreeMap<u8, BTreeSet<IpAddr>> = BTreeMap::new();
    for path in paths {
        for hop in &path.hops {
            if hop.verdict == HopVerdict::Destination {
                continue;
            }
            if let Some(top) = hop.responders.first() {
                routers.entry(hop.ttl).or_default().insert(top.addr);
            }
        }
    }
    routers
        .into_iter()
        .filter(|(_, set)| set.len() > 1)
        .map(|(ttl, _)| ttl)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn router(n: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, n)))
    }

    /// A path from a pattern per TTL: `R` router answer, `D` destination, `.` no answer.
    fn path(rows: &[&str]) -> Vec<HopRecord> {
        rows.iter()
            .enumerate()
            .map(|(i, row)| {
                let ttl = i as u8 + 1;
                HopRecord {
                    ttl,
                    samples: row
                        .chars()
                        .enumerate()
                        .map(|(round, c)| HopSample {
                            round: round as u16,
                            answer: match c {
                                'R' => HopAnswer::Hop(router(ttl)),
                                'D' => HopAnswer::Destination,
                                'U' => HopAnswer::Unreachable(router(ttl)),
                                'L' => HopAnswer::Late,
                                _ => HopAnswer::NoAnswer,
                            },
                            rtt: (c == 'R' || c == 'D')
                                .then(|| Duration::from_millis(10 * u64::from(ttl))),
                        })
                        .collect(),
                }
            })
            .collect()
    }

    fn verdicts(a: &PathAnalysis) -> Vec<HopVerdict> {
        a.hops.iter().map(|h| h.verdict).collect()
    }

    use HopVerdict::*;

    #[test]
    fn a_clean_path() {
        let a = analyze(&path(&["RRR", "RRR", "RRR", "DDD"]));
        assert_eq!(
            verdicts(&a),
            [Responding, Responding, Responding, Destination]
        );
        assert_eq!(a.destination_ttl, Some(4));
        assert_eq!(a.destination_loss, Some(0.0));
        assert_eq!(a.loss_from_ttl, None);
        assert_eq!(a.hops[1].rtt.unwrap().avg, Duration::from_millis(20));
    }

    #[test]
    fn alternating_asterisks_on_the_first_hop_are_a_rate_limit() {
        // DESIGN §2: alternating asterisks on hop 1 were the router's ICMP rate limit.
        let a = analyze(&path(&["R.R.R.R.", "RRRRRRRR", "RRRRRRRR", "DDDDDDDD"]));
        assert_eq!(a.hops[0].verdict, RateLimited);
        assert!(a.hops[0].alternating);
        assert_eq!(a.rate_limited_hops, 1);
        assert_eq!(a.destination_loss, Some(0.0));
    }

    #[test]
    fn a_hop_that_never_answers_is_silent_not_loss() {
        let a = analyze(&path(&["RRR", "...", "RRR", "DDD"]));
        assert_eq!(verdicts(&a), [Responding, Silent, Responding, Destination]);
        assert_eq!(a.silent_hops, 1);
        assert_eq!(a.destination_loss, Some(0.0));
        assert!(!a.hops[1].alternating);
    }

    #[test]
    fn loss_that_carries_on_to_the_destination_is_loss() {
        let a = analyze(&path(&[
            "RRRRRRRRRR",
            "RRRRRRRRRR",
            "RR.RRR.RR.",
            "R.RRR.RR.R",
            "DD.DDD.D.D",
        ]));
        assert_eq!(
            verdicts(&a),
            [Responding, Responding, Lossy, Lossy, Destination]
        );
        assert_eq!(a.loss_from_ttl, Some(3));
        assert!((a.destination_loss.unwrap() - 0.3).abs() < 1e-9);
    }

    #[test]
    fn a_rate_limited_hop_before_real_loss_stays_rate_limited() {
        let a = analyze(&path(&[
            "R.R.R.R.R.",
            "RRRRRRRRRR",
            "RRRR.RRRR.",
            "DDDD.DDDD.",
        ]));
        assert_eq!(verdicts(&a), [RateLimited, Responding, Lossy, Destination]);
        assert_eq!(a.loss_from_ttl, Some(3));
    }

    #[test]
    fn a_dead_path_ends_beyond_reach() {
        let a = analyze(&path(&["RRR", "RRR", "...", "...", "..."]));
        assert_eq!(
            verdicts(&a),
            [
                Responding,
                Responding,
                BeyondReach,
                BeyondReach,
                BeyondReach
            ]
        );
        assert_eq!(a.destination_ttl, None);
        assert_eq!(a.reach_ttl, Some(2));
        assert_eq!(a.destination_loss, None);
        let partial = analyze(&path(&["RRR", "R.R", "..."]));
        assert_eq!(partial.hops[1].verdict, Inconclusive);
    }

    #[test]
    fn hops_past_the_destination_and_late_answers() {
        let mut records = path(&["RRR", "RLR", "DDD"]);
        records.push(HopRecord {
            ttl: 4,
            samples: vec![HopSample {
                round: 0,
                answer: HopAnswer::Destination,
                rtt: None,
            }],
        });
        let a = analyze(&records);
        assert_eq!(a.hops.len(), 3);
        assert_eq!(a.hops[1].verdict, Responding, "a late answer is an answer");
        assert_eq!(a.hops[1].rtt.unwrap().last, Duration::from_millis(20));
    }

    #[test]
    fn several_routers_at_one_ttl_are_reported() {
        let mut records = path(&["RRR", "RRR", "DDD"]);
        records[1].samples[2].answer = HopAnswer::Hop(router(77));
        let a = analyze(&records);
        assert_eq!(a.multipath_ttls, [2]);
        assert_eq!(a.hops[1].responders[0].answers, 2);
    }

    #[test]
    fn dead_flow_stopping_after_a_hop() {
        let alive = analyze(&path(&["RRR", "RRR", "...", "RRR", "DDD"]));
        let dead = analyze(&path(&["RRR", "...", "...", "...", "..."]));
        let c = compare_paths(&dead, &alive);
        assert_eq!(c.dead_reach, Some(1));
        assert_eq!(c.stops_after, Some(1));
        assert!(!c.reaches_last_hop);
        assert!(!c.dead_reaches_destination);
    }

    #[test]
    fn dead_flow_reaching_the_last_hop() {
        // The silent hop 3 is silent on both flows and does not count.
        let alive = analyze(&path(&["RRR", "RRR", "...", "RRR", "DDD"]));
        let dead = analyze(&path(&["RRR", "RRR", "...", "R.R", "..."]));
        let c = compare_paths(&dead, &alive);
        assert_eq!(c.dead_reach, Some(4));
        assert_eq!(c.stops_after, None);
        assert!(c.reaches_last_hop);
        assert_eq!(c.alive_destination, Some(5));
    }

    #[test]
    fn different_routers_for_different_flows_are_multipath() {
        let alive = analyze(&path(&["RRR", "RRR", "DDD"]));
        let mut other = path(&["RRR", "RRR", "DDD"]);
        for s in &mut other[1].samples {
            s.answer = HopAnswer::Hop(router(42));
        }
        let other = analyze(&other);
        assert_eq!(multipath(&[&alive, &other]), [2]);
        assert_eq!(compare_paths(&other, &alive).divergent_ttls, [2]);
    }

    #[test]
    fn unreachable_ends_the_path() {
        let a = analyze(&path(&["RRR", "UUU"]));
        assert_eq!(a.reach_ttl, Some(2));
        assert_eq!(a.hops[1].responders.len(), 1);
    }
}
