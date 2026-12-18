//! Statistics of the flow test (DESIGN §7 D3, §8.1; ADR 011): per-flow verdicts, the share of
//! dead flows, consistency, and an exact test of "dead flows" against random loss.
//!
//! **The test.** Under random loss every attempt fails independently with the same probability,
//! so, given how many attempts failed in a group, every way of placing those failures among the
//! group's attempts is equally likely (the conditional, permutation-style test; Fisher's exact test
//! is the two-flow case). The statistic is the number of **dead flows** (every attempt failed).
//! Its exact distribution under random loss is computed by dynamic programming over the flows,
//! and the p-value is the chance of at least as many dead flows as observed. Conditioning on the
//! observed failures removes the unknown loss rate, so the test is valid for any loss rate and
//! any number of attempts, without a large-sample approximation.
//!
//! Groups (one per protocol, target and port, see [`super::FlowGroup`]) are never pooled: the
//! overall test is stratified, i.e. the dead-flow counts of the groups are added and their null
//! distributions convolved. A target that drops every flow of one protocol (ICMP blocked, §8.4)
//! then adds the same number of dead flows to the observation and to every outcome of the null
//! distribution, and is not evidence of flow dependence.

use serde::{Deserialize, Serialize};

/// Fewest measured attempts for a flow to get a verdict (ADR 004: one failure decides nothing).
pub const MIN_ATTEMPTS: u32 = 3;
/// Fewest flows with a verdict for a group or a test to be judged.
pub const MIN_FLOWS: u32 = 4;
/// Significance level for [`GroupVerdict::FlowDependent`]. The diagnosis (S10) grades evidence
/// on the p-value itself (DESIGN §8.1 asks for p < 10⁻⁶ for "certain").
pub const FLOW_DEPENDENCE_ALPHA: f64 = 1e-3;
/// Largest number of attempts per flow the exact test accepts.
pub const MAX_ATTEMPTS: u32 = 32;

/// Measured attempts of one flow: how many, and how many failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowCounts {
    pub attempts: u32,
    pub failed: u32,
}

impl FlowCounts {
    pub fn new(attempts: u32, failed: u32) -> Self {
        debug_assert!(failed <= attempts);
        Self { attempts, failed }
    }

    pub fn verdict(self) -> FlowVerdict {
        if self.attempts < MIN_ATTEMPTS {
            FlowVerdict::Insufficient
        } else if self.failed == 0 {
            FlowVerdict::Alive
        } else if self.failed == self.attempts {
            FlowVerdict::Dead
        } else {
            FlowVerdict::Mixed
        }
    }
}

/// The verdict on one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowVerdict {
    /// Every measured attempt was answered.
    Alive,
    /// Every measured attempt failed.
    Dead,
    /// Some attempts were answered and some failed.
    Mixed,
    /// Fewer than [`MIN_ATTEMPTS`] measured attempts.
    Insufficient,
}

/// The verdict on a group of flows (or on the whole test).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupVerdict {
    /// No attempt failed.
    NoLoss,
    /// Attempts failed, but not more dead flows than random loss explains.
    RandomLoss,
    /// More dead flows than random loss explains (p < [`FLOW_DEPENDENCE_ALPHA`]).
    FlowDependent,
    /// Every flow is dead: the target does not answer this protocol at all (§8.4), which says
    /// nothing about flows.
    AllFlowsDead,
    /// Fewer than [`MIN_FLOWS`] flows with a verdict.
    Inconclusive,
}

/// Statistics of a group of flows, or of the whole test (stratified by group).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowStats {
    /// Flows with a verdict (at least [`MIN_ATTEMPTS`] measured attempts).
    pub flows: u32,
    pub alive: u32,
    pub dead: u32,
    pub mixed: u32,
    /// Flows left out for lack of measured attempts.
    pub insufficient: u32,
    /// Measured attempts of the flows with a verdict, and how many failed.
    pub attempts: u32,
    pub failed: u32,
    /// `dead / flows`.
    pub dead_share: Option<f64>,
    /// Share of flows whose attempts all agree (alive or dead): `(alive + dead) / flows`.
    pub consistency: Option<f64>,
    /// `failed / attempts`.
    pub loss: Option<f64>,
    /// Chance of at least `dead` dead flows under random loss (exact conditional test). `None`
    /// when there are fewer than [`MIN_FLOWS`] flows.
    pub p_value: Option<f64>,
    /// Groups in which every flow is dead (a target that does not answer the protocol at all).
    /// The verdict is judged on the other groups.
    pub all_dead_groups: u32,
    pub verdict: GroupVerdict,
}

/// Statistics of one group of flows.
pub fn group_stats(flows: &[FlowCounts]) -> FlowStats {
    stratified_stats(&[flows])
}

/// Statistics over several groups, never pooled: counts are summed, and the test is stratified.
pub fn stratified_stats(groups: &[&[FlowCounts]]) -> FlowStats {
    let mut stats = FlowStats {
        flows: 0,
        alive: 0,
        dead: 0,
        mixed: 0,
        insufficient: 0,
        attempts: 0,
        failed: 0,
        dead_share: None,
        consistency: None,
        loss: None,
        p_value: None,
        all_dead_groups: 0,
        verdict: GroupVerdict::Inconclusive,
    };
    let mut null = vec![1.0];
    let mut judged_groups = 0;
    // Failures outside the all-dead groups.
    let mut failed_elsewhere = 0;
    for group in groups {
        let judged: Vec<FlowCounts> = group
            .iter()
            .copied()
            .filter(|c| c.verdict() != FlowVerdict::Insufficient)
            .map(|c| FlowCounts::new(c.attempts.min(MAX_ATTEMPTS), c.failed.min(MAX_ATTEMPTS)))
            .collect();
        stats.insufficient += u32::try_from(group.len() - judged.len()).unwrap_or(u32::MAX);
        if judged.is_empty() {
            continue;
        }
        let mut group_dead = 0;
        let mut group_failed = 0;
        for c in &judged {
            group_failed += c.failed;
            stats.flows += 1;
            stats.attempts += c.attempts;
            stats.failed += c.failed;
            match c.verdict() {
                FlowVerdict::Alive => stats.alive += 1,
                FlowVerdict::Dead => {
                    stats.dead += 1;
                    group_dead += 1;
                }
                FlowVerdict::Mixed => stats.mixed += 1,
                FlowVerdict::Insufficient => {}
            }
        }
        judged_groups += 1;
        if group_dead == judged.len() {
            stats.all_dead_groups += 1;
        } else {
            failed_elsewhere += group_failed;
        }
        null = convolve(&null, &dead_count_distribution(&judged));
    }
    if stats.flows == 0 {
        return stats;
    }
    let flows = f64::from(stats.flows);
    stats.dead_share = Some(f64::from(stats.dead) / flows);
    stats.consistency = Some(f64::from(stats.alive + stats.dead) / flows);
    stats.loss = Some(f64::from(stats.failed) / f64::from(stats.attempts));
    if stats.flows < MIN_FLOWS {
        return stats;
    }
    let p = tail(&null, stats.dead as usize);
    stats.p_value = Some(p);
    stats.verdict = if stats.all_dead_groups == judged_groups {
        GroupVerdict::AllFlowsDead
    } else if failed_elsewhere == 0 {
        GroupVerdict::NoLoss
    } else if p < FLOW_DEPENDENCE_ALPHA {
        GroupVerdict::FlowDependent
    } else {
        GroupVerdict::RandomLoss
    };
    stats
}

/// The distribution of the number of dead flows under random loss, given the total failures of
/// `flows` (index: number of dead flows; sums to 1).
///
/// Each arrangement of the failures over the attempts is equally likely, so a flow with `m`
/// attempts takes `k` of them in `C(m, k)` ways. `table[f][d]` holds the (scaled) number of
/// arrangements of `f` failures over the flows seen so far with `d` dead flows.
pub fn dead_count_distribution(flows: &[FlowCounts]) -> Vec<f64> {
    let total: usize = flows.iter().map(|c| c.failed as usize).sum();
    let n = flows.len();
    let width = n + 1;
    let mut table = vec![0.0f64; (total + 1) * width];
    table[0] = 1.0;
    let mut reach = 0usize;
    for (seen, c) in flows.iter().enumerate() {
        let m = c.attempts as usize;
        let mut next = vec![0.0f64; (total + 1) * width];
        for f in 0..=reach.min(total) {
            for d in 0..=seen {
                let w = table[f * width + d];
                if w == 0.0 {
                    continue;
                }
                for k in 0..=m.min(total - f) {
                    let dead = usize::from(k == m && m > 0);
                    if d + dead >= width {
                        continue;
                    }
                    next[(f + k) * width + d + dead] += w * binomial(m, k);
                }
            }
        }
        reach += m;
        // Rescale: only ratios matter, and this keeps the weights within f64's range.
        let max = next.iter().copied().fold(0.0, f64::max);
        if max > 0.0 {
            next.iter_mut().for_each(|w| *w /= max);
        }
        table = next;
    }
    let row = &table[total * width..(total + 1) * width];
    let sum: f64 = row.iter().sum();
    if sum == 0.0 {
        let mut dist = vec![0.0; width];
        dist[0] = 1.0;
        return dist;
    }
    row.iter().map(|w| w / sum).collect()
}

/// `P(X >= at)` for the distribution `dist`, clamped to `[0, 1]`.
fn tail(dist: &[f64], at: usize) -> f64 {
    dist.iter().skip(at).sum::<f64>().clamp(0.0, 1.0)
}

fn convolve(a: &[f64], b: &[f64]) -> Vec<f64> {
    let mut out = vec![0.0; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] += x * y;
        }
    }
    out
}

fn binomial(n: usize, k: usize) -> f64 {
    let k = k.min(n - k);
    (0..k).fold(1.0, |acc, i| acc * (n - i) as f64 / (i + 1) as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::SplitMix;

    const N: usize = 16;
    const M: u32 = 6;

    /// `N` flows of `M` attempts; `dead[i]` flows drop everything, the others lose each attempt
    /// with probability `background`.
    fn scenario(rng: &mut SplitMix, dead: &[bool], background: f64) -> Vec<FlowCounts> {
        dead.iter()
            .map(|&is_dead| {
                let failed = if is_dead {
                    M
                } else {
                    (0..M).filter(|_| rng.chance(background)).count() as u32
                };
                FlowCounts::new(M, failed)
            })
            .collect()
    }

    /// Exactly half of the flows dead, chosen at random (the nftables 5-tuple hash of the lab).
    fn half_dead(rng: &mut SplitMix) -> Vec<bool> {
        let mut dead: Vec<bool> = (0..N).map(|i| i < N / 2).collect();
        rng.shuffle(&mut dead);
        dead
    }

    fn random_loss(rng: &mut SplitMix, loss: f64) -> Vec<FlowCounts> {
        (0..N)
            .map(|_| FlowCounts::new(M, (0..M).filter(|_| rng.chance(loss)).count() as u32))
            .collect()
    }

    #[test]
    fn half_of_the_flows_dead_is_flow_dependent() {
        // PLAN S07 acceptance: 40–60 % dead flows, consistency ≥ 90 %, p < 1e-6.
        for seed in 0..500 {
            let mut rng = SplitMix(seed);
            let dead = half_dead(&mut rng);
            let stats = group_stats(&scenario(&mut rng, &dead, 0.0));
            let share = stats.dead_share.unwrap();
            assert!((0.4..=0.6).contains(&share), "seed {seed}: {stats:?}");
            assert!(stats.consistency.unwrap() >= 0.9, "seed {seed}: {stats:?}");
            assert!(stats.p_value.unwrap() < 1e-6, "seed {seed}: {stats:?}");
            assert_eq!(stats.verdict, GroupVerdict::FlowDependent);
        }
    }

    #[test]
    fn half_dead_with_background_loss_still_meets_the_criteria() {
        // 0.5 % random loss on top: a live flow turns "mixed" with probability 3 %, so the
        // consistency criterion may miss in a few runs; dead share and p must hold in every run.
        let mut consistent_runs = 0;
        let runs = 500;
        for seed in 0..runs {
            let mut rng = SplitMix(1_000 + seed);
            let dead = half_dead(&mut rng);
            let stats = group_stats(&scenario(&mut rng, &dead, 0.005));
            assert!(
                (0.4..=0.6).contains(&stats.dead_share.unwrap()),
                "{stats:?}"
            );
            assert!(stats.p_value.unwrap() < 1e-6, "{stats:?}");
            consistent_runs += u32::from(stats.consistency.unwrap() >= 0.9);
        }
        assert!(
            consistent_runs >= runs as u32 * 95 / 100,
            "{consistent_runs}/{runs}"
        );
    }

    #[test]
    fn fifty_percent_random_loss_shows_no_flow_dependence() {
        // PLAN S07 acceptance: "50 % random loss" is not flow-dependent. The test is exact, so a
        // false alarm at alpha 1e-3 happens in about 1 run in 1000 at most.
        let runs = 1000;
        let mut alarms = 0;
        let mut low_p = 0;
        for seed in 0..runs {
            let mut rng = SplitMix(50_000 + seed);
            let stats = group_stats(&random_loss(&mut rng, 0.5));
            assert!(stats.consistency.unwrap() < 0.5, "seed {seed}: {stats:?}");
            assert!(stats.dead_share.unwrap() < 0.25, "seed {seed}: {stats:?}");
            alarms += u32::from(stats.verdict == GroupVerdict::FlowDependent);
            low_p += u32::from(stats.p_value.unwrap() <= 0.05);
        }
        assert!(alarms <= 3, "{alarms} false alarms in {runs} runs");
        // Validity: under random loss, p <= 0.05 at most about 5 % of the time.
        assert!(
            low_p <= runs as u32 * 7 / 100,
            "{low_p} of {runs} runs had p <= 0.05"
        );
    }

    #[test]
    fn low_random_loss_is_random_loss() {
        let mut rng = SplitMix(7);
        for _ in 0..200 {
            let stats = group_stats(&random_loss(&mut rng, 0.03));
            assert_ne!(stats.verdict, GroupVerdict::FlowDependent, "{stats:?}");
        }
    }

    #[test]
    fn one_dead_flow_at_low_loss_is_significant() {
        let mut flows = vec![FlowCounts::new(M, 0); N];
        flows[3] = FlowCounts::new(M, M);
        let stats = group_stats(&flows);
        assert_eq!(stats.dead, 1);
        assert!(stats.p_value.unwrap() < 1e-6, "{stats:?}");
        assert_eq!(stats.verdict, GroupVerdict::FlowDependent);
    }

    #[test]
    fn exact_value_for_eight_of_sixteen() {
        // All 48 failures sit in 8 flows: C(16, 8) of the C(96, 48) arrangements do that.
        let mut flows = vec![FlowCounts::new(M, 0); N];
        flows.iter_mut().take(8).for_each(|c| c.failed = M);
        let p = group_stats(&flows).p_value.unwrap();
        let expected = 12_870.0 / 6.435_067_013_866_298e27;
        assert!((p / expected - 1.0).abs() < 1e-6, "{p} vs {expected}");
    }

    #[test]
    fn distribution_matches_brute_force() {
        // 4 flows of 3 attempts, 5 failures: enumerate all C(12, 5) placements.
        let flows = [
            FlowCounts::new(3, 3),
            FlowCounts::new(3, 2),
            FlowCounts::new(3, 0),
            FlowCounts::new(3, 0),
        ];
        let dist = dead_count_distribution(&flows);
        let mut counts = [0u32; 5];
        for mask in 0u32..(1 << 12) {
            if mask.count_ones() != 5 {
                continue;
            }
            let dead = (0..4)
                .filter(|f| (mask >> (f * 3)) & 0b111 == 0b111)
                .count();
            counts[dead] += 1;
        }
        let total: u32 = counts.iter().sum();
        for (d, &c) in counts.iter().enumerate() {
            assert!(
                (dist[d] - f64::from(c) / f64::from(total)).abs() < 1e-12,
                "{dist:?}"
            );
        }
    }

    #[test]
    fn unequal_attempts_are_handled() {
        let flows = [
            FlowCounts::new(4, 4),
            FlowCounts::new(5, 0),
            FlowCounts::new(3, 1),
            FlowCounts::new(6, 0),
        ];
        let dist = dead_count_distribution(&flows);
        assert!((dist.iter().sum::<f64>() - 1.0).abs() < 1e-12);
        assert_eq!(group_stats(&flows).dead, 1);
    }

    #[test]
    fn a_target_that_drops_a_whole_protocol_is_not_flow_dependence() {
        // §8.4: ICMP blocked to the target while TCP works.
        let icmp = vec![FlowCounts::new(M, M); N];
        let tcp = vec![FlowCounts::new(M, 0); N];
        assert_eq!(group_stats(&icmp).verdict, GroupVerdict::AllFlowsDead);
        let both = stratified_stats(&[&icmp, &tcp]);
        assert_eq!(both.dead, 16);
        assert_eq!(both.all_dead_groups, 1);
        assert!(both.p_value.unwrap() > 0.99, "{both:?}");
        // Judged on the TCP group, which lost nothing.
        assert_eq!(both.verdict, GroupVerdict::NoLoss);
        let mut rng = SplitMix(4);
        let lossy = random_loss(&mut rng, 0.2);
        assert_eq!(
            stratified_stats(&[&icmp, &lossy]).verdict,
            GroupVerdict::RandomLoss
        );
    }

    #[test]
    fn stratified_test_combines_flow_dependent_groups() {
        let mut rng = SplitMix(99);
        let dead = half_dead(&mut rng);
        let udp = scenario(&mut rng, &dead, 0.0);
        let dead = half_dead(&mut rng);
        let tcp = scenario(&mut rng, &dead, 0.0);
        let both = stratified_stats(&[&udp, &tcp]);
        assert_eq!(both.flows, 32);
        assert_eq!(both.dead, 16);
        assert!(both.p_value.unwrap() < 1e-30, "{both:?}");
        assert_eq!(both.verdict, GroupVerdict::FlowDependent);
    }

    #[test]
    fn small_or_empty_samples_are_inconclusive() {
        let few = [FlowCounts::new(M, M), FlowCounts::new(M, 0)];
        let stats = group_stats(&few);
        assert_eq!(stats.verdict, GroupVerdict::Inconclusive);
        assert_eq!(stats.p_value, None);
        let short = vec![FlowCounts::new(2, 2); N];
        let stats = group_stats(&short);
        assert_eq!(stats.insufficient, 16);
        assert_eq!(stats.flows, 0);
        assert_eq!(stats.verdict, GroupVerdict::Inconclusive);
        assert_eq!(group_stats(&[]).verdict, GroupVerdict::Inconclusive);
        let clean = vec![FlowCounts::new(M, 0); N];
        assert_eq!(group_stats(&clean).verdict, GroupVerdict::NoLoss);
    }

    #[test]
    fn flow_verdicts() {
        assert_eq!(FlowCounts::new(6, 0).verdict(), FlowVerdict::Alive);
        assert_eq!(FlowCounts::new(6, 6).verdict(), FlowVerdict::Dead);
        assert_eq!(FlowCounts::new(6, 2).verdict(), FlowVerdict::Mixed);
        assert_eq!(FlowCounts::new(2, 2).verdict(), FlowVerdict::Insufficient);
    }
}
