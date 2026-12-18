//! Latency under load (DESIGN §7 F3) and responsiveness (F4), as pure functions over the latency
//! samples of a test (ADR 027).
//!
//! - **Increase:** the median round trip while loaded minus the median while idle. Medians, not
//!   means: one late reply does not move the grade, a full queue does.
//! - **Grade:** from the larger of the download and upload increases, with the thresholds of
//!   the bufferbloat grades in common use (Waveform's test; DSLReports used similar ones):
//!   A < 30 ms, B < 60 ms, C < 200 ms, D < 400 ms, F from 400 ms. A connection that loses
//!   more than a quarter of its latency probes under load gets F whatever the increase, since
//!   the lost ones are the slowest.
//! - **Responsiveness (RPM):** round trips per minute while loaded, `60 000 / median loaded RTT
//!   (ms)`, the unit of the IETF draft "Responsiveness under Working Conditions". The draft
//!   measures with new and loaded connections to a server that supports it; this is an
//!   approximation from the same probes as the grade, labelled as such (ADR 027).

use serde::{Deserialize, Serialize};

/// A bufferbloat grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

impl Grade {
    pub fn as_str(self) -> &'static str {
        match self {
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::F => "F",
        }
    }
}

/// Upper bounds (exclusive) of A–D, milliseconds of added latency.
pub const THRESHOLDS_MS: [(Grade, f64); 4] = [
    (Grade::A, 30.0),
    (Grade::B, 60.0),
    (Grade::C, 200.0),
    (Grade::D, 400.0),
];
/// Share of probes lost under load that is graded F.
pub const LOSS_FOR_F: f64 = 0.25;

/// The grade of an increase of `increase_ms` with `loss` (0–1) of probes lost under load.
pub fn grade(increase_ms: f64, loss: f64) -> Grade {
    if loss > LOSS_FOR_F {
        return Grade::F;
    }
    let increase = increase_ms.max(0.0);
    THRESHOLDS_MS
        .iter()
        .find(|(_, limit)| increase < *limit)
        .map_or(Grade::F, |(g, _)| *g)
}

/// Round trips per minute at `rtt_ms`.
pub fn rpm(rtt_ms: f64) -> Option<u32> {
    (rtt_ms > 0.0).then(|| (60_000.0 / rtt_ms).round().min(f64::from(u32::MAX)) as u32)
}

/// Statistics of a set of latency probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyStats {
    pub sent: u32,
    /// Probes that got no answer within their timeout.
    pub lost: u32,
    pub min_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p90_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Mean absolute difference between consecutive answers (RFC 3550 style, unsmoothed).
    pub jitter_ms: Option<f64>,
}

impl LatencyStats {
    /// From round trips in the order sent; `None` is a lost probe. Probes that could not be
    /// sent (blocked, skipped) are left out by the caller.
    pub fn from_samples(samples: &[Option<f64>]) -> LatencyStats {
        let mut ok: Vec<f64> = samples.iter().flatten().copied().collect();
        let in_order = ok.clone();
        ok.sort_by(f64::total_cmp);
        let jitter = (in_order.len() > 1).then(|| {
            in_order
                .windows(2)
                .map(|w| (w[1] - w[0]).abs())
                .sum::<f64>()
                / (in_order.len() - 1) as f64
        });
        LatencyStats {
            sent: samples.len() as u32,
            lost: samples.iter().filter(|s| s.is_none()).count() as u32,
            min_ms: ok.first().copied(),
            p50_ms: quantile(&ok, 0.5),
            p90_ms: quantile(&ok, 0.9),
            max_ms: ok.last().copied(),
            jitter_ms: jitter,
        }
    }

    pub fn loss(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            f64::from(self.lost) / f64::from(self.sent)
        }
    }
}

/// Linear interpolation between closest ranks, on sorted values.
fn quantile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let pos = q * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let frac = pos - lo as f64;
    Some(sorted[lo] + (sorted[hi] - sorted[lo]) * frac)
}

/// The fewest answered probes, idle and loaded each, for a grade (§8.4 "sample too small").
pub const MIN_ANSWERED: u32 = 5;

/// The added latency of `loaded` over `idle`, when both have enough answers.
pub fn increase(idle: &LatencyStats, loaded: &LatencyStats) -> Option<f64> {
    if idle.sent - idle.lost < MIN_ANSWERED || loaded.sent - loaded.lost < MIN_ANSWERED {
        return None;
    }
    let added = (loaded.p50_ms? - idle.p50_ms?).max(0.0);
    Some((added * 10.0).round() / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades_follow_the_thresholds() {
        let cases = [
            (0.0, Grade::A),
            (29.9, Grade::A),
            (30.0, Grade::B),
            (59.0, Grade::B),
            (60.0, Grade::C),
            (199.0, Grade::C),
            (200.0, Grade::D),
            (399.0, Grade::D),
            (400.0, Grade::F),
            (2_000.0, Grade::F),
            (-5.0, Grade::A),
        ];
        for (ms, g) in cases {
            assert_eq!(grade(ms, 0.0), g, "{ms}");
        }
        assert_eq!(grade(5.0, 0.26), Grade::F);
        assert_eq!(grade(5.0, 0.25), Grade::A);
    }

    #[test]
    fn stats_use_medians_and_count_losses() {
        let s =
            LatencyStats::from_samples(&[Some(10.0), Some(30.0), None, Some(20.0), Some(1000.0)]);
        assert_eq!((s.sent, s.lost), (5, 1));
        assert_eq!(s.min_ms, Some(10.0));
        assert_eq!(s.p50_ms, Some(25.0));
        assert_eq!(s.max_ms, Some(1000.0));
        assert_eq!(s.loss(), 0.2);
        // |30-10| + |20-30| + |1000-20| over 3
        assert!((s.jitter_ms.unwrap() - 1010.0 / 3.0).abs() < 1e-9);
        let empty = LatencyStats::from_samples(&[]);
        assert_eq!((empty.p50_ms, empty.loss()), (None, 0.0));
    }

    #[test]
    fn the_increase_needs_enough_answers_on_both_sides() {
        let idle = LatencyStats::from_samples(&[Some(10.0); 10]);
        let loaded = LatencyStats::from_samples(&[Some(130.0); 10]);
        assert_eq!(increase(&idle, &loaded), Some(120.0));
        let thin = LatencyStats::from_samples(&[Some(130.0), None, None, None, None, None]);
        assert_eq!(increase(&idle, &thin), None);
        // Faster under load (noise) is no increase.
        let faster = LatencyStats::from_samples(&[Some(8.0); 10]);
        assert_eq!(increase(&idle, &faster), Some(0.0));
    }

    #[test]
    fn rpm_is_round_trips_per_minute() {
        assert_eq!(rpm(60.0), Some(1000));
        assert_eq!(rpm(25.0), Some(2400));
        assert_eq!(rpm(0.0), None);
    }
}
