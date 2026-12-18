//! The global packets-per-second budget (DESIGN §5.2 scheduler, §15 "reasonable traffic").
//!
//! Two rules, both enforced for every packet:
//!
//! 1. **Pacing** (GCRA, a token bucket expressed in time): after a burst of at most `burst`
//!    packets, packets leave at most one every `1 s / per_second`.
//! 2. **Hard cap**: no half-open window of one second ever contains more than `per_second`
//!    packets. Pacing alone would allow `per_second + burst - 1` in a window that starts with a
//!    full burst; the cap makes "never exceeds the budget" hold exactly.
//!
//! Waiters are served first come, first served (a fair `tokio` mutex is held across the wait),
//! so a flood of probes cannot starve an early one. Dropping an `acquire` future (cancellation)
//! gives up its place without using any budget. Time is `tokio::time::Instant` (monotonic,
//! and controllable in tests).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::{Instant, sleep_until};

const WINDOW: Duration = Duration::from_secs(1);

/// A global packet budget shared by all probes of a [`Prober`](crate::Prober).
#[derive(Debug)]
pub struct PacketLimiter {
    per_second: u32,
    burst: u32,
    interval: Duration,
    state: Mutex<State>,
    granted: AtomicU64,
    #[cfg(test)]
    log: std::sync::Mutex<Vec<Instant>>,
}

#[derive(Debug, Default)]
struct State {
    /// GCRA "theoretical arrival time" of the next packet.
    tat: Option<Instant>,
    /// Grant times within the last second (at most `per_second` entries).
    recent: VecDeque<Instant>,
}

impl PacketLimiter {
    /// A budget of `per_second` packets per second with bursts of up to `burst` packets.
    /// Both are clamped to at least 1, and `burst` to at most `per_second`.
    pub fn new(per_second: u32, burst: u32) -> Self {
        let per_second = per_second.max(1);
        Self {
            per_second,
            burst: burst.clamp(1, per_second),
            interval: WINDOW / per_second,
            state: Mutex::new(State::default()),
            granted: AtomicU64::new(0),
            #[cfg(test)]
            log: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub fn per_second(&self) -> u32 {
        self.per_second
    }

    pub fn burst(&self) -> u32 {
        self.burst
    }

    /// Packets granted so far.
    pub fn granted(&self) -> u64 {
        self.granted.load(Ordering::Relaxed)
    }

    /// Waits until one more packet fits the budget and takes it. Returns the grant time.
    /// Cancel-safe: dropping the future before it completes takes nothing.
    pub async fn acquire(&self) -> Instant {
        let mut state = self.state.lock().await;
        loop {
            let now = Instant::now();
            let at = self.earliest(&mut state, now);
            if at <= now {
                self.take(&mut state, now);
                return now;
            }
            sleep_until(at).await;
        }
    }

    /// The earliest time the next packet may leave.
    fn earliest(&self, state: &mut State, now: Instant) -> Instant {
        while state.recent.front().is_some_and(|&t| t + WINDOW <= now) {
            state.recent.pop_front();
        }
        let tolerance = self.interval * (self.burst - 1);
        let paced = state
            .tat
            .map_or(now, |tat| tat.checked_sub(tolerance).unwrap_or(now));
        let capped = if state.recent.len() >= self.per_second as usize {
            state.recent.front().map_or(now, |&t| t + WINDOW)
        } else {
            now
        };
        paced.max(capped)
    }

    fn take(&self, state: &mut State, now: Instant) {
        state.tat = Some(state.tat.map_or(now, |tat| tat.max(now)) + self.interval);
        state.recent.push_back(now);
        self.granted.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.log.lock().unwrap().push(now);
    }

    /// Every grant time so far, in order (tests only).
    #[cfg(test)]
    pub(crate) fn grant_log(&self) -> Vec<Instant> {
        self.log.lock().unwrap().clone()
    }
}

/// Checks that no half-open one-second window of `grants` (sorted) holds more than
/// `per_second` grants. Returns the first violation (index, count) if any.
#[cfg(test)]
pub(crate) fn window_violation(grants: &[Instant], per_second: u32) -> Option<(usize, usize)> {
    let n = per_second as usize;
    (0..grants.len().saturating_sub(n)).find_map(|i| {
        // grants[i..=i+n] are n+1 grants; they must span at least one second.
        (grants[i + n].duration_since(grants[i]) < WINDOW).then(|| {
            let count = grants[i..]
                .iter()
                .take_while(|&&g| g.duration_since(grants[i]) < WINDOW)
                .count();
            (i, count)
        })
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn burst_then_pacing() {
        let limiter = PacketLimiter::new(10, 3);
        let start = Instant::now();
        let mut at = Vec::new();
        for _ in 0..6 {
            at.push(limiter.acquire().await.duration_since(start));
        }
        let ms: Vec<u128> = at.iter().map(Duration::as_millis).collect();
        // Three at once, then one every 100 ms.
        assert_eq!(ms, [0, 0, 0, 100, 200, 300]);
        assert_eq!(limiter.granted(), 6);
    }

    #[tokio::test(start_paused = true)]
    async fn the_cap_holds_even_with_a_full_burst() {
        // burst == per_second: pacing alone would allow 5 + 4 packets in the first second.
        let limiter = PacketLimiter::new(5, 5);
        for _ in 0..20 {
            limiter.acquire().await;
        }
        let log = limiter.grant_log();
        assert_eq!(window_violation(&log, 5), None, "{log:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_waiters_take_no_budget() {
        let limiter = Arc::new(PacketLimiter::new(1, 1));
        limiter.acquire().await;
        let waiter = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire().await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert_eq!(limiter.granted(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn waiters_are_served_in_order() {
        let limiter = Arc::new(PacketLimiter::new(100, 1));
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..20 {
            let (limiter, order) = (limiter.clone(), order.clone());
            tasks.push(tokio::spawn(async move {
                limiter.acquire().await;
                order.lock().unwrap().push(i);
            }));
            // Let each task queue on the mutex before the next one is spawned.
            tokio::task::yield_now().await;
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), (0..20).collect::<Vec<_>>());
    }

    /// Acceptance (PLAN.md S05): 1000 parallel acquirers never exceed the budget in any
    /// one-second window. Runs on paused time, so it is exact and fast.
    #[tokio::test(start_paused = true)]
    async fn thousand_parallel_acquirers_respect_the_budget() {
        for (per_second, burst) in [(50, 1), (100, 10), (100, 100), (333, 7)] {
            let limiter = Arc::new(PacketLimiter::new(per_second, burst));
            let tasks: Vec<_> = (0..1000)
                .map(|_| {
                    let limiter = limiter.clone();
                    tokio::spawn(async move { limiter.acquire().await })
                })
                .collect();
            for task in tasks {
                task.await.unwrap();
            }
            let log = limiter.grant_log();
            assert_eq!(log.len(), 1000);
            assert!(log.windows(2).all(|w| w[0] <= w[1]));
            assert_eq!(
                window_violation(&log, per_second),
                None,
                "{per_second}/s, burst {burst}"
            );
            // The budget is also used: 1000 packets take about 1000 / per_second seconds.
            let span = log[999].duration_since(log[0]).as_secs_f64();
            let ideal = f64::from(1000 - burst) / f64::from(per_second);
            assert!(span <= ideal + 1.0, "{span} s for {per_second}/s");
        }
    }

    #[test]
    fn window_violation_detects_overload() {
        let t0 = Instant::now();
        let ms = |m| t0 + Duration::from_millis(m);
        assert_eq!(window_violation(&[ms(0), ms(500), ms(1000)], 2), None);
        assert_eq!(
            window_violation(&[ms(0), ms(500), ms(999)], 2),
            Some((0, 3))
        );
    }
}
