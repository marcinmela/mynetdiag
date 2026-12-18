//! When each monitor runs: the pure part of the scheduler, driven by [`super::scheduler`] and
//! tested without a runtime (ADR 019, decisions 1–3).
//!
//! - **Grid.** A monitor runs at `phase + k × interval`. Its first run is staggered by a fixed
//!   fraction of `min(interval, 10 s)` taken from its id (golden-ratio spacing), so monitors
//!   started together do not fire together (DESIGN §10.2 "jitter").
//! - **Skip, never burst** (ADR 006, timer rule 1). A run that is due while the scheduler was
//!   late, paused or still busy with the previous run is skipped; the next run is the next grid
//!   point after now. A stall never fires the missed runs at once, and a run that starts late is
//!   followed by the first grid point at least half an interval later.
//! - **Lateness** is how far behind its grid point a run started, measured once per run (a run
//!   that waits for the budget keeps the lateness of its first attempt): ADR 006's quality flag.
//! - **Budget** ([`Budget`]): a token bucket of packets, 20 per second on average (DESIGN
//!   §10.2) with room for 10 seconds' worth at once, so a flow test of up to 200 packets fits.
//!   A run that does not fit waits for the tokens; a run costing more than the bucket holds
//!   takes the whole bucket.

use std::collections::BTreeMap;
use std::time::Duration;

use lagtrail_store::MonitorId;
use tokio::time::Instant;

use super::config::{BUDGET_PACKETS_PER_SECOND, MonitorConfig};

/// The first run of a monitor comes within this long (or its interval, if shorter).
pub const FIRST_RUN_WITHIN: Duration = Duration::from_secs(10);
/// The budget's burst: this many seconds of the average rate.
pub const BUDGET_BURST_SECONDS: f64 = 10.0;

/// A monitor as the scheduler sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Monitor {
    pub id: MonitorId,
    pub config: MonitorConfig,
    pub interval: Duration,
}

/// A packet token bucket.
#[derive(Debug, Clone)]
pub struct Budget {
    rate: f64,
    capacity: f64,
    tokens: f64,
    at: Instant,
}

impl Budget {
    pub fn new(rate: f64, capacity: f64, now: Instant) -> Budget {
        Budget {
            rate,
            capacity,
            tokens: capacity,
            at: now,
        }
    }

    /// The monitors' budget of DESIGN §10.2.
    pub fn monitors(now: Instant) -> Budget {
        Budget::new(
            BUDGET_PACKETS_PER_SECOND,
            BUDGET_PACKETS_PER_SECOND * BUDGET_BURST_SECONDS,
            now,
        )
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
        self.at = now;
    }

    /// Takes `cost` packets (at most the whole bucket), or says how long to wait for them.
    pub fn take(&mut self, cost: u32, now: Instant) -> Result<(), Duration> {
        self.refill(now);
        let cost = f64::from(cost).min(self.capacity);
        if self.tokens + 1e-9 >= cost {
            self.tokens -= cost;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((cost - self.tokens) / self.rate))
        }
    }

    pub fn tokens(&self) -> f64 {
        self.tokens
    }
}

/// A run to start now.
#[derive(Debug, Clone, PartialEq)]
pub struct Dispatch {
    pub monitor: Monitor,
    /// How far behind its grid point it starts.
    pub late: Duration,
}

/// Why a due run did not start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkipCounts {
    /// Paused (sleep, network change, metered, offline, by the user).
    pub paused: u64,
    /// The previous run of the monitor was still going.
    pub overrun: u64,
    /// Waits for the budget (each counted once per run).
    pub deferred: u64,
}

#[derive(Debug, Clone)]
struct Slot {
    monitor: Monitor,
    phase: Instant,
    next_due: Instant,
    /// Set while the run waits for the budget: when to try again, and the lateness of the first
    /// attempt.
    deferred: Option<(Instant, Duration)>,
    running: bool,
    run_now: bool,
}

impl Slot {
    /// The first grid point after `now`.
    fn advance(&mut self, now: Instant) {
        self.advance_after(now);
    }

    /// After a run that started at `now`: the first grid point at least half an interval
    /// later, so a late run is not followed by another one at once.
    fn advance_after_run(&mut self, now: Instant) {
        self.advance_after(now + self.monitor.interval / 2 - Duration::from_nanos(1));
    }

    fn advance_after(&mut self, after: Instant) {
        let interval = self.monitor.interval.max(Duration::from_millis(1));
        let behind = after.saturating_duration_since(self.phase);
        let k = behind.as_nanos() / interval.as_nanos() + 1;
        self.next_due = self.phase + interval * u32::try_from(k).unwrap_or(u32::MAX);
        self.deferred = None;
        self.run_now = false;
    }

    fn wake(&self) -> Instant {
        match self.deferred {
            Some((retry, _)) => retry,
            None => self.next_due,
        }
    }
}

/// The fraction of the stagger window a monitor's first run waits: golden-ratio spacing by id.
pub fn stagger_fraction(id: MonitorId) -> f64 {
    let x = (id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (x >> 11) as f64 / (1u64 << 53) as f64
}

/// Every monitor's next run.
#[derive(Debug, Clone)]
pub struct Schedule {
    slots: BTreeMap<MonitorId, Slot>,
    budget: Budget,
    pub skipped: SkipCounts,
}

impl Schedule {
    pub fn new(budget: Budget) -> Schedule {
        Schedule {
            slots: BTreeMap::new(),
            budget,
            skipped: SkipCounts::default(),
        }
    }

    /// Adds a monitor or replaces its settings. A new monitor, or one whose interval changed,
    /// gets a new staggered grid starting now.
    pub fn upsert(&mut self, monitor: Monitor, now: Instant) {
        if let Some(slot) = self.slots.get_mut(&monitor.id)
            && slot.monitor.interval == monitor.interval
        {
            slot.monitor = monitor;
            return;
        }
        let running = self.slots.get(&monitor.id).is_some_and(|s| s.running);
        let window = monitor.interval.min(FIRST_RUN_WITHIN);
        let first = now + window.mul_f64(stagger_fraction(monitor.id));
        self.slots.insert(
            monitor.id,
            Slot {
                monitor,
                phase: first,
                next_due: first,
                deferred: None,
                running,
                run_now: false,
            },
        );
    }

    pub fn remove(&mut self, id: MonitorId) {
        self.slots.remove(&id);
    }

    pub fn contains(&self, id: MonitorId) -> bool {
        self.slots.contains_key(&id)
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn monitors(&self) -> impl Iterator<Item = &Monitor> {
        self.slots.values().map(|s| &s.monitor)
    }

    pub fn running(&self) -> usize {
        self.slots.values().filter(|s| s.running).count()
    }

    /// When the next run is due (or a deferred run may retry).
    pub fn next_wake(&self) -> Option<Instant> {
        self.slots.values().map(Slot::wake).min()
    }

    /// The monitor's next grid point (tests, status).
    pub fn next_due(&self, id: MonitorId) -> Option<Instant> {
        self.slots.get(&id).map(|s| s.next_due)
    }

    /// Runs `id` at the next opportunity, off its grid (public IP after a network change). The
    /// grid itself does not move.
    pub fn run_soon(&mut self, id: MonitorId, now: Instant) {
        if let Some(slot) = self.slots.get_mut(&id) {
            slot.run_now = true;
            slot.deferred = Some((now, Duration::ZERO));
        }
    }

    /// The runs due at `now`, in order of their grid points. With `paused`, due runs are
    /// skipped instead.
    pub fn due(&mut self, now: Instant, paused: bool) -> Vec<Dispatch> {
        let mut due: Vec<(Instant, MonitorId)> = self
            .slots
            .iter()
            .filter(|(_, s)| s.wake() <= now)
            .map(|(id, s)| (s.wake(), *id))
            .collect();
        due.sort();
        let mut out = Vec::new();
        for (_, id) in due {
            let slot = self.slots.get_mut(&id).expect("due slot exists");
            let late = match slot.deferred {
                Some((_, late)) => late,
                None => now.saturating_duration_since(slot.next_due),
            };
            let off_grid = slot.run_now;
            let restore_due = slot.next_due;
            if paused {
                self.skipped.paused += 1;
                slot.advance(now);
                continue;
            }
            if slot.running {
                self.skipped.overrun += 1;
                slot.advance(now);
                continue;
            }
            match self.budget.take(slot.monitor.config.packets_per_run(), now) {
                Ok(()) => {
                    slot.running = true;
                    if off_grid && restore_due > now {
                        // An extra run: the grid point ahead stays.
                        slot.deferred = None;
                        slot.run_now = false;
                    } else {
                        slot.advance_after_run(now);
                    }
                    out.push(Dispatch {
                        monitor: slot.monitor.clone(),
                        late,
                    });
                }
                Err(wait) => {
                    if slot.deferred.is_none() {
                        self.skipped.deferred += 1;
                    }
                    slot.deferred = Some((now + wait, late));
                }
            }
        }
        out
    }

    /// A run of `id` ended.
    pub fn finished(&mut self, id: MonitorId) {
        if let Some(slot) = self.slots.get_mut(&id) {
            slot.running = false;
        }
    }

    /// Marks a monitor's run as in progress again (a speed test that started a pause, S22).
    pub fn mark_running(&mut self, id: MonitorId) {
        if let Some(slot) = self.slots.get_mut(&id) {
            slot.running = true;
        }
    }

    /// Forgets that runs are in progress (they were cancelled).
    pub fn clear_running(&mut self) {
        for slot in self.slots.values_mut() {
            slot.running = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::config::Target;

    fn icmp(id: MonitorId, interval_ms: u64) -> Monitor {
        Monitor {
            id,
            config: MonitorConfig::Icmp {
                target: Target::Gateway,
                count: 1,
                payload_len: None,
                timeout_ms: None,
            },
            interval: Duration::from_millis(interval_ms),
        }
    }

    fn flow(id: MonitorId) -> Monitor {
        Monitor {
            id,
            config: MonitorConfig::FlowTest {
                target: Target::Gateway,
                flows: 16,
                repetitions: 16,
                port: None,
            },
            interval: Duration::from_secs(900),
        }
    }

    #[test]
    fn first_runs_are_staggered_within_ten_seconds() {
        let t0 = Instant::now();
        let mut s = Schedule::new(Budget::monitors(t0));
        for id in 1..=10 {
            s.upsert(icmp(id, 60_000), t0);
        }
        let mut firsts: Vec<Duration> = (1..=10).map(|id| s.next_due(id).unwrap() - t0).collect();
        firsts.sort();
        assert!(firsts.iter().all(|d| *d < FIRST_RUN_WITHIN));
        // Golden-ratio spacing: no two first runs within 300 ms of each other.
        assert!(
            firsts
                .windows(2)
                .all(|w| w[1] - w[0] >= Duration::from_millis(300)),
            "{firsts:?}"
        );
    }

    #[test]
    fn a_late_tick_skips_instead_of_bursting_and_records_its_lateness() {
        let t0 = Instant::now();
        let mut s = Schedule::new(Budget::monitors(t0));
        s.upsert(icmp(1, 1_000), t0);
        let first = s.next_due(1).unwrap();
        let d = s.due(first, false);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].late, Duration::ZERO);
        s.finished(1);
        // The process stalls for 3.5 s: one run, 2.5 s late, then back on the grid.
        let now = first + Duration::from_millis(3_500);
        let d = s.due(now, false);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].late, Duration::from_millis(2_500));
        assert_eq!(s.next_due(1).unwrap(), first + Duration::from_secs(4));
    }

    #[test]
    fn paused_and_overrunning_runs_are_skipped() {
        let t0 = Instant::now();
        let mut s = Schedule::new(Budget::monitors(t0));
        s.upsert(icmp(1, 1_000), t0);
        let first = s.next_due(1).unwrap();
        assert!(s.due(first, true).is_empty());
        assert_eq!(s.skipped.paused, 1);
        let next = s.next_due(1).unwrap();
        assert_eq!(s.due(next, false).len(), 1);
        // Still running at the next grid point.
        assert!(s.due(next + Duration::from_secs(1), false).is_empty());
        assert_eq!(s.skipped.overrun, 1);
    }

    #[test]
    fn the_budget_defers_runs_that_do_not_fit() {
        let t0 = Instant::now();
        let mut s = Schedule::new(Budget::monitors(t0));
        s.upsert(flow(1), t0);
        s.upsert(flow(2), t0);
        let a = s.next_due(1).unwrap();
        let b = s.next_due(2).unwrap();
        let (first, second, later) = if a <= b { (1, 2, b) } else { (2, 1, a) };
        let d = s.due(a.max(b), false);
        // 256 packets each, capped at the bucket (200): only one fits.
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].monitor.id, first);
        assert_eq!(s.skipped.deferred, 1);
        let retry = s.next_wake().unwrap();
        assert_eq!(retry - later, Duration::from_secs(10));
        let d = s.due(retry, false);
        assert_eq!(d[0].monitor.id, second);
        // The lateness is the timer's, at the first attempt (zero here), not the budget wait.
        assert_eq!(d[0].late, Duration::ZERO);
    }

    #[test]
    fn an_extra_run_keeps_the_grid() {
        let t0 = Instant::now();
        let mut s = Schedule::new(Budget::monitors(t0));
        s.upsert(icmp(1, 3_600_000), t0);
        let grid = s.next_due(1).unwrap();
        assert_eq!(s.due(grid, false).len(), 1);
        s.finished(1);
        let next = s.next_due(1).unwrap();
        assert_eq!(next, grid + Duration::from_secs(3_600));
        let now = grid + Duration::from_secs(60);
        assert!(s.due(now, false).is_empty());
        s.run_soon(1, now);
        assert_eq!(s.due(now, false).len(), 1);
        assert_eq!(s.next_due(1).unwrap(), next);
    }

    #[test]
    fn the_bucket_refills_at_twenty_packets_per_second() {
        let t0 = Instant::now();
        let mut b = Budget::monitors(t0);
        assert!(b.take(200, t0).is_ok());
        assert_eq!(b.take(20, t0), Err(Duration::from_secs(1)));
        assert!(b.take(20, t0 + Duration::from_secs(1)).is_ok());
        assert!(b.tokens() < 1e-6);
    }
}
