//! The scheduler loop (DESIGN §10.2, ADR 006 timer rules, ADR 019).
//!
//! One task on the engine thread (ADR 015) runs every monitor: it sleeps until the next run is
//! due, starts the runs ([`Schedule::due`]) as local tasks, and writes what they measured to a
//! [`Sink`]. It pauses, and records a gap, while:
//!
//! - **the computer sleeps.** Detected after waking from the wall clock jumping ahead of the
//!   monotonic one by more than [`SLEEP_DRIFT`] between two wake-ups of the loop, or from the
//!   loop waking more than [`SLEEP_LATE`] after its timer (a monotonic clock that counts sleep,
//!   as on Windows). The gap starts at the last wake-up before the sleep (the loop wakes at least
//!   every [`HEARTBEAT`]) and lasts until [`WAKE_SETTLE`] after waking and the network is known
//!   again. Runs that were in flight across the sleep are discarded: their timeouts would be
//!   loss that never happened (DESIGN §5.3);
//! - **the network path changes** ([`Control::NetworkChanged`]): until [`CHANGE_SETTLE`] after
//!   the last change, and the network is identified again (new `network_id`). Runs in flight
//!   are cancelled and discarded; public-IP monitors run again at once (DESIGN §10.1);
//! - **the connection is metered** or **offline** (from [`Environment::identify`], checked
//!   every [`IDENTIFY_EVERY`]);
//! - **the user paused** monitoring.
//!
//! "No measurement ≠ loss": a gap writes nothing per monitor, only one gap row.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lagtrail_probe::CancellationToken;
use lagtrail_store::{GapReason, MonitorId, NetworkId, SampleRow, SampleStatus};
use serde::Serialize;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::{Instant, sleep_until};

use super::schedule::{Budget, Dispatch, Monitor, Schedule};

/// Wall-clock drift between two wake-ups above which the computer slept (ADR 006, rule 5).
pub const SLEEP_DRIFT: Duration = Duration::from_secs(2);
/// A timer that fires this late means the process was suspended (sleep on a monotonic clock
/// that keeps counting).
pub const SLEEP_LATE: Duration = Duration::from_secs(5);
/// The loop wakes at least this often, which bounds the start of a sleep gap.
pub const HEARTBEAT: Duration = Duration::from_secs(5);
/// Pause after waking, for Wi-Fi to reconnect.
pub const WAKE_SETTLE: Duration = Duration::from_secs(10);
/// Pause after the last network path change.
pub const CHANGE_SETTLE: Duration = Duration::from_secs(5);
/// How often the network is identified again (metered state, offline).
pub const IDENTIFY_EVERY: Duration = Duration::from_secs(300);
/// While offline, how often to look again.
pub const OFFLINE_RETRY: Duration = Duration::from_secs(30);
/// How often the loop tells the sink it is alive (for the "not running" gap).
pub const ALIVE_EVERY: Duration = Duration::from_secs(60);

/// The network the monitors measure on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkContext {
    /// `network.id` of the current network.
    pub network_id: Option<NetworkId>,
    pub gateway: Option<IpAddr>,
    /// The system resolver's servers.
    pub dns: Vec<IpAddr>,
    /// There is a default route.
    pub online: bool,
    pub metered: bool,
}

/// One measurement of a run.
#[derive(Debug, Clone, PartialEq)]
pub struct Measurement {
    /// Unix milliseconds: when the probe started.
    pub t: i64,
    pub seq: u32,
    pub value_ms: Option<f64>,
    pub status: SampleStatus,
    /// JSON.
    pub meta: Option<String>,
}

/// The clock and the network, as the loop sees them. Tests substitute a simulated wall clock
/// (the monotonic clock is `tokio`'s, paused in tests).
pub trait Environment: 'static {
    /// Unix milliseconds.
    fn wall_ms(&self) -> i64;
    /// Identifies the current network (and its metered state). May take a while (a system
    /// snapshot); runs as a local task.
    fn identify(&self) -> impl Future<Output = NetworkContext> + 'static;
}

/// Runs one monitor once. Each probe has its own timeout; the loop adds a hard limit
/// ([`run_limit`]) and cancels through `cancel`.
pub trait Executor: Clone + 'static {
    fn run(
        &self,
        monitor: Monitor,
        network: NetworkContext,
        cancel: CancellationToken,
    ) -> impl Future<Output = Vec<Measurement>> + 'static;
}

/// What the loop writes. The app sends it to the database writer.
#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    Samples(Vec<SampleRow>),
    /// A gap starts (closing any open one first).
    GapOpened {
        start: i64,
        reason: GapReason,
    },
    GapClosed {
        end: i64,
    },
    /// The loop was alive at this wall time.
    Alive(i64),
}

pub trait Sink: 'static {
    fn send(&self, record: Record);
}

/// Changes sent to the loop.
#[derive(Debug, Clone, PartialEq)]
pub enum Control {
    /// Add a monitor or change it (enabled monitors only).
    Upsert(Monitor),
    Remove(MonitorId),
    /// The user pauses or resumes all monitoring.
    Pause(bool),
    /// The network path changed (`Change::affects_path`).
    NetworkChanged,
    /// Run a monitor now, off its grid.
    RunNow(MonitorId),
    /// A speed test outside the scheduler (the Tools tab) starts (`true`) or ends: other
    /// monitors pause meanwhile, as a `load` gap (DESIGN §8.4, S22).
    Load(bool),
    Shutdown,
}

/// Counters, for the status and the soak check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Counters {
    pub runs: u64,
    pub samples: u64,
    /// Results of runs cancelled by a pause.
    pub discarded_paused: u64,
    /// Results of runs that spanned a sleep.
    pub discarded_sleep: u64,
    pub skipped_paused: u64,
    pub skipped_overrun: u64,
    pub deferred_budget: u64,
    /// Runs whose tick was more than 100 ms late (ADR 006).
    pub stalled_ticks: u64,
    pub sleeps: u64,
    pub network_changes: u64,
}

/// What the loop is doing; shared with commands (other threads).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SchedulerStatus {
    pub started: bool,
    pub monitors: usize,
    pub running: usize,
    /// Why measurements are paused (`GapReason::as_str`), if they are.
    pub paused: Option<&'static str>,
    pub network_id: Option<NetworkId>,
    pub metered: bool,
    pub online: bool,
    pub counters: Counters,
}

pub type SharedStatus = Arc<Mutex<SchedulerStatus>>;

/// The longest one run may take before the loop gives up on it.
pub fn run_limit(monitor: &Monitor) -> Duration {
    (monitor.interval * 2).clamp(Duration::from_secs(60), Duration::from_secs(900))
}

struct Done {
    id: MonitorId,
    epoch: u64,
    started: Instant,
    started_wall: i64,
    late: Duration,
    network_id: Option<NetworkId>,
    measurements: Vec<Measurement>,
}

/// Why measurements wait, besides the user's pause and the network state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Settle {
    reason: GapReason,
    until: Instant,
    /// The network must be identified again before the pause ends.
    identified: bool,
}

struct Loop<E, X, S> {
    env: E,
    exec: X,
    sink: S,
    status: SharedStatus,
    schedule: Schedule,
    network: NetworkContext,
    user_paused: bool,
    /// A speed test outside the scheduler is running.
    load_external: bool,
    /// The speed or bufferbloat monitor whose run is loading the connection.
    load_monitor: Option<MonitorId>,
    settle: Option<Settle>,
    gap: Option<GapReason>,
    epoch: u64,
    /// Epochs ended by a sleep: their runs spanned it.
    sleep_epochs: std::collections::HashSet<u64>,
    cancels: HashMap<MonitorId, CancellationToken>,
    counters: Counters,
    identifying: bool,
    next_identify: Instant,
    next_alive: Instant,
    done_tx: UnboundedSender<Done>,
    identified_tx: UnboundedSender<NetworkContext>,
}

/// Runs the scheduler until [`Control::Shutdown`] or until `control` closes. Must run inside a
/// `LocalSet` (runs are local tasks).
pub async fn run<E: Environment, X: Executor, S: Sink>(
    env: E,
    exec: X,
    sink: S,
    mut control: UnboundedReceiver<Control>,
    status: SharedStatus,
) {
    let (done_tx, mut done_rx) = unbounded_channel::<Done>();
    let (identified_tx, mut identified_rx) = unbounded_channel::<NetworkContext>();
    let now = Instant::now();
    let network = env.identify().await;
    let mut l = Loop {
        env,
        exec,
        sink,
        status,
        schedule: Schedule::new(Budget::monitors(now)),
        network,
        user_paused: false,
        load_external: false,
        load_monitor: None,
        settle: None,
        gap: None,
        epoch: 0,
        sleep_epochs: Default::default(),
        cancels: HashMap::new(),
        counters: Counters::default(),
        identifying: false,
        next_identify: now + IDENTIFY_EVERY,
        next_alive: now,
        done_tx,
        identified_tx,
    };
    let mut last_mono = Instant::now();
    let mut last_wall = l.env.wall_ms();
    loop {
        let wake = l.next_wake(last_mono);
        let mut timer_late = Duration::ZERO;
        tokio::select! {
            biased;
            c = control.recv() => match c {
                None | Some(Control::Shutdown) => break,
                Some(c) => l.control(c),
            },
            Some(d) = done_rx.recv() => l.done(d),
            Some(n) = identified_rx.recv() => l.identified(n),
            () = sleep_until(wake) => timer_late = Instant::now().saturating_duration_since(wake),
        }
        let now = Instant::now();
        let wall = l.env.wall_ms();
        let mono_ms = now.saturating_duration_since(last_mono).as_millis() as i64;
        let drift = wall - last_wall - mono_ms;
        if drift > SLEEP_DRIFT.as_millis() as i64 || timer_late > SLEEP_LATE {
            l.slept(last_wall, now);
        }
        last_mono = now;
        last_wall = wall;
        l.tick(now, wall);
    }
    l.cancel_all();
    l.update_gap(l.env.wall_ms(), true);
    l.publish();
}

impl<E: Environment, X: Executor, S: Sink> Loop<E, X, S> {
    fn next_wake(&self, last: Instant) -> Instant {
        let mut wake = last + HEARTBEAT;
        if let Some(t) = self.schedule.next_wake() {
            wake = wake.min(t);
        }
        // Once its time is up, settling waits for the identification (a channel), not a timer.
        if let Some(s) = self.settle
            && s.until > last
        {
            wake = wake.min(s.until);
        }
        wake.min(self.next_identify).min(self.next_alive)
    }

    /// Why measurements are paused now, if they are (the first reason wins).
    fn pause_reason(&self) -> Option<GapReason> {
        if let Some(s) = self.settle {
            return Some(s.reason);
        }
        if self.user_paused {
            Some(GapReason::Paused)
        } else if !self.network.online {
            Some(GapReason::Offline)
        } else if self.network.metered {
            Some(GapReason::Metered)
        } else if self.load_external || self.load_monitor.is_some() {
            Some(GapReason::Load)
        } else {
            None
        }
    }

    fn control(&mut self, c: Control) {
        let now = Instant::now();
        match c {
            Control::Upsert(m) => self.schedule.upsert(m, now),
            Control::Remove(id) => {
                if let Some(cancel) = self.cancels.remove(&id) {
                    cancel.cancel();
                }
                self.schedule.remove(id);
            }
            Control::Pause(p) => self.user_paused = p,
            Control::NetworkChanged => {
                self.counters.network_changes += 1;
                self.begin_settle(GapReason::NetworkChange, now + CHANGE_SETTLE);
            }
            Control::RunNow(id) => self.schedule.run_soon(id, now),
            Control::Load(on) => self.load_external = on,
            Control::Shutdown => {}
        }
    }

    /// The computer slept between `last_wall` and now.
    fn slept(&mut self, last_wall: i64, now: Instant) {
        self.counters.sleeps += 1;
        self.sleep_epochs.insert(self.epoch);
        // The gap starts where measurements last were known to be possible.
        if self.gap != Some(GapReason::Sleep) {
            if self.gap.is_some() {
                self.sink.send(Record::GapClosed { end: last_wall });
            }
            self.sink.send(Record::GapOpened {
                start: last_wall,
                reason: GapReason::Sleep,
            });
            self.gap = Some(GapReason::Sleep);
        }
        self.begin_settle(GapReason::Sleep, now + WAKE_SETTLE);
    }

    fn begin_settle(&mut self, reason: GapReason, until: Instant) {
        // A sleep outranks a network change seen while waking up.
        let reason = match self.settle {
            Some(s) if s.reason == GapReason::Sleep => GapReason::Sleep,
            _ => reason,
        };
        let until = self.settle.map_or(until, |s| s.until.max(until));
        self.settle = Some(Settle {
            reason,
            until,
            identified: false,
        });
        self.cancel_all();
    }

    fn cancel_all(&mut self) {
        self.epoch += 1;
        for (_, cancel) in self.cancels.drain() {
            cancel.cancel();
        }
        self.schedule.clear_running();
    }

    fn identify(&mut self) {
        if self.identifying {
            return;
        }
        self.identifying = true;
        let fut = self.env.identify();
        let tx = self.identified_tx.clone();
        tokio::task::spawn_local(async move {
            let _ = tx.send(fut.await);
        });
    }

    fn identified(&mut self, network: NetworkContext) {
        self.identifying = false;
        let changed = network.network_id != self.network.network_id;
        self.network = network;
        // Only an identification started after the settling time counts for it.
        if let Some(s) = &mut self.settle
            && Instant::now() >= s.until
        {
            s.identified = true;
        }
        if changed {
            let now = Instant::now();
            let ids: Vec<MonitorId> = self
                .schedule
                .monitors()
                .filter(|m| m.config.runs_on_network_change())
                .map(|m| m.id)
                .collect();
            for id in ids {
                self.schedule.run_soon(id, now);
            }
        }
    }

    fn done(&mut self, d: Done) {
        if self.load_monitor == Some(d.id) {
            self.load_monitor = None;
        }
        if d.epoch != self.epoch || !self.schedule.contains(d.id) {
            // Cancelled by a sleep or a pause (its slot was already freed), or removed.
            if self.sleep_epochs.contains(&d.epoch) {
                self.counters.discarded_sleep += 1;
            } else {
                self.counters.discarded_paused += 1;
            }
            return;
        }
        self.schedule.finished(d.id);
        self.cancels.remove(&d.id);
        let mono = Instant::now()
            .saturating_duration_since(d.started)
            .as_millis() as i64;
        let wall = self.env.wall_ms() - d.started_wall;
        if wall - mono > SLEEP_DRIFT.as_millis() as i64 {
            self.counters.discarded_sleep += 1;
            return;
        }
        let late_ms = u32::try_from(d.late.as_millis()).unwrap_or(u32::MAX);
        let rows: Vec<SampleRow> = d
            .measurements
            .into_iter()
            .map(|m| SampleRow {
                monitor_id: d.id,
                t: m.t,
                seq: m.seq,
                value_ms: m.value_ms,
                status: m.status,
                late_ms,
                meta: m.meta,
                network_id: d.network_id,
            })
            .collect();
        self.counters.samples += rows.len() as u64;
        if !rows.is_empty() {
            self.sink.send(Record::Samples(rows));
        }
    }

    fn update_gap(&mut self, wall: i64, closing: bool) {
        let reason = if closing { None } else { self.pause_reason() };
        if reason == self.gap {
            return;
        }
        if self.gap.is_some() {
            self.sink.send(Record::GapClosed { end: wall });
        }
        if let Some(reason) = reason {
            self.sink.send(Record::GapOpened {
                start: wall,
                reason,
            });
            if self.gap.is_none() || self.gap == Some(GapReason::Load) {
                // Entering a pause: runs in flight would measure the change, not the network
                // (from a `load` gap: the speed test itself stops for the new reason).
                self.cancel_all();
            }
        }
        self.gap = reason;
    }

    fn tick(&mut self, now: Instant, wall: i64) {
        // Settling ends once its time is up and the network is known again.
        if let Some(s) = self.settle
            && now >= s.until
        {
            if s.identified {
                self.settle = None;
            } else {
                self.identify();
            }
        }
        if now >= self.next_identify {
            self.identify();
            let every = if self.network.online {
                IDENTIFY_EVERY
            } else {
                OFFLINE_RETRY
            };
            self.next_identify = now + every;
        }
        if now >= self.next_alive {
            self.sink.send(Record::Alive(wall));
            self.next_alive = now + ALIVE_EVERY;
        }
        self.update_gap(wall, false);
        let paused = self.gap.is_some();
        for dispatch in self.schedule.due(now, paused) {
            self.start(dispatch, now, wall);
        }
        let skipped = self.schedule.skipped;
        self.counters.skipped_paused = skipped.paused;
        self.counters.skipped_overrun = skipped.overrun;
        self.counters.deferred_budget = skipped.deferred;
        self.publish();
    }

    fn start(&mut self, dispatch: Dispatch, now: Instant, wall: i64) {
        let Dispatch { monitor, late } = dispatch;
        if self.load_monitor.is_some() {
            // Due in the same tick as a speed test that has just begun: skipped, like any run
            // due during a pause.
            self.schedule.finished(monitor.id);
            return;
        }
        if monitor.config.loads_the_connection() {
            // Other monitors pause while this one loads the connection; runs in flight are
            // cancelled as the gap opens, so this run starts after them.
            self.load_monitor = Some(monitor.id);
            self.update_gap(wall, false);
            self.schedule.mark_running(monitor.id);
        }
        self.counters.runs += 1;
        if late.as_millis() > u128::from(lagtrail_store::STALLED_MS) {
            self.counters.stalled_ticks += 1;
        }
        let cancel = CancellationToken::new();
        self.cancels.insert(monitor.id, cancel.clone());
        let limit = run_limit(&monitor);
        let id = monitor.id;
        let run = self.exec.run(monitor, self.network.clone(), cancel.clone());
        let tx = self.done_tx.clone();
        let epoch = self.epoch;
        let network_id = self.network.network_id;
        tokio::task::spawn_local(async move {
            let measurements = match tokio::time::timeout(limit, run).await {
                Ok(m) => m,
                Err(_) => {
                    cancel.cancel();
                    Vec::new()
                }
            };
            let _ = tx.send(Done {
                id,
                epoch,
                started: now,
                started_wall: wall,
                late,
                network_id,
                measurements,
            });
        });
    }

    fn publish(&self) {
        let mut status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        *status = SchedulerStatus {
            started: true,
            monitors: self.schedule.len(),
            running: self.schedule.running(),
            paused: self.gap.map(GapReason::as_str),
            network_id: self.network.network_id,
            metered: self.network.metered,
            online: self.network.online,
            counters: self.counters,
        };
    }
}

/// Applies [`Record`]s to a store: the sink side of the loop, for the app's database writer and
/// for tests.
#[derive(Debug, Default)]
pub struct StoreWriter {
    open_gap: Option<lagtrail_store::GapId>,
}

/// The `kv` key of the last time monitoring was alive (Unix milliseconds).
pub const ALIVE_KEY: &str = "monitors.alive";

impl StoreWriter {
    pub fn apply(
        &mut self,
        store: &mut lagtrail_store::Store,
        record: Record,
    ) -> lagtrail_store::Result<()> {
        match record {
            Record::Samples(rows) => {
                // A monitor deleted while its run was in flight: drop its rows.
                let known: std::collections::HashSet<MonitorId> =
                    store.monitors()?.into_iter().map(|m| m.id).collect();
                let rows: Vec<SampleRow> = rows
                    .into_iter()
                    .filter(|r| known.contains(&r.monitor_id))
                    .collect();
                store.insert_samples(&rows)?;
            }
            Record::GapOpened { start, reason } => {
                if let Some(id) = self.open_gap.take() {
                    store.close_gap(id, start)?;
                }
                self.open_gap = Some(store.open_gap(start, reason)?);
            }
            Record::GapClosed { end } => {
                if let Some(id) = self.open_gap.take() {
                    store.close_gap(id, end)?;
                }
            }
            Record::Alive(t) => store.kv_set(ALIVE_KEY, &t.to_string())?,
        }
        Ok(())
    }
}

/// At startup: closes gaps left open by the last run and records the time the app was not
/// running, from its last sign of life to `now`.
pub fn record_downtime(store: &lagtrail_store::Store, now: i64) -> lagtrail_store::Result<()> {
    let alive: Option<i64> = store.kv_get(ALIVE_KEY)?.and_then(|v| v.parse().ok());
    if let Some(alive) = alive {
        store.close_open_gaps(alive)?;
        if now - alive > ALIVE_EVERY.as_millis() as i64 * 2 {
            store.insert_gap(alive, now, GapReason::NotRunning)?;
        }
    } else {
        store.close_open_gaps(now)?;
    }
    Ok(())
}

/// A [`Sink`] that keeps records in memory (tests, the soak harness).
#[derive(Debug, Clone, Default)]
pub struct MemorySink(pub Rc<RefCell<Vec<Record>>>);

impl Sink for MemorySink {
    fn send(&self, record: Record) {
        self.0.borrow_mut().push(record);
    }
}
