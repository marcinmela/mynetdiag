//! The scheduler on a simulated clock (ADR 019, "Verification"): `tokio`'s paused monotonic
//! clock plus a wall clock that can jump ahead (a sleep of the computer). A day runs in seconds.
//! The executor is a stand-in that takes realistic time and returns synthetic values; the sink is
//! a real database file, so its size is measured, not estimated.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lagtrail_probe::CancellationToken;
use lagtrail_store::{GapReason, Level, MonitorId, NewMonitor, SampleStatus, Store};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::time::Instant;

use super::config::{MonitorConfig, check_budget};
use super::schedule::Monitor;
use super::scheduler::{
    self, CHANGE_SETTLE, Control, Environment, Executor, HEARTBEAT, Measurement, NetworkContext,
    Record, SchedulerStatus, SharedStatus, Sink, StoreWriter, WAKE_SETTLE,
};
use super::soak_set;

const START_WALL: i64 = 1_765_000_000_000 - 1_765_000_000_000 % 3_600_000;
const HOUR: Duration = Duration::from_secs(3600);

/// The wall clock: the paused monotonic clock plus any simulated sleep.
#[derive(Clone)]
struct SimEnv(Rc<SimState>);

struct SimState {
    start: Instant,
    slept_ms: Cell<i64>,
    network: RefCell<NetworkContext>,
}

impl SimEnv {
    fn new(network: NetworkContext) -> SimEnv {
        SimEnv(Rc::new(SimState {
            start: Instant::now(),
            slept_ms: Cell::new(0),
            network: RefCell::new(network),
        }))
    }

    /// The computer sleeps for `d`: the wall clock moves, the monotonic clock does not.
    fn sleep(&self, d: Duration) {
        self.0
            .slept_ms
            .set(self.0.slept_ms.get() + d.as_millis() as i64);
    }

    fn set_network(&self, network: NetworkContext) {
        *self.0.network.borrow_mut() = network;
    }
}

impl Environment for SimEnv {
    fn wall_ms(&self) -> i64 {
        START_WALL
            + Instant::now().duration_since(self.0.start).as_millis() as i64
            + self.0.slept_ms.get()
    }

    fn identify(&self) -> impl Future<Output = NetworkContext> + 'static {
        let network = self.0.network.borrow().clone();
        async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            network
        }
    }
}

fn home(id: i64) -> NetworkContext {
    NetworkContext {
        network_id: Some(id),
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1))),
        dns: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1))],
        online: true,
        metered: false,
    }
}

/// Takes a kind-dependent time and returns synthetic values. A run that spans a simulated sleep
/// returns timeouts, as real probes would: the scheduler must not store them.
#[derive(Clone)]
struct FakeExec {
    env: SimEnv,
    in_flight: Rc<RefCell<Vec<&'static str>>>,
}

fn run_time(config: &MonitorConfig) -> Duration {
    Duration::from_millis(match config {
        MonitorConfig::Icmp { .. } | MonitorConfig::Tcp { .. } | MonitorConfig::Dns { .. } => 20,
        MonitorConfig::Http { .. } => 300,
        MonitorConfig::Mtr { .. } => 4_000,
        MonitorConfig::FlowTest { .. } => 45_000,
        MonitorConfig::PublicIp {} => 200,
        MonitorConfig::Ntp { .. } => 40,
        MonitorConfig::Wifi {} => 5,
        MonitorConfig::Speed { .. } => 25_000,
        MonitorConfig::Bufferbloat { .. } => 15_000,
    })
}

/// `meta` of the size the real executor writes.
fn meta(config: &MonitorConfig) -> Option<String> {
    match config {
        MonitorConfig::Http { .. } => {
            Some(r#"{"code":200,"connect":11.2,"dns":3.4,"tls":22.9,"ttfb":48.1}"#.into())
        }
        MonitorConfig::Mtr { .. } => {
            let hops: Vec<String> = (1..=12)
                .map(|ttl| format!(r#"[{ttl},"203.0.113.{ttl}",{}.4]"#, ttl * 2))
                .collect();
            Some(format!(r#"{{"hops":[{}]}}"#, hops.join(",")))
        }
        MonitorConfig::FlowTest { .. } => {
            Some(r#"{"dead":0,"flows":8,"loss":0.0,"mixed":0,"p":1.0}"#.into())
        }
        MonitorConfig::PublicIp {} => Some(r#"{"address":"203.0.113.7","asn":64500}"#.into()),
        MonitorConfig::Ntp { .. } => Some(r#"{"offsetMs":-1.3,"stratum":2}"#.into()),
        MonitorConfig::Wifi {} => Some(
            r#"{"band":"5 GHz","bssid":"00:00:5e:00:53:10","ch":36,"noise":-92,"rate":866.7,"std":"wifi6","width":80}"#
                .into(),
        ),
        _ => None,
    }
}

impl Executor for FakeExec {
    fn run(
        &self,
        monitor: Monitor,
        _network: NetworkContext,
        cancel: CancellationToken,
    ) -> impl Future<Output = Vec<Measurement>> + 'static {
        let env = self.env.clone();
        let in_flight = self.in_flight.clone();
        async move {
            let kind = monitor.config.kind();
            in_flight.borrow_mut().push(kind);
            let t = env.wall_ms();
            let slept = env.0.slept_ms.get();
            let cancelled = tokio::select! {
                () = cancel.cancelled() => true,
                () = tokio::time::sleep(run_time(&monitor.config)) => false,
            };
            let mut list = in_flight.borrow_mut();
            if let Some(i) = list.iter().position(|k| *k == kind) {
                list.remove(i);
            }
            let status = if cancelled {
                SampleStatus::Skipped
            } else if env.0.slept_ms.get() != slept {
                SampleStatus::Timeout
            } else {
                SampleStatus::Ok
            };
            (0..monitor.config.samples_per_run())
                .map(|seq| Measurement {
                    t: t + i64::from(seq) * 200,
                    seq,
                    value_ms: (status == SampleStatus::Ok)
                        .then(|| 10.0 + (monitor.id * 3 + i64::from(seq)) as f64 / 7.0),
                    status,
                    meta: meta(&monitor.config),
                })
                .collect()
        }
    }
}

/// Writes to a real database and aggregates once a simulated minute, as the app does.
#[derive(Clone)]
struct DbSink {
    store: Rc<RefCell<Store>>,
    writer: Rc<RefCell<StoreWriter>>,
    records: Rc<RefCell<Vec<Record>>>,
}

impl Sink for DbSink {
    fn send(&self, record: Record) {
        self.records.borrow_mut().push(record.clone());
        self.writer
            .borrow_mut()
            .apply(&mut self.store.borrow_mut(), record)
            .unwrap();
    }
}

struct Harness {
    env: SimEnv,
    sink: DbSink,
    control: UnboundedSender<Control>,
    status: SharedStatus,
    monitors: Vec<Monitor>,
    in_flight: Rc<RefCell<Vec<&'static str>>>,
}

fn harness(store: Store, configs: &[(&str, &str)]) -> Harness {
    let env = SimEnv::new(home(1));
    let mut monitors = Vec::new();
    for (name, json) in configs {
        let config = MonitorConfig::from_json(json).unwrap();
        let interval = config.default_interval();
        let row = store
            .create_monitor(
                &NewMonitor {
                    name,
                    kind: config.kind(),
                    config: &config.to_json(),
                    interval_ms: interval.as_millis() as i64,
                    enabled: true,
                },
                START_WALL,
            )
            .unwrap();
        monitors.push(Monitor {
            id: row.id,
            config,
            interval,
        });
    }
    store.insert_seen_network("{}", START_WALL).unwrap();
    store.insert_seen_network("{}", START_WALL).unwrap();
    let sink = DbSink {
        store: Rc::new(RefCell::new(store)),
        writer: Rc::default(),
        records: Rc::default(),
    };
    let (control, rx) = unbounded_channel();
    for m in &monitors {
        control.send(Control::Upsert(m.clone())).unwrap();
    }
    let status: SharedStatus = Arc::new(Mutex::new(SchedulerStatus::default()));
    let in_flight = Rc::new(RefCell::new(Vec::new()));
    let exec = FakeExec {
        env: env.clone(),
        in_flight: in_flight.clone(),
    };
    tokio::task::spawn_local(scheduler::run(
        env.clone(),
        exec,
        sink.clone(),
        rx,
        status.clone(),
    ));
    // Aggregation and retention once a minute, as the app's writer does.
    let agg = sink.clone();
    let agg_env = env.clone();
    tokio::task::spawn_local(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let mut store = agg.store.borrow_mut();
            let now = agg_env.wall_ms();
            store.aggregate(now).unwrap();
            store.apply_retention(now, &Default::default()).unwrap();
        }
    });
    Harness {
        env,
        sink,
        control,
        status,
        monitors,
        in_flight,
    }
}

fn temp_db(name: &str) -> (Store, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("lagtrail-s15-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("test.sqlite3");
    (Store::open(&path).unwrap(), dir)
}

/// The size the acceptance test allows for 10 monitors over 24 hours (ADR 019, decision 6;
/// DESIGN §5.5 estimates "a few MB of raw data per day").
const DAY_BUDGET_BYTES: u64 = 10 * 1024 * 1024;

/// Acceptance 1–3 on a simulated day: ten monitors for 24 hours with a two-hour sleep and a
/// network change.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ten_monitors_for_a_day_with_a_sleep_and_a_network_change() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let (store, dir) = temp_db("day");
            let configs = soak_set();
            let pps = {
                let parsed: Vec<MonitorConfig> = configs
                    .iter()
                    .map(|(_, j)| MonitorConfig::from_json(j).unwrap())
                    .collect();
                check_budget(parsed.iter().map(|c| (c, c.default_interval()))).unwrap()
            };
            assert!(pps < 5.0, "the soak set uses {pps:.2} packets/s");
            let h = harness(store, &configs);

            // Hour 10: the computer sleeps for two hours, in the middle of a flow test.
            tokio::time::sleep(10 * HOUR).await;
            while !h.in_flight.borrow().contains(&"flowTest") {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let sleep_start = h.env.wall_ms();
            h.env.sleep(2 * HOUR);
            let wake = h.env.wall_ms();

            // Hour 15: the network changes (another gateway, another network id).
            tokio::time::sleep(5 * HOUR).await;
            h.env.set_network(home(2));
            h.control.send(Control::NetworkChanged).unwrap();
            let change = h.env.wall_ms();

            tokio::time::sleep(24 * HOUR - 15 * HOUR - HOUR * 2 / 2).await;
            // The day is over on the wall clock (22 h awake + 2 h asleep).
            tokio::time::sleep(HOUR).await;
            h.control.send(Control::Shutdown).unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            let end = h.env.wall_ms();
            assert!(end - START_WALL >= 24 * 3_600_000);

            let mut store = h.sink.store.borrow_mut();
            store.aggregate(end).unwrap();
            let counts = store.counts().unwrap();
            let status = h.status.lock().unwrap().clone();

            // 1. Size.
            eprintln!(
                "24 h, 10 monitors: {} samples, {} / {} / {} buckets, {} gaps, {:.2} MiB",
                counts.samples,
                counts.agg_1m,
                counts.agg_5m,
                counts.agg_1h,
                counts.gaps,
                counts.bytes as f64 / 1_048_576.0
            );
            assert!(counts.samples > 60_000, "{counts:?}");
            assert!(counts.bytes < DAY_BUDGET_BYTES, "{counts:?}");

            // 2. Intervals: every gap between two runs of a monitor is a whole number of
            //    intervals, never less than one (no bursts); a longer one lies in a gap.
            let gaps = store.gaps(START_WALL, end + 1).unwrap();
            let in_gap = |a: i64, b: i64| {
                gaps.iter()
                    .any(|g| g.start <= b && g.end.unwrap_or(i64::MAX) >= a)
            };
            for m in &h.monitors {
                let samples = store.samples(m.id, START_WALL, end + 1).unwrap();
                let starts: Vec<i64> = samples.iter().filter(|s| s.seq == 0).map(|s| s.t).collect();
                let interval = m.interval.as_millis() as i64;
                assert!(
                    starts.len() as i64 >= (22 * 3_600_000 / interval) * 9 / 10,
                    "{}: {} runs",
                    m.config.kind(),
                    starts.len()
                );
                for w in starts.windows(2) {
                    let d = w[1] - w[0];
                    let off_grid = m.config.runs_on_network_change();
                    if !off_grid {
                        assert!(d >= interval - 1, "{}: burst {d} ms", m.config.kind());
                        let rem = d % interval;
                        assert!(
                            rem <= 1 || rem >= interval - 1,
                            "{}: {d} ms off grid",
                            m.config.kind()
                        );
                    }
                    if d > interval + 1 && !off_grid {
                        assert!(
                            in_gap(w[0], w[1]),
                            "{}: missed runs outside a gap at {}",
                            m.config.kind(),
                            w[0]
                        );
                    }
                }
                assert!(
                    samples
                        .iter()
                        .all(|s| s.late_ms <= lagtrail_store::STALLED_MS)
                );
            }

            // 3. Sleep is a gap, not loss.
            let sleep_gap = gaps
                .iter()
                .find(|g| g.reason == GapReason::Sleep)
                .expect("a sleep gap");
            assert!(sleep_gap.start <= sleep_start);
            assert!(sleep_start - sleep_gap.start <= HEARTBEAT.as_millis() as i64);
            assert!(sleep_gap.end.unwrap() >= wake + WAKE_SETTLE.as_millis() as i64);
            let lost = |from: i64, to: i64| {
                h.monitors
                    .iter()
                    .flat_map(|m| store.samples(m.id, from, to).unwrap())
                    .filter(|s| s.status != SampleStatus::Ok)
                    .count()
            };
            assert_eq!(lost(START_WALL, end + 1), 0, "no timeouts anywhere");
            assert!(
                status.counters.discarded_sleep >= 1,
                "{:?}",
                status.counters
            );
            assert_eq!(status.counters.sleeps, 1);
            for m in &h.monitors {
                assert!(
                    store
                        .samples(m.id, sleep_gap.start + 1, sleep_gap.end.unwrap())
                        .unwrap()
                        .is_empty()
                );
                let buckets = store
                    .aggregates(Level::Minute, m.id, sleep_start + 60_000, wake - 60_000)
                    .unwrap();
                assert!(buckets.is_empty(), "no buckets while asleep, so no loss");
            }

            // The network change: a short gap, then samples of network 2, public IP at once.
            let change_gap = gaps
                .iter()
                .find(|g| g.reason == GapReason::NetworkChange)
                .expect("a network change gap");
            assert!(change_gap.start >= change - 1_000 && change_gap.start <= change + 1_000);
            let resumed = change_gap.end.unwrap();
            assert!(resumed - change_gap.start >= CHANGE_SETTLE.as_millis() as i64);
            let after: Vec<_> = h
                .monitors
                .iter()
                .flat_map(|m| store.samples(m.id, resumed, end + 1).unwrap())
                .collect();
            assert!(after.iter().all(|s| s.network_id == Some(2)));
            let public = h
                .monitors
                .iter()
                .find(|m| m.config.kind() == "publicIp")
                .unwrap();
            assert!(
                store
                    .samples(public.id, resumed, resumed + 10_000)
                    .unwrap()
                    .len()
                    == 1,
                "public IP runs right after the change"
            );
            assert_eq!(status.counters.network_changes, 1);
            drop(store);
            // `LAGTRAIL_SOAK_KEEP=<folder>` keeps the database, e.g. to try
            // tools/monitors-soak/check.py on it (synthetic data only).
            if let Some(keep) = std::env::var_os("LAGTRAIL_SOAK_KEEP") {
                std::fs::create_dir_all(&keep).unwrap();
                h.sink
                    .store
                    .borrow()
                    .connection()
                    .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                    .unwrap();
                std::fs::copy(
                    dir.join("test.sqlite3"),
                    std::path::Path::new(&keep).join("lagtrail.sqlite3"),
                )
                .unwrap();
            }
            let _ = std::fs::remove_dir_all(dir);
        })
        .await;
}

/// ADR 006: a stalled process skips ticks instead of bursting, and the late run is flagged.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_stalled_process_skips_and_flags_the_late_run() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let h = harness(
                Store::open_in_memory().unwrap(),
                &[("Gateway", r#"{"kind":"icmp","target":"gateway"}"#)],
            );
            let m = h.monitors[0].clone();
            let one_s = Monitor {
                interval: Duration::from_secs(1),
                ..m
            };
            h.control.send(Control::Upsert(one_s.clone())).unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            // The runtime does not run for 2.5 s (the clock moves, no task is polled).
            tokio::time::advance(Duration::from_millis(2_500)).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            let store = h.sink.store.borrow();
            // From the new 1 s grid on (the 5 s grid's first run may come just before it).
            let samples = store
                .samples(one_s.id, START_WALL + 12_000, i64::MAX)
                .unwrap();
            let stalled: Vec<_> = samples.iter().filter(|s| s.stalled()).collect();
            assert_eq!(stalled.len(), 1, "{samples:?}");
            assert!(stalled[0].late_ms >= 1_400);
            let diffs: Vec<i64> = samples.windows(2).map(|w| w[1].t - w[0].t).collect();
            // Back on the grid, but never closer than half an interval to the late run.
            assert!(diffs.iter().all(|d| *d >= 500), "{diffs:?}");
            let status = h.status.lock().unwrap().clone();
            assert_eq!(status.counters.stalled_ticks, 1);
            assert_eq!(status.counters.sleeps, 0, "a 2.5 s stall is not a sleep");
        })
        .await;
}

/// Metered connections, going offline and the user's pause are gaps too.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn metered_offline_and_paused_are_gaps() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let h = harness(
                Store::open_in_memory().unwrap(),
                &[("Gateway", r#"{"kind":"icmp","target":"gateway"}"#)],
            );
            tokio::time::sleep(Duration::from_secs(60)).await;
            h.env.set_network(NetworkContext {
                metered: true,
                ..home(1)
            });
            // Noticed at the next identification (every 5 minutes).
            tokio::time::sleep(Duration::from_secs(400)).await;
            assert_eq!(h.status.lock().unwrap().paused, Some("metered"));
            h.env.set_network(NetworkContext {
                online: false,
                gateway: None,
                network_id: None,
                ..home(1)
            });
            h.control.send(Control::NetworkChanged).unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(h.status.lock().unwrap().paused, Some("offline"));
            h.env.set_network(home(1));
            h.control.send(Control::NetworkChanged).unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(h.status.lock().unwrap().paused, None);
            h.control.send(Control::Pause(true)).unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(h.status.lock().unwrap().paused, Some("paused"));
            let before = h.sink.store.borrow().counts().unwrap().samples;
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(h.sink.store.borrow().counts().unwrap().samples, before);
            h.control.send(Control::Pause(false)).unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;

            let store = h.sink.store.borrow();
            let reasons: Vec<GapReason> = store
                .gaps(0, i64::MAX)
                .unwrap()
                .iter()
                .map(|g| g.reason)
                .collect();
            assert_eq!(
                reasons,
                [
                    GapReason::Metered,
                    GapReason::NetworkChange,
                    GapReason::Offline,
                    GapReason::NetworkChange,
                    GapReason::Paused
                ]
            );
            assert!(
                store
                    .gaps(0, i64::MAX)
                    .unwrap()
                    .iter()
                    .all(|g| g.end.is_some())
            );
            assert!(store.counts().unwrap().samples > before);
        })
        .await;
}

/// A monitor removed while it runs writes nothing more.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_removed_monitor_writes_nothing() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let h = harness(
                Store::open_in_memory().unwrap(),
                &[("Flow", r#"{"kind":"flowTest","target":"192.0.2.1"}"#)],
            );
            let id: MonitorId = h.monitors[0].id;
            while !h.in_flight.borrow().contains(&"flowTest") {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            h.control.send(Control::Remove(id)).unwrap();
            tokio::time::sleep(Duration::from_secs(120)).await;
            assert_eq!(h.sink.store.borrow().counts().unwrap().samples, 0);
            assert_eq!(h.status.lock().unwrap().monitors, 0);
        })
        .await;
}

/// A speed test pauses every other monitor as a `load` gap (DESIGN §8.4, S22): one run by a
/// monitor, and one from outside the scheduler (the Tools tab).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_speed_test_pauses_other_monitors_as_a_load_gap() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let h = harness(
                Store::open_in_memory().unwrap(),
                &[
                    ("Gateway", r#"{"kind":"icmp","target":"gateway"}"#),
                    ("Bufferbloat", r#"{"kind":"bufferbloat"}"#),
                ],
            );
            let bloat = h.monitors[1].id;
            while !h.in_flight.borrow().contains(&"bufferbloat") {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(h.status.lock().unwrap().paused, Some("load"));
            // Only the load test runs.
            assert_eq!(*h.in_flight.borrow(), ["bufferbloat"]);
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(h.status.lock().unwrap().paused, None);

            // A test from the Tools tab.
            h.control.send(Control::Load(true)).unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(h.status.lock().unwrap().paused, Some("load"));
            h.control.send(Control::Load(false)).unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(h.status.lock().unwrap().paused, None);

            let store = h.sink.store.borrow();
            let gaps = store.gaps(0, i64::MAX).unwrap();
            assert_eq!(gaps.len(), 2);
            assert!(gaps.iter().all(|g| g.reason == GapReason::Load));
            assert!(gaps.iter().all(|g| g.end.is_some()));
            // The bufferbloat run stored its sample; no ICMP sample lies inside a load gap.
            let bloat_samples = store.samples(bloat, 0, i64::MAX).unwrap();
            assert_eq!(bloat_samples.len(), 1);
            let icmp = store.samples(h.monitors[0].id, 0, i64::MAX).unwrap();
            assert!(!icmp.is_empty());
            for s in &icmp {
                assert!(
                    gaps.iter().all(|g| s.t < g.start || s.t >= g.end.unwrap()),
                    "an ICMP sample at {} lies in a load gap",
                    s.t
                );
            }
        })
        .await;
}
