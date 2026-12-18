//! Monitors in the app (S15, ADR 019): the scheduler on the engine thread, the database writer,
//! network changes, the App Nap activity, and what the commands of `commands/monitors.rs` do.
//!
//! - **Scheduler:** `lagtrail_core::monitor::scheduler::run` as one job on the engine (ADR 015),
//!   with the app's prober ([`ProbeExecutor`]). Commands talk to it through a channel
//!   ([`Control`]) and read its [`SchedulerStatus`].
//! - **Writer:** one thread owns writing: it takes the loop's [`Record`]s, writes them in
//!   batches (one lock of the database per second at most), and aggregates and applies
//!   retention once a minute. SQLite never runs on the engine thread, so a slow disk cannot delay
//!   a probe.
//! - **Network changes:** the platform watcher (`lagtrail_core::changes`), path changes only
//!   (ADR 010).
//! - **App Nap:** while at least one monitor is enabled, the engine thread holds
//!   `lagtrail_platform::activity::Activity` (ADR 006, decision 4).

pub mod alert_rules;
pub mod notify;
pub mod seed;
pub mod seed_history;
pub mod seed_wifi;
pub mod series;
pub mod templates;

use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lagtrail_core::monitor::alerts::{self, AlertNotice};
use lagtrail_core::monitor::config::{ConfigError, check_budget, packets_per_second};
use lagtrail_core::monitor::exec::ProbeExecutor;
use lagtrail_core::monitor::scheduler::{self, StoreWriter, record_downtime};
use lagtrail_core::monitor::{
    Control, Environment, Monitor, MonitorConfig, NetworkContext, Record, SchedulerStatus,
    SharedStatus, Sink, identity,
};
use lagtrail_core::scan::{ScanEnv, SystemEnv};
use lagtrail_store::{
    GapRow, MonitorId, MonitorRow, NewMonitor, Retention, SampleRow, StoreCounts,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::commands::CommandError;
use crate::db::Db;
use crate::engine::Engine;

/// Command-line flag: create the ten soak monitors if the database has none (ADR 019).
pub const SOAK_FLAG: &str = "--monitors-soak";
/// `kv` key: when the soak monitors were created (Unix ms), for the check script.
pub const SOAK_KEY: &str = "soak.started";

/// What the app does when alerts change (notifications, automatic diagnostics, an event to the
/// UI). Called on the writer thread, with the database unlocked.
pub type AlertHook = Arc<dyn Fn(Vec<AlertNotice>) + Send + Sync>;

/// How often the writer aggregates, applies retention and evaluates alerts.
const MAINTENANCE_EVERY: Duration = Duration::from_secs(60);
/// Longest name of a monitor.
const MAX_NAME: usize = 100;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// A monitor as the UI receives it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorView {
    pub id: MonitorId,
    pub name: String,
    pub kind: String,
    pub config: serde_json::Value,
    pub interval_ms: i64,
    pub enabled: bool,
    pub created: i64,
    pub updated: i64,
    /// Average packets per second (DESIGN §10.2 budget).
    pub packets_per_second: f64,
    pub last: Option<SampleView>,
}

/// The newest sample of a monitor.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SampleView {
    pub t: i64,
    pub value_ms: Option<f64>,
    pub status: &'static str,
    pub stalled: bool,
}

/// What `monitors_create` and `monitors_update` take.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorInput {
    #[serde(default)]
    pub name: String,
    /// The type's default (DESIGN §10.1) when missing.
    pub interval_ms: Option<u64>,
    pub config: serde_json::Value,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// A gap as the UI receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GapView {
    pub start: i64,
    pub end: Option<i64>,
    pub reason: &'static str,
}

impl From<&GapRow> for GapView {
    fn from(g: &GapRow) -> Self {
        GapView {
            start: g.start,
            end: g.end,
            reason: g.reason.as_str(),
        }
    }
}

/// `monitors_status`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorsStatus {
    pub scheduler: SchedulerStatus,
    /// Packets per second the enabled monitors send on average, and the budget.
    pub packets_per_second: f64,
    pub budget_packets_per_second: f64,
    pub storage: StorageView,
    /// The database holds the synthetic week of `--monitors-seed-week`: nothing is measured.
    pub synthetic: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageView {
    pub samples: u64,
    pub aggregates: u64,
    pub gaps: u64,
    pub networks: u64,
    pub bytes: u64,
}

impl From<StoreCounts> for StorageView {
    fn from(c: StoreCounts) -> Self {
        StorageView {
            samples: c.samples,
            aggregates: c.agg_1m + c.agg_5m + c.agg_1h,
            gaps: c.gaps,
            networks: c.networks,
            bytes: c.bytes,
        }
    }
}

fn storage(e: impl ToString) -> CommandError {
    CommandError::with_detail("storage-failed", e)
}

fn invalid(e: ConfigError) -> CommandError {
    if e == ConfigError::Budget {
        return CommandError::new("monitor-over-budget");
    }
    let code = serde_json::to_value(e)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    CommandError::with_detail("monitor-invalid", code)
}

fn parse(row: &MonitorRow) -> Option<Monitor> {
    let config = MonitorConfig::from_json(&row.config).ok()?;
    Some(Monitor {
        id: row.id,
        config,
        interval: Duration::from_millis(row.interval_ms.max(1) as u64),
    })
}

/// Checks a monitor against its type's limits and, if enabled, the budget together with the
/// other enabled monitors (`others` without the one being changed).
pub fn validate(
    input: &MonitorInput,
    others: &[MonitorRow],
) -> Result<(MonitorConfig, Duration, String), CommandError> {
    let config: MonitorConfig =
        serde_json::from_value(input.config.clone()).map_err(|_| invalid(ConfigError::Format))?;
    config.validate().map_err(invalid)?;
    let interval = input
        .interval_ms
        .map_or_else(|| config.default_interval(), Duration::from_millis);
    config.check_interval(interval).map_err(invalid)?;
    if input.enabled {
        let enabled: Vec<Monitor> = others
            .iter()
            .filter(|m| m.enabled)
            .filter_map(parse)
            .collect();
        check_budget(
            enabled
                .iter()
                .map(|m| (&m.config, m.interval))
                .chain([(&config, interval)]),
        )
        .map_err(invalid)?;
    }
    // Empty means "automatic": the UI names the monitor after its type and target, in the
    // user's language (ADR 020).
    let name: String = input.name.trim().chars().take(MAX_NAME).collect();
    Ok((config, interval, name))
}

/// The stored name, or empty ("automatic") when there is none. Monitors saved before S16 by
/// the Tools tab or without a name carry their kind as the name; they read as automatic too.
fn display_name(row: &MonitorRow) -> String {
    if row.name == row.kind {
        String::new()
    } else {
        row.name.clone()
    }
}

/// One monitor of a template (`monitors_template_plan`), with its parameter filled in.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplatePlanItem {
    pub config: serde_json::Value,
    pub interval_ms: u64,
    /// The monitor already there with the same configuration (its interval and on/off state
    /// aside). The template does not add another one.
    pub existing: Option<MonitorView>,
}

/// What `monitors_apply_template` did.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateResult {
    pub created: Vec<MonitorView>,
    /// Existing monitors given the template's interval and turned on, as asked.
    pub updated: Vec<MonitorView>,
}

/// A template's monitors, checked against their type's limits, each with the index in
/// `existing` of the monitor that has the same configuration.
fn plan_template(
    id: &str,
    param: Option<&str>,
    existing: &[MonitorRow],
) -> Result<Vec<(MonitorConfig, Duration, Option<usize>)>, CommandError> {
    let wanted = templates::instantiate(id, param).map_err(|e| match e {
        templates::TemplateError::Unknown => CommandError::new("monitor-not-found"),
        templates::TemplateError::Param => CommandError::with_detail("monitor-invalid", "target"),
    })?;
    let parsed: Vec<Option<Monitor>> = existing.iter().map(parse).collect();
    wanted
        .into_iter()
        .map(|t| {
            let input = MonitorInput {
                name: String::new(),
                interval_ms: Some(t.interval_ms),
                config: t.config,
                // The budget is checked for the whole result when applying.
                enabled: false,
            };
            let (config, interval, _) = validate(&input, &[])?;
            let matched = parsed
                .iter()
                .position(|m| m.as_ref().is_some_and(|m| m.config == config));
            Ok((config, interval, matched))
        })
        .collect()
}

/// The monitors service, shared by the commands.
pub struct Monitors {
    db: Arc<Db>,
    control: UnboundedSender<Control>,
    status: SharedStatus,
}

impl Monitors {
    /// Starts monitoring: records the downtime since the last run, creates the soak monitors
    /// if asked, and starts the writer, the scheduler, the change watcher and the activity.
    pub fn start(db: Arc<Db>, engine: &Engine, soak: bool, on_alerts: AlertHook) -> Monitors {
        let (monitors, rx) = Monitors::detached(db.clone());
        {
            let store = db.lock();
            if let Err(e) = record_downtime(&store, now_ms()) {
                eprintln!("monitors: {e}");
            }
        }
        if soak && let Err(e) = monitors.create_soak_set() {
            eprintln!("monitors: soak set: {e:?}");
        }
        for m in monitors.enabled() {
            let _ = monitors.control.send(Control::Upsert(m));
        }
        let sink = start_writer(db.clone(), on_alerts);
        let env = AppEnv { db: db.clone() };
        let speed_db = db.clone();
        let status = monitors.status.clone();
        engine.spawn(move |prober| async move {
            let host = Arc::new(crate::speed::AppSpeedHost { db: speed_db });
            let exec = ProbeExecutor::new(prober).with_speed(host);
            scheduler::run(env, exec, sink, rx, status).await;
        });
        let control = monitors.control.clone();
        engine.spawn(move |_| forward_changes(control));
        let status = monitors.status.clone();
        engine.spawn(move |_| hold_activity(status));
        monitors
    }

    /// The service without a scheduler: commands' tests read what it would have been told.
    pub fn detached(db: Arc<Db>) -> (Monitors, UnboundedReceiver<Control>) {
        let (control, rx) = unbounded_channel();
        let monitors = Monitors {
            db,
            control,
            status: Arc::new(Mutex::new(SchedulerStatus::default())),
        };
        (monitors, rx)
    }

    fn enabled(&self) -> Vec<Monitor> {
        self.db
            .lock()
            .monitors()
            .unwrap_or_default()
            .iter()
            .filter(|m| m.enabled)
            .filter_map(parse)
            .collect()
    }

    fn view(row: &MonitorRow, last: Option<&SampleRow>) -> MonitorView {
        let config = serde_json::from_str(&row.config).unwrap_or(serde_json::Value::Null);
        let pps = parse(row).map_or(0.0, |m| packets_per_second(&m.config, m.interval));
        MonitorView {
            id: row.id,
            name: display_name(row),
            kind: row.kind.clone(),
            config,
            interval_ms: row.interval_ms,
            enabled: row.enabled,
            created: row.created,
            updated: row.updated,
            packets_per_second: pps,
            last: last.map(|s| SampleView {
                t: s.t,
                value_ms: s.value_ms,
                status: s.status.as_str(),
                stalled: s.stalled(),
            }),
        }
    }

    pub fn list(&self) -> Result<Vec<MonitorView>, CommandError> {
        let store = self.db.lock();
        let rows = store.monitors().map_err(storage)?;
        let latest = store.latest_samples().map_err(storage)?;
        Ok(rows
            .iter()
            .map(|r| Monitors::view(r, latest.iter().find(|s| s.monitor_id == r.id)))
            .collect())
    }

    pub fn create(&self, input: &MonitorInput) -> Result<MonitorView, CommandError> {
        let store = self.db.lock();
        let others = store.monitors().map_err(storage)?;
        let (config, interval, name) = validate(input, &others)?;
        let row = store
            .create_monitor(
                &NewMonitor {
                    name: &name,
                    kind: config.kind(),
                    config: &config.to_json(),
                    interval_ms: interval.as_millis() as i64,
                    enabled: input.enabled,
                },
                now_ms(),
            )
            .map_err(storage)?;
        drop(store);
        self.tell(&row);
        Ok(Monitors::view(&row, None))
    }

    pub fn update(&self, id: MonitorId, input: &MonitorInput) -> Result<MonitorView, CommandError> {
        let store = self.db.lock();
        let others: Vec<MonitorRow> = store
            .monitors()
            .map_err(storage)?
            .into_iter()
            .filter(|m| m.id != id)
            .collect();
        let (config, interval, name) = validate(input, &others)?;
        let row = store
            .update_monitor(
                id,
                &NewMonitor {
                    name: &name,
                    kind: config.kind(),
                    config: &config.to_json(),
                    interval_ms: interval.as_millis() as i64,
                    enabled: input.enabled,
                },
                now_ms(),
            )
            .map_err(storage)?
            .ok_or_else(|| CommandError::new("monitor-not-found"))?;
        drop(store);
        self.tell(&row);
        Ok(Monitors::view(&row, None))
    }

    pub fn set_enabled(&self, id: MonitorId, enabled: bool) -> Result<MonitorView, CommandError> {
        let store = self.db.lock();
        let row = store
            .monitor(id)
            .map_err(storage)?
            .ok_or_else(|| CommandError::new("monitor-not-found"))?;
        if enabled && !row.enabled {
            let others: Vec<MonitorRow> = store
                .monitors()
                .map_err(storage)?
                .into_iter()
                .filter(|m| m.id != id)
                .collect();
            let input = MonitorInput {
                name: row.name.clone(),
                interval_ms: Some(row.interval_ms as u64),
                config: serde_json::from_str(&row.config).unwrap_or_default(),
                enabled: true,
            };
            validate(&input, &others)?;
        }
        store
            .set_monitor_enabled(id, enabled, now_ms())
            .map_err(storage)?;
        drop(store);
        if !enabled {
            self.close_alerts_of(id, alerts::ClosedBy::Disabled)?;
        }
        let store = self.db.lock();
        let row = store
            .monitor(id)
            .map_err(storage)?
            .ok_or_else(|| CommandError::new("monitor-not-found"))?;
        drop(store);
        self.tell(&row);
        Ok(Monitors::view(&row, None))
    }

    pub fn delete(&self, id: MonitorId) -> Result<bool, CommandError> {
        // Its alerts stay on the timeline, closed.
        self.close_alerts_of(id, alerts::ClosedBy::RuleChanged)?;
        let deleted = self.db.lock().delete_monitor(id).map_err(storage)?;
        let _ = self.control.send(Control::Remove(id));
        Ok(deleted)
    }

    /// Tells the scheduler about a stored monitor.
    fn tell(&self, row: &MonitorRow) {
        let message = match (row.enabled, parse(row)) {
            (true, Some(m)) => Control::Upsert(m),
            _ => Control::Remove(row.id),
        };
        let _ = self.control.send(message);
    }

    pub fn pause(&self, paused: bool) {
        let _ = self.control.send(Control::Pause(paused));
    }

    pub fn run_now(&self, id: MonitorId) {
        let _ = self.control.send(Control::RunNow(id));
    }

    /// A speed test from the Tools tab starts or ends: other monitors pause meanwhile (S22).
    pub fn load(&self, on: bool) {
        let _ = self.control.send(Control::Load(on));
    }

    pub fn status(&self) -> Result<MonitorsStatus, CommandError> {
        let scheduler = self
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let enabled = self.enabled();
        let pps = enabled
            .iter()
            .map(|m| packets_per_second(&m.config, m.interval))
            .sum();
        let counts = self.db.lock().counts().map_err(storage)?;
        Ok(MonitorsStatus {
            scheduler,
            packets_per_second: pps,
            budget_packets_per_second: lagtrail_core::monitor::BUDGET_PACKETS_PER_SECOND,
            storage: counts.into(),
            synthetic: self.is_synthetic(),
        })
    }

    /// The database was filled by `--monitors-seed-week` (its monitors never run).
    pub fn is_synthetic(&self) -> bool {
        self.db
            .lock()
            .kv_get(seed::SYNTHETIC_KEY)
            .ok()
            .flatten()
            .is_some()
    }

    /// Creates the monitors of a template that do not exist yet (same configuration), all or
    /// none: the whole set is validated and checked against the budget first.
    /// The template's monitors, each with the monitor already there that measures the same
    /// thing, if any (`monitors_template_plan`). The dialog asks about those that differ.
    pub fn template_plan(
        &self,
        id: &str,
        param: Option<&str>,
    ) -> Result<Vec<TemplatePlanItem>, CommandError> {
        let existing = self.db.lock().monitors().map_err(storage)?;
        Ok(plan_template(id, param, &existing)?
            .into_iter()
            .map(|(config, interval, matched)| TemplatePlanItem {
                config: serde_json::to_value(&config).unwrap_or(serde_json::Value::Null),
                interval_ms: interval.as_millis() as u64,
                existing: matched.map(|i| Monitors::view(&existing[i], None)),
            })
            .collect())
    }

    /// Creates the template's monitors that are not there yet, and gives the existing monitors
    /// listed in `update` the template's interval and turns them on. All or nothing: the whole
    /// result is checked against the budget before anything is stored.
    pub fn apply_template(
        &self,
        id: &str,
        param: Option<&str>,
        update: &[MonitorId],
    ) -> Result<TemplateResult, CommandError> {
        let store = self.db.lock();
        let mut existing = store.monitors().map_err(storage)?;
        let plan = plan_template(id, param, &existing)?;
        let mut updates = Vec::new();
        for &wanted in update {
            let (index, interval) = plan
                .iter()
                .find_map(|(_, interval, matched)| {
                    matched
                        .filter(|&i| existing[i].id == wanted)
                        .map(|i| (i, *interval))
                })
                .ok_or_else(|| CommandError::new("monitor-not-found"))?;
            if updates.contains(&index) {
                continue;
            }
            let row = &mut existing[index];
            row.interval_ms = interval.as_millis() as i64;
            row.enabled = true;
            updates.push(index);
        }
        let mut configs: Vec<MonitorConfig> = existing
            .iter()
            .filter_map(parse)
            .map(|m| m.config)
            .collect();
        let mut planned = Vec::new();
        for (config, interval, matched) in plan {
            if matched.is_some() || configs.contains(&config) {
                continue;
            }
            existing.push(MonitorRow {
                id: -1,
                name: String::new(),
                kind: config.kind().to_owned(),
                config: config.to_json(),
                interval_ms: interval.as_millis() as i64,
                // A speed or bufferbloat monitor starts off (S22): it needs consent, uses data.
                enabled: !config.loads_the_connection(),
                created: 0,
                updated: 0,
            });
            configs.push(config.clone());
            planned.push((config, interval));
        }
        if !planned.is_empty() || !updates.is_empty() {
            let enabled: Vec<Monitor> = existing
                .iter()
                .filter(|m| m.enabled)
                .filter_map(parse)
                .collect();
            check_budget(enabled.iter().map(|m| (&m.config, m.interval))).map_err(invalid)?;
        }
        let now = now_ms();
        let mut updated = Vec::new();
        for index in updates {
            let row = &existing[index];
            let row = store
                .update_monitor(
                    row.id,
                    &NewMonitor {
                        name: &row.name,
                        kind: &row.kind,
                        config: &row.config,
                        interval_ms: row.interval_ms,
                        enabled: true,
                    },
                    now,
                )
                .map_err(storage)?
                .ok_or_else(|| CommandError::new("monitor-not-found"))?;
            updated.push(row);
        }
        let mut created = Vec::new();
        for (config, interval) in planned {
            let row = store
                .create_monitor(
                    &NewMonitor {
                        name: "",
                        kind: config.kind(),
                        config: &config.to_json(),
                        interval_ms: interval.as_millis() as i64,
                        enabled: !config.loads_the_connection(),
                    },
                    now,
                )
                .map_err(storage)?;
            created.push(row);
        }
        drop(store);
        for row in updated.iter().chain(&created) {
            self.tell(row);
        }
        let views = |rows: &[MonitorRow]| rows.iter().map(|r| Monitors::view(r, None)).collect();
        Ok(TemplateResult {
            created: views(&created),
            updated: views(&updated),
        })
    }

    pub fn gaps(&self, from: i64, to: i64) -> Result<Vec<GapView>, CommandError> {
        Ok(self
            .db
            .lock()
            .gaps(from, to)
            .map_err(storage)?
            .iter()
            .map(GapView::from)
            .collect())
    }

    /// A chart series in the binary layout of [`series`].
    pub fn series(
        &self,
        id: MonitorId,
        from: i64,
        to: i64,
        resolution: Option<&str>,
    ) -> Result<Vec<u8>, CommandError> {
        let store = self.db.lock();
        let row = store
            .monitor(id)
            .map_err(storage)?
            .ok_or_else(|| CommandError::new("monitor-not-found"))?;
        let resolution = match resolution {
            Some(r) => series::parse_resolution(r)
                .ok_or_else(|| CommandError::with_detail("monitor-invalid", "resolution"))?,
            None => {
                let per_run = parse(&row).map_or(1, |m| m.config.samples_per_run());
                lagtrail_store::choose_resolution(
                    row.interval_ms,
                    per_run,
                    from,
                    to,
                    &Default::default(),
                )
            }
        };
        let data = store.series(id, from, to, resolution).map_err(storage)?;
        Ok(series::encode(&data))
    }

    /// The ten soak monitors, if the database has no monitor yet.
    fn create_soak_set(&self) -> Result<(), CommandError> {
        if !self.db.lock().monitors().map_err(storage)?.is_empty() {
            return Ok(());
        }
        for (name, json) in lagtrail_core::monitor::soak_set() {
            self.create(&MonitorInput {
                name: name.into(),
                interval_ms: None,
                config: serde_json::from_str(json).expect("soak configs are valid JSON"),
                enabled: true,
            })?;
        }
        self.db
            .lock()
            .kv_set(SOAK_KEY, &now_ms().to_string())
            .map_err(storage)
    }
}

/// The clock and the network for the scheduler.
struct AppEnv {
    db: Arc<Db>,
}

impl Environment for AppEnv {
    fn wall_ms(&self) -> i64 {
        now_ms()
    }

    fn identify(&self) -> impl std::future::Future<Output = NetworkContext> + 'static {
        let db = self.db.clone();
        async move {
            tokio::task::spawn_blocking(move || identify(&db))
                .await
                .unwrap_or_default()
        }
    }
}

/// Reads the local fingerprint (no LAN packets), the metered state and the network's id.
pub(crate) fn identify(db: &Db) -> NetworkContext {
    let local = SystemEnv.local_fingerprint(false);
    let primary = local.interface.as_ref().map(|i| i.name.clone());
    let metered = lagtrail_platform::local::metered::read(primary.as_deref()).unwrap_or(false);
    let network_id = identity::resolve(&db.lock(), &local, now_ms())
        .map_err(|e| eprintln!("monitors: network: {e}"))
        .ok()
        .flatten();
    identity::context(&local, network_id, metered)
}

/// The scheduler's sink: hands records to the writer thread.
struct ChannelSink(mpsc::Sender<Record>);

impl Sink for ChannelSink {
    fn send(&self, record: Record) {
        let _ = self.0.send(record);
    }
}

fn start_writer(db: Arc<Db>, on_alerts: AlertHook) -> ChannelSink {
    let (tx, rx) = mpsc::channel::<Record>();
    let spawned = std::thread::Builder::new()
        .name("monitors-db".into())
        .spawn(move || {
            let mut writer = StoreWriter::default();
            let mut next_maintenance = Instant::now() + MAINTENANCE_EVERY;
            loop {
                let first = match rx.recv_timeout(Duration::from_secs(1)) {
                    Ok(r) => Some(r),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
                // Batches: everything that arrived within the second, under one lock.
                let batch: Vec<Record> = first.into_iter().chain(rx.try_iter()).collect();
                let maintain = Instant::now() >= next_maintenance;
                if batch.is_empty() && !maintain {
                    continue;
                }
                let mut store = db.lock();
                for record in batch {
                    if let Err(e) = writer.apply(&mut store, record) {
                        eprintln!("monitors: write: {e}");
                    }
                }
                if maintain {
                    let now = now_ms();
                    if let Err(e) = store.aggregate(now) {
                        eprintln!("monitors: aggregate: {e}");
                    }
                    if let Err(e) = store.apply_retention(now, &Retention::default()) {
                        eprintln!("monitors: retention: {e}");
                    }
                    let notices = alerts::evaluate(&store, now).unwrap_or_else(|e| {
                        eprintln!("monitors: alerts: {e}");
                        Vec::new()
                    });
                    drop(store);
                    if !notices.is_empty() {
                        on_alerts(notices);
                    }
                    next_maintenance = Instant::now() + MAINTENANCE_EVERY;
                }
            }
        });
    if let Err(e) = spawned {
        eprintln!("monitors: writer thread: {e}");
    }
    ChannelSink(tx)
}

/// Forwards path changes (ADR 010) to the scheduler. Runs as long as the app.
async fn forward_changes(control: UnboundedSender<Control>) {
    let (bridge, mut changes) = match lagtrail_core::changes::watch() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("monitors: network changes: {e}");
            return;
        }
    };
    while let Some(change) = changes.recv().await {
        if change.affects_path() && control.send(Control::NetworkChanged).is_err() {
            break;
        }
    }
    drop(bridge);
}

/// Holds the App Nap activity while at least one monitor is enabled (checked every 5 s). The
/// activity is not `Send`, so it lives in this job on the engine thread.
async fn hold_activity(status: SharedStatus) {
    let mut activity = None;
    loop {
        let monitors = status.lock().map(|s| s.monitors).unwrap_or(0);
        match (monitors > 0, activity.is_some()) {
            (true, false) => {
                activity = Some(lagtrail_platform::activity::Activity::begin(
                    "Lagtrail monitors",
                    false,
                ));
            }
            (false, true) => activity = None,
            _ => {}
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests;
