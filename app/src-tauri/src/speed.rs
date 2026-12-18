//! The speed test in the app (S22, ADR 027): its settings and consents in `kv`, the data used
//! per day, the stored tests, the host the speed and bufferbloat monitors run through, and the
//! manual test of the Tools tab.
//!
//! Every test goes through `lagtrail_core::speed::start`, which checks the policy (consent,
//! metered connection, data limit) before anything is sent. The manual test checks it once more
//! before its run is even created, so the UI gets the refusal as the command's error.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use lagtrail_core::monitor::exec::SpeedHost;
use lagtrail_core::speed::policy::{CONSENT_KEY, SETTINGS_KEY, local_day_start};
use lagtrail_core::speed::run::{LatencySample, Outcome, Phase};
use lagtrail_core::speed::{
    self, Consent, ConsentRecord, Context, Options, Refusal, ServerKind, SpeedEvent, SpeedReport,
    SpeedSettings, Transfers,
};
use lagtrail_probe::speed::{Direction, Progress};
use lagtrail_probe::{CancellationToken, ProbeRunner};
use lagtrail_store::{MonitorId, NetworkId, NewSpeedTest, SpeedTestId, SpeedTestRow, Store};
use serde::Serialize;

use crate::commands::CommandError;
use crate::commands::diagnostics::view::{Arg, FindingView};
use crate::db::Db;
use crate::monitors::now_ms;

pub fn read_settings(store: &Store) -> SpeedSettings {
    SpeedSettings::from_json(store.kv_get(SETTINGS_KEY).ok().flatten().as_deref())
}

pub fn write_settings(store: &Store, settings: &SpeedSettings) -> lagtrail_store::Result<()> {
    store.kv_set(
        SETTINGS_KEY,
        &serde_json::to_string(settings).expect("settings serialize"),
    )
}

pub fn read_consent(store: &Store) -> Consent {
    store
        .kv_get(CONSENT_KEY)
        .ok()
        .flatten()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default()
}

/// Gives (`true`) or withdraws the consent for `kind`, for the current text.
pub fn set_consent(
    store: &Store,
    kind: ServerKind,
    given: bool,
    now: i64,
) -> lagtrail_store::Result<Consent> {
    let mut consent = read_consent(store);
    consent.set(
        kind,
        given.then(|| ConsentRecord {
            version: Consent::current_version(kind),
            at: now,
        }),
    );
    store.kv_set(
        CONSENT_KEY,
        &serde_json::to_string(&consent).expect("consent serializes"),
    )?;
    Ok(consent)
}

/// Bytes all speed tests used since local midnight.
pub fn used_today(store: &Store, now: i64) -> u64 {
    store.speed_bytes_since(local_day_start(now)).unwrap_or(0)
}

/// The policy's state now.
pub fn context(store: &Store, metered: Option<bool>) -> Context {
    let since = local_day_start(now_ms());
    let (automated, all) = store
        .speed_test_counts_since(since, "mlab")
        .unwrap_or((0, 0));
    Context {
        settings: read_settings(store),
        consent: read_consent(store),
        metered,
        used_today: store.speed_bytes_since(since).unwrap_or(0),
        mlab_today: lagtrail_core::speed::policy::MlabCount { automated, all },
    }
}

/// Stores a test.
pub fn record(
    store: &Store,
    report: &SpeedReport,
    origin: speed::Origin,
    monitor_id: Option<MonitorId>,
    network_id: Option<NetworkId>,
) -> lagtrail_store::Result<SpeedTestId> {
    let json = serde_json::to_string(report).expect("a report serializes");
    store.add_speed_test(&NewSpeedTest {
        started: report.started_at,
        origin: match origin {
            speed::Origin::Manual => "manual",
            speed::Origin::Monitor => "monitor",
        },
        monitor_id,
        network_id,
        server_kind: &report.server.kind,
        download_bps: report.download.as_ref().and_then(|p| p.bps),
        upload_bps: report.upload.as_ref().and_then(|p| p.bps),
        idle_ms: report.idle.p50_ms,
        increase_ms: report.increase_ms,
        grade: report.grade.map(|g| g.as_str()),
        bytes: report.bytes,
        outcome: match report.outcome {
            Outcome::Completed => "completed",
            Outcome::Cancelled => "cancelled",
            Outcome::Failed => "failed",
        },
        report: &json,
    })
}

/// A refusal as a command error: the code, and the refusal itself as detail (JSON).
pub fn refused(r: Refusal) -> CommandError {
    CommandError::with_detail(r.code(), serde_json::to_string(&r).unwrap_or_default())
}

/// The speed and bufferbloat monitors' host: the policy's state from the database, and the
/// reports stored there.
pub struct AppSpeedHost {
    pub db: Arc<Db>,
}

impl SpeedHost for AppSpeedHost {
    fn context(&self, metered: bool) -> Option<Context> {
        Some(context(&self.db.lock(), Some(metered)))
    }

    fn finished(&self, monitor: MonitorId, network: Option<NetworkId>, report: &SpeedReport) {
        // Called on the engine thread: the write goes to a blocking thread.
        let db = self.db.clone();
        let report = report.clone();
        let _ = std::thread::Builder::new()
            .name("speed-record".into())
            .spawn(move || {
                if let Err(e) = record(
                    &db.lock(),
                    &report,
                    speed::Origin::Monitor,
                    Some(monitor),
                    network,
                ) {
                    eprintln!("speed: {e}");
                }
            });
    }
}

/// The Tools tab's view of a speed test, while it runs and after (`types.ts` `SpeedView`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedView {
    pub phase: Option<Phase>,
    /// The latest progress of the running direction.
    pub progress: Option<Progress>,
    /// Rates measured so far, bits per second, per direction.
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
    /// Every latency probe so far, in order of phase and time.
    pub samples: Vec<LatencySample>,
    /// The finished test.
    pub report: Option<SpeedReport>,
    /// Its findings (latency and loss under load).
    pub findings: Vec<FindingView>,
    /// The findings' Fluent arguments (`{ $load_increase }`), as the Diagnostics tab's.
    pub args: std::collections::BTreeMap<&'static str, Arg>,
    /// Its row in the database, once stored.
    pub test_id: Option<SpeedTestId>,
}

impl SpeedView {
    pub fn new() -> SpeedView {
        SpeedView {
            phase: None,
            progress: None,
            download_bps: None,
            upload_bps: None,
            samples: Vec::new(),
            report: None,
            findings: Vec::new(),
            args: Default::default(),
            test_id: None,
        }
    }

    pub fn apply(&mut self, event: SpeedEvent) {
        match event {
            SpeedEvent::Phase { phase } => {
                self.phase = Some(phase);
                self.progress = None;
            }
            SpeedEvent::Progress { progress } => {
                match progress.direction {
                    Direction::Download => self.download_bps = Some(progress.bps),
                    Direction::Upload => self.upload_bps = Some(progress.bps),
                }
                self.progress = Some(progress);
            }
            SpeedEvent::Latency { sample } => self.samples.push(sample),
        }
    }

    pub fn finish(&mut self, report: SpeedReport) {
        let diagnosis = lagtrail_diagnosis::diagnose_load(&report);
        self.findings = diagnosis.findings.iter().map(FindingView::of).collect();
        self.args = diagnosis
            .facts
            .iter()
            .map(|(fact, v)| {
                (
                    lagtrail_diagnosis::messages::fact_arg(fact),
                    Arg::of(v.value),
                )
            })
            .collect();
        self.download_bps = report.download.as_ref().and_then(|p| p.bps);
        self.upload_bps = report.upload.as_ref().and_then(|p| p.bps);
        self.samples = report.samples.clone();
        self.progress = None;
        self.report = Some(report);
    }
}

impl Default for SpeedView {
    fn default() -> Self {
        SpeedView::new()
    }
}

/// How often a running test's view is published at most.
pub const PUBLISH_EVERY: Duration = Duration::from_millis(250);

/// Runs a manual test (the policy is checked again inside) and returns its view, publishing it
/// as it goes. The caller stores the report.
#[allow(clippy::too_many_arguments)]
pub async fn run_manual<R: ProbeRunner, T: Transfers>(
    runner: &R,
    transfers: &T,
    context: &Context,
    options: &Options,
    target: IpAddr,
    cancel: &CancellationToken,
    publish: &mut dyn FnMut(&SpeedView),
) -> Result<SpeedReport, Refusal> {
    let mut view = SpeedView::new();
    let mut last = tokio::time::Instant::now();
    let report = speed::start(
        runner,
        transfers,
        context,
        options,
        target,
        cancel,
        &mut |e| {
            let phase_change = matches!(e, SpeedEvent::Phase { .. });
            view.apply(e);
            if phase_change || last.elapsed() >= PUBLISH_EVERY {
                last = tokio::time::Instant::now();
                publish(&view);
            }
        },
    )
    .await?;
    Ok(report)
}

/// A stored test as the history list shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestSummary {
    pub id: SpeedTestId,
    pub started: i64,
    pub origin: String,
    pub monitor_id: Option<MonitorId>,
    pub server_kind: String,
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
    pub idle_ms: Option<f64>,
    pub increase_ms: Option<f64>,
    pub grade: Option<String>,
    pub bytes: u64,
    pub outcome: String,
}

impl From<SpeedTestRow> for SpeedTestSummary {
    fn from(r: SpeedTestRow) -> Self {
        SpeedTestSummary {
            id: r.id,
            started: r.started,
            origin: r.origin,
            monitor_id: r.monitor_id,
            server_kind: r.server_kind,
            download_bps: r.download_bps,
            upload_bps: r.upload_bps,
            idle_ms: r.idle_ms,
            increase_ms: r.increase_ms,
            grade: r.grade,
            bytes: r.bytes,
            outcome: r.outcome,
        }
    }
}

#[cfg(test)]
mod tests;
