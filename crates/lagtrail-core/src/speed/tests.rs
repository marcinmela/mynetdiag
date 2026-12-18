//! A test on a fake network in paused time: transfers that load a queue, and a latency model
//! whose round trip grows while they run. Documentation addresses only.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lagtrail_probe::speed::ndt7::{LocateError, Ndt7Server};
use lagtrail_probe::speed::{Direction, Progress, StopReason, TransferResult, TransferSpec};
use lagtrail_probe::{
    CancellationToken, ProbeKind, ProbeResult, ProbeRunner, ProbeSpec, ProbeStatus,
};

use super::policy::{MB, MLAB_CONSENT_VERSION, OWN_CONSENT_VERSION};
use super::run::{Outcome, ProgressFn, Resolved};
use super::*;
use crate::testnet::result;

const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

/// The network: idle RTT, and the RTT while a transfer of each direction runs.
#[derive(Clone)]
struct Net {
    idle_ms: u64,
    loaded_ms: [u64; 2],
    icmp_blocked: bool,
    load: Arc<Mutex<Option<Direction>>>,
    probes: Arc<AtomicU32>,
}

impl Net {
    fn new(idle_ms: u64, download_ms: u64, upload_ms: u64) -> Net {
        Net {
            idle_ms,
            loaded_ms: [download_ms, upload_ms],
            icmp_blocked: false,
            load: Arc::default(),
            probes: Arc::default(),
        }
    }
}

impl ProbeRunner for Net {
    fn run(
        &self,
        spec: &ProbeSpec,
        cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = ProbeResult> + Send {
        let this = self.clone();
        let spec = spec.clone();
        let cancel = cancel.clone();
        async move {
            this.probes.fetch_add(1, Ordering::Relaxed);
            if this.icmp_blocked && matches!(spec.kind, ProbeKind::IcmpEcho { .. }) {
                tokio::time::sleep(spec.timeout).await;
                return result(&spec, ProbeStatus::Timeout);
            }
            let load = *this.load.lock().unwrap();
            let rtt = Duration::from_millis(match load {
                None => this.idle_ms,
                Some(Direction::Download) => this.loaded_ms[0],
                Some(Direction::Upload) => this.loaded_ms[1],
            });
            if rtt >= spec.timeout {
                tokio::time::sleep(spec.timeout).await;
                return result(&spec, ProbeStatus::Timeout);
            }
            tokio::select! {
                () = cancel.cancelled() => result(&spec, ProbeStatus::Timeout),
                () = tokio::time::sleep(rtt) => {
                    let mut r = result(&spec, ProbeStatus::Ok);
                    r.rtt = Some(rtt);
                    r
                }
            }
        }
    }
}

/// Transfers that take their whole time at a fixed rate, loading the network meanwhile.
#[derive(Clone)]
struct Pipe {
    net: Net,
    bps: f64,
    located: Arc<AtomicU32>,
    transfers: Arc<AtomicU32>,
    locate_fails: bool,
    used: Arc<AtomicBool>,
}

impl Pipe {
    fn new(net: &Net, bps: f64) -> Pipe {
        Pipe {
            net: net.clone(),
            bps,
            located: Arc::default(),
            transfers: Arc::default(),
            locate_fails: false,
            used: Arc::default(),
        }
    }
}

impl Transfers for Pipe {
    fn locate(
        &self,
        _version: String,
        _cancel: CancellationToken,
    ) -> impl std::future::Future<Output = Result<Vec<Ndt7Server>, LocateError>> + 'static {
        self.located.fetch_add(1, Ordering::Relaxed);
        let fails = self.locate_fails;
        async move {
            if fails {
                return Err(LocateError::NoCapacity);
            }
            Ok(vec![Ndt7Server {
                machine: "ndt-test.example.com".into(),
                download_url: "wss://ndt-test.example.com/ndt/v7/download".into(),
                upload_url: "wss://ndt-test.example.com/ndt/v7/upload".into(),
            }])
        }
    }

    fn transfer(
        &self,
        _server: Resolved,
        direction: Direction,
        spec: TransferSpec,
        cancel: CancellationToken,
        mut progress: ProgressFn,
    ) -> impl std::future::Future<Output = TransferResult> + 'static {
        self.transfers.fetch_add(1, Ordering::Relaxed);
        self.used.store(true, Ordering::Relaxed);
        let (load, bps) = (self.net.load.clone(), self.bps);
        async move {
            *load.lock().unwrap() = Some(direction);
            let full = (bps / 8.0 * spec.duration.as_secs_f64()) as u64;
            let (time, stop) = if full > spec.max_bytes {
                (
                    Duration::from_secs_f64(spec.max_bytes as f64 * 8.0 / bps),
                    StopReason::ByteLimit,
                )
            } else {
                (spec.duration, StopReason::Completed)
            };
            let stop = tokio::select! {
                () = cancel.cancelled() => StopReason::Cancelled,
                () = tokio::time::sleep(time) => stop,
            };
            *load.lock().unwrap() = None;
            let bytes = (bps / 8.0 * time.as_secs_f64()) as u64;
            progress(Progress {
                direction,
                elapsed: time,
                bytes,
                bps,
            });
            TransferResult {
                direction,
                stop,
                error: None,
                streams: 1,
                connect: Some(Duration::from_millis(20)),
                elapsed: time,
                bytes,
                client_bps: Some(bps),
                server_bps: None,
                server_tcp: None,
                timeline: Vec::new(),
            }
        }
    }
}

fn consented() -> Consent {
    Consent {
        mlab: Some(ConsentRecord {
            version: MLAB_CONSENT_VERSION,
            at: 1,
        }),
        own: Some(ConsentRecord {
            version: OWN_CONSENT_VERSION,
            at: 1,
        }),
        cloudflare: None,
    }
}

fn context(consent: Consent, metered: Option<bool>) -> Context {
    Context {
        // The M-Lab path (with its server lookup) unless a test names another server.
        settings: SpeedSettings {
            server: ServerChoice::Mlab,
            ..SpeedSettings::default()
        },
        consent,
        metered,
        used_today: 0,
        mlab_today: Default::default(),
    }
}

fn manual() -> Options {
    Options {
        origin: Origin::Manual,
        allow_metered: false,
        server: None,
        duration: None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_bloated_upload_gets_an_f_and_the_report_has_everything() {
    // 12 ms idle; download adds 18 ms (A), upload adds 450 ms (F).
    let net = Net::new(12, 30, 462);
    let pipe = Pipe::new(&net, 100e6);
    let mut phases = Vec::new();
    let mut latency_events = 0;
    let report = start(
        &net,
        &pipe,
        &context(consented(), Some(false)),
        &manual(),
        TARGET,
        &CancellationToken::new(),
        &mut |e| match e {
            SpeedEvent::Phase { phase } => phases.push(phase),
            SpeedEvent::Latency { .. } => latency_events += 1,
            SpeedEvent::Progress { .. } => {}
        },
    )
    .await
    .unwrap();
    assert_eq!(
        phases,
        [Phase::Locate, Phase::Idle, Phase::Download, Phase::Upload]
    );
    assert_eq!(report.outcome, Outcome::Completed);
    assert_eq!(
        report.server.machine.as_deref(),
        Some("ndt-test.example.com")
    );
    assert_eq!(report.idle.p50_ms, Some(12.0));
    let down = report.download.as_ref().unwrap();
    assert_eq!(down.increase_ms, Some(18.0));
    assert_eq!(down.grade, Some(Grade::A));
    let up = report.upload.as_ref().unwrap();
    assert_eq!(up.increase_ms, Some(450.0));
    assert_eq!(up.grade, Some(Grade::F));
    assert_eq!(report.grade, Some(Grade::F));
    assert_eq!(report.increase_ms, Some(450.0));
    assert_eq!(report.mbps(Direction::Download), Some(100.0));
    // 100 Mbit/s for 10 s each way.
    assert_eq!(report.bytes, 2 * 125_000_000);
    // About 10 probes a second while loaded; every one became a sample and an event.
    assert!(down.latency.sent >= 95, "{}", down.latency.sent);
    assert_eq!(latency_events, report.samples.len());
    // RPM from the median of all loaded probes (the download's 30 ms and the upload's 462 ms).
    assert!(report.rpm.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_good_line_gets_an_a_and_icmp_falls_back_to_tcp() {
    let mut net = Net::new(15, 20, 25);
    net.icmp_blocked = true;
    let pipe = Pipe::new(&net, 50e6);
    let report = start(
        &net,
        &pipe,
        &context(consented(), None),
        &manual(),
        TARGET,
        &CancellationToken::new(),
        &mut |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.latency_protocol, run::LatencyProtocol::Tcp);
    assert_eq!(report.grade, Some(Grade::A));
    assert_eq!(report.increase_ms, Some(10.0));
    assert_eq!(report.rpm, Some(2667));
}

#[tokio::test(start_paused = true)]
async fn the_test_does_not_start_without_consent_and_sends_nothing() {
    let net = Net::new(10, 10, 10);
    let pipe = Pipe::new(&net, 10e6);
    for consent in [
        Consent::default(),
        Consent {
            mlab: None,
            own: consented().own,
            cloudflare: None,
        },
    ] {
        let refused = start(
            &net,
            &pipe,
            &context(consent, Some(false)),
            &manual(),
            TARGET,
            &CancellationToken::new(),
            &mut |_| panic!("no event without consent"),
        )
        .await;
        assert_eq!(
            refused,
            Err(Refusal::ConsentRequired {
                server: ServerKind::Mlab
            })
        );
    }
    // Not the server lookup, not a transfer, not a latency probe.
    assert_eq!(pipe.located.load(Ordering::Relaxed), 0);
    assert_eq!(pipe.transfers.load(Ordering::Relaxed), 0);
    assert_eq!(net.probes.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn on_a_metered_connection_the_test_is_disabled_by_default() {
    let net = Net::new(10, 10, 10);
    let pipe = Pipe::new(&net, 10e6);
    let ctx = context(consented(), Some(true));
    let refused = start(
        &net,
        &pipe,
        &ctx,
        &manual(),
        TARGET,
        &CancellationToken::new(),
        &mut |_| {},
    )
    .await;
    assert_eq!(refused, Err(Refusal::Metered));
    assert!(!pipe.used.load(Ordering::Relaxed));
    assert_eq!(net.probes.load(Ordering::Relaxed), 0);
    // A monitor is refused even with the flag set.
    let monitor = Options {
        origin: Origin::Monitor,
        allow_metered: true,
        ..manual()
    };
    assert_eq!(
        start(
            &net,
            &pipe,
            &ctx,
            &monitor,
            TARGET,
            &CancellationToken::new(),
            &mut |_| {}
        )
        .await,
        Err(Refusal::Metered)
    );
    // The user confirms this one manual test.
    let confirmed = Options {
        allow_metered: true,
        ..manual()
    };
    let report = start(
        &net,
        &pipe,
        &ctx,
        &confirmed,
        TARGET,
        &CancellationToken::new(),
        &mut |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.outcome, Outcome::Completed);
}

#[tokio::test(start_paused = true)]
async fn the_data_limit_caps_the_test_and_stopping_keeps_what_was_measured() {
    let net = Net::new(10, 50, 50);
    let pipe = Pipe::new(&net, 1e9);
    let mut ctx = context(consented(), Some(false));
    ctx.settings.max_mb_per_test = 100;
    let report = start(
        &net,
        &pipe,
        &ctx,
        &manual(),
        TARGET,
        &CancellationToken::new(),
        &mut |_| {},
    )
    .await
    .unwrap();
    // 1 Gbit/s would move 1.25 GB a direction: each direction stops at its half of the limit.
    let down = report.download.as_ref().unwrap();
    let up = report.upload.as_ref().unwrap();
    assert_eq!(down.transfer.stop, StopReason::ByteLimit);
    assert_eq!(up.transfer.stop, StopReason::ByteLimit);
    assert!(down.transfer.bytes <= 50 * MB && down.transfer.bytes >= 49 * MB);
    assert!(report.bytes <= 100 * MB);

    // Stopped during the download.
    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        c2.cancel();
    });
    let slow = Pipe::new(&net, 10e6);
    let report = start(
        &net,
        &slow,
        &context(consented(), None),
        &manual(),
        TARGET,
        &cancel,
        &mut |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.outcome, Outcome::Cancelled);
    assert!(report.download.as_ref().unwrap().transfer.bytes > 0);
    assert!(report.upload.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_failed_lookup_ends_the_test_with_its_reason() {
    let net = Net::new(10, 10, 10);
    let mut pipe = Pipe::new(&net, 10e6);
    pipe.locate_fails = true;
    let report = start(
        &net,
        &pipe,
        &context(consented(), None),
        &manual(),
        TARGET,
        &CancellationToken::new(),
        &mut |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.outcome, Outcome::Failed);
    assert_eq!(
        report.failure,
        Some(run::Failure::Locate {
            error: LocateError::NoCapacity
        })
    );
    assert_eq!(pipe.transfers.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn an_own_server_needs_only_its_own_consent() {
    let net = Net::new(10, 10, 10);
    let pipe = Pipe::new(&net, 10e6);
    let options = Options {
        server: Some(ServerChoice::Http {
            download_url: "http://192.0.2.10/download".into(),
            upload_url: Some("http://192.0.2.10/upload".into()),
            streams: 4,
        }),
        ..manual()
    };
    let own_only = Consent {
        mlab: None,
        own: consented().own,
        cloudflare: None,
    };
    let report = start(
        &net,
        &pipe,
        &context(own_only, None),
        &options,
        TARGET,
        &CancellationToken::new(),
        &mut |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.server.kind, "http");
    assert_eq!(report.server.machine.as_deref(), Some("192.0.2.10"));
    // No lookup for an own server.
    assert_eq!(pipe.located.load(Ordering::Relaxed), 0);
}
