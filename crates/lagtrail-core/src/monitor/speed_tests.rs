//! The acceptance of S22 on the monitors' path (ADR 027): the real executor and prober, a host
//! standing in for the app's database, and a loopback listener counting connections.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lagtrail_probe::{CancellationToken, Prober, ProberConfig};
use lagtrail_store::{MonitorId, NetworkId, SampleStatus};

use super::config::MonitorConfig;
use super::exec::{ProbeExecutor, SpeedHost};
use super::schedule::Monitor;
use super::scheduler::{Executor, NetworkContext};
use crate::speed::policy::{MLAB_CONSENT_VERSION, OWN_CONSENT_VERSION};
use crate::speed::{Consent, ConsentRecord, Context, ServerChoice, SpeedReport, SpeedSettings};

struct Host {
    consent: Consent,
    server: String,
    finished: Mutex<Vec<MonitorId>>,
}

impl SpeedHost for Host {
    fn context(&self, metered: bool) -> Option<Context> {
        Some(Context {
            settings: SpeedSettings {
                server: ServerChoice::Ndt7 {
                    url: self.server.clone(),
                },
                latency_target: "127.0.0.1".into(),
                ..SpeedSettings::default()
            },
            consent: self.consent,
            metered: Some(metered),
            used_today: 0,
            mlab_today: Default::default(),
        })
    }

    fn finished(&self, monitor: MonitorId, _network: Option<NetworkId>, _report: &SpeedReport) {
        self.finished.lock().unwrap().push(monitor);
    }
}

fn network(metered: bool) -> NetworkContext {
    NetworkContext {
        network_id: Some(1),
        gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1))),
        dns: Vec::new(),
        online: true,
        metered,
    }
}

fn own_consent() -> Consent {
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

async fn run(consent: Consent, metered: bool) -> (Vec<super::scheduler::Measurement>, u32, usize) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("ws://{}", listener.local_addr().unwrap());
    let connections = Arc::new(AtomicU32::new(0));
    let c2 = connections.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            c2.fetch_add(1, Ordering::Relaxed);
            drop(s);
        }
    });
    let host = Arc::new(Host {
        consent,
        server,
        finished: Mutex::default(),
    });
    let exec = ProbeExecutor::new(Prober::new(ProberConfig::default())).with_speed(host.clone());
    let monitor = Monitor {
        id: 7,
        config: MonitorConfig::Bufferbloat {
            server: None,
            duration_s: 3,
        },
        interval: Duration::from_secs(6 * 3600),
    };
    let samples = exec
        .run(monitor, network(metered), CancellationToken::new())
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let finished = host.finished.lock().unwrap().len();
    (samples, connections.load(Ordering::Relaxed), finished)
}

fn skipped_with(samples: &[super::scheduler::Measurement], code: &str) {
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].status, SampleStatus::Skipped);
    assert_eq!(
        samples[0].meta.as_deref(),
        Some(format!(r#"{{"reason":"{code}"}}"#).as_str())
    );
}

#[tokio::test]
async fn a_monitor_without_consent_sends_nothing() {
    // M-Lab's consent does not cover an own server.
    let consent = Consent {
        own: None,
        ..own_consent()
    };
    let (samples, connections, finished) = run(consent, false).await;
    skipped_with(&samples, "speed-consent-required");
    assert_eq!(connections, 0);
    assert_eq!(finished, 0);
}

#[tokio::test]
async fn a_monitor_on_a_metered_connection_sends_nothing() {
    let (samples, connections, finished) = run(own_consent(), true).await;
    skipped_with(&samples, "speed-metered");
    assert_eq!(connections, 0);
    assert_eq!(finished, 0);
}

#[tokio::test]
async fn with_consent_on_an_unmetered_connection_the_monitor_runs() {
    // The control: the same path reaches the server (which closes at once) and stores the test.
    let (samples, connections, finished) = run(own_consent(), false).await;
    assert!(connections >= 1);
    assert_eq!(finished, 1);
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].status, SampleStatus::Error);
}
