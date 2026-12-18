//! The real [`Executor`]: runs each monitor type with the app's one prober (ADR 009, ADR 015).
//!
//! What a run stores (ADR 019, decision 5): one sample per probe, its value the round trip in
//! milliseconds, plus a small JSON `meta` only where the value alone is not enough:
//!
//! | Kind | Value | `meta` |
//! |---|---|---|
//! | ICMP | RTT of each request (`seq` 0…) | error code |
//! | TCP | connect time | error code |
//! | DNS | answer time | `rcode` when not NOERROR |
//! | HTTP | total time | `code`, `dns`, `connect`, `tls`, `ttfb`, `body`, `error` |
//! | MTR | RTT of the destination | `hops`: `[ttl, address, rtt]` per answering hop |
//! | Flow test | median RTT | `flows`, `dead`, `loss`, `p` |
//! | Public IP | — | `address`, `asn` |
//! | NTP | round trip | `offsetMs`, `stratum` |
//! | Wi-Fi | RSSI (dBm) | `noise`, `rate`, `ch`, `band`, `width`, `std`, `bssid`; `reason` when skipped |
//! | Speed, bufferbloat | latency added under load | `down`, `up` (Mbit/s), `idle` (ms), `grade`, `bytes` |
//!
//! Speed and bufferbloat runs (S22, ADR 027) go through [`crate::speed::start`], so the policy
//! (consent, metered, data limit) applies to them as to a manual test; a refusal is a `skipped`
//! sample with the refusal's code. The whole report goes to the [`SpeedHost`], which stores it.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lagtrail_probe::dig::{self, DigQuery, DigResult, Transport};
use lagtrail_probe::flow::{self, FlowGroup, FlowTestConfig};
use lagtrail_probe::trace::{self, HopPacer, TraceConfig};
use lagtrail_probe::{
    CancellationToken, ProbeResult, ProbeSpec, ProbeStatus, Prober, Reply, http_timing as http, ntp,
};
use lagtrail_store::SampleStatus;
use serde_json::{Value, json};

use super::config::{MonitorConfig, Target};
use super::schedule::Monitor;
use super::scheduler::{Executor, Measurement, NetworkContext};
use crate::fingerprint::{self, Lookup};
use crate::speed::{self, SpeedReport};
use crate::wifi::{self, WifiReader};
use lagtrail_store::{MonitorId, NetworkId};
use std::sync::Arc;

/// The most body bytes an HTTP monitor reads (it measures the response, not a download).
const HTTP_MAX_BODY: u64 = 256 * 1024;
/// Spacing of the requests of one ICMP cycle.
const ICMP_SPACING: Duration = Duration::from_millis(200);

/// What speed and bufferbloat runs need from the app: the policy's state and where reports go.
pub trait SpeedHost: Send + Sync + 'static {
    /// Settings, consents and today's data use (the network's metered state is the loop's).
    fn context(&self, metered: bool) -> Option<speed::Context>;
    /// A test ran: store it (and count its data).
    fn finished(&self, monitor: MonitorId, network: Option<NetworkId>, report: &SpeedReport);
}

/// Runs monitors with a [`Prober`], and the Wi-Fi monitor with a [`WifiReader`].
#[derive(Clone)]
pub struct ProbeExecutor {
    prober: Prober,
    pacer: HopPacer,
    wifi: WifiReader,
    speed: Option<Arc<dyn SpeedHost>>,
}

impl ProbeExecutor {
    pub fn new(prober: Prober) -> ProbeExecutor {
        ProbeExecutor {
            prober,
            pacer: HopPacer::default(),
            wifi: wifi::system_reader(),
            speed: None,
        }
    }

    /// The same, reading the Wi-Fi with `reader` (tests).
    pub fn with_wifi(mut self, reader: WifiReader) -> ProbeExecutor {
        self.wifi = reader;
        self
    }

    /// Enables speed and bufferbloat monitors (without a host they are skipped).
    pub fn with_speed(mut self, host: Arc<dyn SpeedHost>) -> ProbeExecutor {
        self.speed = Some(host);
        self
    }
}

impl Executor for ProbeExecutor {
    fn run(
        &self,
        monitor: Monitor,
        network: NetworkContext,
        cancel: CancellationToken,
    ) -> impl std::future::Future<Output = Vec<Measurement>> + 'static {
        let this = self.clone();
        async move {
            if monitor.config.loads_the_connection() {
                this.speed_run(&monitor, &network, &cancel).await
            } else {
                this.measure(&monitor.config, &network, &cancel).await
            }
        }
    }
}

fn wall_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn now_ms() -> i64 {
    wall_ms(SystemTime::now())
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 10_000.0).round() / 10.0
}

/// A measurement that could not start (no gateway, a name that does not resolve).
fn not_measured(reason: &str) -> Vec<Measurement> {
    vec![Measurement {
        t: now_ms(),
        seq: 0,
        value_ms: None,
        status: SampleStatus::Skipped,
        meta: Some(json!({ "reason": reason }).to_string()),
    }]
}

/// The status, value and `meta` of one probe.
pub fn from_probe(result: &ProbeResult, seq: u32) -> Measurement {
    let (status, meta) = match result.status {
        ProbeStatus::Ok => (SampleStatus::Ok, None),
        ProbeStatus::Timeout => (SampleStatus::Timeout, None),
        ProbeStatus::Error(code) => (SampleStatus::Error, Some(json!({ "error": code }))),
        ProbeStatus::Skipped(reason) => (SampleStatus::Skipped, Some(json!({ "skipped": reason }))),
        ProbeStatus::Blocked(p) => (SampleStatus::Blocked, Some(json!({ "blocked": p }))),
    };
    Measurement {
        t: wall_ms(result.started_at),
        seq,
        value_ms: result.rtt.map(ms),
        status,
        meta: meta.map(|m| m.to_string()),
    }
}

/// A DNS monitor's sample from a whole-message query (TCP, DoT, DoH, DoQ): the time to the
/// answer (with the connect and handshake), and the same rcode rule as over UDP.
pub fn dig_measurement(started: i64, result: &DigResult) -> Measurement {
    let (mut status, mut meta) = match result.status {
        ProbeStatus::Ok => (SampleStatus::Ok, None),
        ProbeStatus::Timeout => (SampleStatus::Timeout, None),
        ProbeStatus::Error(code) => (SampleStatus::Error, Some(json!({ "error": code }))),
        ProbeStatus::Skipped(reason) => (SampleStatus::Skipped, Some(json!({ "skipped": reason }))),
        ProbeStatus::Blocked(p) => (SampleStatus::Blocked, Some(json!({ "blocked": p }))),
    };
    if let Some(rcode) = result.rcode {
        // NOERROR and NXDOMAIN are answers; SERVFAIL, REFUSED… are errors.
        if !matches!(rcode, 0 | 3) {
            status = SampleStatus::Error;
        }
        if rcode != 0 {
            meta = Some(json!({ "rcode": rcode }));
        }
    }
    Measurement {
        t: started,
        seq: 0,
        value_ms: result.rtt.map(ms),
        status,
        meta: meta.map(|m| m.to_string()),
    }
}

/// The address of `target` on `network`, or why there is none.
pub async fn resolve(target: &Target, network: &NetworkContext) -> Result<IpAddr, &'static str> {
    match target {
        Target::Gateway => network.gateway.ok_or("no-gateway"),
        Target::System => network.dns.first().copied().ok_or("no-dns-server"),
        Target::Address(a) => Ok(*a),
        Target::Host(host) => {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|_| "resolve")?
                .collect();
            found
                .iter()
                .find(|a| a.is_ipv4())
                .or(found.first())
                .map(SocketAddr::ip)
                .ok_or("resolve")
        }
    }
}

/// A label nobody has asked for, so no cache holds `<label>.<name>`.
fn random_label() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    format!(
        "m{:x}",
        (nanos ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15)) & 0xffff_ffff_ffff
    )
}

impl ProbeExecutor {
    async fn measure(
        &self,
        config: &MonitorConfig,
        network: &NetworkContext,
        cancel: &CancellationToken,
    ) -> Vec<Measurement> {
        let timeout = config.timeout();
        match config {
            MonitorConfig::Icmp {
                target,
                count,
                payload_len,
                ..
            } => {
                let address = match resolve(target, network).await {
                    Ok(a) => a,
                    Err(reason) => return not_measured(reason),
                };
                let mut spec = ProbeSpec::icmp_echo(address).with_timeout(timeout);
                if let (Some(len), lagtrail_probe::ProbeKind::IcmpEcho { payload_len: p }) =
                    (payload_len, &mut spec.kind)
                {
                    *p = *len;
                }
                let mut out = Vec::new();
                for seq in 0..u32::from(*count) {
                    if seq > 0 {
                        tokio::select! {
                            () = cancel.cancelled() => break,
                            () = tokio::time::sleep(ICMP_SPACING) => {}
                        }
                    }
                    out.push(from_probe(&self.prober.run(&spec, cancel).await, seq));
                }
                out
            }
            MonitorConfig::Tcp { target, port, .. } => {
                let address = match resolve(target, network).await {
                    Ok(a) => a,
                    Err(reason) => return not_measured(reason),
                };
                let spec = ProbeSpec::tcp_connect(address, *port).with_timeout(timeout);
                vec![from_probe(&self.prober.run(&spec, cancel).await, 0)]
            }
            MonitorConfig::Dns {
                server,
                name,
                record_type,
                random_subdomain,
                protocol,
                tls_name,
                doh_path,
                ..
            } => {
                let address = match resolve(server, network).await {
                    Ok(a) => a,
                    Err(reason) => return not_measured(reason),
                };
                let name = if *random_subdomain {
                    format!("{}.{name}", random_label())
                } else {
                    name.clone()
                };
                if *protocol != Transport::Udp {
                    // TCP and the encrypted transports (S21): a whole-message query, encrypted
                    // ones on a thread of their own (`dig`).
                    let mut query = DigQuery::new(address, name, *record_type).over(*protocol);
                    query.timeout = timeout;
                    query.tls_name = tls_name.clone();
                    query.doh_path = doh_path.clone();
                    let started = now_ms();
                    let result = dig::query(&self.prober, &query, cancel).await;
                    return vec![dig_measurement(started, &result)];
                }
                let spec = ProbeSpec::dns(address, name, *record_type).with_timeout(timeout);
                let result = self.prober.run(&spec, cancel).await;
                let mut m = from_probe(&result, 0);
                if let Some(Reply::Dns(answer)) = &result.reply {
                    // NOERROR and NXDOMAIN are answers; SERVFAIL, REFUSED… are errors.
                    if !matches!(answer.rcode, 0 | 3) {
                        m.status = SampleStatus::Error;
                    }
                    if answer.rcode != 0 {
                        m.meta = Some(json!({ "rcode": answer.rcode }).to_string());
                    }
                }
                vec![m]
            }
            MonitorConfig::Http {
                url, expect_status, ..
            } => {
                let spec = http::HttpSpec {
                    timeout,
                    max_body: HTTP_MAX_BODY,
                    ..http::HttpSpec::get(url.clone())
                };
                let started = now_ms();
                match http_off_engine(self.prober.clone(), spec, cancel.clone()).await {
                    Some(r) => vec![http_measurement(&r, started, *expect_status)],
                    None => not_measured("http"),
                }
            }
            MonitorConfig::Mtr { target, max_hops } => {
                let address = match resolve(target, network).await {
                    Ok(a) => a,
                    Err(reason) => return not_measured(reason),
                };
                let started = now_ms();
                let config = TraceConfig {
                    max_hops: *max_hops,
                    rounds: 1,
                    ..TraceConfig::default()
                };
                let flow = ProbeSpec::icmp_echo(address);
                let path =
                    trace::traceroute(&self.prober, &flow, &config, &self.pacer, cancel).await;
                vec![mtr_measurement(started, &path)]
            }
            MonitorConfig::FlowTest {
                target,
                flows,
                repetitions,
                port,
            } => {
                let address = match resolve(target, network).await {
                    Ok(a) => a,
                    Err(reason) => return not_measured(reason),
                };
                let template = match port {
                    Some(port) => ProbeSpec::tcp_connect(address, *port),
                    None => ProbeSpec::icmp_echo(address),
                };
                let started = now_ms();
                let Ok(groups) = FlowGroup::plan(vec![template], usize::from(*flows)) else {
                    return not_measured("ports");
                };
                let config = FlowTestConfig {
                    repetitions: *repetitions,
                    ..FlowTestConfig::default()
                };
                match flow::run(&self.prober, &groups, &config, cancel).await {
                    Ok(report) => vec![flow_measurement(started, &report)],
                    Err(_) => not_measured("flow-test"),
                }
            }
            MonitorConfig::PublicIp {} => {
                let started = now_ms();
                let public = fingerprint::lookup_public(&self.prober, cancel).await;
                vec![public_ip_measurement(started, &public)]
            }
            MonitorConfig::Ntp { server } => {
                let address = match resolve(server, network).await {
                    Ok(a) => a,
                    Err(reason) => return not_measured(reason),
                };
                let r =
                    ntp::query(&self.prober, SocketAddr::new(address, 123), timeout, cancel).await;
                vec![ntp_measurement(&r)]
            }
            MonitorConfig::Wifi {} => {
                // CoreWLAN is a blocking call: never on the engine thread.
                let reader = self.wifi.clone();
                let t = now_ms();
                let read = tokio::task::spawn_blocking(move || reader())
                    .await
                    .unwrap_or(wifi::WifiRead::Failed);
                vec![wifi::measurement(&read, t)]
            }
            MonitorConfig::Speed { .. } | MonitorConfig::Bufferbloat { .. } => {
                not_measured("speed")
            }
        }
    }

    /// A speed or bufferbloat run: the policy, the test, one sample.
    async fn speed_run(
        &self,
        monitor: &Monitor,
        network: &NetworkContext,
        cancel: &CancellationToken,
    ) -> Vec<Measurement> {
        let (MonitorConfig::Speed { server, duration_s }
        | MonitorConfig::Bufferbloat { server, duration_s }) = &monitor.config
        else {
            return not_measured("speed");
        };
        let Some(host) = &self.speed else {
            return not_measured("speed-unavailable");
        };
        let Some(context) = host.context(network.metered) else {
            return not_measured("speed-unavailable");
        };
        let options = speed::Options {
            origin: speed::Origin::Monitor,
            allow_metered: false,
            server: server.clone(),
            duration: Some(Duration::from_secs(u64::from(*duration_s))),
        };
        // The policy first: a refusal sends nothing, not even a name lookup.
        if let Err(refusal) =
            speed::plan(&context, &options, std::net::Ipv4Addr::UNSPECIFIED.into())
        {
            return not_measured(refusal.code());
        }
        let target = match resolve(
            &Target::parse_text(&context.settings.latency_target).unwrap_or(Target::Gateway),
            network,
        )
        .await
        {
            Ok(a) => a,
            Err(reason) => return not_measured(reason),
        };
        let transfers = speed::ThreadTransfers {
            prober: self.prober.clone(),
        };
        let started = now_ms();
        match speed::start(
            &self.prober,
            &transfers,
            &context,
            &options,
            target,
            cancel,
            &mut |_| {},
        )
        .await
        {
            Err(refusal) => not_measured(refusal.code()),
            Ok(report) => {
                if report.bytes > 0 || report.outcome != speed::run::Outcome::Cancelled {
                    host.finished(monitor.id, network.network_id, &report);
                }
                vec![speed_measurement(&report, started)]
            }
        }
    }
}

/// A speed test as a sample: the latency it added under load, and the rates in `meta`. No
/// server name or address (they would locate the user in exports).
pub fn speed_measurement(report: &SpeedReport, started: i64) -> Measurement {
    use lagtrail_probe::speed::Direction;
    use speed::run::Outcome;
    let mut meta = json!({ "bytes": report.bytes });
    let round = |v: f64| (v * 10.0).round() / 10.0;
    if let Some(v) = report.mbps(Direction::Download) {
        meta["down"] = json!(round(v));
    }
    if let Some(v) = report.mbps(Direction::Upload) {
        meta["up"] = json!(round(v));
    }
    if let Some(v) = report.idle.p50_ms {
        meta["idle"] = json!(round(v));
    }
    if let Some(g) = report.grade {
        meta["grade"] = json!(g.as_str());
    }
    let status = match report.outcome {
        Outcome::Completed if report.increase_ms.is_some() => SampleStatus::Ok,
        Outcome::Completed => {
            // Data moved, but too few latency answers for a grade.
            meta["reason"] = json!("no-latency");
            SampleStatus::Error
        }
        Outcome::Cancelled => SampleStatus::Skipped,
        Outcome::Failed => {
            meta["error"] = json!(report.failure);
            SampleStatus::Error
        }
    };
    Measurement {
        t: started,
        seq: 0,
        value_ms: (status == SampleStatus::Ok)
            .then_some(report.increase_ms)
            .flatten()
            .map(round),
        status,
        meta: Some(meta.to_string()),
    }
}

/// An HTTP request as a measurement: ok when the status code is the expected one (any 2xx or
/// 3xx when none is set).
pub fn http_measurement(r: &http::HttpResult, started: i64, expect: Option<u16>) -> Measurement {
    let t = r.timings;
    let mut meta = json!({});
    for (key, value) in [
        ("dns", t.dns),
        ("connect", t.connect),
        ("tls", t.tls),
        ("ttfb", t.first_byte),
        ("body", t.body),
    ] {
        if let Some(v) = value {
            meta[key] = json!(ms(v));
        }
    }
    if let Some(code) = r.status {
        meta["code"] = json!(code);
    }
    let status = match &r.error {
        None => {
            let code = r.status.unwrap_or(0);
            let ok = expect.map_or((200..400).contains(&code), |e| e == code);
            if ok {
                SampleStatus::Ok
            } else {
                SampleStatus::Error
            }
        }
        Some(e) => {
            meta["error"] = json!({ "phase": e.phase, "kind": e.kind });
            match e.kind {
                http::HttpErrorKind::Timeout => SampleStatus::Timeout,
                http::HttpErrorKind::Cancelled => SampleStatus::Skipped,
                http::HttpErrorKind::Blocked => SampleStatus::Blocked,
                _ => SampleStatus::Error,
            }
        }
    };
    Measurement {
        t: started,
        seq: 0,
        value_ms: r.error.is_none().then(|| ms(t.total)),
        status,
        meta: Some(meta.to_string()),
    }
}

/// Runs one HTTP request on a blocking thread with its own runtime, as the Tools tab does
/// (ADR 018): certificate verification can block on macOS, and the engine thread must never
/// stall. `None` if the thread could not run.
async fn http_off_engine(
    prober: Prober,
    spec: http::HttpSpec,
    cancel: CancellationToken,
) -> Option<http::HttpResult> {
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        let result = runtime.block_on(http::request(prober.limiter(), &spec, &cancel));
        // A stuck `getaddrinfo` is a blocking task of this runtime: leave it behind.
        runtime.shutdown_background();
        Some(result)
    })
    .await
    .ok()
    .flatten()
}

/// One MTR round: the destination's RTT, and the answering hops.
pub fn mtr_measurement(started: i64, path: &trace::PathTrace) -> Measurement {
    let analysis = &path.analysis;
    let hops: Vec<Value> = analysis
        .hops
        .iter()
        .filter(|h| h.answered > 0)
        .map(|h| {
            json!([
                h.ttl,
                h.responders.first().map(|r| r.addr.to_string()),
                h.rtt.map(|r| ms(r.last))
            ])
        })
        .collect();
    let destination = analysis
        .destination_ttl
        .and_then(|ttl| analysis.hops.iter().find(|h| h.ttl == ttl))
        .and_then(|h| h.rtt);
    let status = match (path.stopped, destination, path.cancelled) {
        (_, _, true) => SampleStatus::Skipped,
        (Some(ProbeStatus::Blocked(_)), ..) => SampleStatus::Blocked,
        (Some(ProbeStatus::Skipped(_)), ..) => SampleStatus::Skipped,
        (Some(ProbeStatus::Error(_)), ..) => SampleStatus::Error,
        (_, Some(_), _) => SampleStatus::Ok,
        (_, None, _) => SampleStatus::Timeout,
    };
    Measurement {
        t: started,
        seq: 0,
        value_ms: destination.map(|r| ms(r.last)),
        status,
        meta: Some(json!({ "hops": hops }).to_string()),
    }
}

/// A flow test: ok when some flow works, timeout when none does.
pub fn flow_measurement(started: i64, report: &flow::FlowTestReport) -> Measurement {
    let s = &report.overall;
    let status = if report.cancelled || s.flows == 0 {
        SampleStatus::Skipped
    } else if s.alive + s.mixed > 0 {
        SampleStatus::Ok
    } else {
        SampleStatus::Timeout
    };

    Measurement {
        t: started,
        seq: 0,
        value_ms: None,
        status,
        meta: Some(
            json!({
                "flows": s.flows,
                "dead": s.dead,
                "mixed": s.mixed,
                "loss": s.loss,
                "p": s.p_value,
            })
            .to_string(),
        ),
    }
}

pub fn public_ip_measurement(started: i64, public: &fingerprint::PublicFingerprint) -> Measurement {
    let (status, mut meta) = match &public.address {
        Lookup::Found { value } => (SampleStatus::Ok, json!({ "address": value.to_string() })),
        Lookup::NotFound => (SampleStatus::Error, json!({ "error": "not-found" })),
        Lookup::Failed {
            status: ProbeStatus::Timeout,
        } => (SampleStatus::Timeout, json!({})),
        Lookup::Failed { status } => (SampleStatus::Error, json!({ "error": status })),
        Lookup::Skipped | Lookup::Disabled => (SampleStatus::Skipped, json!({})),
    };
    if let Lookup::Found { value } = &public.origin {
        meta["asn"] = json!(value.asn);
    }
    Measurement {
        t: started,
        seq: 0,
        value_ms: None,
        status,
        meta: Some(meta.to_string()),
    }
}

pub fn ntp_measurement(r: &ntp::NtpResult) -> Measurement {
    let status = match r.status {
        ntp::NtpStatus::Ok => SampleStatus::Ok,
        ntp::NtpStatus::Timeout => SampleStatus::Timeout,
        ntp::NtpStatus::Error | ntp::NtpStatus::KissOfDeath => SampleStatus::Error,
        ntp::NtpStatus::Cancelled => SampleStatus::Skipped,
    };
    let meta = match (r.offset_ms, r.status) {
        (Some(offset), _) => Some(
            json!({ "offsetMs": (offset * 10.0).round() / 10.0, "stratum": r.stratum }).to_string(),
        ),
        (None, ntp::NtpStatus::KissOfDeath) => Some(json!({ "error": "kiss-o-death" }).to_string()),
        _ => None,
    };
    Measurement {
        t: wall_ms(r.started_at),
        seq: 0,
        value_ms: r.rtt.map(ms),
        status,
        meta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn probe_statuses_map_to_sample_statuses() {
        let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let spec = ProbeSpec::icmp_echo(target);
        let mut r = crate::testnet::result(&spec, ProbeStatus::Ok);
        r.rtt = Some(Duration::from_micros(12_345));
        let m = from_probe(&r, 3);
        assert_eq!(
            (m.status, m.value_ms, m.seq, m.meta),
            (SampleStatus::Ok, Some(12.3), 3, None)
        );
        let r = crate::testnet::result(
            &spec,
            ProbeStatus::Error(lagtrail_probe::ErrorCode::HostUnreachable),
        );
        let m = from_probe(&r, 0);
        assert_eq!(m.status, SampleStatus::Error);
        assert_eq!(
            m.meta.as_deref(),
            Some(r#"{"error":{"code":"host_unreachable"}}"#)
        );
    }

    #[tokio::test]
    async fn symbolic_targets_resolve_on_the_current_network() {
        let gw = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1));
        let net = NetworkContext {
            gateway: Some(gw),
            dns: vec![IpAddr::V4(Ipv4Addr::new(10, 44, 0, 1))],
            online: true,
            ..NetworkContext::default()
        };
        assert_eq!(resolve(&Target::Gateway, &net).await, Ok(gw));
        assert_eq!(resolve(&Target::System, &net).await.unwrap(), net.dns[0]);
        assert_eq!(
            resolve(&Target::Gateway, &NetworkContext::default()).await,
            Err("no-gateway")
        );
        let localhost = resolve(&Target::Host("localhost".into()), &net)
            .await
            .unwrap();
        assert!(localhost.is_loopback());
    }

    #[test]
    fn http_results_count_as_ok_only_with_the_expected_code() {
        let mut r: http::HttpResult = serde_json::from_value(serde_json::json!({
            "error": null, "address": null, "tls": null, "status": 503, "version": "HTTP/1.1",
            "location": null, "server": null, "content_type": null, "content_length": null,
            "body_bytes": 0, "body_truncated": false,
            "timings": {"dns": null, "connect": {"secs": 0, "nanos": 10_000_000}, "tls": null,
                        "first_byte": null, "body": null, "total": {"secs": 0, "nanos": 40_000_000}}
        }))
        .unwrap();
        let m = http_measurement(&r, 1000, None);
        assert_eq!(
            (m.status, m.value_ms, m.t),
            (SampleStatus::Error, Some(40.0), 1000)
        );
        assert_eq!(m.meta.as_deref(), Some(r#"{"code":503,"connect":10.0}"#));
        r.status = Some(301);
        assert_eq!(http_measurement(&r, 0, None).status, SampleStatus::Ok);
        assert_eq!(
            http_measurement(&r, 0, Some(200)).status,
            SampleStatus::Error
        );
        r.error = Some(http::HttpError {
            phase: http::HttpPhase::Request,
            kind: http::HttpErrorKind::Timeout,
            detail: None,
        });
        let m = http_measurement(&r, 0, None);
        assert_eq!((m.status, m.value_ms), (SampleStatus::Timeout, None));
        assert!(
            m.meta
                .unwrap()
                .contains(r#""error":{"kind":"timeout","phase":"request"}"#)
        );
    }

    /// Needs the internet: `cargo test -p lagtrail-core -- --ignored https_monitor`.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn https_monitor_on_a_public_site() {
        let config =
            MonitorConfig::from_json(r#"{"kind":"http","url":"https://example.com/"}"#).unwrap();
        let exec = ProbeExecutor::new(Prober::default());
        let m = exec
            .measure(
                &config,
                &NetworkContext::default(),
                &CancellationToken::new(),
            )
            .await;
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].status, SampleStatus::Ok, "{:?}", m[0].meta);
        assert!(m[0].value_ms.is_some());
        assert!(m[0].meta.as_deref().unwrap().contains("\"tls\""));
    }

    #[tokio::test]
    async fn the_wifi_monitor_uses_its_reader() {
        use std::sync::Arc;
        let config = MonitorConfig::from_json(r#"{"kind":"wifi"}"#).unwrap();
        let exec = ProbeExecutor::new(Prober::default())
            .with_wifi(Arc::new(|| wifi::WifiRead::NotAssociated));
        let m = exec
            .measure(
                &config,
                &NetworkContext::default(),
                &CancellationToken::new(),
            )
            .await;
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].status, SampleStatus::Skipped);
        assert_eq!(m[0].meta.as_deref(), Some(r#"{"reason":"not-associated"}"#));
    }

    #[test]
    fn random_labels_differ() {
        assert_ne!(random_label(), random_label());
        assert!(super::super::config::is_host_name(&format!(
            "{}.example.com",
            random_label()
        )));
    }
}
