//! The tools on a fake network (documentation addresses only) and on loopback servers, the
//! run registry's stop button and time limit.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use lagtrail_probe::dig::Transport;
use lagtrail_probe::http_timing::HttpMethod;
use lagtrail_probe::trace::HopVerdict;
use lagtrail_probe::{
    Attribution, CancellationToken, DnsAnswer, ErrorCode, IcmpReport, ProbeKind, ProbeResult,
    ProbeRunner, ProbeSpec, ProbeStatus, Reply, SkipReason,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::probes::{self, Failure};
use super::request::{ToolRequest, TraceProtocol};
use super::runs::{MAX_RUNNING, RunFailure, RunState, StartError, ToolRuns};
use super::view::{LookupState, ToolResult};
use crate::engine::Engine;
use crate::events::AppEvent;
use crate::events::testing::recording_bus;

const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const HOPS: [IpAddr; 3] = [
    IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)),
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
];
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A network in memory: answers after `rtt`, every `lose_every`-th probe is lost, TTL-limited
/// probes see [`HOPS`], DNS TXT queries get the Cymru and `whoami` answers of ADR 013.
#[derive(Clone)]
struct FakeNet {
    rtt: Duration,
    lose_every: u32,
    refuse_tcp: bool,
    sent: Arc<AtomicU32>,
}

impl FakeNet {
    fn new(rtt_ms: u64) -> Self {
        FakeNet {
            rtt: Duration::from_millis(rtt_ms),
            lose_every: 0,
            refuse_tcp: false,
            sent: Arc::default(),
        }
    }
}

fn result(spec: &ProbeSpec, status: ProbeStatus) -> ProbeResult {
    ProbeResult {
        protocol: spec.protocol(),
        status,
        started_at: SystemTime::UNIX_EPOCH,
        queued: Duration::ZERO,
        rtt: None,
        elapsed: Duration::ZERO,
        local_addr: None,
        reply: None,
        icmp: None,
        late: None,
        stale_replies: 0,
        watchdog_fired: false,
    }
}

fn txt(name: &str) -> Vec<String> {
    let public: IpAddr = "203.0.113.7".parse().unwrap();
    if name == "whoami.cloudflare" {
        vec![public.to_string()]
    } else if name == lagtrail_core::fingerprint::cymru_origin_name(public) {
        vec!["64496 | 203.0.113.0/24 | ZZ | ripencc | 2001-01-01".into()]
    } else if name == "AS64496.asn.cymru.com" {
        vec!["64496 | ZZ | ripencc | 2001-01-01 | EXAMPLENET - ExampleNet, ZZ".into()]
    } else {
        Vec::new()
    }
}

impl ProbeRunner for FakeNet {
    fn run(
        &self,
        spec: &ProbeSpec,
        cancel: &CancellationToken,
    ) -> impl Future<Output = ProbeResult> + Send {
        let (net, spec, cancel) = (self.clone(), spec.clone(), cancel.clone());
        async move {
            let n = net.sent.fetch_add(1, Ordering::SeqCst) + 1;
            let lost = net.lose_every > 0 && n % net.lose_every == 0;
            let wait = if lost { spec.timeout } else { net.rtt };
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return result(&spec, ProbeStatus::Skipped(SkipReason::Cancelled));
                }
                () = tokio::time::sleep(wait) => {}
            }
            if lost {
                return result(&spec, ProbeStatus::Timeout);
            }
            let mut r = result(&spec, ProbeStatus::Ok);
            r.rtt = Some(net.rtt);
            if let Some(ttl) = spec.ttl
                && usize::from(ttl) <= HOPS.len()
            {
                r.status = ProbeStatus::Error(ErrorCode::TimeExceeded);
                r.icmp = Some(IcmpReport {
                    from: Some(HOPS[usize::from(ttl) - 1]),
                    icmp_type: 11,
                    code: 0,
                    via: Attribution::QuotedHeader,
                });
                return r;
            }
            r.reply = Some(match &spec.kind {
                ProbeKind::IcmpEcho { .. } => Reply::IcmpEcho {
                    from: spec.target,
                    bytes: 32,
                },
                ProbeKind::TcpConnect { .. } if net.refuse_tcp => {
                    r.status = ProbeStatus::Error(ErrorCode::ConnectionRefused);
                    return r;
                }
                ProbeKind::TcpConnect { .. } => Reply::TcpConnected,
                ProbeKind::Udp { .. } => Reply::Udp { bytes: 8 },
                ProbeKind::Dns { name, .. } => {
                    let txt = txt(name);
                    Reply::Dns(DnsAnswer {
                        rcode: if txt.is_empty() { 3 } else { 0 },
                        authoritative: false,
                        truncated: false,
                        recursion_available: true,
                        answer_count: txt.len() as u16,
                        addresses: Vec::new(),
                        txt,
                        bytes: 60,
                    })
                }
            });
            r
        }
    }
}

/// Every result published, in order.
fn collector() -> (Arc<Mutex<Vec<ToolResult>>>, impl FnMut(ToolResult) + Send) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    (seen, move |r| log.lock().unwrap().push(r))
}

fn last(seen: &Arc<Mutex<Vec<ToolResult>>>) -> ToolResult {
    seen.lock().unwrap().last().cloned().expect("a result")
}

fn echo(timeout_ms: u64) -> ProbeSpec {
    ProbeSpec::icmp_echo(TARGET).with_timeout(Duration::from_millis(timeout_ms))
}

#[tokio::test(start_paused = true)]
async fn ping_counts_answers_and_losses_one_probe_per_interval() {
    let mut net = FakeNet::new(12);
    net.lose_every = 4;
    let (seen, publish) = collector();
    let begun = tokio::time::Instant::now();
    probes::ping(
        &net,
        TARGET,
        8,
        Duration::from_secs(1),
        echo(2000),
        &CancellationToken::new(),
        publish,
    )
    .await;
    // The last probe leaves at 7 s; the lost ones wait out their 2 s timeout.
    assert!(
        begun.elapsed() < Duration::from_secs(10),
        "{:?}",
        begun.elapsed()
    );
    let ToolResult::Ping(ping) = last(&seen) else {
        panic!("a ping result");
    };
    assert_eq!(ping.address, TARGET);
    assert_eq!((ping.summary.sent, ping.summary.answered), (8, 6));
    assert_eq!(ping.summary.lost, 2);
    assert_eq!(ping.summary.avg_ms, Some(12.0));
    let seqs: Vec<u32> = ping.samples.iter().map(|s| s.seq).collect();
    assert_eq!(seqs, (1..=8).collect::<Vec<_>>());
    assert_eq!(ping.samples[3].status, ProbeStatus::Timeout);
}

#[tokio::test(start_paused = true)]
async fn a_stopped_ping_keeps_what_it_measured() {
    let net = FakeNet::new(10);
    let (seen, publish) = collector();
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        stop.cancel();
    });
    let begun = tokio::time::Instant::now();
    probes::ping(
        &net,
        TARGET,
        100,
        Duration::from_secs(1),
        echo(2000),
        &cancel,
        publish,
    )
    .await;
    assert!(begun.elapsed() < Duration::from_secs(3));
    let ToolResult::Ping(ping) = last(&seen) else {
        panic!("a ping result");
    };
    assert_eq!(ping.summary.answered, 3);
    assert_eq!(ping.summary.not_measured, 0, "cancelled probes are dropped");
}

#[tokio::test(start_paused = true)]
async fn tcp_reports_refused_connects_spaced_a_second_apart() {
    let mut net = FakeNet::new(5);
    net.refuse_tcp = true;
    let (seen, publish) = collector();
    let begun = tokio::time::Instant::now();
    probes::tcp(
        &net,
        TARGET,
        8443,
        3,
        Duration::from_secs(2),
        &CancellationToken::new(),
        publish,
    )
    .await;
    assert!(begun.elapsed() >= Duration::from_secs(2));
    let ToolResult::Tcp(tcp) = last(&seen) else {
        panic!("a TCP result");
    };
    assert_eq!(tcp.port, 8443);
    assert_eq!(tcp.summary.errors, 3);
    assert!(
        tcp.samples
            .iter()
            .all(|s| s.status == ProbeStatus::Error(ErrorCode::ConnectionRefused))
    );
}

#[tokio::test(start_paused = true)]
async fn mtr_reports_every_round_with_the_hops() {
    let net = FakeNet::new(8);
    let (seen, publish) = collector();
    probes::trace(
        &net,
        TARGET,
        TraceProtocol::Icmp,
        33434,
        30,
        3,
        Duration::from_secs(1),
        &CancellationToken::new(),
        publish,
    )
    .await;
    let results = seen.lock().unwrap().clone();
    // One report per round, and the final one.
    assert_eq!(results.len(), 4);
    let ToolResult::Trace(trace) = results.last().unwrap().clone() else {
        panic!("a trace result");
    };
    assert_eq!(trace.rounds, 3);
    assert_eq!(trace.destination_ttl, Some(4));
    assert_eq!(trace.hops.len(), 4);
    assert_eq!(trace.hops[1].responders, [HOPS[1]]);
    assert_eq!(trace.hops[3].verdict, HopVerdict::Destination);
    assert_eq!(trace.destination_loss, Some(0.0));
}

#[tokio::test(start_paused = true)]
async fn whoami_finds_the_public_address_and_its_as() {
    let (seen, publish) = collector();
    probes::whoami(&FakeNet::new(20), &CancellationToken::new(), publish).await;
    let ToolResult::Whoami(who) = last(&seen) else {
        panic!("a whoami result");
    };
    assert_eq!(who.address, Some("203.0.113.7".parse().unwrap()));
    assert_eq!(who.address_lookup, LookupState::Found);
    let origin = who.origin.unwrap();
    assert_eq!(origin.asn, 64496);
    assert_eq!(origin.prefix, "203.0.113.0/24");
    assert_eq!(origin.name.as_deref(), Some("EXAMPLENET - ExampleNet, ZZ"));
}

#[test]
fn dns_servers_may_name_a_port() {
    use probes::split_server_port as split;
    assert_eq!(split("192.0.2.53"), ("192.0.2.53", None));
    assert_eq!(split("192.0.2.53:5353"), ("192.0.2.53", Some(5353)));
    assert_eq!(split("[2001:db8::53]:853"), ("2001:db8::53", Some(853)));
    assert_eq!(split("2001:db8::53"), ("2001:db8::53", None));
    assert_eq!(split("dns.example:53"), ("dns.example", Some(53)));
    assert_eq!(split("dns.example"), ("dns.example", None));
}

#[test]
fn ptr_queries_of_an_address_ask_its_reverse_name() {
    use lagtrail_probe::DnsRecordType;
    let name = probes::query_name("192.0.2.1", DnsRecordType::Ptr);
    let reversed = name
        .strip_suffix(".in-addr.arpa")
        .expect("an in-addr.arpa name");
    let octets: Vec<&str> = reversed.split('.').rev().collect();
    assert_eq!(octets.join("."), "192.0.2.1");
    assert_eq!(
        probes::query_name("2001:db8::1", DnsRecordType::Ptr),
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
    );
    assert_eq!(
        probes::query_name("192.0.2.1", DnsRecordType::A),
        "192.0.2.1"
    );
}

#[tokio::test]
async fn addresses_need_no_lookup_and_bad_names_fail_to_resolve() {
    let cancel = CancellationToken::new();
    assert_eq!(probes::resolve(" 192.0.2.10 ", &cancel).await, Ok(TARGET));
    assert_eq!(
        probes::resolve("[2001:db8::1]", &cancel).await,
        Ok("2001:db8::1".parse().unwrap())
    );
    // `.invalid` never resolves (RFC 6761).
    assert!(matches!(
        probes::resolve("name.invalid", &cancel).await,
        Err(Failure::NotResolved(_))
    ));
}

fn ping_request(count: u32) -> ToolRequest {
    ToolRequest::Ping {
        target: TARGET.to_string(),
        count,
        interval_ms: 1000,
        timeout_ms: 2000,
        payload: 24,
    }
}

#[tokio::test(start_paused = true)]
async fn the_registry_stops_runs_and_enforces_time_limits() {
    let (bus, events) = recording_bus();
    let runs = ToolRuns::new(bus);
    let net = FakeNet::new(10);

    // Stop: the run ends as stopped, with its samples.
    let (id, cancel, reporter) = runs.begin(ping_request(100)).unwrap();
    let job = {
        let (net, cancel) = (net.clone(), cancel.clone());
        async move {
            probes::ping(
                &net,
                TARGET,
                100,
                Duration::from_secs(1),
                echo(2000),
                &cancel,
                |r| reporter.publish(r),
            )
            .await;
            Ok(())
        }
    };
    let driver = tokio::spawn({
        let runs = runs.clone();
        async move { runs.drive(id, cancel, job).await }
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(runs.stop(id));
    driver.await.unwrap();
    let run = runs.get(id).unwrap();
    assert_eq!(run.state, RunState::Stopped);
    assert!(run.finished_at.is_some());
    let Some(ToolResult::Ping(ping)) = run.result else {
        panic!("a ping result");
    };
    assert_eq!(ping.summary.answered, 2);
    assert!(!runs.stop(id), "a finished run cannot be stopped");

    // Time limit: a job that never ends is cancelled and marked.
    let (id, cancel, _) = runs.begin(ToolRequest::Whoami).unwrap();
    let limit = runs.get(id).unwrap().time_limit_ms;
    let begun = tokio::time::Instant::now();
    let job = {
        let cancel = cancel.clone();
        async move {
            cancel.cancelled().await;
            Ok(())
        }
    };
    runs.drive(id, cancel, job).await;
    assert_eq!(begun.elapsed(), Duration::from_millis(limit));
    assert_eq!(runs.get(id).unwrap().state, RunState::TimeLimit);

    // A failure is recorded with its reason.
    let (id, cancel, _) = runs.begin(ToolRequest::Whoami).unwrap();
    runs.drive(id, cancel, async { Err(Failure::Unsupported) })
        .await;
    let run = runs.get(id).unwrap();
    assert_eq!(run.state, RunState::Failed);
    assert_eq!(run.failure, Some(RunFailure::Ipv6NotSupported));

    // Every change was announced, and each run's end once.
    let events = events.lock().unwrap();
    let finished = events
        .iter()
        .filter(|e| matches!(e, AppEvent::ToolUpdated { finished: true, .. }))
        .count();
    assert_eq!(finished, 3);
}

#[tokio::test]
async fn a_run_whose_task_dies_is_not_left_running() {
    let (bus, _) = recording_bus();
    let runs = ToolRuns::new(bus);
    let (id, cancel, _) = runs.begin(ToolRequest::Whoami).unwrap();
    let task = tokio::spawn({
        let runs = runs.clone();
        async move {
            runs.drive(id, cancel, async {
                panic!("boom");
                #[allow(unreachable_code)]
                Ok(())
            })
            .await
        }
    });
    assert!(task.await.is_err());
    let run = runs.get(id).unwrap();
    assert_eq!(run.state, RunState::Failed);
    assert_eq!(run.failure, Some(RunFailure::Interrupted));
}

#[test]
fn only_a_few_runs_measure_at_once() {
    let (bus, _) = recording_bus();
    let runs = ToolRuns::new(bus);
    for _ in 0..MAX_RUNNING {
        runs.begin(ToolRequest::Whoami).unwrap();
    }
    assert!(matches!(
        runs.begin(ToolRequest::Whoami),
        Err(StartError::Busy)
    ));
    let first = runs.list()[0].id;
    runs.finish(first, RunState::Completed, None);
    assert!(runs.begin(ToolRequest::Whoami).is_ok());
}

/// Runs `request` on the real engine (as `tools_start` does) and waits for its end.
fn run_on_engine(request: ToolRequest) -> super::ToolRun {
    let engine = Engine::start().unwrap();
    let (bus, _) = recording_bus();
    let runs = ToolRuns::new(bus);
    let (id, cancel, reporter) = runs.begin(request.clone()).unwrap();
    let service = runs.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    assert!(engine.spawn(move |prober| async move {
        let job = {
            let cancel = cancel.clone();
            let (resolved, publish) = (reporter.clone(), reporter);
            async move {
                probes::run(
                    &prober,
                    &request,
                    &cancel,
                    |a| resolved.resolved(a),
                    |r| publish.publish(r),
                )
                .await
            }
        };
        service.drive(id, cancel, job).await;
        tx.send(()).unwrap();
    }));
    rx.recv_timeout(Duration::from_secs(20))
        .expect("the run ends");
    runs.get(id).unwrap()
}

#[test]
fn tcp_dns_and_http_tools_run_on_the_engine_against_loopback() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    // A TCP port that accepts, a DNS server over TCP and an HTTP server.
    let (tcp_port, dns_port, http_port) = rt.block_on(async {
        let tcp = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let dns = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let http = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let ports = (
            tcp.local_addr().unwrap().port(),
            dns.local_addr().unwrap().port(),
            http.local_addr().unwrap().port(),
        );
        tokio::spawn(async move {
            while let Ok((s, _)) = tcp.accept().await {
                drop(s);
            }
        });
        tokio::spawn(async move {
            let (mut s, _) = dns.accept().await.unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut q).await.unwrap();
            // NXDOMAIN: the query echoed with QR set and rcode 3.
            q[2] |= 0x80;
            q[3] = (q[3] & 0xf0) | 3;
            let mut framed = (q.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&q);
            s.write_all(&framed).await.unwrap();
        });
        tokio::spawn(async move {
            let (mut s, _) = http.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        ports
    });

    let run = run_on_engine(ToolRequest::Tcp {
        target: "127.0.0.1".into(),
        port: tcp_port,
        count: 1,
        timeout_ms: 2000,
    });
    assert_eq!(run.state, RunState::Completed, "{run:?}");
    assert_eq!(run.address, Some(LOOPBACK));
    let Some(ToolResult::Tcp(tcp)) = run.result else {
        panic!("{run:?}");
    };
    assert_eq!(tcp.summary.answered, 1);

    let run = run_on_engine(ToolRequest::Dns {
        server: format!("127.0.0.1:{dns_port}"),
        protocol: Transport::Tcp,
        name: "nonexistent.example".into(),
        record_type: lagtrail_probe::DnsRecordType::A,
        timeout_ms: 2000,
        tls_name: None,
        doh_path: None,
    });
    assert_eq!(run.state, RunState::Completed, "{run:?}");
    let Some(ToolResult::Dns(dns)) = run.result else {
        panic!("{run:?}");
    };
    assert_eq!(dns.status, ProbeStatus::Ok);
    assert_eq!(dns.rcode, Some(3));

    let run = run_on_engine(ToolRequest::Http {
        url: format!("http://127.0.0.1:{http_port}/"),
        method: HttpMethod::Get,
        timeout_ms: 5000,
    });
    assert_eq!(run.state, RunState::Completed, "{run:?}");
    let Some(ToolResult::Http(http)) = run.result else {
        panic!("{run:?}");
    };
    assert_eq!(http.status, Some(204));
    assert!(http.error.is_none());
    assert!(http.connect_ms.is_some());
    drop(rt);
}

#[test]
fn ping_over_ipv6_fails_clearly_instead_of_measuring_nothing() {
    let run = run_on_engine(ToolRequest::Ping {
        target: "2001:db8::1".into(),
        count: 1,
        interval_ms: 1000,
        timeout_ms: 500,
        payload: 24,
    });
    assert_eq!(run.state, RunState::Failed);
    assert_eq!(run.failure, Some(RunFailure::Ipv6NotSupported));
}
