//! Probes against servers on the loopback interface, and against a documentation address
//! (RFC 5737) that nobody answers. Nothing here touches a real network service.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Record, RecordData};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::Instant;

use crate::limiter::window_violation;
use crate::{
    CancellationToken, DnsRecordType, ErrorCode, Permission, ProbeResult, ProbeSpec, ProbeStatus,
    Prober, ProberConfig, Reply, SkipReason, SpecError,
};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// TEST-NET-1 (RFC 5737): not routed, so nobody answers.
const SILENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);
/// Scheduling slack on top of a probe's hard limit (loaded CI runners).
const SLACK: Duration = Duration::from_millis(400);

fn prober() -> Prober {
    Prober::new(ProberConfig {
        packets_per_second: 1000,
        burst: 50,
        ..ProberConfig::default()
    })
}

async fn run(prober: &Prober, spec: &ProbeSpec) -> ProbeResult {
    prober.run(spec, &CancellationToken::new()).await
}

/// A free local port for `udp` or TCP (bound to port 0, then released).
///
/// It is picked on the unspecified address, which is what a probe binds its source port to: a
/// port picked on loopback may still be in use on another local address, and the probe's bind
/// then fails with `AddrInUse`.
fn free_port(udp: bool) -> u16 {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    if udp {
        std::net::UdpSocket::bind(addr)
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    } else {
        std::net::TcpListener::bind(addr)
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
}

/// A UDP server that echoes every datagram; returns its port and a counter of datagrams.
async fn udp_echo_server() -> (u16, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            seen.fetch_add(1, Ordering::Relaxed);
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    (port, count)
}

/// A UDP socket that receives and never answers.
async fn silent_udp_server() -> (u16, UdpSocket) {
    let socket = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    (socket.local_addr().unwrap().port(), socket)
}

/// How a test DNS server answers one query.
#[derive(Clone, Copy)]
enum DnsBehaviour {
    Answer,
    /// First a response with another id (as if to an earlier query), then the answer.
    StaleThenAnswer,
    /// The answer after this delay.
    Delay(Duration),
}

fn dns_response(query: &Message, id: u16) -> Vec<u8> {
    let mut response = Message::response(id, OpCode::Query);
    response.metadata.recursion_available = true;
    for q in &query.queries {
        response.add_query(q.clone());
        response.answers.push(Record::from_rdata(
            q.name.clone(),
            60,
            A(ANSWER).into_rdata(),
        ));
    }
    response.to_vec().unwrap()
}

async fn dns_server(behaviour: DnsBehaviour) -> u16 {
    let socket = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let Ok(query) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            let id = query.metadata.id;
            match behaviour {
                DnsBehaviour::Answer => {}
                DnsBehaviour::StaleThenAnswer => {
                    let stale = dns_response(&query, id.wrapping_add(1));
                    let _ = socket.send_to(&stale, from).await;
                }
                DnsBehaviour::Delay(delay) => tokio::time::sleep(delay).await,
            }
            let _ = socket.send_to(&dns_response(&query, id), from).await;
        }
    });
    port
}

fn dns_spec(port: u16) -> ProbeSpec {
    let mut spec = ProbeSpec::dns(LOOPBACK, "example.com", DnsRecordType::A);
    if let crate::ProbeKind::Dns { port: p, .. } = &mut spec.kind {
        *p = port;
    }
    spec
}

#[tokio::test]
async fn udp_probe_from_a_fixed_port_gets_the_echo() {
    let prober = prober();
    let (port, _) = udp_echo_server().await;
    let source = free_port(true);
    for _ in 0..3 {
        let spec = ProbeSpec::udp(LOOPBACK, port, b"probe".to_vec()).with_source_port(source);
        let result = run(&prober, &spec).await;
        assert_eq!(result.status, ProbeStatus::Ok, "{result:?}");
        assert_eq!(result.reply, Some(Reply::Udp { bytes: 5 }));
        assert_eq!(result.local_addr.map(|a| a.port()), Some(source));
        assert!(result.rtt.unwrap() < spec.timeout);
    }
    assert_eq!(prober.limiter().granted(), 3);
}

/// Acceptance (PLAN.md S05): a probe to an address that does not respond finishes within its
/// timeout.
#[tokio::test]
async fn probe_to_a_silent_udp_server_times_out_on_time() {
    let prober = prober();
    let (port, _server) = silent_udp_server().await;
    for late_window in [Duration::ZERO, Duration::from_millis(200)] {
        let spec = ProbeSpec::udp(LOOPBACK, port, b"anyone?".to_vec())
            .with_timeout(Duration::from_millis(300))
            .with_late_window(late_window);
        let started = Instant::now();
        let result = run(&prober, &spec).await;
        let took = started.elapsed();
        assert_eq!(result.status, ProbeStatus::Timeout, "{result:?}");
        assert_eq!(result.late, None);
        assert!(!result.watchdog_fired);
        assert!(took >= spec.timeout, "{took:?}");
        assert!(took <= spec.hard_limit() + SLACK, "{took:?} for {spec:?}");
    }
}

/// Acceptance, every protocol: nothing answers on TEST-NET-1. Depending on the network the OS
/// may also report it unreachable at once; either way the probe is not `ok` and ends within
/// its timeout.
#[tokio::test]
async fn probes_to_a_non_responding_address_finish_within_the_timeout() {
    let prober = prober();
    let timeout = Duration::from_millis(500);
    let specs = [
        ProbeSpec::udp(SILENT, 33_434, b"anyone?".to_vec()),
        ProbeSpec::tcp_connect(SILENT, 443),
        ProbeSpec::dns(SILENT, "example.com", DnsRecordType::A),
        ProbeSpec::icmp_echo(SILENT),
    ];
    for spec in specs {
        let spec = spec.with_timeout(timeout);
        let started = Instant::now();
        let result = run(&prober, &spec).await;
        let took = started.elapsed();
        assert_ne!(result.status, ProbeStatus::Ok, "{result:?}");
        assert!(!result.watchdog_fired, "{result:?}");
        assert!(took <= timeout + SLACK, "{took:?} for {result:?}");
        assert_eq!(prober.watchdog().running(), 0);
    }
    assert_eq!(prober.watchdog().overruns(), 0);
}

#[tokio::test]
async fn udp_to_a_closed_port_is_port_unreachable() {
    let prober = prober();
    let spec = ProbeSpec::udp(LOOPBACK, free_port(true), b"closed?".to_vec());
    let result = run(&prober, &spec).await;
    assert_eq!(
        result.status,
        ProbeStatus::Error(ErrorCode::PortUnreachable),
        "{result:?}"
    );
    assert!(result.rtt.is_some());
}

/// A TCP server that accepts and drops every connection; returns its port.
async fn tcp_server() -> u16 {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        // A probe resets the connection right after the handshake, so `accept` may fail for
        // it (ECONNABORTED, WSAECONNRESET); keep serving.
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        }
    });
    port
}

/// The source port is bound again at once after each probe (RST close, no `SO_REUSEADDR`).
/// Each probe goes to its own server: macOS does not reliably reuse the same flow (same ports
/// and addresses) right after an RST close (ADR 009), and that is not what this test checks.
#[tokio::test]
async fn tcp_connects_repeatedly_from_the_same_port() {
    let prober = prober();
    let source = free_port(false);
    for _ in 0..5 {
        let port = tcp_server().await;
        let spec = ProbeSpec::tcp_connect(LOOPBACK, port).with_source_port(source);
        let result = run(&prober, &spec).await;
        assert_eq!(result.status, ProbeStatus::Ok, "{result:?}");
        assert_eq!(result.reply, Some(Reply::TcpConnected));
        assert_eq!(result.local_addr.map(|a| a.port()), Some(source));
    }
}

#[tokio::test]
async fn tcp_to_a_closed_port_is_refused() {
    let prober = prober();
    // Windows retries the SYN after a loopback RST and reports the refusal only after a
    // second or two.
    let spec =
        ProbeSpec::tcp_connect(LOOPBACK, free_port(false)).with_timeout(Duration::from_secs(5));
    let result = run(&prober, &spec).await;
    assert_eq!(
        result.status,
        ProbeStatus::Error(ErrorCode::ConnectionRefused),
        "{result:?}"
    );
    assert!(result.rtt.is_some());
}

#[tokio::test]
async fn dns_probe_parses_the_answer() {
    let prober = prober();
    let port = dns_server(DnsBehaviour::Answer).await;
    let source = free_port(true);
    let result = run(&prober, &dns_spec(port).with_source_port(source)).await;
    assert_eq!(result.status, ProbeStatus::Ok, "{result:?}");
    let Some(Reply::Dns(answer)) = &result.reply else {
        panic!("{result:?}");
    };
    assert_eq!(answer.rcode, 0);
    assert_eq!(answer.addresses, [IpAddr::V4(ANSWER)]);
    assert_eq!(result.local_addr.map(|a| a.port()), Some(source));
}

#[tokio::test]
async fn a_reply_to_an_earlier_query_is_not_taken_for_the_answer() {
    let prober = prober();
    let port = dns_server(DnsBehaviour::StaleThenAnswer).await;
    let result = run(&prober, &dns_spec(port)).await;
    assert_eq!(result.status, ProbeStatus::Ok, "{result:?}");
    assert_eq!(result.stale_replies, 1);
}

#[tokio::test]
async fn a_late_answer_is_recorded_as_late() {
    let prober = prober();
    let port = dns_server(DnsBehaviour::Delay(Duration::from_millis(300))).await;
    let spec = dns_spec(port)
        .with_timeout(Duration::from_millis(100))
        .with_late_window(Duration::from_secs(2));
    let started = Instant::now();
    let result = run(&prober, &spec).await;
    assert_eq!(result.status, ProbeStatus::Timeout, "{result:?}");
    let late = result.late.expect("late answer");
    assert!(late >= Duration::from_millis(300), "{late:?}");
    assert!(result.reply.is_none() && result.rtt.is_none());
    // The probe stops when the late answer arrives, not at the end of the window.
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn without_a_late_window_the_late_answer_is_not_waited_for() {
    let prober = prober();
    let port = dns_server(DnsBehaviour::Delay(Duration::from_millis(300))).await;
    let spec = dns_spec(port).with_timeout(Duration::from_millis(100));
    let result = run(&prober, &spec).await;
    assert_eq!(result.status, ProbeStatus::Timeout);
    assert_eq!(result.late, None);
    assert!(result.elapsed < Duration::from_millis(100) + SLACK);
}

#[tokio::test]
async fn icmp_echo_to_loopback_answers_or_is_blocked() {
    let prober = prober();
    let result = run(&prober, &ProbeSpec::icmp_echo(LOOPBACK)).await;
    match result.status {
        ProbeStatus::Ok => {
            let Some(Reply::IcmpEcho { from, .. }) = result.reply else {
                panic!("{result:?}");
            };
            assert_eq!(from, LOOPBACK);
        }
        // Linux without ping sockets for this user (e.g. the CI runner image).
        ProbeStatus::Blocked(Permission::IcmpSocket) if cfg!(target_os = "linux") => {}
        _ => panic!("{result:?}"),
    }
}

#[tokio::test]
async fn cancelling_stops_a_running_probe() {
    let prober = prober();
    let (port, _server) = silent_udp_server().await;
    let spec =
        ProbeSpec::udp(LOOPBACK, port, b"wait".to_vec()).with_timeout(Duration::from_secs(10));
    let cancel = CancellationToken::new();
    let stopper = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        stopper.cancel();
    });
    let result = prober.run(&spec, &cancel).await;
    assert_eq!(result.status, ProbeStatus::Skipped(SkipReason::Cancelled));
    assert!(result.elapsed < Duration::from_secs(1), "{result:?}");
    assert_eq!(prober.watchdog().running(), 0);
}

#[tokio::test]
async fn cancelling_while_queued_uses_no_budget() {
    let prober = Prober::new(ProberConfig {
        packets_per_second: 1,
        burst: 1,
        ..ProberConfig::default()
    });
    let (port, _server) = silent_udp_server().await;
    let spec =
        ProbeSpec::udp(LOOPBACK, port, b"q".to_vec()).with_timeout(Duration::from_millis(50));
    run(&prober, &spec).await;
    assert_eq!(prober.limiter().granted(), 1);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let result = prober.run(&spec, &cancel).await;
    assert_eq!(result.status, ProbeStatus::Skipped(SkipReason::Cancelled));
    assert_eq!(prober.limiter().granted(), 1);
}

#[tokio::test]
async fn invalid_specs_send_nothing() {
    let prober = prober();
    let spec = ProbeSpec::tcp_connect(LOOPBACK, 80).with_timeout(Duration::ZERO);
    let result = run(&prober, &spec).await;
    assert_eq!(
        result.status,
        ProbeStatus::Error(ErrorCode::InvalidSpec(SpecError::Timeout))
    );
    assert_eq!(prober.limiter().granted(), 0);
}

/// Acceptance (PLAN.md S05): with 1000 parallel probes the limiter never exceeds its budget.
/// Real UDP probes to a loopback echo server; the limiter's grant times are checked over
/// every one-second window, and the server's count shows each probe sent one packet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thousand_parallel_probes_respect_the_budget() {
    const PROBES: usize = 1000;
    const PER_SECOND: u32 = 500;
    let prober = Prober::new(ProberConfig {
        packets_per_second: PER_SECOND,
        burst: 25,
        ..ProberConfig::default()
    });
    let (port, received) = udp_echo_server().await;
    let started = Instant::now();
    let tasks: Vec<_> = (0..PROBES)
        .map(|i| {
            let prober = prober.clone();
            tokio::spawn(async move {
                let spec = ProbeSpec::udp(LOOPBACK, port, format!("probe {i}").into_bytes())
                    .with_timeout(Duration::from_secs(2));
                prober.run(&spec, &CancellationToken::new()).await
            })
        })
        .collect();
    let mut ok = 0;
    for task in tasks {
        if task.await.unwrap().status == ProbeStatus::Ok {
            ok += 1;
        }
    }
    let took = started.elapsed();
    let grants = prober.limiter().grant_log();
    assert_eq!(grants.len(), PROBES);
    assert_eq!(window_violation(&grants, PER_SECOND), None);
    // One packet per probe. Loopback does not lose datagrams at this rate, but a loaded
    // runner might drop a few.
    let received = received.load(Ordering::Relaxed);
    assert!(
        (PROBES * 99 / 100..=PROBES).contains(&received),
        "{received} received"
    );
    assert!(ok >= PROBES * 99 / 100, "{ok}/{PROBES} answered");
    // 1000 packets at 500/s cannot leave faster than the budget allows.
    assert!(took >= Duration::from_millis(1000), "{took:?}");
    assert_eq!(prober.watchdog().overruns(), 0);
}
