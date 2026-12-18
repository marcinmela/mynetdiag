//! The extended DNS tests on a fake resolver: no packet leaves the process.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::SystemTime;

use super::*;
use crate::dig::{DigFlags, DigRecord};
use crate::result::{ErrorCode, ProbeResult, SkipReason};
use crate::spec::Protocol;

const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

type DigFn = dyn Fn(&DigQuery) -> DigResult + Send + Sync;
type RunFn = dyn Fn(&ProbeSpec) -> ProbeResult + Send + Sync;

/// A resolver described by two functions.
#[derive(Clone)]
struct Fake {
    dig: Arc<DigFn>,
    run: Arc<RunFn>,
}

impl ProbeRunner for Fake {
    fn run(
        &self,
        spec: &ProbeSpec,
        _cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = ProbeResult> + Send {
        let result = (self.run)(spec);
        async move { result }
    }

    fn dig(
        &self,
        query: &DigQuery,
        _cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = DigResult> + Send {
        let result = (self.dig)(query);
        async move { result }
    }
}

/// A runner that only sends probes (the trait's default `dig`).
#[derive(Clone)]
struct ProbesOnly;

impl ProbeRunner for ProbesOnly {
    fn run(
        &self,
        _spec: &ProbeSpec,
        _cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = ProbeResult> + Send {
        let mut r = ProbeResult::new(Protocol::Dns, SystemTime::now());
        r.status = ProbeStatus::Skipped(SkipReason::Cancelled);
        async move { r }
    }
}

fn answer(q: &DigQuery, rcode: u16, records: &[(&str, &str)], rtt_ms: u64) -> DigResult {
    let mut r = DigResult::new(q.transport, ProbeStatus::Ok);
    r.rcode = Some(rcode);
    r.rtt = Some(Duration::from_millis(rtt_ms));
    r.flags = DigFlags {
        recursion_available: true,
        ..DigFlags::default()
    };
    r.answers = records
        .iter()
        .map(|(t, d)| DigRecord {
            name: format!("{}.", q.name),
            ttl: 60,
            class: "IN".into(),
            record_type: (*t).into(),
            data: (*d).into(),
        })
        .collect();
    r.bytes = 100;
    r
}

fn timeout(q: &DigQuery) -> DigResult {
    DigResult::new(q.transport, ProbeStatus::Timeout)
}

fn probe_ok(_spec: &ProbeSpec) -> ProbeResult {
    let mut r = ProbeResult::new(Protocol::Dns, SystemTime::now());
    r.status = ProbeStatus::Ok;
    r.rtt = Some(Duration::from_millis(10));
    r
}

/// A healthy validating resolver of the lab's zone.
fn healthy(q: &DigQuery) -> DigResult {
    match q.name.as_str() {
        "dnssec-failed.org" => answer(q, 2, &[], 10),
        "whoami.example" => answer(q, 0, &[("TXT", "\"203.0.113.7\"")], 10),
        "." => {
            let mut r = answer(q, 0, &[], 10);
            r.bytes = 1139;
            if q.edns.is_none() && q.transport == Transport::Udp {
                r.flags.truncated = true;
            }
            r
        }
        n if n.starts_with("mnd-") => answer(q, 3, &[], 10),
        n if n.ends_with(".example.com") => answer(q, 3, &[], 40),
        _ => {
            let mut r = answer(q, 0, &[("A", "192.0.2.80")], 5);
            r.flags.authentic_data = q.edns.is_some_and(|e| e.dnssec_ok);
            r
        }
    }
}

fn server(transports: &[Transport]) -> DnsServer {
    DnsServer {
        address: SERVER,
        role: ServerRole::Public,
        transports: transports.to_vec(),
        tls_name: Some("dns.example".into()),
        doh_path: None,
        identity: Some(IdentityQuery {
            name: "whoami.example".into(),
            record_type: DnsRecordType::Txt,
            class: DnsClass::Ch,
        }),
        gateway: false,
    }
}

fn config(transports: &[Transport]) -> DnsCheckConfig {
    DnsCheckConfig::new(vec![server(transports)], DnsCheckNames::public())
}

async fn check(fake: Fake, transports: &[Transport]) -> ServerReport {
    let report = run(&fake, &config(transports), &CancellationToken::new()).await;
    report.servers.into_iter().next().unwrap()
}

fn fake(dig: impl Fn(&DigQuery) -> DigResult + Send + Sync + 'static) -> Fake {
    Fake {
        dig: Arc::new(dig),
        run: Arc::new(probe_ok),
    }
}

const ALL: [Transport; 4] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Dot,
    Transport::Doh,
];

#[tokio::test]
async fn a_healthy_resolver_passes_every_test() {
    let s = check(fake(healthy), &ALL).await;
    assert!(
        s.transports.iter().all(|t| t.works() == Some(true)),
        "{s:?}"
    );
    assert_eq!(s.transports[0].attempts, 2);
    let cache = s.cache.unwrap();
    assert_eq!(cache.cached, Some(Duration::from_millis(5)));
    assert_eq!(cache.uncached, Some(Duration::from_millis(40)));
    assert_eq!(cache.uncached_answered, 3);
    let late = s.late.unwrap();
    assert_eq!(
        (late.sent, late.answered, late.late, late.lost),
        (5, 5, 0, 0)
    );
    let identity = s.identity.unwrap();
    assert_eq!(identity.verdict, IdentityVerdict::Same);
    assert_eq!(identity.encrypted_transport, Some(Transport::Dot));
    let nx = s.nxdomain.unwrap();
    assert_eq!((nx.queries, nx.nxdomain, nx.rewritten), (2, 2, 0));
    let dnssec = s.dnssec.unwrap();
    assert_eq!(dnssec.verdict, DnssecVerdict::Validating);
    assert_eq!(dnssec.signed_authentic, Some(true));
    let large = s.large.unwrap();
    assert!(large.udp_plain.truncated);
    assert_eq!(large.verdict, LargeVerdict::Ok);
}

#[tokio::test]
async fn blocked_port_53_with_encrypted_dns_working() {
    let s = check(
        fake(|q| {
            if q.transport.encrypted() {
                healthy(q)
            } else {
                timeout(q)
            }
        }),
        &ALL,
    )
    .await;
    assert_eq!(s.udp_works(), Some(false));
    assert_eq!(s.transport(Transport::Tcp).unwrap().works(), Some(false));
    assert_eq!(
        s.transport(Transport::Tcp).unwrap().failure,
        Some(ProbeStatus::Timeout)
    );
    assert_eq!(s.transport(Transport::Doh).unwrap().works(), Some(true));
    assert_eq!(s.identity.unwrap().verdict, IdentityVerdict::PlainFailed);
    // Nothing else could be measured over UDP.
    assert!(s.cache.unwrap().cached.is_none());
    assert!(s.nxdomain.is_none());
    assert!(s.dnssec.is_none());
}

#[tokio::test]
async fn an_interceptor_answers_port_53_in_the_servers_name() {
    let s = check(
        fake(|q| {
            if q.name == "whoami.example" && !q.transport.encrypted() {
                answer(q, 0, &[("TXT", "\"192.168.50.1\"")], 1)
            } else {
                healthy(q)
            }
        }),
        &ALL,
    )
    .await;
    let identity = s.identity.unwrap();
    assert_eq!(identity.verdict, IdentityVerdict::Different);
    assert_eq!(identity.plain, vec!["\"192.168.50.1\"".to_string()]);
}

#[tokio::test]
async fn an_interceptor_that_refuses_the_identity_question() {
    // Ordinary queries work over UDP, but the question only the real server can answer is
    // refused there (as `whoami.cloudflare` is by a router's forwarder).
    let s = check(
        fake(|q| {
            if q.name == "whoami.example" && !q.transport.encrypted() {
                answer(q, 5, &[], 1)
            } else {
                healthy(q)
            }
        }),
        &ALL,
    )
    .await;
    assert_eq!(s.udp_works(), Some(true));
    let identity = s.identity.unwrap();
    assert_eq!(identity.verdict, IdentityVerdict::PlainFailed);
    assert_eq!(identity.plain_rcode, Some(5));
}

#[tokio::test]
async fn identity_is_undetermined_without_an_encrypted_transport() {
    let s = check(fake(healthy), &[Transport::Udp, Transport::Tcp]).await;
    assert_eq!(s.identity.unwrap().verdict, IdentityVerdict::Undetermined);
}

#[tokio::test]
async fn nonexistent_names_rewritten_to_an_address() {
    let s = check(
        fake(|q| {
            if q.name.starts_with("mnd-") {
                answer(q, 0, &[("A", "198.51.100.80")], 10)
            } else {
                healthy(q)
            }
        }),
        &ALL,
    )
    .await;
    let nx = s.nxdomain.unwrap();
    assert_eq!((nx.queries, nx.nxdomain, nx.rewritten), (2, 0, 2));
    assert_eq!(
        nx.addresses,
        vec!["198.51.100.80".parse::<IpAddr>().unwrap()]
    );
}

#[tokio::test]
async fn a_resolver_that_does_not_validate() {
    let s = check(
        fake(|q| {
            if q.name == "dnssec-failed.org" {
                answer(q, 0, &[("A", "203.0.113.9")], 10)
            } else {
                let mut r = healthy(q);
                r.flags.authentic_data = false;
                r
            }
        }),
        &ALL,
    )
    .await;
    let d = s.dnssec.unwrap();
    assert_eq!(d.verdict, DnssecVerdict::NotValidating);
    assert_eq!(d.signed_authentic, Some(false));
}

#[tokio::test]
async fn late_answers_are_counted_apart_from_lost_ones() {
    let counter = std::sync::Mutex::new(0u8);
    let s = check(
        Fake {
            dig: Arc::new(healthy),
            run: Arc::new(move |_| {
                let mut i = counter.lock().unwrap();
                *i += 1;
                let mut r = ProbeResult::new(Protocol::Dns, SystemTime::now());
                r.status = ProbeStatus::Timeout;
                if *i <= 3 {
                    r.late = Some(Duration::from_millis(1500));
                }
                r
            }),
        },
        &ALL,
    )
    .await;
    let late = s.late.unwrap();
    assert_eq!(
        (late.sent, late.answered, late.late, late.lost),
        (5, 0, 3, 2)
    );
    assert_eq!(late.late_after, Some(Duration::from_millis(1500)));
}

#[tokio::test]
async fn large_udp_answers_lost_while_tcp_works() {
    let s = check(
        fake(|q| {
            if q.name == "." && q.transport == Transport::Udp && q.edns.is_some() {
                timeout(q)
            } else {
                healthy(q)
            }
        }),
        &ALL,
    )
    .await;
    assert_eq!(s.large.unwrap().verdict, LargeVerdict::UdpLost);
}

#[tokio::test]
async fn truncated_answers_that_tcp_cannot_fetch() {
    let s = check(
        fake(|q| {
            if q.transport == Transport::Tcp {
                DigResult::new(
                    q.transport,
                    ProbeStatus::Error(ErrorCode::ConnectionRefused),
                )
            } else if q.name == "." {
                let mut r = healthy(q);
                r.flags.truncated = true;
                r
            } else {
                healthy(q)
            }
        }),
        &ALL,
    )
    .await;
    assert_eq!(s.transport(Transport::Tcp).unwrap().works(), Some(false));
    assert_eq!(s.large.unwrap().verdict, LargeVerdict::TcpFallbackBroken);
}

#[tokio::test]
async fn a_runner_without_dns_messages_measures_nothing() {
    let report = run(&ProbesOnly, &config(&ALL), &CancellationToken::new()).await;
    let s = &report.servers[0];
    assert!(s.transports.iter().all(|t| t.works().is_none()));
    assert!(s.cache.is_none() && s.late.is_none() && s.identity.is_none());
    assert!(s.nxdomain.is_none() && s.dnssec.is_none() && s.large.is_none());
}

#[test]
fn random_labels_are_valid_and_differ() {
    let a = random_label();
    let b = random_label();
    assert_eq!(a.len(), 12);
    assert_ne!(a, b);
    assert!(
        a.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
    assert_eq!(child("abc", "example.com."), "abc.example.com");
    assert_eq!(child("abc", "."), "abc");
}

#[test]
fn the_worst_case_fits_a_minute() {
    let c = config(&ALL);
    assert!(
        c.worst_case_per_server() <= Duration::from_secs(60),
        "{:?}",
        c.worst_case_per_server()
    );
    assert!(c.queries_per_server(4) <= 40);
}
