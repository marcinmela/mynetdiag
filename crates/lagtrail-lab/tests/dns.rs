//! Integration tests of the fault lab's DNS scenarios (S21, ADR 026; DESIGN §7 E2–E8).
//!
//! Each test builds a fresh lab, applies one scenario and checks that it does what it claims,
//! next to a control (the baseline test, or a server the scenario leaves alone). Queries go
//! through `lagtrail_probe::dig` on the lab's computer (`lab-dig`), which trusts the lab's
//! throwaway CA. The diagnosis on these scenarios is checked in `tests/diagnosis.rs`.
//!
//! They need Linux, passwordless sudo and the tools in `lab/README.md`, so they are ignored by
//! default. Run them with `lab/run-tests.sh`.

use std::net::IpAddr;
use std::time::Duration;

use lagtrail_lab::addr::*;
use lagtrail_lab::{Lab, Node, ProbeBatch, Scenario};
use lagtrail_probe::dig::{DigQuery, DigResult, Edns, Transport};
use lagtrail_probe::{DnsRecordType, ErrorCode, ProbeSpec, ProbeStatus};

const DIG_BIN: &str = env!("CARGO_BIN_EXE_lab-dig");
const PROBE_BIN: &str = env!("CARGO_BIN_EXE_lab-probe");
const TIMEOUT: Duration = Duration::from_secs(2);

fn start(scenario: Scenario) -> Lab {
    Lab::start(&scenario).unwrap_or_else(|e| panic!("starting {scenario:?}: {e}"))
}

fn ip(addr: impl Into<IpAddr>) -> IpAddr {
    addr.into()
}

/// A query of `name` to `server` over `transport`, with the public resolver's TLS name.
fn q(server: impl Into<IpAddr>, transport: Transport, name: &str, rt: DnsRecordType) -> DigQuery {
    let mut query = DigQuery::new(server.into(), name, rt).over(transport);
    query.timeout = TIMEOUT;
    query.tls_name = Some(DNS_TLS_NAME.into());
    query
}

fn www(server: impl Into<IpAddr>, transport: Transport) -> DigQuery {
    q(server, transport, WWW_NAME, DnsRecordType::A)
}

fn with_edns(mut query: DigQuery, udp_size: u16) -> DigQuery {
    query.edns = Some(Edns {
        udp_size,
        dnssec_ok: true,
    });
    query
}

fn dig(lab: &Lab, queries: &[DigQuery]) -> Vec<DigResult> {
    lab.dig(DIG_BIN, queries).expect("lab-dig")
}

fn addresses(r: &DigResult) -> Vec<IpAddr> {
    r.answers
        .iter()
        .filter_map(|a| a.data.parse().ok())
        .collect()
}

fn assert_answer(what: &str, r: &DigResult, address: impl Into<IpAddr>) {
    assert_eq!(r.status, ProbeStatus::Ok, "{what}: {r:?}");
    assert_eq!(r.rcode, Some(0), "{what}: {r:?}");
    assert_eq!(addresses(r), [address.into()], "{what}: {r:?}");
}

fn assert_timeout(what: &str, r: &DigResult) {
    assert_eq!(r.status, ProbeStatus::Timeout, "{what}: {r:?}");
}

const ENCRYPTED: [Transport; 3] = [Transport::Dot, Transport::Doh, Transport::Doq];
const PLAIN: [Transport; 2] = [Transport::Udp, Transport::Tcp];

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn baseline_dns_over_every_transport() {
    let lab = start(Scenario::Baseline);
    let mut queries: Vec<DigQuery> = Transport::ALL.iter().map(|t| www(WEB4, *t)).collect();
    queries.extend(ENCRYPTED.iter().map(|t| www(WEB6, *t)));
    queries.extend(PLAIN.iter().map(|t| www(RESOLVER4, *t)));
    let results = dig(&lab, &queries);
    for (query, r) in queries.iter().zip(&results) {
        let what = format!("{:?} to {}", query.transport, query.server);
        assert_answer(&what, r, WEB4);
        if query.transport.encrypted() {
            assert!(r.handshake.is_some() && r.tls.is_some(), "{what}: {r:?}");
        }
    }

    // The certificate is checked: a name it does not carry is refused.
    let mut wrong = www(WEB4, Transport::Dot);
    wrong.tls_name = Some("wrong.lab.example".into());
    let mut wrong_doq = www(WEB4, Transport::Doq);
    wrong_doq.tls_name = wrong.tls_name.clone();
    let checks = [
        wrong,
        wrong_doq,
        // A validating resolver: SERVFAIL for the broken signature, AD for the signed name.
        q(RESOLVER4, Transport::Udp, BOGUS_NAME, DnsRecordType::A),
        with_edns(
            q(RESOLVER4, Transport::Udp, SIGNED_NAME, DnsRecordType::A),
            1232,
        ),
        q(
            RESOLVER4,
            Transport::Udp,
            "mnd-none.lab.example",
            DnsRecordType::A,
        ),
        // The large answer: whole over UDP with a 4096-byte buffer, truncated without EDNS,
        // whole over TCP.
        with_edns(q(WEB4, Transport::Udp, BIG_NAME, DnsRecordType::Txt), 4096),
        q(WEB4, Transport::Udp, BIG_NAME, DnsRecordType::Txt),
        with_edns(q(WEB4, Transport::Tcp, BIG_NAME, DnsRecordType::Txt), 4096),
        with_edns(q(WEB6, Transport::Udp, BIG_NAME, DnsRecordType::Txt), 4096),
    ];
    let r = dig(&lab, &checks);
    assert_eq!(
        r[0].status,
        ProbeStatus::Error(ErrorCode::Certificate),
        "{:?}",
        r[0]
    );
    assert!(
        matches!(
            r[1].status,
            ProbeStatus::Error(ErrorCode::Certificate | ErrorCode::Tls)
        ),
        "{:?}",
        r[1]
    );
    assert_eq!(r[2].rcode, Some(2), "bogus: {:?}", r[2]);
    assert_answer("signed", &r[3], WEB4);
    assert!(r[3].flags.authentic_data, "AD: {:?}", r[3]);
    assert_eq!(r[4].rcode, Some(3), "nonexistent: {:?}", r[4]);
    for (what, big) in [("UDP", &r[5]), ("TCP", &r[7]), ("UDP over IPv6", &r[8])] {
        assert_eq!(big.status, ProbeStatus::Ok, "{what}: {big:?}");
        assert_eq!(big.answers.len(), BIG_TXT_RECORDS, "{what}: {big:?}");
        assert!(!big.flags.truncated && big.bytes > 3000, "{what}: {big:?}");
    }
    assert!(r[5].edns.is_some(), "the answer carries EDNS: {:?}", r[5]);
    assert!(
        r[6].flags.truncated && r[6].answers.is_empty(),
        "{:?}",
        r[6]
    );
}

/// The identity question of the Full diagnostics (class CH, as `whoami.cloudflare`).
fn whoami(server: impl Into<IpAddr>, transport: Transport) -> DigQuery {
    let mut query = q(server, transport, WHOAMI_NAME, DnsRecordType::Txt);
    query.class = lagtrail_probe::DnsClass::Ch;
    query
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn whoami_names_the_asker_over_udp_and_tls() {
    let lab = start(Scenario::Baseline);
    let r = dig(
        &lab,
        &[whoami(WEB4, Transport::Udp), whoami(WEB4, Transport::Dot)],
    );
    for (what, r) in [("UDP", &r[0]), ("DoT", &r[1])] {
        assert_eq!(r.rcode, Some(0), "{what}: {r:?}");
        // The router's NAT address: what the internet sees of the computer.
        assert_eq!(r.answers.len(), 1, "{what}: {r:?}");
        assert!(
            r.answers[0].data.contains(&ROUTER_WAN4.to_string()),
            "{what}: {r:?}"
        );
    }
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dns_block_drops_plain_dns_but_not_encrypted() {
    let lab = start(Scenario::DnsBlock {
        transports: PLAIN.to_vec(),
    });
    let mut queries: Vec<DigQuery> = Transport::ALL.iter().map(|t| www(WEB4, *t)).collect();
    queries.extend(PLAIN.iter().map(|t| www(RESOLVER4, *t)));
    let results = dig(&lab, &queries);
    for (query, r) in queries.iter().zip(&results) {
        let what = format!("{:?} to {}", query.transport, query.server);
        if query.transport.encrypted() {
            assert_answer(&what, r, WEB4);
        } else {
            assert_timeout(&what, r);
        }
    }
    assert!(lab.counter(Node::Isp, "dns_blocked").unwrap() >= 4);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dns_block_of_encrypted_transports_spares_port_53() {
    let lab = start(Scenario::DnsBlock {
        transports: ENCRYPTED.to_vec(),
    });
    let queries: Vec<DigQuery> = Transport::ALL.iter().map(|t| www(WEB4, *t)).collect();
    let results = dig(&lab, &queries);
    for (query, r) in queries.iter().zip(&results) {
        let what = format!("{:?}", query.transport);
        if query.transport.encrypted() {
            assert_timeout(&what, r);
        } else {
            assert_answer(&what, r, WEB4);
        }
    }
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dns_slow_answers_after_the_timeout() {
    let lab = start(Scenario::DnsSlow {
        delay_ms: 1500,
        uncached_delay_ms: 0,
    });
    // The probe engine's DNS query with a 1 s timeout and a 2 s late window (E4).
    let spec = |server: IpAddr| {
        ProbeSpec::dns(server, WWW_NAME, DnsRecordType::A)
            .with_timeout(Duration::from_secs(1))
            .with_late_window(Duration::from_secs(2))
    };
    let results = lab
        .probe(
            PROBE_BIN,
            &ProbeBatch::new().round([spec(ip(RESOLVER4)), spec(ip(RESOLVER6)), spec(ip(WEB4))]),
        )
        .expect("lab-probe")
        .remove(0);
    for (what, r) in [("IPv4", &results[0]), ("IPv6", &results[1])] {
        assert_eq!(r.status, ProbeStatus::Timeout, "{what}: {r:?}");
        let late = r
            .late
            .unwrap_or_else(|| panic!("{what}: no late answer: {r:?}"));
        assert!(late >= Duration::from_millis(1400), "{what}: {late:?}");
    }
    assert!(
        results[2].status.is_ok(),
        "the public resolver is fast: {:?}",
        results[2]
    );
    assert!(lab.counter(Node::Inet, "dns_replaced").unwrap() >= 1);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dns_slow_for_names_not_in_the_cache() {
    let lab = start(Scenario::DnsSlow {
        delay_ms: 0,
        uncached_delay_ms: 400,
    });
    let queries = [
        www(RESOLVER4, Transport::Udp),
        www(RESOLVER4, Transport::Udp),
        q(
            RESOLVER4,
            Transport::Udp,
            "mnd-new.lab.example",
            DnsRecordType::A,
        ),
    ];
    let r = dig(&lab, &queries);
    let rtt = |r: &DigResult| r.rtt.unwrap_or_else(|| panic!("no answer: {r:?}"));
    assert!(
        rtt(&r[0]) >= Duration::from_millis(350),
        "first: {:?}",
        r[0]
    );
    assert!(
        rtt(&r[1]) < Duration::from_millis(200),
        "cached: {:?}",
        r[1]
    );
    assert!(
        rtt(&r[2]) >= Duration::from_millis(350),
        "new name: {:?}",
        r[2]
    );
    assert_eq!(r[2].rcode, Some(3));
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn nxdomain_hijack_rewrites_the_computers_resolver_only() {
    let lab = start(Scenario::NxdomainHijack);
    let name = "mnd-nothing.lab.example";
    let queries = [
        q(RESOLVER4, Transport::Udp, name, DnsRecordType::A),
        q(RESOLVER4, Transport::Tcp, name, DnsRecordType::A),
        q(WEB4, Transport::Udp, name, DnsRecordType::A),
        www(RESOLVER4, Transport::Udp),
    ];
    let r = dig(&lab, &queries);
    assert_answer("UDP", &r[0], HIJACK4);
    assert_answer("TCP", &r[1], HIJACK4);
    assert_eq!(r[2].rcode, Some(3), "the public resolver: {:?}", r[2]);
    assert_answer("existing names", &r[3], WEB4);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dnssec_off_resolves_the_broken_name() {
    let lab = start(Scenario::DnssecOff);
    let queries = [
        with_edns(
            q(RESOLVER4, Transport::Udp, BOGUS_NAME, DnsRecordType::A),
            1232,
        ),
        with_edns(
            q(RESOLVER4, Transport::Udp, SIGNED_NAME, DnsRecordType::A),
            1232,
        ),
        with_edns(q(WEB4, Transport::Udp, BOGUS_NAME, DnsRecordType::A), 1232),
    ];
    let r = dig(&lab, &queries);
    assert_eq!(r[0].rcode, Some(0), "{:?}", r[0]);
    assert_eq!(r[0].answers.len(), 1, "{:?}", r[0]);
    assert_answer("signed", &r[1], WEB4);
    assert!(!r[1].flags.authentic_data, "no AD: {:?}", r[1]);
    assert_eq!(
        r[2].rcode,
        Some(2),
        "the public resolver validates: {:?}",
        r[2]
    );
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dns_fragments_lose_large_udp_answers() {
    let lab = start(Scenario::DnsFragments);
    let queries = [
        with_edns(q(WEB4, Transport::Udp, BIG_NAME, DnsRecordType::Txt), 4096),
        with_edns(q(WEB6, Transport::Udp, BIG_NAME, DnsRecordType::Txt), 4096),
        with_edns(q(WEB4, Transport::Tcp, BIG_NAME, DnsRecordType::Txt), 4096),
        www(WEB4, Transport::Udp),
        // A buffer of 1232 bytes: truncated, so no fragments.
        with_edns(q(WEB4, Transport::Udp, BIG_NAME, DnsRecordType::Txt), 1232),
    ];
    let r = dig(&lab, &queries);
    assert_timeout("IPv4", &r[0]);
    assert_timeout("IPv6", &r[1]);
    assert_eq!(r[2].answers.len(), BIG_TXT_RECORDS, "TCP: {:?}", r[2]);
    assert_answer("small answers", &r[3], WEB4);
    assert!(r[4].flags.truncated, "{:?}", r[4]);
    assert!(lab.counter(Node::Isp, "fragments_dropped").unwrap() >= 2);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dns_intercept_cannot_answer_inside_tls() {
    let lab = start(Scenario::DnsIntercept);
    let identity = |t| q(WEB4, t, RESOLVER_NAME, DnsRecordType::A);
    let queries = [
        identity(Transport::Udp),
        identity(Transport::Dot),
        identity(Transport::Doh),
        identity(Transport::Doq),
    ];
    let r = dig(&lab, &queries);
    // Port 53 is answered by the router; the encrypted transports reach the server.
    assert_answer("UDP", &r[0], ROUTER_LAN4);
    for (what, r) in [("DoT", &r[1]), ("DoH", &r[2]), ("DoQ", &r[3])] {
        assert_answer(what, r, WEB4);
    }
    // The router's resolver refuses the identity question, which the server answers over TLS.
    let r = dig(
        &lab,
        &[whoami(WEB4, Transport::Udp), whoami(WEB4, Transport::Dot)],
    );
    assert_eq!(r[0].rcode, Some(5), "REFUSED: {:?}", r[0]);
    assert_eq!(r[1].rcode, Some(0), "{:?}", r[1]);
    assert_eq!(r[1].answers.len(), 1, "{:?}", r[1]);
}
