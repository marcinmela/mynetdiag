//! Integration tests of the fault lab's scenarios (DESIGN §16, ADR 012).
//!
//! Each test builds a fresh lab, applies one scenario and checks that the scenario does what
//! it claims, mostly with the S05 probes running on the lab's computer. They prove the lab,
//! not a diagnosis: the diagnostic engine's findings on these scenarios are S10's tests.
//!
//! They need Linux, passwordless sudo and the tools in `lab/README.md`, so they are ignored by
//! default. Run them with `lab/run-tests.sh` (or `cargo test -p lagtrail-lab -- --ignored`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use lagtrail_lab::addr::*;
use lagtrail_lab::{Direction, Lab, Node, ProbeBatch, Scenario};
use lagtrail_probe::{
    DnsRecordType, ErrorCode, IcmpReport, ProbeResult, ProbeSpec, ProbeStatus, Reply,
};

const PROBE_BIN: &str = env!("CARGO_BIN_EXE_lab-probe");
const TIMEOUT: Duration = Duration::from_millis(1000);
const PAYLOAD: &[u8] = b"lagtrail lab probe";

// --- helpers -------------------------------------------------------------------------------

fn start(scenario: Scenario) -> Lab {
    Lab::start(&scenario).unwrap_or_else(|e| panic!("starting {scenario:?}: {e}"))
}

fn run(lab: &Lab, batch: ProbeBatch) -> Vec<Vec<ProbeResult>> {
    lab.probe(PROBE_BIN, &batch).expect("lab-probe")
}

/// Runs one round of probes.
fn run_round(lab: &Lab, specs: impl IntoIterator<Item = ProbeSpec>) -> Vec<ProbeResult> {
    run(lab, ProbeBatch::new().round(specs)).remove(0)
}

fn ip(addr: impl Into<IpAddr>) -> IpAddr {
    addr.into()
}

fn udp_echo(target: impl Into<IpAddr>) -> ProbeSpec {
    ProbeSpec::udp(target.into(), ECHO_PORT, PAYLOAD.to_vec()).with_timeout(TIMEOUT)
}

fn udp_sized(target: impl Into<IpAddr>, payload_len: usize) -> ProbeSpec {
    ProbeSpec::udp(target.into(), ECHO_PORT, vec![0x5a; payload_len]).with_timeout(TIMEOUT)
}

fn tcp(target: impl Into<IpAddr>, port: u16) -> ProbeSpec {
    ProbeSpec::tcp_connect(target.into(), port).with_timeout(TIMEOUT)
}

fn ping(target: impl Into<IpAddr>) -> ProbeSpec {
    ProbeSpec::icmp_echo(target.into()).with_timeout(TIMEOUT)
}

fn dns(server: impl Into<IpAddr>, name: &str, record_type: DnsRecordType) -> ProbeSpec {
    ProbeSpec::dns(server.into(), name, record_type).with_timeout(TIMEOUT)
}

fn ok_count(results: &[ProbeResult]) -> usize {
    results.iter().filter(|r| r.status.is_ok()).count()
}

fn assert_all_ok(what: &str, results: &[ProbeResult]) {
    for r in results {
        assert!(r.status.is_ok(), "{what}: {r:?}");
    }
}

fn assert_status(what: &str, result: &ProbeResult, status: ProbeStatus) {
    assert_eq!(result.status, status, "{what}: {result:?}");
}

/// A `time_exceeded` error from `router`.
fn assert_time_exceeded_from(what: &str, result: &ProbeResult, router: impl Into<IpAddr>) {
    assert_status(what, result, ProbeStatus::Error(ErrorCode::TimeExceeded));
    assert_eq!(
        result.icmp.and_then(|icmp| icmp.from),
        Some(router.into()),
        "{what}: {result:?}"
    );
}

fn dns_addresses(result: &ProbeResult) -> Vec<IpAddr> {
    match &result.reply {
        Some(Reply::Dns(answer)) => answer.addresses.clone(),
        other => panic!("not a DNS answer: {other:?} in {result:?}"),
    }
}

fn dns_rcode(result: &ProbeResult) -> u16 {
    match &result.reply {
        Some(Reply::Dns(answer)) => answer.rcode,
        other => panic!("not a DNS answer: {other:?} in {result:?}"),
    }
}

fn rtts_ms(results: &[ProbeResult]) -> Vec<f64> {
    let mut rtts: Vec<f64> = results
        .iter()
        .map(|r| r.rtt.expect("rtt of an ok probe").as_secs_f64() * 1000.0)
        .collect();
    rtts.sort_by(f64::total_cmp);
    rtts
}

/// `curl` on the computer; returns (exit code, "<status> <redirect url> <bytes>").
fn curl(lab: &Lab, args: &[&str]) -> (i32, String) {
    let mut all = vec![
        "--silent",
        "--max-time",
        "5",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code} %{redirect_url} %{size_download}",
    ];
    all.extend_from_slice(args);
    let out = lab
        .run_in_host("curl", &all, Duration::from_secs(10))
        .expect("curl");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn url(path: &str) -> String {
    format!("http://{WEB4}{path}")
}

/// Uploads `len` bytes (a file the curl on the computer can read) to `POST /upload`.
fn upload(lab: &Lab, len: usize) -> (i32, String) {
    let file = std::env::temp_dir().join(format!("lagtrail-lab-upload-{len}"));
    std::fs::write(&file, vec![b'u'; len]).expect("upload file");
    let data = format!("@{}", file.display());
    curl(lab, &["--data-binary", &data, &url("/upload")])
}

/// Per source port: how many of its probes succeeded, out of how many.
fn by_port(results: &[ProbeResult]) -> BTreeMap<u16, (usize, usize)> {
    let mut ports = BTreeMap::new();
    for r in results {
        let port = r
            .local_addr
            .expect("local address of a fixed-port probe")
            .port();
        let entry = ports.entry(port).or_insert((0, 0));
        entry.0 += usize::from(r.status.is_ok());
        entry.1 += 1;
    }
    ports
}

/// Probes every source port in `ports` `repeats` times (one round per repetition) and returns
/// the dead ports, after checking that every port always or never worked.
fn dead_ports(
    lab: &Lab,
    what: &str,
    ports: &[u16],
    repeats: usize,
    spec: impl Fn(u16) -> ProbeSpec,
) -> BTreeSet<u16> {
    let mut batch = ProbeBatch::new();
    for _ in 0..repeats {
        batch = batch.round(ports.iter().map(|&port| spec(port).with_source_port(port)));
    }
    let results: Vec<ProbeResult> = run(lab, batch).into_iter().flatten().collect();
    for r in &results {
        assert!(
            matches!(r.status, ProbeStatus::Ok | ProbeStatus::Timeout),
            "{what}: a dead flow times out, a live one answers: {r:?}"
        );
    }
    let mut dead = BTreeSet::new();
    for (port, (ok, total)) in by_port(&results) {
        assert_eq!(total, repeats, "{what}: port {port}");
        assert!(
            ok == 0 || ok == total,
            "{what}: port {port} worked {ok} of {total} times; a flow must be all or nothing"
        );
        if ok == 0 {
            dead.insert(port);
        }
    }
    dead
}

// --- baseline ------------------------------------------------------------------------------

/// The topology without a fault: the control for every scenario below.
#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn baseline_answers_every_probe() {
    let lab = start(Scenario::Baseline);

    let results = run_round(
        &lab,
        [
            ping(WEB4),
            ping(ROUTER_LAN4),
            ping(ISP_CPE4),
            udp_echo(WEB4),
            udp_echo(WEB6),
            tcp(WEB4, HTTPS_PORT),
            tcp(WEB6, HTTPS_PORT),
            dns(RESOLVER4, WWW_NAME, DnsRecordType::A),
            dns(RESOLVER6, WWW_NAME, DnsRecordType::Aaaa),
            dns(RESOLVER4, RESOLVER_NAME, DnsRecordType::A),
            dns(RESOLVER4, "missing.lab.example", DnsRecordType::A),
        ],
    );
    assert_all_ok("baseline", &results);
    assert!(
        matches!(results[0].reply, Some(Reply::IcmpEcho { from, .. }) if from == ip(WEB4)),
        "the computer may open ping sockets: {:?}",
        results[0]
    );
    assert_eq!(dns_addresses(&results[7]), [ip(WEB4)]);
    assert_eq!(dns_addresses(&results[8]), [ip(WEB6)]);
    assert_eq!(
        dns_addresses(&results[9]),
        [ip(RESOLVER4)],
        "nobody intercepts"
    );
    assert_eq!(dns_rcode(&results[10]), 3, "NXDOMAIN");

    // Closed ports answer, and silence is silence.
    let results = run_round(
        &lab,
        [
            ProbeSpec::udp(ip(WEB4), CLOSED_PORT, PAYLOAD.to_vec()).with_timeout(TIMEOUT),
            tcp(WEB4, CLOSED_PORT),
            udp_echo(SILENT4),
        ],
    );
    assert_status(
        "udp to a closed port",
        &results[0],
        ProbeStatus::Error(ErrorCode::PortUnreachable),
    );
    assert_status(
        "tcp to a closed port",
        &results[1],
        ProbeStatus::Error(ErrorCode::ConnectionRefused),
    );
    assert_status("udp to a silent address", &results[2], ProbeStatus::Timeout);

    // The path: router, ISP, then the server; IPv4 through NAT, IPv6 routed.
    let results = run_round(
        &lab,
        [
            udp_echo(WEB4).with_ttl(1),
            udp_echo(WEB4).with_ttl(2),
            udp_echo(WEB4).with_ttl(3),
            udp_echo(WEB6).with_ttl(1),
            udp_echo(WEB6).with_ttl(2),
            udp_echo(WEB6).with_ttl(3),
        ],
    );
    assert_time_exceeded_from("ttl 1", &results[0], ROUTER_LAN4);
    assert_time_exceeded_from("ttl 2", &results[1], ISP_CPE4);
    assert_all_ok("ttl 3", &results[2..3]);
    assert_eq!(
        results[3].icmp.and_then(|icmp| icmp.from),
        Some(ip(ROUTER_LAN6)),
        "v6 ttl 1: {:?}",
        results[3]
    );
    assert_eq!(
        results[4].icmp.and_then(|icmp| icmp.from),
        Some(ip(ISP_CPE6)),
        "v6 ttl 2: {:?}",
        results[4]
    );
    assert_all_ok("v6 ttl 3", &results[5..6]);

    // No hop limits its ICMP: 20 TTL-limited probes in 2 s all get Time Exceeded (the control
    // for icmp-ratelimit).
    let results = run(
        &lab,
        ProbeBatch::new()
            .budget(10, 1)
            .round((0..20).map(|_| udp_echo(WEB4).with_ttl(2))),
    );
    for r in &results[0] {
        assert_time_exceeded_from("paced ttl 2", r, ISP_CPE4);
    }

    // Round trips are short (the control for netem).
    let results = run_round(&lab, (0..20).map(|_| udp_echo(WEB4)));
    assert_all_ok("rtt", &results);
    let rtts = rtts_ms(&results);
    assert!(rtts[rtts.len() / 2] < 20.0, "median rtt {rtts:?}");

    // HTTP, full-size packets both ways (the control for mtu-blackhole and captive-portal).
    assert_eq!(curl(&lab, &[&url("/small")]), (0, "200  24".into()));
    assert_eq!(
        curl(&lab, &[&url("/big")]),
        (0, format!("200  {BIG_BODY_LEN}"))
    );
    assert_eq!(upload(&lab, 65_536), (0, "200  6".into()));
}

// --- netem ---------------------------------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn netem_adds_delay_and_jitter() {
    let (delay, jitter) = (40.0, 10.0);
    let lab = start(Scenario::Netem {
        delay_ms: 40,
        jitter_ms: 10,
        loss_percent: 0,
        direction: Direction::Both,
    });
    let results = run(
        &lab,
        ProbeBatch::new()
            .budget(20, 1)
            .round((0..40).map(|_| udp_echo(WEB4))),
    )
    .remove(0);
    assert_all_ok("netem delay", &results);
    let rtts = rtts_ms(&results);
    let percentile = |p: usize| rtts[(rtts.len() - 1) * p / 100];
    let (min, p10, median, p90) = (rtts[0], percentile(10), percentile(50), percentile(90));
    // Each direction adds delay ± jitter (uniform), so no round trip is shorter than
    // 2 × (delay − jitter). The upper bounds leave room for a busy CI runner.
    assert!(min >= 2.0 * (delay - jitter) - 1.0, "min {min}: {rtts:?}");
    assert!(
        (2.0 * delay - 12.0..=2.0 * delay + 15.0).contains(&median),
        "median {median}: {rtts:?}"
    );
    assert!(p90 <= 2.0 * (delay + jitter) + 20.0, "p90 {p90}: {rtts:?}");
    assert!(p90 - p10 >= 5.0, "jitter spreads the round trips: {rtts:?}");
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn netem_loss_is_random_not_per_flow() {
    let lab = start(Scenario::Netem {
        delay_ms: 0,
        jitter_ms: 0,
        loss_percent: 20,
        direction: Direction::Up,
    });
    let ports: Vec<u16> = (41_000..41_030).collect();
    let mut batch = ProbeBatch::new();
    for _ in 0..10 {
        batch = batch.round(ports.iter().map(|&p| {
            udp_echo(WEB4)
                .with_source_port(p)
                .with_timeout(Duration::from_millis(500))
        }));
    }
    let results: Vec<ProbeResult> = run(&lab, batch).into_iter().flatten().collect();
    // 300 probes, each lost with p = 0.2: 240 ± 7 delivered (bounds are about 5 sigma).
    let delivered = ok_count(&results);
    assert!(
        (200..=275).contains(&delivered),
        "{delivered} of 300 delivered"
    );
    // Random loss hits every flow sometimes: a port that always or never works is rare
    // (p ≈ 0.11 each, so about 3 of 30).
    let mixed = by_port(&results)
        .values()
        .filter(|(ok, total)| *ok > 0 && ok < total)
        .count();
    assert!(mixed >= 20, "only {mixed} of 30 ports saw both outcomes");
}

// --- dead flows ----------------------------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dead_flows_drop_a_stable_subset_of_5_tuples() {
    let ports: Vec<u16> = (42_000..42_048).collect();
    let scenario = |seed| Scenario::DeadFlows {
        percent: 50,
        seed,
        direction: Direction::Both,
    };
    let lab = start(scenario(1));

    // UDP: every port is all-or-nothing, the same ports twice in a row, and about half die.
    let udp = dead_ports(&lab, "udp", &ports, 3, |_| udp_echo(WEB4));
    let again = dead_ports(&lab, "udp again", &ports, 3, |_| udp_echo(WEB4));
    assert_eq!(udp, again, "the dead set is stable");
    assert!(
        (12..=36).contains(&udp.len()),
        "{} of 48 dead: {udp:?}",
        udp.len()
    );

    // TCP and IPv6 flows are hashed the same way, each with its own dead subset.
    let tcp_dead = dead_ports(&lab, "tcp", &ports, 2, |_| tcp(WEB4, HTTPS_PORT));
    assert!(
        (12..=36).contains(&tcp_dead.len()),
        "{} of 48 TCP flows dead",
        tcp_dead.len()
    );
    let v6 = dead_ports(&lab, "udp v6", &ports, 2, |_| udp_echo(WEB6));
    assert!(
        (12..=36).contains(&v6.len()),
        "{} of 48 IPv6 flows dead",
        v6.len()
    );

    // ICMP is not a 5-tuple flow and goes through.
    assert_all_ok("icmp", &run_round(&lab, (0..10).map(|_| ping(WEB4))));
    // Dropped on the way up, so no reply ever existed.
    assert!(lab.counter(Node::Isp, "dead_up").unwrap() > 0);
    assert_eq!(lab.counter(Node::Isp, "dead_down").unwrap(), 0);
    drop(lab);

    // Another seed kills other flows.
    let lab = start(scenario(2));
    let other = dead_ports(&lab, "udp seed 2", &ports, 2, |_| udp_echo(WEB4));
    assert_ne!(udp, other, "the seed picks the dead set");
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dead_flows_down_drops_only_the_replies() {
    let lab = start(Scenario::DeadFlows {
        percent: 50,
        seed: 1,
        direction: Direction::Down,
    });
    let ports: Vec<u16> = (42_000..42_048).collect();
    let dead = dead_ports(&lab, "udp", &ports, 3, |_| udp_echo(WEB4));
    assert!((12..=36).contains(&dead.len()), "{} of 48 dead", dead.len());
    // Every request of a dead flow reached the server (it answered), and every answer was
    // dropped on the way back.
    let up = lab.counter(Node::Isp, "dead_up").unwrap();
    let down = lab.counter(Node::Isp, "dead_down").unwrap();
    assert_eq!(up, 3 * dead.len() as u64, "requests of dead flows");
    assert_eq!(down, up, "each was answered, and each answer was dropped");
}

// --- ICMP ----------------------------------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn icmp_block_silences_icmp_but_not_tcp_or_udp() {
    let lab = start(Scenario::IcmpBlock);
    let results = run_round(
        &lab,
        [
            ping(WEB4),
            ping(ISP_CPE4),
            ping(ROUTER_LAN4),
            udp_echo(WEB4),
            tcp(WEB4, HTTPS_PORT),
            ProbeSpec::udp(ip(WEB4), CLOSED_PORT, PAYLOAD.to_vec()).with_timeout(TIMEOUT),
            udp_echo(WEB4).with_ttl(2),
            udp_echo(WEB4).with_ttl(1),
            udp_echo(WEB6).with_ttl(2),
        ],
    );
    assert_status("ping through the ISP", &results[0], ProbeStatus::Timeout);
    assert_status("ping the ISP", &results[1], ProbeStatus::Timeout);
    assert_all_ok("ping the router", &results[2..3]);
    assert_all_ok("udp and tcp", &results[3..5]);
    assert_status(
        "port unreachable is lost on the way back",
        &results[5],
        ProbeStatus::Timeout,
    );
    assert_status("the ISP hop is silent", &results[6], ProbeStatus::Timeout);
    assert_time_exceeded_from("the router still answers", &results[7], ROUTER_LAN4);
    assert_status("silent over IPv6 too", &results[8], ProbeStatus::Timeout);
    assert!(lab.counter(Node::Isp, "icmp_dropped").unwrap() >= 5);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn icmp_ratelimit_limits_the_hop_not_the_path() {
    let lab = start(Scenario::IcmpRateLimit {
        per_second: 1,
        burst: 2,
    });
    // Each round: 20 probes paced at 10 per second (about 2 s).
    let paced = |specs: Vec<ProbeSpec>| ProbeBatch::new().budget(10, 1).round(specs);
    let n = 20;

    let hop = run(&lab, paced(vec![udp_echo(WEB4).with_ttl(2); n])).remove(0);
    let answered = hop
        .iter()
        .filter(|r| r.status != ProbeStatus::Timeout)
        .count();
    for r in hop.iter().filter(|r| r.status != ProbeStatus::Timeout) {
        assert_time_exceeded_from("rate-limited hop", r, ISP_CPE4);
    }
    // The burst plus about one per second; never all of them (baseline: all 20).
    assert!(
        (1..=6).contains(&answered),
        "the ISP answered {answered} of {n}"
    );

    let pings = run(&lab, paced(vec![ping(ISP_CPE4); n])).remove(0);
    let replies = ok_count(&pings);
    assert!(
        (1..=6).contains(&replies),
        "the ISP replied to {replies} of {n} pings"
    );

    // The path through the hop loses nothing, and the router's hop is not limited.
    let path = run(&lab, paced(vec![udp_echo(WEB4); n])).remove(0);
    assert_all_ok("udp through the hop", &path);
    let path = run(&lab, paced(vec![ping(WEB4); n])).remove(0);
    assert_all_ok("ping through the hop", &path);
    for r in &run(&lab, paced(vec![udp_echo(WEB4).with_ttl(1); n])).remove(0) {
        assert_time_exceeded_from("the router's hop", r, ROUTER_LAN4);
    }
    assert!(lab.counter(Node::Isp, "icmp_limited").unwrap() >= 2 * (n as u64 - 6));
}

// --- MTU -----------------------------------------------------------------------------------

/// UDP payloads that fit the 1280-byte link (1200 + 28) and that do not (1400 + 28).
const FITS: usize = 1200;
const TOO_BIG: usize = 1400;

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn mtu_blackhole_loses_full_size_packets() {
    let lab = start(Scenario::MtuBlackhole {
        mtu: 1280,
        allow_icmp: false,
    });
    // Small exchanges work, so the connection looks fine.
    assert_eq!(curl(&lab, &[&url("/small")]), (0, "200  24".into()));
    assert_all_ok(
        "packets that fit",
        &run_round(&lab, (0..3).map(|_| udp_sized(WEB4, FITS))),
    );
    // Full-size packets vanish without an error, in both directions, every time.
    let big = run(
        &lab,
        ProbeBatch::new()
            .round([udp_sized(WEB4, TOO_BIG)])
            .round([udp_sized(WEB4, TOO_BIG)])
            .round([udp_sized(WEB4, TOO_BIG)]),
    );
    for r in big.iter().flatten() {
        assert_status("too big for the link", r, ProbeStatus::Timeout);
    }
    let (code, out) = curl(&lab, &[&url("/big")]);
    assert_eq!(code, 28, "the download stalls until curl's timeout: {out}");
    let (code, out) = upload(&lab, 65_536);
    assert_eq!(code, 28, "the upload stalls too: {out}");
    // The router (uploads) and the ISP (downloads) said "fragmentation needed"; nobody heard.
    assert!(lab.counter(Node::Router, "frag_needed_dropped").unwrap() > 0);
    assert!(lab.counter(Node::Isp, "frag_needed_dropped").unwrap() > 0);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn mtu_with_icmp_allowed_discovers_the_path_mtu() {
    let lab = start(Scenario::MtuBlackhole {
        mtu: 1280,
        allow_icmp: true,
    });
    let big = run(
        &lab,
        ProbeBatch::new()
            .round([udp_sized(WEB4, TOO_BIG)])
            .round([udp_sized(WEB4, TOO_BIG)])
            .round([udp_sized(WEB4, TOO_BIG)]),
    );
    // The first full-size packet gets "fragmentation needed" from the router...
    let first = &big[0][0];
    assert_status(
        "first full-size packet",
        first,
        ProbeStatus::Error(ErrorCode::Unreachable(4)),
    );
    assert!(
        matches!(first.icmp, Some(IcmpReport { from: Some(from), .. }) if from == ip(ROUTER_LAN4)),
        "from the router: {first:?}"
    );
    // ...after which the computer fragments, and the answer gets through.
    assert!(
        big[1..].iter().flatten().any(|r| r.status.is_ok()),
        "path MTU discovery recovers: {big:?}"
    );
    assert_eq!(
        curl(&lab, &[&url("/big")]),
        (0, format!("200  {BIG_BODY_LEN}"))
    );
    assert_eq!(upload(&lab, 65_536), (0, "200  6".into()));
}

// --- DNS -----------------------------------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn dns_intercept_answers_for_every_server() {
    let lab = start(Scenario::DnsIntercept);
    let results = run_round(
        &lab,
        [
            dns(RESOLVER4, RESOLVER_NAME, DnsRecordType::A),
            dns(SILENT4, RESOLVER_NAME, DnsRecordType::A),
            dns(RESOLVER4, WWW_NAME, DnsRecordType::A),
            dns(RESOLVER6, RESOLVER_NAME, DnsRecordType::A),
        ],
    );
    assert_all_ok("dns", &results);
    // The public resolver's name for itself is the router's address...
    assert_eq!(dns_addresses(&results[0]), [ip(ROUTER_LAN4)]);
    // ...and an address with no DNS server at all answers (baseline: silence).
    assert_eq!(dns_addresses(&results[1]), [ip(ROUTER_LAN4)]);
    // Ordinary answers look normal.
    assert_eq!(dns_addresses(&results[2]), [ip(WEB4)]);
    // IPv6 DNS is not intercepted.
    assert_eq!(dns_addresses(&results[3]), [ip(RESOLVER4)]);
    assert_eq!(lab.counter(Node::Router, "dns_redirected").unwrap(), 3);
}

// --- captive portal ------------------------------------------------------------------------

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn captive_portal_redirects_until_login() {
    let lab = start(Scenario::CaptivePortal);
    assert_eq!(
        curl(&lab, &[&url("/small")]),
        (0, format!("302 {PORTAL_URL} 0")),
        "every plain HTTP request is redirected to the portal"
    );
    let results = run_round(
        &lab,
        [
            dns(RESOLVER4, WWW_NAME, DnsRecordType::A),
            tcp(WEB4, HTTPS_PORT),
            udp_echo(WEB4),
            ping(WEB4),
            udp_echo(WEB6),
        ],
    );
    assert_all_ok("DNS goes through", &results[0..1]);
    assert_eq!(dns_addresses(&results[0]), [ip(WEB4)]);
    assert_status(
        "other TCP is reset",
        &results[1],
        ProbeStatus::Error(ErrorCode::ConnectionRefused),
    );
    for r in &results[2..] {
        assert_status("the rest is dropped", r, ProbeStatus::Timeout);
    }
    assert!(lab.counter(Node::Router, "portal_blocked").unwrap() >= 4);

    lab.portal_login().expect("portal login");
    assert_eq!(curl(&lab, &[&url("/small")]), (0, "200  24".into()));
    assert_all_ok(
        "after login",
        &run_round(
            &lab,
            [
                tcp(WEB4, HTTPS_PORT),
                udp_echo(WEB4),
                ping(WEB4),
                udp_echo(WEB6),
            ],
        ),
    );
}
