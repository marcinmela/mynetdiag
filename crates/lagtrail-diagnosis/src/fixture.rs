//! The hand-written fixture of the session Lagtrail grew out of (DESIGN §2, §16; ADR 014).
//!
//! [`original_session`] builds the Quick scan report that session would have given, from a few
//! lines of description, with the real analysis functions of S07 (flow statistics, hop
//! classification, path comparison, the receive-counter verdict). The committed JSON in
//! `fixtures/` is its output; a test keeps the two equal, and S13 loads the JSON in demo mode.
//!
//! **No real data.** Every address is from a documentation range (RFC 5737), the LAN is the
//! synthetic placeholder `192.168.50.0/24`, the MAC is from RFC 7042, the AS is from the
//! documentation range (RFC 5398) and the ISP is "ExampleNet". Timestamps are fixed.
//!
//! What it reproduces:
//!
//! - about half of the flows dead, over UDP/53 (DNS), TCP/443 and ICMP echo; every flow either
//!   always or never works;
//! - DNS "losing" queries, as a symptom;
//! - ICMP to one address always lost, to the others always answered;
//! - the gateway not probed because of the macOS Local Network permission;
//! - alternating answers at the first hop (the router's ICMP rate limit) and a silent hop;
//! - the dead flow's packets getting no further than the router, and no replies reaching the
//!   network interface.
//!
//! [`original_experiment`] adds the four other runs of that session (S18, ADR 021): the same
//! fault over cable before the restart, a run that landed on a different network by mistake,
//! and the fault gone after the router restart, over Wi-Fi and over cable. The run above is its
//! second run. The other network uses the allowlisted gateway placeholder `10.44.0.1`, a second
//! RFC 7042 MAC and AS64501; its probes record no local address.
//!
//! The Wi-Fi runs (S20) carry the synthetic network names `ExampleNet-5G` (home) and
//! `Neighbour-1` (the other network), RFC 7042 access points and a good signal.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime};

use lagtrail_core::fingerprint::{
    AsOrigin, Dhcp, Fingerprint, LocalFingerprint, Lookup, PublicFingerprint, Vpn,
};
use lagtrail_core::scan::{
    Multipath, ScanOutcome, ScanReport, Series, SeriesSummary, SkipReason, StepReport, StepResult,
    StepStatus,
};
use lagtrail_core::suite::{Probe, QuickScanTargets, StepKind, Target, quick_scan_for};
use lagtrail_core::wifi::{Radio, RunWifi};
use lagtrail_platform::local::events::InterfaceRef;
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_platform::permissions::PermissionState;
use lagtrail_platform::wifi::{Band, Standard};
use lagtrail_probe::direction::{
    CounterUnit, RxMeasurement, RxVerdict, RxWindow, WindowKind, analyze_rx, infer_direction,
};
use lagtrail_probe::flow::{Attempt, FlowGroup, FlowTestReport};
use lagtrail_probe::trace::{
    DeadFlowPath, HopAnswer, HopRecord, HopSample, PathTrace, analyze, compare_paths,
};
use lagtrail_probe::{
    DnsAnswer, DnsRecordType, ProbeKind, ProbeResult, ProbeSpec, ProbeStatus, Reply,
};

use crate::experiments::{Change, Experiment, ExperimentRun};

/// The path from home, hop by hop: the home router, two routers of the ISP, a silent hop, a
/// transit router, then the destination.
const HOPS: [Option<Ipv4Addr>; 5] = [
    Some(Ipv4Addr::new(192, 168, 50, 1)),
    Some(Ipv4Addr::new(198, 51, 100, 1)),
    Some(Ipv4Addr::new(198, 51, 100, 9)),
    None,
    Some(Ipv4Addr::new(203, 0, 113, 1)),
];

/// The path from the other network: its router, another provider's routers, the same transit
/// router.
const OTHER_HOPS: [Option<Ipv4Addr>; 5] = [
    Some(Ipv4Addr::new(10, 44, 0, 1)),
    Some(Ipv4Addr::new(198, 51, 100, 200)),
    Some(Ipv4Addr::new(198, 51, 100, 209)),
    None,
    Some(Ipv4Addr::new(203, 0, 113, 1)),
];

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

/// The scan's targets: three public resolvers, in the documentation range.
pub fn targets() -> QuickScanTargets {
    QuickScanTargets {
        primary: v4(192, 0, 2, 53),
        others: [v4(192, 0, 2, 54), v4(192, 0, 2, 55)],
        dns_name: "example.com".into(),
    }
}

/// 2026-12-01 09:00:00 UTC.
fn epoch() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_115_600)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// What every probe result of one run shares: when the run started and the computer's address
/// (none on the other network, whose LAN has no documentation placeholder).
#[derive(Clone, Copy)]
struct Ctx {
    started: SystemTime,
    client: Option<IpAddr>,
}

fn result(
    ctx: Ctx,
    spec: &ProbeSpec,
    status: ProbeStatus,
    rtt: Option<Duration>,
    reply: Option<Reply>,
    port: u16,
) -> ProbeResult {
    ProbeResult {
        protocol: spec.kind.protocol(),
        status,
        started_at: ctx.started,
        queued: Duration::ZERO,
        rtt,
        elapsed: rtt.unwrap_or(spec.timeout),
        local_addr: ctx.client.map(|a| SocketAddr::new(a, port)),
        reply,
        icmp: None,
        late: None,
        stale_replies: 0,
        watchdog_fired: false,
    }
}

fn answered(ctx: Ctx, spec: &ProbeSpec, rtt_ms: u64, port: u16) -> ProbeResult {
    let reply = match &spec.kind {
        ProbeKind::IcmpEcho { payload_len } => Reply::IcmpEcho {
            from: spec.target,
            bytes: usize::from(*payload_len) + 8,
        },
        ProbeKind::TcpConnect { .. } => Reply::TcpConnected,
        ProbeKind::Dns { .. } => Reply::Dns(DnsAnswer {
            rcode: 0,
            authoritative: false,
            truncated: false,
            recursion_available: true,
            answer_count: 1,
            addresses: vec![v4(192, 0, 2, 80)],
            txt: Vec::new(),
            bytes: 45,
        }),
        ProbeKind::Udp { .. } => Reply::Udp { bytes: 16 },
    };
    result(
        ctx,
        spec,
        ProbeStatus::Ok,
        Some(ms(rtt_ms)),
        Some(reply),
        port,
    )
}

fn lost(ctx: Ctx, spec: &ProbeSpec, port: u16) -> ProbeResult {
    result(ctx, spec, ProbeStatus::Timeout, None, None, port)
}

/// A series: `pattern[i]` says whether probe `i` was answered; each probe has its own source
/// port (or echo identifier), so the losses follow the flows.
fn series(ctx: Ctx, target: IpAddr, probe: &Probe, pattern: &[bool], first_port: u16) -> Series {
    let spec = probe.spec(target, ms(1000), Duration::ZERO);
    let results: Vec<ProbeResult> = pattern
        .iter()
        .enumerate()
        .map(|(i, ok)| {
            let port = first_port + i as u16;
            if *ok {
                answered(ctx, &spec, 18 + (i as u64 % 4) * 3, port)
            } else {
                lost(ctx, &spec, port)
            }
        })
        .collect();
    Series {
        target,
        summary: SeriesSummary::from_results(&results),
        results,
    }
}

fn pattern(s: &str) -> Vec<bool> {
    s.chars().map(|c| c == 'o').collect()
}

/// The flow test: `dead[g]` lists the dead flows of group `g`; every flow is consistent.
fn flow_test(groups: &[FlowGroup], dead: &[&[usize]], repetitions: usize) -> FlowTestReport {
    let attempts = groups
        .iter()
        .zip(dead)
        .map(|(g, dead)| {
            (0..g.source_ports.len())
                .map(|i| {
                    let a = if dead.contains(&i) {
                        Attempt::Lost
                    } else {
                        Attempt::Answered
                    };
                    vec![a; repetitions]
                })
                .collect()
        })
        .collect();
    FlowTestReport::from_attempts(groups, attempts)
}

/// One sweep along `hops`. `answers(ttl, round)` says whether the probe was answered; the
/// destination sits one hop past the last of `hops`.
fn sweep(
    hops: &[Option<Ipv4Addr>],
    flow: ProbeSpec,
    rounds: u16,
    reach: usize,
    answers: impl Fn(usize, u16) -> bool,
) -> PathTrace {
    let destination_ttl = hops.len() + 1;
    let last_ttl = if reach >= destination_ttl {
        destination_ttl
    } else {
        reach + 2
    };
    let hops: Vec<HopRecord> = (1..=last_ttl)
        .map(|ttl| {
            let samples = (0..rounds)
                .map(|round| {
                    let answer = if ttl > reach || !answers(ttl, round) {
                        HopAnswer::NoAnswer
                    } else if ttl == destination_ttl {
                        HopAnswer::Destination
                    } else {
                        match hops[ttl - 1] {
                            Some(router) => HopAnswer::Hop(Some(IpAddr::V4(router))),
                            None => HopAnswer::NoAnswer,
                        }
                    };
                    let rtt = answer
                        .answered()
                        .then(|| ms(2 + 4 * ttl as u64 + u64::from(round % 3)));
                    HopSample { round, answer, rtt }
                })
                .collect();
            HopRecord {
                ttl: ttl as u8,
                samples,
            }
        })
        .collect();
    let analysis = analyze(&hops);
    PathTrace {
        flow,
        hops,
        rounds,
        stopped: None,
        cancelled: false,
        analysis,
    }
}

/// The router answers every other probe (its ICMP rate limit); everything else answers.
fn rate_limited_router(ttl: usize, round: u16) -> bool {
    ttl != 1 || round.is_multiple_of(2)
}

/// A network the fixture's computer can be on.
struct Net {
    gateway: Ipv4Addr,
    gateway_mac: &'static str,
    dns_servers: &'static [Ipv4Addr],
    public_address: Ipv4Addr,
    asn: u32,
    prefix: &'static str,
    name: &'static str,
    hops: &'static [Option<Ipv4Addr>; 5],
    /// The Wi-Fi network's name and access point (S20), for runs over Wi-Fi.
    ssid: &'static str,
    bssid: &'static str,
}

/// The home network: the router of the original session, its provider ExampleNet (AS64500).
const HOME: Net = Net {
    gateway: Ipv4Addr::new(192, 168, 50, 1),
    gateway_mac: "00:00:5e:00:53:01",
    dns_servers: &[Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)],
    public_address: Ipv4Addr::new(203, 0, 113, 45),
    asn: 64500,
    prefix: "203.0.113.0/24",
    name: "ExampleNet",
    hops: &HOPS,
    ssid: "ExampleNet-5G",
    bssid: "00:00:5e:00:53:10",
};

/// The network the computer joined by mistake: another router (the allowlisted placeholder
/// gateway), which is also its DNS server, behind another provider (AS64501).
const OTHER: Net = Net {
    gateway: Ipv4Addr::new(10, 44, 0, 1),
    gateway_mac: "00:00:5e:00:53:02",
    dns_servers: &[Ipv4Addr::new(10, 44, 0, 1)],
    public_address: Ipv4Addr::new(198, 51, 100, 77),
    asn: 64501,
    prefix: "198.51.100.0/24",
    name: "ExampleMobile",
    hops: &OTHER_HOPS,
    ssid: "Neighbour-1",
    bssid: "00:00:5e:00:53:20",
};

/// The fault of the original session: which flows of each flow test group are dead
/// (DNS, TCP 443, ICMP) and which queries of the DNS series are lost. The ICMP flow 0 and the
/// DNS flow 1 stay alive, so the traceroutes run over live flows, and the DNS flow 0 is dead,
/// so the dead-flow path compares it with flow 1.
struct Fault {
    dead: [&'static [usize]; 3],
    system_dns: [&'static str; 2],
    tcp: &'static str,
    public_dns: [&'static str; 2],
}

/// One run of the session.
struct RunSpec {
    /// Seconds after [`epoch`].
    offset: i64,
    duration: u64,
    interface: (&'static str, InterfaceKind),
    /// The computer's address on the network, if recorded.
    client: Option<Ipv4Addr>,
    net: &'static Net,
    fault: Option<Fault>,
}

/// Run B of the experiment, the one S10 described: Wi-Fi, the fault present.
const RUN_B: RunSpec = RunSpec {
    offset: 0,
    duration: 97,
    interface: ("en0", InterfaceKind::WiFi),
    client: Some(Ipv4Addr::new(192, 168, 50, 23)),
    net: &HOME,
    fault: Some(Fault {
        dead: [&[0, 2, 3, 6, 9], &[1, 4, 5, 8], &[1, 3, 4, 7, 9]],
        system_dns: ["ooxox", "xoxxo"],
        tcp: "oxoox",
        public_dns: ["xooxo", "oxxoo"],
    }),
};

/// The Quick scan report of the original session.
pub fn original_session() -> ScanReport {
    build(&RUN_B)
}

/// A Quick scan over a weak Wi-Fi signal (S20, ADR 025): the home network after the router
/// restart (no fault on the path), the Local Network permission granted, the computer far from
/// the router. Four of the ten pings to the router are lost, the RSSI is −80 dBm at a noise
/// floor of −90 dBm. The diagnosis must find loss to the router, placed on the radio.
pub fn weak_wifi_session() -> ScanReport {
    let mut report = build(&RunSpec {
        offset: 3600,
        duration: 71,
        interface: ("en0", InterfaceKind::WiFi),
        client: Some(Ipv4Addr::new(192, 168, 50, 23)),
        net: &HOME,
        fault: None,
    });
    if let Some(f) = &mut report.fingerprint {
        f.local.local_network = PermissionState::Granted;
    }
    let ctx = Ctx {
        started: report.started_at,
        client: Some(v4(192, 168, 50, 23)),
    };
    let gateway = IpAddr::V4(HOME.gateway);
    // Round trips over a weak radio: retries make them uneven; `None` is lost.
    let rtts = [
        Some(7),
        None,
        Some(12),
        None,
        Some(9),
        Some(15),
        None,
        Some(6),
        None,
        Some(11),
    ];
    for step in &mut report.steps {
        if let StepKind::Series {
            target: Target::Gateway,
            probe,
            ..
        } = &step.step.kind
        {
            let spec = probe.spec(gateway, ms(1000), Duration::ZERO);
            let results: Vec<ProbeResult> = rtts
                .iter()
                .map(|rtt| match rtt {
                    Some(rtt) => answered(ctx, &spec, *rtt, 0),
                    None => lost(ctx, &spec, 0),
                })
                .map(|mut r| {
                    // One echo identifier for the whole series, as the real ping uses.
                    r.local_addr = None;
                    r
                })
                .collect();
            step.status = StepStatus::Done;
            step.result = Some(StepResult::Series {
                series: vec![Series {
                    target: gateway,
                    summary: SeriesSummary::from_results(&results),
                    results,
                }],
            });
        }
    }
    let weak = Radio {
        rssi_dbm: Some(-79),
        noise_dbm: Some(-90),
        tx_rate_mbps: Some(58.5),
        channel: Some(36),
        band: Some(Band::Ghz5),
        channel_width_mhz: Some(80),
        standard: Some(Standard::Wifi6),
    };
    report.wifi = Some(RunWifi {
        start: weak,
        end: Some(Radio {
            rssi_dbm: Some(-80),
            tx_rate_mbps: Some(43.3),
            ..weak
        }),
        roamed: Some(false),
    });
    report
}

/// The five runs of the original session's experiment (DESIGN §16, PLAN.md S18): cable, Wi-Fi,
/// a different network by mistake, the router restart (then Wi-Fi), cable.
pub fn original_experiment() -> Experiment {
    let home_cable = ("en5", InterfaceKind::Ethernet);
    let home_wifi = ("en0", InterfaceKind::WiFi);
    let cable_address = Some(Ipv4Addr::new(192, 168, 50, 24));
    let runs = [
        // A: the fault over cable, the first run.
        (
            Change::Baseline,
            RunSpec {
                offset: -600,
                duration: 101,
                interface: home_cable,
                client: cable_address,
                net: &HOME,
                fault: Some(Fault {
                    dead: [&[0, 3, 5, 6, 8], &[2, 4, 7, 9], &[2, 3, 5, 8, 9]],
                    system_dns: ["oxoxo", "xooxx"],
                    tcp: "ooxxo",
                    public_dns: ["xoxoo", "ooxxo"],
                }),
            },
        ),
        // B: the same fault over Wi-Fi (the S10 run).
        (Change::ToWifi, RUN_B),
        // C: run again without a change, but the computer had joined another network.
        (
            Change::Repeat,
            RunSpec {
                offset: 600,
                duration: 64,
                interface: home_wifi,
                client: None,
                net: &OTHER,
                fault: None,
            },
        ),
        // D: back home over Wi-Fi after the router restart: the fault is gone.
        (
            Change::RouterRestart,
            RunSpec {
                offset: 1500,
                duration: 66,
                interface: home_wifi,
                client: Some(Ipv4Addr::new(192, 168, 50, 23)),
                net: &HOME,
                fault: None,
            },
        ),
        // E: over cable again: still gone.
        (
            Change::ToCable,
            RunSpec {
                offset: 1800,
                duration: 63,
                interface: home_cable,
                client: cable_address,
                net: &HOME,
                fault: None,
            },
        ),
    ];
    Experiment {
        name: "Lost DNS".into(),
        runs: runs
            .into_iter()
            .map(|(change, spec)| ExperimentRun {
                change,
                report: build(&spec),
            })
            .collect(),
    }
}

/// The Quick scan report of one run.
fn build(run: &RunSpec) -> ScanReport {
    let started = if run.offset < 0 {
        epoch() - Duration::from_secs(run.offset.unsigned_abs())
    } else {
        epoch() + Duration::from_secs(run.offset.unsigned_abs())
    };
    if let Some(f) = &run.fault {
        // The traceroutes run over the DNS flow 1 and the ICMP flow 0; the dead-flow path takes
        // the DNS flow 0 as its dead flow.
        assert!(f.dead[0].contains(&0) && !f.dead[0].contains(&1) && !f.dead[2].contains(&0));
    }
    let ctx = Ctx {
        started,
        client: run.client.map(IpAddr::V4),
    };
    let net = run.net;
    let targets = targets();
    let primary = targets.primary;
    let second = targets.others[0];
    // The session ran on macOS, so the ICMP flow group is there on every platform.
    let suite = quick_scan_for(&targets, true);
    let gateway = IpAddr::V4(net.gateway);
    let dns_servers: Vec<IpAddr> = net.dns_servers.iter().map(|a| IpAddr::V4(*a)).collect();
    let dns = Probe::Dns {
        name: targets.dns_name.clone(),
        record_type: DnsRecordType::A,
    };

    let wifi = run.interface.1 == InterfaceKind::WiFi;
    let fingerprint = Fingerprint {
        local: LocalFingerprint {
            interface: Some(InterfaceRef {
                name: run.interface.0.into(),
                kind: run.interface.1,
            }),
            gateways: vec![gateway],
            gateway_mac: Some(net.gateway_mac.into()),
            dhcp: Dhcp::Server { address: gateway },
            dns_servers: dns_servers.iter().map(ToString::to_string).collect(),
            vpn: Some(Vpn {
                active: false,
                full_tunnel: false,
            }),
            proxy: Some(false),
            local_network: PermissionState::Denied,
            ssids: wifi.then(|| net.ssid.to_owned()).into_iter().collect(),
            bssid: wifi.then(|| net.bssid.to_owned()),
        },
        public: PublicFingerprint {
            address: Lookup::Found {
                value: IpAddr::V4(net.public_address),
            },
            origin: Lookup::Found {
                value: AsOrigin {
                    asn: net.asn,
                    other_asns: Vec::new(),
                    prefix: net.prefix.into(),
                    country: "ZZ".into(),
                    registry: "example".into(),
                    name: Some(net.name.into()),
                },
            },
            first_public_hop: net.hops[1].map(IpAddr::V4),
        },
    };

    let mut steps: Vec<StepReport> = Vec::new();
    for step in suite.stages.iter().flat_map(|s| &s.steps) {
        let (status, result) = match &step.kind {
            // Not in the Quick scan the fixtures describe.
            StepKind::DnsChecks { .. } | StepKind::NetChecks { .. } => {
                (StepStatus::Skipped(SkipReason::NotReached), None)
            }
            StepKind::Series {
                target: Target::Gateway,
                ..
            } => (StepStatus::Skipped(SkipReason::LocalNetworkBlocked), None),
            StepKind::Series {
                target: Target::SystemDns,
                probe,
                ..
            } => {
                // With the fault, DNS "loses" queries: each query has its own source port,
                // about half are dead.
                let series = dns_servers
                    .iter()
                    .enumerate()
                    .map(|(i, server)| {
                        let p = run.fault.as_ref().map_or("ooooo", |f| f.system_dns[i]);
                        series(ctx, *server, probe, &pattern(p), 50_101 + 10 * i as u16)
                    })
                    .collect();
                (StepStatus::Done, Some(StepResult::Series { series }))
            }
            StepKind::Series {
                target: Target::Address { address },
                probe,
                ..
            } => {
                let p = match (probe, *address, &run.fault) {
                    // ICMP: one echo identifier per address, so with the fault one address is
                    // always lost.
                    (Probe::IcmpEcho, a, Some(_)) if a == second => "xxxxxxxxxx",
                    (Probe::IcmpEcho, _, _) => "oooooooooo",
                    (Probe::TcpConnect { .. }, _, Some(f)) => f.tcp,
                    (Probe::Dns { .. }, a, Some(f)) if a == primary => f.public_dns[0],
                    (Probe::Dns { .. }, _, Some(f)) => f.public_dns[1],
                    (_, _, None) => "ooooo",
                };
                let series = vec![series(ctx, *address, probe, &pattern(p), 50_201)];
                (StepStatus::Done, Some(StepResult::Series { series }))
            }
            StepKind::FlowTest {
                groups,
                flows,
                repetitions,
                timeout,
                late_window,
            } => {
                let flow_groups: Vec<FlowGroup> = groups
                    .iter()
                    .enumerate()
                    .map(|(g, decl)| {
                        let first = 49_152 + 100 * g as u16;
                        FlowGroup {
                            template: decl.probe.spec(decl.targets[0], *timeout, *late_window),
                            source_ports: (first..first + *flows).collect(),
                            targets: if decl.targets.len() > 1 {
                                decl.targets.clone()
                            } else {
                                Vec::new()
                            },
                        }
                    })
                    .collect();
                let none: [&[usize]; 3] = [&[], &[], &[]];
                let dead = run.fault.as_ref().map_or(none, |f| f.dead);
                let report = flow_test(
                    &flow_groups,
                    &dead[..flow_groups.len()],
                    usize::from(*repetitions),
                );
                (StepStatus::Done, Some(StepResult::FlowTest { report }))
            }
            StepKind::Trace {
                target: Target::Address { address },
                probe,
                rounds,
                ..
            } => {
                // Over live flows: the ICMP flow 0 and the DNS flow 1 of the flow test.
                let port = match probe {
                    Probe::IcmpEcho => 49_352,
                    _ => 49_153,
                };
                let spec = probe
                    .spec(*address, ms(1000), ms(500))
                    .with_source_port(port);
                let trace = sweep(
                    net.hops,
                    spec,
                    *rounds,
                    net.hops.len() + 1,
                    rate_limited_router,
                );
                (StepStatus::Done, Some(StepResult::Trace { trace }))
            }
            StepKind::Trace { .. } => unreachable!("the Quick scan traces fixed addresses"),
            StepKind::DeadFlowPath { .. } if run.fault.is_none() => {
                (StepStatus::Skipped(SkipReason::NoDeadFlows), None)
            }
            StepKind::DeadFlowPath { .. } => {
                // The dead DNS flow 0 next to the live DNS flow 1: the dead one gets no answer
                // past the router.
                let dead = dns
                    .spec(primary, ms(1000), ms(500))
                    .with_source_port(49_152);
                let alive = dns
                    .spec(primary, ms(1000), ms(500))
                    .with_source_port(49_153);
                let dead = sweep(net.hops, dead, 3, 1, rate_limited_router);
                let alive = sweep(net.hops, alive, 3, net.hops.len() + 1, rate_limited_router);
                let comparison = compare_paths(&dead.analysis, &alive.analysis);
                let path = DeadFlowPath {
                    dead,
                    alive,
                    comparison,
                };
                (
                    StepStatus::Done,
                    Some(StepResult::DeadFlowPath { group: 0, path }),
                )
            }
            StepKind::LossDirection if run.fault.is_none() => {
                (StepStatus::Skipped(SkipReason::NoDeadFlows), None)
            }
            StepKind::LossDirection => {
                // Packets: about 20 per window of background traffic; live flows add one per
                // answer, dead flows nothing.
                let kinds = [WindowKind::Idle, WindowKind::Dead, WindowKind::Good];
                let background = [19, 22, 20, 21, 18, 23, 20, 19, 22];
                let windows: Vec<RxWindow> = background
                    .iter()
                    .enumerate()
                    .map(|(i, bg)| {
                        let kind = kinds[i % 3];
                        let (sent, answered) = match kind {
                            WindowKind::Idle => (0, 0),
                            WindowKind::Dead => (25, 0),
                            WindowKind::Good => (25, 25),
                        };
                        RxWindow {
                            kind,
                            growth: bg + u64::from(answered),
                            sent,
                            answered,
                            duration: ms(2000),
                        }
                    })
                    .collect();
                let analysis = analyze_rx(&windows, Some(CounterUnit::Packets));
                let comparison = steps.iter().find_map(|s| match &s.result {
                    Some(StepResult::DeadFlowPath { path, .. }) => Some(path.comparison.clone()),
                    _ => None,
                });
                let direction = infer_direction(analysis.verdict, comparison.as_ref());
                debug_assert_eq!(analysis.verdict, RxVerdict::NoRepliesReachInterface);
                let measurement = RxMeasurement { windows, analysis };
                (
                    StepStatus::Done,
                    Some(StepResult::LossDirection {
                        group: 0,
                        measurement,
                        direction,
                    }),
                )
            }
        };
        steps.push(StepReport {
            step: step.clone(),
            status,
            result,
        });
    }
    ScanReport {
        suite: suite.id,
        started_at: started,
        duration: Duration::from_secs(run.duration),
        outcome: ScanOutcome::Completed,
        fingerprint: Some(fingerprint),
        steps,
        multipath: vec![Multipath {
            destination: primary,
            sweeps: 4,
            ttls: Vec::new(),
        }],
        watchdog_overruns: Some(0),
        // A good signal on every Wi-Fi run: the radio is not what the session was about.
        wifi: wifi.then(|| {
            let radio = Radio {
                rssi_dbm: Some(-58),
                noise_dbm: Some(-92),
                tx_rate_mbps: Some(866.7),
                channel: Some(36),
                band: Some(Band::Ghz5),
                channel_width_mhz: Some(80),
                standard: Some(Standard::Wifi6),
            };
            RunWifi {
                start: radio,
                end: Some(Radio {
                    rssi_dbm: Some(-60),
                    ..radio
                }),
                roamed: Some(false),
            }
        }),
    }
}

// --- Speed tests (S22, ADR 027) -----------------------------------------------------------------

/// The speed tests of the load rules' fixtures (`fixtures/speed-tests.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoadScenario {
    /// A line with smart queueing: 6 ms more under load.
    Clean,
    /// A deep queue on the uplink: the download adds 15 ms, the upload 380 ms (grade D).
    BloatedUpload,
    /// Latency grows by 90 ms and one probe in ten is lost, only under load.
    LossUnderLoad,
    /// ICMP and TCP probes unanswered: speeds without a grade.
    Unanswered,
}

impl LoadScenario {
    pub const ALL: [LoadScenario; 4] = [
        LoadScenario::Clean,
        LoadScenario::BloatedUpload,
        LoadScenario::LossUnderLoad,
        LoadScenario::Unanswered,
    ];
}

/// A speed test of `scenario`, built from a few numbers with the real statistics and grading of
/// `lagtrail_core::speed`. Documentation addresses only; fixed times.
pub fn speed_report(scenario: LoadScenario) -> lagtrail_core::speed::SpeedReport {
    use lagtrail_core::speed::grade::{self, LatencyStats};
    use lagtrail_core::speed::run::{
        LatencyProtocol, LatencySample, Outcome, Phase, PhaseReport, ServerReport, SpeedReport,
    };
    use lagtrail_probe::speed::{Direction, RatePoint, StopReason, TransferResult};

    // (idle ms, download ms, upload ms, every n-th loaded probe lost, all unanswered)
    let (idle_ms, down_ms, up_ms, lose_every, silent) = match scenario {
        LoadScenario::Clean => (14.0, 20.0, 19.0, 0, false),
        LoadScenario::BloatedUpload => (14.0, 29.0, 394.0, 0, false),
        LoadScenario::LossUnderLoad => (14.0, 104.0, 60.0, 10, false),
        LoadScenario::Unanswered => (0.0, 0.0, 0.0, 0, true),
    };
    // A little deterministic spread around each level.
    let wobble = |i: u32| f64::from(i % 5) * 0.4 - 0.8;
    let series = |phase: Phase, n: u32, level: f64, lose: u32| -> Vec<LatencySample> {
        (0..n)
            .map(|i| LatencySample {
                phase,
                at_ms: i * 100,
                rtt_ms: (!silent && !(lose > 0 && i % lose == lose - 1))
                    .then(|| ((level + wobble(i)) * 10.0).round() / 10.0),
            })
            .collect()
    };
    let idle = series(Phase::Idle, 20, idle_ms, 0);
    let idle_stats = LatencyStats::from_samples(&idle.iter().map(|s| s.rtt_ms).collect::<Vec<_>>());
    let phase = |direction: Direction, level: f64, mbps: f64| {
        let samples = series(direction.into(), 60, level, lose_every);
        let stats =
            LatencyStats::from_samples(&samples.iter().map(|s| s.rtt_ms).collect::<Vec<_>>());
        let increase = grade::increase(&idle_stats, &stats);
        let bps = mbps * 1e6;
        let transfer = TransferResult {
            direction,
            stop: StopReason::Completed,
            error: None,
            streams: 1,
            connect: Some(Duration::from_millis(42)),
            elapsed: Duration::from_secs(10),
            bytes: (bps / 8.0 * 10.0) as u64,
            client_bps: Some(bps),
            server_bps: None,
            server_tcp: None,
            timeline: (1..=10)
                .map(|i| RatePoint {
                    at_ms: i * 1000,
                    bps,
                })
                .collect(),
        };
        let report = PhaseReport {
            bps: Some(bps),
            grade: increase.map(|i| grade::grade(i, stats.loss())),
            transfer,
            latency: stats,
            increase_ms: increase,
        };
        (report, samples)
    };
    let (download, down_samples) = phase(Direction::Download, down_ms, 95.0);
    let (upload, up_samples) = phase(Direction::Upload, up_ms, 19.0);
    let worst = [&download, &upload]
        .into_iter()
        .filter_map(|p| Some((p.increase_ms?, p.grade?)))
        .max_by(|a, b| a.1.cmp(&b.1).then(a.0.total_cmp(&b.0)));
    let loaded: Vec<Option<f64>> = down_samples
        .iter()
        .chain(&up_samples)
        .map(|s| s.rtt_ms)
        .collect();
    let loaded = LatencyStats::from_samples(&loaded);
    let mut samples = idle;
    samples.extend(down_samples);
    samples.extend(up_samples);
    SpeedReport {
        started_at: 1_765_000_000_000,
        duration_ms: 24_600,
        server: ServerReport {
            kind: "ndt7".into(),
            machine: Some("ndt.example.com".into()),
        },
        latency_target: "192.0.2.10".into(),
        latency_protocol: LatencyProtocol::Icmp,
        idle: idle_stats,
        bytes: download.transfer.bytes + upload.transfer.bytes,
        download: Some(download),
        upload: Some(upload),
        increase_ms: worst.map(|w| w.0),
        grade: worst.map(|w| w.1),
        rpm: (loaded.sent - loaded.lost >= grade::MIN_ANSWERED)
            .then_some(loaded.p50_ms)
            .flatten()
            .and_then(grade::rpm),
        outcome: Outcome::Completed,
        failure: None,
        samples,
    }
}

/// Every scenario's report, for the committed file.
pub fn speed_reports() -> Vec<(LoadScenario, lagtrail_core::speed::SpeedReport)> {
    LoadScenario::ALL
        .iter()
        .map(|s| (*s, speed_report(*s)))
        .collect()
}
