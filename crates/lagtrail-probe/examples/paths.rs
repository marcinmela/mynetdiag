//! S07 check on a real connection: flow test, traceroute, MTR, dead-flow path and loss
//! direction, as the library runs them (ADR 011).
//!
//! ```text
//! cargo run -p lagtrail-probe --example paths -- [--flows 12] [--reps 6] [--mtr-rounds 10]
//! ```
//!
//! Prints **only verdicts and counts**: no addresses, hop addresses, ports or interface names,
//! so the output can go into a pull request. Targets are fixed to the public resolvers 1.1.1.1,
//! 8.8.8.8 (ICMP flows only) and 9.9.9.9 (DESIGN §15). A default run sends about 450 packets over about 2 minutes:
//! 216 for the flow test, the traceroutes and the MTR, and about 160 for the loss-direction
//! check (which, without dead flows, runs as a calibration on two sets of live flows).
//!
//! This is a developer tool: its English output is not translated (like `xtask`).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use lagtrail_platform::local::{counters, interfaces};
use lagtrail_probe::direction::{self, DirectionConfig, RxCounter, RxReading};
use lagtrail_probe::flow::{self, FlowGroup, FlowTestConfig, FlowVerdict, GroupReport};
use lagtrail_probe::trace::{self, HopPacer, HopVerdict, PathTrace, TraceConfig};
use lagtrail_probe::{CancellationToken, DnsRecordType, ProbeSpec, Prober};

const CLOUDFLARE: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD9: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));

struct Args {
    flows: usize,
    reps: u16,
    mtr_rounds: u16,
}

fn args() -> Args {
    let mut a = Args {
        flows: 12,
        reps: 6,
        mtr_rounds: 10,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().and_then(|v| v.parse::<usize>().ok());
        match (flag.as_str(), value) {
            ("--flows", Some(v)) => a.flows = v.clamp(4, 16),
            ("--reps", Some(v)) => a.reps = v.clamp(3, 8) as u16,
            ("--mtr-rounds", Some(v)) => a.mtr_rounds = v.clamp(3, 30) as u16,
            _ => {
                eprintln!("usage: paths [--flows 4..16] [--reps 3..8] [--mtr-rounds 3..30]");
                std::process::exit(2);
            }
        }
    }
    a
}

/// Receive counters of the default route's interface, from `lagtrail-platform` (S06).
struct PlatformCounter {
    interface: String,
}

impl RxCounter for PlatformCounter {
    fn read(&mut self) -> Option<RxReading> {
        let (_, _, raw) = interfaces::read();
        let all = counters::read(&raw).ok()?;
        let c = all.into_iter().find(|c| c.interface == self.interface)?;
        Some(RxReading {
            packets: c.rx_packets,
            bytes: c.rx_bytes,
        })
    }
}

fn label(t: &ProbeSpec) -> &'static str {
    match t.kind {
        lagtrail_probe::ProbeKind::Dns { .. } => "dns/udp 53",
        lagtrail_probe::ProbeKind::TcpConnect { .. } => "tcp 443",
        lagtrail_probe::ProbeKind::IcmpEcho { .. } => "icmp echo",
        lagtrail_probe::ProbeKind::Udp { .. } => "udp",
    }
}

fn print_group(name: &str, g: &GroupReport) {
    let s = &g.stats;
    let late: usize = g.flows.iter().map(|f| f.late()).sum();
    let not_measured: usize = g
        .flows
        .iter()
        .map(|f| f.attempts.iter().filter(|a| a.works().is_none()).count())
        .sum();
    println!(
        "  {name:<10} verdict={:?} flows={} alive={} dead={} mixed={} insufficient={} \
         attempts={} failed={} late={late} not_measured={not_measured} consistency={} \
         dead_share={} p={}",
        s.verdict,
        s.flows,
        s.alive,
        s.dead,
        s.mixed,
        s.insufficient,
        s.attempts,
        s.failed,
        pct(s.consistency),
        pct(s.dead_share),
        s.p_value.map_or("-".into(), |p| format!("{p:.3e}")),
    );
}

fn pct(v: Option<f64>) -> String {
    v.map_or("-".into(), |v| format!("{:.0}%", v * 100.0))
}

fn print_path(name: &str, t: &PathTrace) {
    let a = &t.analysis;
    let count = |v: HopVerdict| a.hops.iter().filter(|h| h.verdict == v).count();
    println!(
        "  {name:<16} rounds={} stopped={:?} destination_reached={} hops_to_destination={} \
         responding={} silent={} rate_limited={} lossy={} inconclusive={} beyond_reach={} \
         alternating={} multipath_ttls={} destination_loss={} loss_from_ttl={}",
        t.rounds,
        t.stopped,
        a.destination_ttl.is_some(),
        a.destination_ttl.map_or("-".into(), |d| d.to_string()),
        count(HopVerdict::Responding),
        count(HopVerdict::Silent),
        count(HopVerdict::RateLimited),
        count(HopVerdict::Lossy),
        count(HopVerdict::Inconclusive),
        count(HopVerdict::BeyondReach),
        a.hops.iter().filter(|h| h.alternating).count(),
        a.multipath_ttls.len(),
        pct(a.destination_loss),
        a.loss_from_ttl.map_or("-".into(), |t| t.to_string()),
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args = args();
    let prober = Prober::default();
    let cancel = CancellationToken::new();
    let pacer = HopPacer::default();

    // D3: flow test.
    let templates = vec![
        ProbeSpec::dns(CLOUDFLARE, "example.com", DnsRecordType::A)
            .with_late_window(Duration::from_secs(1)),
        ProbeSpec::tcp_connect(CLOUDFLARE, 443).with_late_window(Duration::from_secs(1)),
        ProbeSpec::icmp_echo(QUAD9).with_late_window(Duration::from_secs(1)),
    ];
    let mut groups = FlowGroup::plan(templates, args.flows).expect("free source ports");
    // ICMP to several addresses (D3): the flows take the three resolvers in turn.
    groups[2].targets = vec![CLOUDFLARE, GOOGLE, QUAD9];
    let config = FlowTestConfig {
        repetitions: args.reps,
        ..FlowTestConfig::default()
    };
    let report = flow::run(&prober, &groups, &config, &cancel)
        .await
        .expect("valid flow test");
    println!(
        "flow test (D3): {} flows x {} reps per group",
        args.flows, args.reps
    );
    for g in &report.groups {
        print_group(label(&g.template), g);
    }
    let o = &report.overall;
    println!(
        "  overall    verdict={:?} flow_dependent_groups={} dead={}/{} consistency={} p={}",
        o.verdict,
        report.flow_dependent_groups,
        o.dead,
        o.flows,
        pct(o.consistency),
        o.p_value.map_or("-".into(), |p| format!("{p:.3e}")),
    );

    // D1, D2: traceroute and MTR over fixed flows.
    println!("paths (D1, D2):");
    let dns = ProbeSpec::dns(CLOUDFLARE, "example.com", DnsRecordType::A);
    let tc = TraceConfig::default();
    let t = trace::traceroute(&prober, &dns, &tc, &pacer, &cancel).await;
    print_path("traceroute dns", &t);
    let icmp = ProbeSpec::icmp_echo(QUAD9);
    let t = trace::traceroute(&prober, &icmp, &tc, &pacer, &cancel).await;
    print_path("traceroute icmp", &t);
    let mtr_config = TraceConfig {
        rounds: args.mtr_rounds,
        ..tc
    };
    let t = trace::mtr(&prober, &dns, &mtr_config, &pacer, &cancel, |_| {}).await;
    print_path("mtr dns", &t);

    // D4, D5: dead-flow path and loss direction, on the first group with dead and live flows.
    let interface = interfaces::read().1.map(|d| d.interface);
    let mut counter = interface.map(|interface| PlatformCounter { interface });
    let with_dead = report.groups.iter().find(|g| {
        !g.specs(FlowVerdict::Dead).is_empty() && !g.specs(FlowVerdict::Alive).is_empty()
    });
    match with_dead {
        Some(g) => {
            let (dead, alive) = (g.specs(FlowVerdict::Dead), g.specs(FlowVerdict::Alive));
            let path =
                trace::dead_flow_path(&prober, &dead[0], &alive[0], &tc, &pacer, &cancel).await;
            let c = &path.comparison;
            println!(
                "dead-flow path (D4, {}): dead_reaches_destination={} stops_after_ttl={} \
                 reaches_last_hop={} divergent_ttls={}",
                label(&g.template),
                c.dead_reaches_destination,
                c.stops_after.map_or("-".into(), |t| t.to_string()),
                c.reaches_last_hop,
                c.divergent_ttls.len(),
            );
            let rx = match counter.as_mut() {
                Some(counter) => {
                    direction::measure(
                        &prober,
                        counter,
                        &dead,
                        &alive,
                        &DirectionConfig::default(),
                        &cancel,
                    )
                    .await
                    .analysis
                }
                None => direction::analyze_rx(&[], None),
            };
            println!(
                "loss direction (D5): counters={:?} direction={:?} noise={:.1} good_excess={:.1} \
                 dead_excess={:.1} ratio={}",
                rx.verdict,
                direction::infer_direction(rx.verdict, Some(c)),
                rx.noise,
                rx.good_excess,
                rx.dead_excess,
                rx.ratio.map_or("-".into(), |r| format!("{r:.2}")),
            );
        }
        None => {
            println!("dead-flow path (D4): no dead flows, not run");
            // Calibration: two sets of live DNS flows. The "dead" set answers, so the expected
            // verdict is inconclusive(dead_flows_answer) with good_excess ≈ answers: the
            // counter registers replies above the background noise.
            let alive = report.groups[0].specs(FlowVerdict::Alive);
            let (a, b) = alive.split_at(alive.len() / 2);
            let rx = match counter.as_mut() {
                Some(counter) => {
                    direction::measure(&prober, counter, a, b, &DirectionConfig::default(), &cancel)
                        .await
                        .analysis
                }
                None => direction::analyze_rx(&[], None),
            };
            println!(
                "loss direction (D5) calibration on live flows: counters={:?} unit={:?} \
                 baseline={:.1} noise={:.1} good_answers={:.0} good_excess={:.1} \
                 dead_excess={:.1}",
                rx.verdict,
                rx.unit,
                rx.baseline,
                rx.noise,
                rx.good_answers,
                rx.good_excess,
                rx.dead_excess,
            );
        }
    }
    println!("watchdog overruns: {}", prober.watchdog().overruns());
}
