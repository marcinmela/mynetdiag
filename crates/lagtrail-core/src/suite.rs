//! Declarative test suites (DESIGN §5.2 `suite`; ADR 013).
//!
//! A [`Suite`] is data: stages of steps, each step a probe series, a flow test, a path sweep,
//! or one of the steps that only run when the flow test found dead flows. Targets are symbolic
//! ([`Target::Gateway`], [`Target::SystemDns`]) and are resolved against the network
//! fingerprint when the suite runs, so the same suite fits every network. The steps of a stage
//! run at the same time; stages run one after another. Every step has its own time limit, and
//! [`Suite::worst_case_duration`] bounds a whole run.
//!
//! [`quick_scan`] is the "Quick scan" suite (≤ 3 min). [`full_diagnostics`] (S21, ADR 026) adds
//! a stage of extended tests to it: for now the DNS tests E2–E8. The diagnosis (S10) reads the
//! results; a suite only measures.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use lagtrail_probe::dig::Transport;
use lagtrail_probe::direction::DirectionConfig;
use lagtrail_probe::dns_checks::{DnsCheckConfig, DnsCheckNames, IdentityQuery, ServerRole};
use lagtrail_probe::net_checks::{CaptiveCheck, FamilyPair, LargeTransfer, PortTarget, QuicTarget};
use lagtrail_probe::trace::TraceConfig;
use lagtrail_probe::{DnsRecordType, ProbeSpec};
use serde::{Deserialize, Serialize};

/// Public targets of the built-in suites (DESIGN §15: no scanning of other people's addresses;
/// these are anycast resolvers meant for the public).
pub const CLOUDFLARE: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
pub const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
pub const QUAD9: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
/// The name the DNS probes ask for (IANA's reserved example domain).
pub const DNS_NAME: &str = "example.com";

/// Time allowed for the fingerprint at the start (local snapshot with the Local Network check,
/// at most 4 s, plus at most six lookup queries).
pub const FINGERPRINT_LIMIT: Duration = Duration::from_secs(15);
/// Time allowed for the local re-read at the end.
pub const FINAL_CHECK_LIMIT: Duration = Duration::from_secs(5);

/// Which suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiteId {
    QuickScan,
    /// The Quick scan and the extended tests (DESIGN §5.2 "Full diagnostics"; S21).
    FullDiagnostics,
}

/// Where a step sends its probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum Target {
    /// The default route's gateway (IPv4 first).
    Gateway,
    /// The default resolver's servers, at most [`MAX_SYSTEM_DNS`].
    SystemDns,
    /// A fixed address.
    Address { address: IpAddr },
}

/// Most system DNS servers a step probes.
pub const MAX_SYSTEM_DNS: usize = 2;

/// What to send, without the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "probe", rename_all = "snake_case")]
pub enum Probe {
    IcmpEcho,
    TcpConnect {
        port: u16,
    },
    Dns {
        name: String,
        record_type: DnsRecordType,
    },
}

impl Probe {
    pub fn dns() -> Self {
        Probe::Dns {
            name: DNS_NAME.into(),
            record_type: DnsRecordType::A,
        }
    }

    /// The probe to `target` with `timeout` and `late_window`.
    pub fn spec(&self, target: IpAddr, timeout: Duration, late_window: Duration) -> ProbeSpec {
        let spec = match self {
            Probe::IcmpEcho => ProbeSpec::icmp_echo(target),
            Probe::TcpConnect { port } => ProbeSpec::tcp_connect(target, *port),
            Probe::Dns { name, record_type } => ProbeSpec::dns(target, name.clone(), *record_type),
        };
        spec.with_timeout(timeout).with_late_window(late_window)
    }
}

/// One flow-test group: a probe to one or more targets (flows take the targets in turn).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowGroupDecl {
    pub probe: Probe,
    pub targets: Vec<IpAddr>,
}

/// What a step does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum StepKind {
    /// `count` probes to each resolved target, one every `interval` (each from a new source
    /// port: latency, jitter and loss, DESIGN §7 C1, C2, E1, F1).
    Series {
        target: Target,
        probe: Probe,
        count: u16,
        interval: Duration,
        timeout: Duration,
    },
    /// The flow test (D3, ADR 011).
    FlowTest {
        groups: Vec<FlowGroupDecl>,
        flows: u16,
        repetitions: u16,
        timeout: Duration,
        late_window: Duration,
    },
    /// Traceroute (D1, up to 3 rounds) or MTR (D2, more rounds) over one fixed flow.
    Trace {
        target: Target,
        probe: Probe,
        rounds: u16,
        max_hops: u8,
    },
    /// The path of a dead flow next to a live one (D4). Runs only when a flow-test group has
    /// both dead and live flows to one target.
    DeadFlowPath { max_hops: u8 },
    /// Loss direction from receive counters (D5). Same condition as [`StepKind::DeadFlowPath`].
    LossDirection,
    /// The extended DNS tests E2–E8 on each server (S21, ADR 026; `dns_checks`).
    DnsChecks {
        servers: Vec<DnsServerDecl>,
        names: DnsCheckNames,
    },
    /// The extended network tests C5, C6, D7, D9, F5–F7 and G4 (S21 part 2; `net_checks`).
    NetChecks { targets: NetCheckTargets },
}

/// What the network tests ask (`net_checks`), with the gateway symbolic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetCheckTargets {
    /// C5/C6: ask the gateway (NAT-PMP, PCP, UPnP).
    pub gateway: bool,
    /// F5: HTTPS sites.
    pub https: Vec<String>,
    /// D7.
    pub large: Option<LargeTransfer>,
    /// G4.
    pub captive: Option<CaptiveCheck>,
    /// F6.
    pub quic: Vec<QuicTarget>,
    /// F7.
    pub ports: Vec<PortTarget>,
    /// D9, run only with an IPv6 default route.
    pub ipv6: Option<FamilyPair>,
}

impl NetCheckTargets {
    /// Well-known endpoints only (DESIGN §15): `example.com`, Cloudflare's 1.1.1.1 and Google's
    /// 8.8.8.8 (their resolvers' own web pages and ports), and the standard connectivity-check
    /// URL of Android and Chrome OS for G4.
    pub fn public() -> Self {
        let port = |address: IpAddr, port| PortTarget { address, port };
        NetCheckTargets {
            gateway: true,
            https: vec![
                "https://example.com/".into(),
                "https://one.one.one.one/".into(),
                "https://dns.google/".into(),
            ],
            large: Some(LargeTransfer {
                small: "https://example.com/".into(),
                large: "https://one.one.one.one/".into(),
                min_bytes: 32 * 1024,
            }),
            captive: Some(CaptiveCheck {
                url: "http://connectivitycheck.gstatic.com/generate_204".into(),
                expect_status: 204,
            }),
            quic: vec![
                QuicTarget {
                    address: CLOUDFLARE,
                    port: 443,
                    server_name: "one.one.one.one".into(),
                },
                QuicTarget {
                    address: GOOGLE,
                    port: 443,
                    server_name: "dns.google".into(),
                },
            ],
            ports: vec![
                port(CLOUDFLARE, 80),
                port(CLOUDFLARE, 443),
                port(CLOUDFLARE, 853),
                port(GOOGLE, 443),
                port(GOOGLE, 853),
            ],
            ipv6: Some(FamilyPair {
                v4: (CLOUDFLARE, 443).into(),
                v6: (
                    std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
                    443,
                )
                    .into(),
            }),
        }
    }

    /// The most probes and requests a run sends.
    pub fn max_packets(&self) -> u64 {
        let gateway = if self.gateway { 4 + 8 } else { 0 };
        gateway
            + self.https.len() as u64
            + if self.large.is_some() { 2 } else { 0 }
            + if self.captive.is_some() { 1 } else { 0 }
            + 2 * self.quic.len() as u64
            + 2 * self.ports.len() as u64
            + if self.ipv6.is_some() { 10 } else { 0 }
    }
}

/// A server of the DNS tests, with a symbolic target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServerDecl {
    /// [`Target::SystemDns`] or an address.
    pub server: Target,
    pub role: ServerRole,
    pub transports: Vec<Transport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh_path: Option<String>,
    /// E5's question. [`DnsCheckTargets::without_identity`] drops it when the public lookups
    /// are off (ADR 013's opt-out: `whoami.cloudflare` is one of them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityQuery>,
}

/// A step and its time limit. When the limit passes, the step is cancelled and keeps what it
/// measured so far (status `time_limit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    #[serde(flatten)]
    pub kind: StepKind,
    pub time_limit: Duration,
}

/// Steps that run at the same time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage {
    pub steps: Vec<Step>,
}

/// A test suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suite {
    pub id: SuiteId,
    pub stages: Vec<Stage>,
    /// Hard limit of the whole run; a run that reaches it ends with what it has.
    pub time_limit: Duration,
}

/// Rounds per window × windows with probes × flows of the loss-direction step (ADR 011).
fn direction_packets() -> u64 {
    let c = DirectionConfig::default();
    u64::from(c.cycles) * 2 * u64::from(c.rounds) * c.max_flows as u64
}

impl Step {
    /// The most packets the step can send. Targets resolved at run time count at their most
    /// ([`MAX_SYSTEM_DNS`]); a sweep counts every TTL up to `max_hops` in every round.
    pub fn max_packets(&self) -> u64 {
        match &self.kind {
            StepKind::Series { target, count, .. } => {
                let targets = if *target == Target::SystemDns {
                    MAX_SYSTEM_DNS as u64
                } else {
                    1
                };
                targets * u64::from(*count)
            }
            StepKind::FlowTest {
                groups,
                flows,
                repetitions,
                ..
            } => groups.len() as u64 * u64::from(*flows) * u64::from(*repetitions),
            StepKind::Trace {
                rounds, max_hops, ..
            } => u64::from(*rounds) * u64::from(*max_hops),
            StepKind::DeadFlowPath { max_hops } => {
                2 * u64::from(TraceConfig::default().rounds) * u64::from(*max_hops)
            }
            StepKind::LossDirection => direction_packets(),
            StepKind::NetChecks { targets } => targets.max_packets(),
            StepKind::DnsChecks { servers, names } => {
                let config = DnsCheckConfig::new(Vec::new(), names.clone());
                servers
                    .iter()
                    .map(|s| {
                        let n = if s.server == Target::SystemDns {
                            MAX_SYSTEM_DNS as u64
                        } else {
                            1
                        };
                        n * config.queries_per_server(s.transports.len())
                    })
                    .sum()
            }
        }
    }
}

impl Suite {
    /// The longest a run can take: the fingerprint, the longest step of each stage, and the
    /// final check, capped by [`Suite::time_limit`].
    pub fn worst_case_duration(&self) -> Duration {
        let stages: Duration = self
            .stages
            .iter()
            .map(|s| {
                s.steps
                    .iter()
                    .map(|st| st.time_limit)
                    .max()
                    .unwrap_or_default()
            })
            .sum();
        (FINGERPRINT_LIMIT + stages + FINAL_CHECK_LIMIT).min(self.time_limit)
    }

    /// The most packets a run can send, the fingerprint's six lookups included.
    pub fn max_packets(&self) -> u64 {
        6 + self
            .stages
            .iter()
            .flat_map(|s| &s.steps)
            .map(Step::max_packets)
            .sum::<u64>()
    }

    /// The flow-test packets of a run (DESIGN §15: about 100–200).
    pub fn flow_test_packets(&self) -> u64 {
        self.stages
            .iter()
            .flat_map(|s| &s.steps)
            .filter(|s| matches!(s.kind, StepKind::FlowTest { .. }))
            .map(Step::max_packets)
            .sum()
    }
}

fn series(target: Target, probe: Probe, count: u16, interval_ms: u64) -> Step {
    Step {
        kind: StepKind::Series {
            target,
            probe,
            count,
            interval: Duration::from_millis(interval_ms),
            timeout: Duration::from_secs(1),
        },
        time_limit: Duration::from_secs(10),
    }
}

/// The "Quick scan" suite (PLAN S08): about 1–2 minutes, at most 3.
///
/// 1. At the same time:
///    - the gateway: 10 pings (C1, C2);
///    - the system DNS servers: 5 queries each (E1);
///    - 1.1.1.1, 8.8.8.8, 9.9.9.9: 10 pings each (F1); 1.1.1.1: 5 TCP connects to port 443
///      and 5 DNS queries; 9.9.9.9: 5 DNS queries;
///    - the flow test (D3): DNS over UDP and TCP 443 to 1.1.1.1, ICMP spread over the three
///      resolvers; 10 flows × 6 attempts per group, 180 packets (120 on Windows, which leaves
///      the ICMP group out until S23, ADR 011);
///    - a traceroute (D1, ICMP to 1.1.1.1, 3 rounds; it gives the first public hop);
///    - an MTR (D2, a DNS flow to 1.1.1.1, 10 rounds).
/// 2. The path of a dead flow (D4), if the flow test found one.
/// 3. The loss direction (D5), on its own because it reads the interface counter.
///
/// Multipath hops (D6) are computed from the sweeps above that share a destination; the suite
/// sends nothing extra for them (ADR 013).
pub fn quick_scan() -> Suite {
    quick_scan_with(&QuickScanTargets::public())
}

/// The addresses and the DNS name of the Quick scan. [`QuickScanTargets::public`] is what
/// `lagtrail scan` uses; the fault lab (S10, ADR 014) passes its own servers, because the lab
/// has no route to the public resolvers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickScanTargets {
    /// Answers DNS and TCP 443: the DNS and TCP flow groups, the traceroute and the MTR
    /// (1.1.1.1).
    pub primary: IpAddr,
    /// The other two ping targets (8.8.8.8, 9.9.9.9); the second one also gets DNS queries.
    pub others: [IpAddr; 2],
    /// The name the DNS probes ask for.
    pub dns_name: String,
}

impl QuickScanTargets {
    /// 1.1.1.1, 8.8.8.8, 9.9.9.9 and `example.com`.
    pub fn public() -> Self {
        QuickScanTargets {
            primary: CLOUDFLARE,
            others: [GOOGLE, QUAD9],
            dns_name: DNS_NAME.into(),
        }
    }
}

/// The Quick scan against `targets` (see [`quick_scan`]).
pub fn quick_scan_with(targets: &QuickScanTargets) -> Suite {
    // Windows cannot set the ICMP echo identifier (ADR 009), so ICMP "flows" there are not
    // distinct flows (ADR 011).
    quick_scan_for(targets, !cfg!(windows))
}

/// The Quick scan against `targets`, with or without the ICMP flow group whatever the platform.
/// The diagnosis fixture (ADR 014) uses it to describe a macOS session on every platform.
pub fn quick_scan_for(targets: &QuickScanTargets, icmp_flows: bool) -> Suite {
    let primary = targets.primary;
    let [second, third] = targets.others;
    let dns = || Probe::Dns {
        name: targets.dns_name.clone(),
        record_type: DnsRecordType::A,
    };
    let icmp_targets = vec![primary, second, third];
    let mut groups = vec![
        FlowGroupDecl {
            probe: dns(),
            targets: vec![primary],
        },
        FlowGroupDecl {
            probe: Probe::TcpConnect { port: 443 },
            targets: vec![primary],
        },
    ];
    if icmp_flows {
        groups.push(FlowGroupDecl {
            probe: Probe::IcmpEcho,
            targets: icmp_targets,
        });
    }
    let address = |address| Target::Address { address };
    Suite {
        id: SuiteId::QuickScan,
        stages: vec![
            Stage {
                steps: vec![
                    series(Target::Gateway, Probe::IcmpEcho, 10, 200),
                    series(Target::SystemDns, dns(), 5, 500),
                    series(address(primary), Probe::IcmpEcho, 10, 200),
                    series(address(second), Probe::IcmpEcho, 10, 200),
                    series(address(third), Probe::IcmpEcho, 10, 200),
                    series(address(primary), Probe::TcpConnect { port: 443 }, 5, 500),
                    series(address(primary), dns(), 5, 500),
                    series(address(third), dns(), 5, 500),
                    Step {
                        kind: StepKind::FlowTest {
                            groups,
                            flows: 10,
                            repetitions: 6,
                            timeout: Duration::from_secs(2),
                            late_window: Duration::from_secs(1),
                        },
                        time_limit: Duration::from_secs(45),
                    },
                    Step {
                        kind: StepKind::Trace {
                            target: address(primary),
                            probe: Probe::IcmpEcho,
                            rounds: 3,
                            max_hops: 30,
                        },
                        time_limit: Duration::from_secs(45),
                    },
                    Step {
                        kind: StepKind::Trace {
                            target: address(primary),
                            probe: dns(),
                            rounds: 10,
                            max_hops: 30,
                        },
                        time_limit: Duration::from_secs(60),
                    },
                ],
            },
            Stage {
                steps: vec![Step {
                    kind: StepKind::DeadFlowPath { max_hops: 30 },
                    time_limit: Duration::from_secs(40),
                }],
            },
            Stage {
                steps: vec![Step {
                    kind: StepKind::LossDirection,
                    time_limit: Duration::from_secs(55),
                }],
            },
        ],
        time_limit: Duration::from_secs(180),
    }
}

/// The servers and names of the DNS tests. [`DnsCheckTargets::public`] is what the app uses; the
/// fault lab passes its own (S21).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCheckTargets {
    pub servers: Vec<DnsServerDecl>,
    pub names: DnsCheckNames,
}

impl DnsCheckTargets {
    /// The system's resolvers over UDP and TCP; 1.1.1.1 and 8.8.8.8, the Quick scan's own
    /// resolvers, over every transport they offer to HTTP/1.1 clients (ADR 026: no DoQ, and
    /// Quad9 answers DoH only over HTTP/2); `whoami.cloudflare` as 1.1.1.1's identity (ADR 013).
    pub fn public() -> Self {
        let public = |address: IpAddr, tls_name: &str| DnsServerDecl {
            server: Target::Address { address },
            role: ServerRole::Public,
            transports: vec![
                Transport::Udp,
                Transport::Tcp,
                Transport::Dot,
                Transport::Doh,
            ],
            tls_name: Some(tls_name.into()),
            doh_path: None,
            identity: None,
        };
        let mut cloudflare = public(CLOUDFLARE, "cloudflare-dns.com");
        cloudflare.identity = Some(IdentityQuery {
            name: "whoami.cloudflare".into(),
            record_type: DnsRecordType::Txt,
            class: lagtrail_probe::DnsClass::Ch,
        });
        DnsCheckTargets {
            servers: vec![
                DnsServerDecl {
                    server: Target::SystemDns,
                    role: ServerRole::System,
                    transports: vec![Transport::Udp, Transport::Tcp],
                    tls_name: None,
                    doh_path: None,
                    identity: None,
                },
                // C7: the router's own resolver, also when the system does not use it.
                DnsServerDecl {
                    server: Target::Gateway,
                    role: ServerRole::Router,
                    transports: vec![Transport::Udp, Transport::Tcp],
                    tls_name: None,
                    doh_path: None,
                    identity: None,
                },
                cloudflare,
                public(GOOGLE, "dns.google"),
            ],
            names: DnsCheckNames::public(),
        }
    }
}

impl DnsCheckTargets {
    /// The same targets without E5's identity questions.
    pub fn without_identity(mut self) -> Self {
        for server in &mut self.servers {
            server.identity = None;
        }
        self
    }
}

/// The "Full diagnostics" suite (DESIGN §5.2; S21): the Quick scan, then the extended tests.
pub fn full_diagnostics() -> Suite {
    full_diagnostics_with(
        &QuickScanTargets::public(),
        &DnsCheckTargets::public(),
        &NetCheckTargets::public(),
    )
}

/// The extended tests' time limit: one server's worst case (servers run at the same time).
pub const DNS_CHECKS_LIMIT: Duration = Duration::from_secs(60);
/// The network tests' time limit (they run next to the DNS tests).
pub const NET_CHECKS_LIMIT: Duration = Duration::from_secs(45);

/// [`full_diagnostics`] against other targets (the fault lab's).
pub fn full_diagnostics_with(
    quick: &QuickScanTargets,
    dns: &DnsCheckTargets,
    net: &NetCheckTargets,
) -> Suite {
    let mut suite = quick_scan_with(quick);
    suite.id = SuiteId::FullDiagnostics;
    suite.stages.push(Stage {
        steps: vec![
            Step {
                kind: StepKind::DnsChecks {
                    servers: dns.servers.clone(),
                    names: dns.names.clone(),
                },
                time_limit: DNS_CHECKS_LIMIT,
            },
            Step {
                kind: StepKind::NetChecks {
                    targets: net.clone(),
                },
                time_limit: NET_CHECKS_LIMIT,
            },
        ],
    });
    suite.time_limit += DNS_CHECKS_LIMIT;
    suite
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_diagnostics_adds_the_dns_tests_after_the_quick_scan() {
        let full = full_diagnostics();
        let quick = quick_scan();
        assert_eq!(full.id, SuiteId::FullDiagnostics);
        assert_eq!(full.stages[..quick.stages.len()], quick.stages[..]);
        assert_eq!(full.stages.len(), quick.stages.len() + 1);
        assert!(full.worst_case_duration() <= Duration::from_secs(240));
        let config = DnsCheckConfig::new(Vec::new(), DnsCheckNames::public());
        assert!(config.worst_case_per_server() <= DNS_CHECKS_LIMIT);
        // A few dozen queries per server and the network tests on top of the Quick scan.
        let extra = full.max_packets() - quick.max_packets();
        assert!((100..=300).contains(&extra), "{extra}");
        let json = serde_json::to_string(&full).unwrap();
        assert!(json.contains(r#""step":"dns_checks""#), "{json}");
        assert!(json.contains(r#""step":"net_checks""#), "{json}");
        assert_eq!(serde_json::from_str::<Suite>(&json).unwrap(), full);
    }

    #[test]
    fn quick_scan_fits_three_minutes() {
        let suite = quick_scan();
        let stages: Duration = suite
            .stages
            .iter()
            .map(|s| s.steps.iter().map(|st| st.time_limit).max().unwrap())
            .sum();
        // The uncapped sum already fits: the overall limit is a backstop, not the plan.
        assert!(FINGERPRINT_LIMIT + stages + FINAL_CHECK_LIMIT <= Duration::from_secs(180));
        assert!(suite.worst_case_duration() <= Duration::from_secs(180));
        assert_eq!(suite.time_limit, Duration::from_secs(180));
    }

    #[test]
    fn quick_scan_packets() {
        let suite = quick_scan();
        // DESIGN §15: the flow test sends about 100–200 packets per run.
        let flow = suite.flow_test_packets();
        assert!((100..=200).contains(&flow), "{flow}");
        // Upper bound with every sweep at 30 hops; a typical path of 10 hops sends about half.
        assert!(suite.max_packets() <= 1200, "{}", suite.max_packets());
    }

    #[test]
    fn step_time_limits_cover_their_worst_case() {
        for step in quick_scan().stages.iter().flat_map(|s| &s.steps) {
            if let StepKind::Series {
                count,
                interval,
                timeout,
                ..
            } = &step.kind
            {
                // The last probe starts after (count − 1) intervals and ends within its timeout
                // plus the engine's watchdog grace.
                let worst =
                    *interval * u32::from(*count - 1) + *timeout + Duration::from_millis(500);
                assert!(worst <= step.time_limit, "{step:?}");
            }
            if let StepKind::FlowTest {
                repetitions,
                timeout,
                late_window,
                ..
            } = &step.kind
            {
                // A dead flow: every attempt waits timeout + late window + grace, 1 s apart.
                let reps = u32::from(*repetitions);
                let worst = (*timeout + *late_window + Duration::from_millis(500)) * reps
                    + Duration::from_secs(1) * (reps - 1);
                assert!(worst <= step.time_limit, "{worst:?}");
            }
        }
    }

    #[test]
    fn quick_scan_targets_replace_every_address() {
        let lab = QuickScanTargets {
            primary: "192.0.2.53".parse().unwrap(),
            others: [
                "192.0.2.10".parse().unwrap(),
                "203.0.113.2".parse().unwrap(),
            ],
            dns_name: "www.lab.example".into(),
        };
        let json = serde_json::to_string(&quick_scan_with(&lab)).unwrap();
        for public in ["1.1.1.1", "8.8.8.8", "9.9.9.9", "example.com"] {
            assert!(!json.contains(public), "{public} in {json}");
        }
        assert_eq!(quick_scan_with(&QuickScanTargets::public()), quick_scan());
    }

    #[test]
    fn suites_are_data() {
        let suite = quick_scan();
        let json = serde_json::to_string(&suite).unwrap();
        assert!(json.contains(r#""step":"flow_test""#), "{json}");
        assert!(json.contains(r#""target":"gateway""#), "{json}");
        assert_eq!(serde_json::from_str::<Suite>(&json).unwrap(), suite);
    }

    #[test]
    fn windows_leaves_icmp_out_of_the_flow_test() {
        let suite = quick_scan();
        let groups = suite
            .stages
            .iter()
            .flat_map(|s| &s.steps)
            .find_map(|s| match &s.kind {
                StepKind::FlowTest { groups, .. } => Some(groups.clone()),
                _ => None,
            })
            .unwrap();
        let icmp = groups.iter().any(|g| g.probe == Probe::IcmpEcho);
        assert_eq!(icmp, !cfg!(windows));
    }
}
