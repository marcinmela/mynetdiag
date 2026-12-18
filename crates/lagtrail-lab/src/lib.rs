//! Harness for the fault lab (DESIGN §16, ADR 012).
//!
//! The lab is a set of Linux network namespaces modelling "computer – router – ISP –
//! internet", built by `lab/lab.sh`, with fault scenarios applied on top (`lab/README.md`).
//! This crate drives it from tests:
//!
//! - [`Lab::start`] builds a fresh lab and applies a [`Scenario`]; dropping the [`Lab`]
//!   removes it. Only one lab exists at a time: `start` waits until the previous one is
//!   dropped, so tests may run in parallel threads.
//! - [`Lab::probe`] runs `lagtrail-probe` probes on the lab's computer, through the
//!   `lab-probe` binary of this crate ([`ProbeBatch`]).
//! - [`Lab::scan`] runs a scan suite (S08) on the lab's computer through the `lab-scan`
//!   binary, for the diagnosis tests (S10); [`lab_targets`] points the Quick scan at the lab.
//! - [`Lab::dig`] runs whole-message DNS queries (UDP, TCP, DoT, DoH, DoQ) there through the
//!   `lab-dig` binary (S21); `lab.sh up` makes a throwaway CA that the computer trusts, and
//!   [`Lab::start`] passes the `lab-doq` binary for DNS over QUIC.
//! - [`Lab::run_in_host`] runs any program on the computer as the calling user (an
//!   unprivileged app, ADR 004); [`Lab::exec`] runs one as root in any node.
//!
//! The lab needs Linux, passwordless `sudo` and the tools listed in `lab/README.md`. Tests
//! that use it are `#[ignore]`d, and the `Fault lab` workflow runs them with `--ignored`.
//! Every command the harness runs has a time limit.

use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use lagtrail_core::scan::ScanReport;
use lagtrail_core::suite::{
    DnsCheckTargets, DnsServerDecl, NetCheckTargets, QuickScanTargets, Suite, Target,
};
use lagtrail_probe::DnsRecordType;
use lagtrail_probe::dig::{DigQuery, DigResult, Transport};
use lagtrail_probe::dns_checks::{DnsCheckNames, IdentityQuery, LargeQuery, ServerRole};
use lagtrail_probe::net_checks::{CaptiveCheck, FamilyPair, LargeTransfer, PortTarget, QuicTarget};
use lagtrail_probe::{ProbeResult, ProbeSpec};
use serde::{Deserialize, Serialize};

pub mod addr;

/// `lab/lab.sh` in this repository.
pub const LAB_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lab/lab.sh");

/// Set to keep the lab after a test (for `sudo lab/lab.sh status`).
pub const KEEP_ENV: &str = "LAGTRAIL_LAB_KEEP";

/// Time limit for `lab.sh` commands (building the lab takes about a second).
const CTL_TIMEOUT: Duration = Duration::from_secs(60);

/// A node of the lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Node {
    /// The computer the app runs on.
    Host,
    /// The home router (NAT).
    Router,
    /// The ISP's first router.
    Isp,
    /// The internet: web, echo and DNS servers.
    Inet,
}

impl Node {
    /// The node's name in `lab.sh`.
    pub fn name(self) -> &'static str {
        match self {
            Node::Host => "host",
            Node::Router => "router",
            Node::Isp => "isp",
            Node::Inet => "inet",
        }
    }
}

/// Which way a fault applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Towards the internet.
    Up,
    /// Towards the computer (replies).
    Down,
    /// Both ways.
    Both,
}

impl Direction {
    fn arg(self) -> &'static str {
        match self {
            Direction::Up => "up",
            Direction::Down => "down",
            Direction::Both => "both",
        }
    }
}

/// A fault scenario (`lab.sh list`). Each maps to `lab.sh apply <name> [options]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Scenario {
    /// No fault.
    Baseline,
    /// Delay, jitter and random loss on the router–ISP link (`tc netem`).
    Netem {
        delay_ms: u32,
        jitter_ms: u32,
        loss_percent: u8,
        direction: Direction,
    },
    /// The ISP drops a stable subset of TCP/UDP flows, chosen by a hash of the 5-tuple.
    DeadFlows {
        percent: u8,
        seed: u32,
        direction: Direction,
    },
    /// The ISP drops all ICMP through, to and from itself.
    IcmpBlock,
    /// The ISP rate-limits the ICMP it sends itself.
    IcmpRateLimit { per_second: u32, burst: u32 },
    /// The same, per minute: slow enough to show in a traceroute paced at one probe per hop
    /// and second (ADR 011), as the diagnosis tests need.
    IcmpRateLimitPerMinute { per_minute: u32, burst: u32 },
    /// A smaller MTU on the router–ISP link; unless `allow_icmp`, "fragmentation needed" is
    /// dropped (a path MTU discovery black hole).
    MtuBlackhole { mtu: u16, allow_icmp: bool },
    /// The router answers every IPv4 DNS query from the LAN itself.
    DnsIntercept,
    /// A captive portal on the router until [`Lab::portal_login`].
    CaptivePortal,
    /// The ISP drops DNS on these transports (UDP and TCP to port 53 anywhere; DoT, DoH and DoQ
    /// to the public resolver, the web server).
    DnsBlock { transports: Vec<Transport> },
    /// The computer's resolver answers every query after `delay_ms`, and a name it has not seen
    /// after `uncached_delay_ms` more.
    DnsSlow {
        delay_ms: u32,
        uncached_delay_ms: u32,
    },
    /// The computer's resolver answers nonexistent names with [`addr::HIJACK4`].
    NxdomainHijack,
    /// The computer's resolver does not validate DNSSEC.
    DnssecOff,
    /// The ISP drops IP fragments.
    DnsFragments,
    /// The router answers UPnP, NAT-PMP and PCP, reporting `wan` as its WAN address.
    RouterIgd { wan: std::net::Ipv4Addr },
    /// The router runs a DNS resolver of its own that answers after `delay_ms`.
    RouterDns { delay_ms: u32 },
    /// The router intercepts HTTPS from the LAN with an untrusted certificate.
    TlsIntercept,
    /// The ISP drops these TCP and UDP ports to the web server.
    PortBlock { tcp: Vec<u16>, udp: Vec<u16> },
    /// The ISP forwards no IPv6.
    Ipv6Broken,
}

/// The name a scenario script uses for a DNS transport.
pub fn transport_arg(transport: Transport) -> &'static str {
    match transport {
        Transport::Udp => "udp",
        Transport::Tcp => "tcp",
        Transport::Dot => "dot",
        Transport::Doh => "doh",
        Transport::Doq => "doq",
    }
}

impl Scenario {
    /// The arguments of `lab.sh apply`, or `None` for the baseline.
    pub fn apply_args(&self) -> Option<Vec<String>> {
        let args: Vec<String> = match *self {
            Scenario::DnsBlock { ref transports } => vec![
                "dns-block".into(),
                "--protocols".into(),
                transports
                    .iter()
                    .map(|t| transport_arg(*t))
                    .collect::<Vec<_>>()
                    .join(","),
            ],
            Scenario::DnsSlow {
                delay_ms,
                uncached_delay_ms,
            } => vec![
                "dns-slow".into(),
                "--delay".into(),
                delay_ms.to_string(),
                "--uncached-delay".into(),
                uncached_delay_ms.to_string(),
            ],
            Scenario::NxdomainHijack => vec![
                "nxdomain-hijack".into(),
                "--address".into(),
                addr::HIJACK4.to_string(),
            ],
            Scenario::DnssecOff => vec!["dnssec-off".into()],
            Scenario::RouterIgd { wan } => {
                vec!["router-igd".into(), "--wan".into(), wan.to_string()]
            }
            Scenario::RouterDns { delay_ms } => {
                vec!["router-dns".into(), "--delay".into(), delay_ms.to_string()]
            }
            Scenario::TlsIntercept => vec!["tls-intercept".into()],
            Scenario::PortBlock { ref tcp, ref udp } => {
                let list = |ports: &[u16]| {
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                vec![
                    "port-block".into(),
                    "--tcp".into(),
                    list(tcp),
                    "--udp".into(),
                    list(udp),
                ]
            }
            Scenario::Ipv6Broken => vec!["ipv6-broken".into()],
            Scenario::DnsFragments => vec!["dns-fragments".into()],
            Scenario::Baseline => return None,
            Scenario::Netem {
                delay_ms,
                jitter_ms,
                loss_percent,
                direction,
            } => vec![
                "netem".into(),
                "--delay".into(),
                delay_ms.to_string(),
                "--jitter".into(),
                jitter_ms.to_string(),
                "--loss".into(),
                loss_percent.to_string(),
                "--direction".into(),
                direction.arg().into(),
            ],
            Scenario::DeadFlows {
                percent,
                seed,
                direction,
            } => vec![
                "dead-flows".into(),
                "--percent".into(),
                percent.to_string(),
                "--seed".into(),
                seed.to_string(),
                "--direction".into(),
                direction.arg().into(),
            ],
            Scenario::IcmpBlock => vec!["icmp-block".into()],
            Scenario::IcmpRateLimit { per_second, burst } => vec![
                "icmp-ratelimit".into(),
                "--rate".into(),
                per_second.to_string(),
                "--burst".into(),
                burst.to_string(),
            ],
            Scenario::IcmpRateLimitPerMinute { per_minute, burst } => vec![
                "icmp-ratelimit".into(),
                "--rate".into(),
                per_minute.to_string(),
                "--per".into(),
                "minute".into(),
                "--burst".into(),
                burst.to_string(),
            ],
            Scenario::MtuBlackhole { mtu, allow_icmp } => {
                let mut args = vec!["mtu-blackhole".into(), "--mtu".into(), mtu.to_string()];
                if allow_icmp {
                    args.push("--allow-icmp".into());
                }
                args
            }
            Scenario::DnsIntercept => vec!["dns-intercept".into()],
            Scenario::CaptivePortal => vec!["captive-portal".into()],
        };
        Some(args)
    }
}

/// A batch of probes for [`Lab::probe`]: rounds run one after another, the probes of a round
/// run at the same time, all under one packet budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeBatch {
    /// The `Prober`'s budget (`ProberConfig::packets_per_second`).
    pub packets_per_second: u32,
    /// The `Prober`'s burst (`ProberConfig::burst`).
    pub burst: u32,
    pub rounds: Vec<Vec<ProbeSpec>>,
}

impl Default for ProbeBatch {
    /// The prober's default budget (100 packets per second, bursts of 10), no rounds.
    fn default() -> Self {
        Self {
            packets_per_second: 100,
            burst: 10,
            rounds: Vec::new(),
        }
    }
}

impl ProbeBatch {
    /// A batch with the default budget.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the packet budget.
    pub fn budget(mut self, packets_per_second: u32, burst: u32) -> Self {
        self.packets_per_second = packets_per_second;
        self.burst = burst;
        self
    }

    /// Adds a round of probes that run at the same time.
    pub fn round(mut self, specs: impl IntoIterator<Item = ProbeSpec>) -> Self {
        self.rounds.push(specs.into_iter().collect());
        self
    }

    /// An upper bound for the whole batch: each round's longest probe (plus the watchdog's
    /// grace) after the time its packets wait for the budget, and 10 s for starting up.
    pub fn time_limit(&self) -> Duration {
        let pps = f64::from(self.packets_per_second.max(1));
        let rounds: Duration = self
            .rounds
            .iter()
            .map(|round| {
                let longest = round.iter().map(ProbeSpec::hard_limit).max();
                longest.unwrap_or_default()
                    + Duration::from_millis(500)
                    + Duration::from_secs_f64(round.len() as f64 / pps)
            })
            .sum();
        rounds + Duration::from_secs(10)
    }
}

/// Something went wrong driving the lab.
#[derive(Debug)]
pub struct LabError(String);

impl fmt::Display for LabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LabError {}

impl LabError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

static SERIAL: Mutex<()> = Mutex::new(());

/// A running lab with one scenario applied. Dropping it removes the lab (unless
/// `LAGTRAIL_LAB_KEEP` is set).
pub struct Lab {
    _serial: MutexGuard<'static, ()>,
}

impl Lab {
    /// Builds a fresh lab (removing any previous one) and applies `scenario`.
    pub fn start(scenario: &Scenario) -> Result<Self, LabError> {
        let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let lab = Lab { _serial: serial };
        let mut up = vec!["up".to_string()];
        if let Some(doq) = sibling_binary("lab-doq") {
            up.push("--doq".into());
            up.push(doq.to_string_lossy().into_owned());
        }
        lab.ctl(up)?;
        if let Some(args) = scenario.apply_args() {
            lab.ctl(std::iter::once("apply".to_string()).chain(args))?;
        }
        Ok(lab)
    }

    /// Runs `sudo -n lab/lab.sh <args>` and returns its standard output.
    pub fn ctl<I, S>(&self, args: I) -> Result<String, LabError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new("sudo");
        cmd.arg("-n").arg(LAB_SCRIPT).args(args);
        let output = run(&mut cmd, CTL_TIMEOUT)?;
        checked(&cmd, output).map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Runs `program` on the lab's computer as the calling user, with a time limit. A
    /// non-zero exit status is not an error: the output is returned as it is.
    pub fn run_in_host<I, S>(
        &self,
        program: impl AsRef<OsStr>,
        args: I,
        timeout: Duration,
    ) -> Result<Output, LabError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new("sudo");
        cmd.arg("-n")
            .arg(LAB_SCRIPT)
            .arg("run-host")
            .arg("--")
            .arg(program)
            .args(args);
        run(&mut cmd, timeout)
    }

    /// Runs `program` as root in `node`, with a time limit. A non-zero exit status is not an
    /// error.
    pub fn exec<I, S>(
        &self,
        node: Node,
        program: impl AsRef<OsStr>,
        args: I,
        timeout: Duration,
    ) -> Result<Output, LabError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new("sudo");
        cmd.arg("-n")
            .arg(LAB_SCRIPT)
            .arg("exec")
            .arg(node.name())
            .arg(program)
            .args(args);
        run(&mut cmd, timeout)
    }

    /// The packets counted by a scenario's named nftables counter in `node`.
    pub fn counter(&self, node: Node, name: &str) -> Result<u64, LabError> {
        let out = self.ctl(["counter", node.name(), name])?;
        out.trim()
            .parse()
            .map_err(|_| LabError::new(format!("counter {name}: unexpected output {out:?}")))
    }

    /// Lets the computer through the captive portal ([`Scenario::CaptivePortal`]).
    pub fn portal_login(&self) -> Result<(), LabError> {
        self.ctl(["portal-login"]).map(drop)
    }

    /// Runs `batch` on the computer with the `lab-probe` binary at `probe_bin` (in this
    /// crate's tests: `env!("CARGO_BIN_EXE_lab-probe")`) and returns the results, one
    /// vector per round, in the order of the specs.
    pub fn probe(
        &self,
        probe_bin: impl AsRef<Path>,
        batch: &ProbeBatch,
    ) -> Result<Vec<Vec<ProbeResult>>, LabError> {
        let json = serde_json::to_string(batch).map_err(|e| LabError::new(e.to_string()))?;
        let output = self.run_in_host(probe_bin.as_ref(), [json], batch.time_limit())?;
        if !output.status.success() {
            return Err(LabError::new(format!(
                "lab-probe failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let results: Vec<Vec<ProbeResult>> = serde_json::from_slice(&output.stdout)
            .map_err(|e| LabError::new(format!("lab-probe output: {e}")))?;
        let shape_ok = results.len() == batch.rounds.len()
            && results
                .iter()
                .zip(&batch.rounds)
                .all(|(got, sent)| got.len() == sent.len());
        if !shape_ok {
            return Err(LabError::new(
                "lab-probe returned a different number of results",
            ));
        }
        Ok(results)
    }
}

impl Lab {
    /// Runs the network tests of `config` on the computer with the `lab-net` binary at
    /// `net_bin` (in this crate's tests: `env!("CARGO_BIN_EXE_lab-net")`).
    pub fn net(
        &self,
        net_bin: impl AsRef<Path>,
        config: &lagtrail_probe::net_checks::NetCheckConfig,
    ) -> Result<lagtrail_probe::net_checks::NetCheckReport, LabError> {
        let json = serde_json::to_string(config).map_err(|e| LabError::new(e.to_string()))?;
        let output = self.run_in_host(net_bin.as_ref(), [json], Duration::from_secs(60))?;
        if !output.status.success() {
            return Err(LabError::new(format!(
                "lab-net failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|e| LabError::new(format!("lab-net output: {e}")))
    }

    /// Runs `queries` one after another on the computer with the `lab-dig` binary at `dig_bin`
    /// (in this crate's tests: `env!("CARGO_BIN_EXE_lab-dig")`) and returns one result each.
    pub fn dig(
        &self,
        dig_bin: impl AsRef<Path>,
        queries: &[DigQuery],
    ) -> Result<Vec<DigResult>, LabError> {
        let json = serde_json::to_string(queries).map_err(|e| LabError::new(e.to_string()))?;
        let limit: Duration =
            queries.iter().map(|q| q.timeout).sum::<Duration>() + Duration::from_secs(10);
        let output = self.run_in_host(dig_bin.as_ref(), [json], limit)?;
        if !output.status.success() {
            return Err(LabError::new(format!(
                "lab-dig failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let results: Vec<DigResult> = serde_json::from_slice(&output.stdout)
            .map_err(|e| LabError::new(format!("lab-dig output: {e}")))?;
        if results.len() != queries.len() {
            return Err(LabError::new(
                "lab-dig returned a different number of results",
            ));
        }
        Ok(results)
    }

    /// Runs `suite` on the computer with the `lab-scan` binary at `scan_bin` (in this crate's
    /// tests: `env!("CARGO_BIN_EXE_lab-scan")`) and returns its report. The limit is the
    /// suite's worst case plus 30 s for starting up and the final check.
    pub fn scan(&self, scan_bin: impl AsRef<Path>, suite: &Suite) -> Result<ScanReport, LabError> {
        let json = serde_json::to_string(suite).map_err(|e| LabError::new(e.to_string()))?;
        let limit = suite.worst_case_duration() + Duration::from_secs(30);
        let output = self.run_in_host(scan_bin.as_ref(), [json], limit)?;
        if !output.status.success() {
            return Err(LabError::new(format!(
                "lab-scan failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|e| LabError::new(format!("lab-scan output: {e}")))
    }

    /// The dead flows the `dead-flows` scenario has hashed out so far: every TCP or UDP flow
    /// whose packets fell into a dead bucket on the ISP, seen in the direction towards the
    /// internet. This is the lab's own reference for the flow test (ADR 011, ADR 014).
    pub fn dead_flows(&self) -> Result<Vec<LabFlow>, LabError> {
        let mut flows = Vec::new();
        for set in ["dead4", "dead6"] {
            let out = self.exec(
                Node::Isp,
                "nft",
                ["-j", "list", "set", "inet", "mnd_scen", set],
                CTL_TIMEOUT,
            )?;
            if !out.status.success() {
                return Err(LabError::new(format!(
                    "nft list set {set}: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            flows.extend(parse_flow_set(&out.stdout)?);
        }
        flows.sort();
        flows.dedup();
        Ok(flows)
    }
}

/// A TCP or UDP flow as the ISP sees it (after the router's NAT, which keeps the source port).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LabFlow {
    pub destination: std::net::IpAddr,
    /// IP protocol number: 6 TCP, 17 UDP.
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
}

/// Parses `nft -j list set` output whose elements are `daddr . l4proto . sport . dport`.
fn parse_flow_set(json: &[u8]) -> Result<Vec<LabFlow>, LabError> {
    let bad = |what: &str| LabError::new(format!("nft set output: {what}"));
    let value: serde_json::Value = serde_json::from_slice(json).map_err(|e| bad(&e.to_string()))?;
    let mut flows = Vec::new();
    let sets = value["nftables"]
        .as_array()
        .ok_or_else(|| bad("no nftables array"))?;
    for item in sets {
        let Some(elems) = item.get("set").and_then(|s| s.get("elem")) else {
            continue;
        };
        for elem in elems
            .as_array()
            .ok_or_else(|| bad("elem is not an array"))?
        {
            // Plain elements are `{"concat": [...]}`; with counters or timeouts they are wrapped
            // as `{"elem": {"val": {"concat": [...]}}}`.
            let concat = elem
                .get("concat")
                .or_else(|| elem.pointer("/elem/val/concat"))
                .and_then(|c| c.as_array())
                .ok_or_else(|| bad("element is not a concatenation"))?;
            let [addr, proto, sport, dport] = concat.as_slice() else {
                return Err(bad("element has not four parts"));
            };
            let protocol = match proto {
                serde_json::Value::String(s) if s == "tcp" => 6,
                serde_json::Value::String(s) if s == "udp" => 17,
                serde_json::Value::Number(n) => n
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| bad("protocol"))?,
                _ => return Err(bad("protocol")),
            };
            let port = |v: &serde_json::Value| {
                v.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| bad("port"))
            };
            flows.push(LabFlow {
                destination: addr
                    .as_str()
                    .and_then(|a| a.parse().ok())
                    .ok_or_else(|| bad("address"))?,
                protocol,
                source_port: port(sport)?,
                destination_port: port(dport)?,
            });
        }
    }
    Ok(flows)
}

/// The Quick scan's targets inside the lab: the resolver as the primary target (DNS and TCP
/// 443), the internet node's link address and the web server as the other ping targets (the web
/// server also answers DNS), and a name of the lab zone.
pub fn lab_targets() -> QuickScanTargets {
    QuickScanTargets {
        primary: addr::RESOLVER4.into(),
        others: [addr::INET4.into(), addr::WEB4.into()],
        dns_name: addr::WWW_NAME.into(),
    }
}

/// A binary of this crate built with the running test: the nearest `<dir>/<name>` above the
/// test's executable. Cargo builds a package's binaries before its integration tests, into
/// `target/<profile>/`; the test itself sits below that (`deps/`, or `build/<package>/…/out/`
/// in newer layouts).
fn sibling_binary(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .take(6)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

/// The DNS tests of the Full diagnostics against the lab (S21): the computer's resolver over UDP
/// and TCP, and the web server as the public resolver over every transport, with
/// `whoami.lab.example` (class CH) as its identity question and the lab zone's test names.
pub fn lab_dns_targets() -> DnsCheckTargets {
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
            // C7: the router's resolver (only the `router-dns` scenario runs one).
            DnsServerDecl {
                server: Target::Gateway,
                role: ServerRole::Router,
                transports: vec![Transport::Udp, Transport::Tcp],
                tls_name: None,
                doh_path: None,
                identity: None,
            },
            DnsServerDecl {
                server: Target::Address {
                    address: addr::WEB4.into(),
                },
                role: ServerRole::Public,
                transports: Transport::ALL.to_vec(),
                tls_name: Some(addr::DNS_TLS_NAME.into()),
                doh_path: None,
                // As `whoami.cloudflare` (ADR 013): the asker's address in class CH, which an
                // interceptor cannot answer.
                identity: Some(IdentityQuery {
                    name: addr::WHOAMI_NAME.into(),
                    record_type: DnsRecordType::Txt,
                    class: lagtrail_probe::DnsClass::Ch,
                }),
            },
        ],
        names: DnsCheckNames {
            popular: addr::WWW_NAME.into(),
            random_parent: "lab.example".into(),
            nonexistent_parents: vec!["lab.example".into(), "invalid".into()],
            dnssec_signed: addr::SIGNED_NAME.into(),
            dnssec_bogus: addr::BOGUS_NAME.into(),
            large: LargeQuery {
                name: addr::BIG_NAME.into(),
                record_type: DnsRecordType::Txt,
                udp_size: 4096,
            },
        },
    }
}

/// The network tests of the Full diagnostics against the lab (S21 part 2): the router, the web
/// server's HTTPS, downloads, connectivity check, QUIC and ports, and IPv4 against IPv6.
pub fn lab_net_targets() -> NetCheckTargets {
    let web: std::net::IpAddr = addr::WEB4.into();
    let port = |port| PortTarget { address: web, port };
    NetCheckTargets {
        gateway: true,
        https: vec![
            format!("https://{}/small", addr::WWW_NAME),
            format!("https://{}/small", addr::WEB4),
        ],
        large: Some(LargeTransfer {
            small: format!("http://{}/small", addr::WEB4),
            large: format!("http://{}/big", addr::WEB4),
            min_bytes: addr::BIG_BODY_LEN as u64,
        }),
        captive: Some(CaptiveCheck {
            url: format!("http://{}/generate_204", addr::WEB4),
            expect_status: 204,
        }),
        quic: vec![QuicTarget {
            address: web,
            port: addr::HTTPS_PORT,
            server_name: addr::WWW_NAME.into(),
        }],
        ports: vec![
            port(addr::HTTP_PORT),
            port(addr::HTTPS_PORT),
            port(853),
            port(addr::ECHO_PORT),
        ],
        ipv6: Some(FamilyPair {
            v4: (addr::WEB4, addr::HTTPS_PORT).into(),
            v6: (addr::WEB6, addr::HTTPS_PORT).into(),
        }),
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if std::env::var_os(KEEP_ENV).is_none()
            && let Err(e) = self.ctl(["down"])
        {
            eprintln!("could not remove the lab: {e}");
        }
    }
}

fn describe(cmd: &Command) -> String {
    let mut text = cmd.get_program().to_string_lossy().into_owned();
    for arg in cmd.get_args() {
        let arg = arg.to_string_lossy();
        text.push(' ');
        text.extend(arg.chars().take(80));
        if arg.chars().nth(80).is_some() {
            text.push('…');
        }
    }
    text
}

fn checked(cmd: &Command, output: Output) -> Result<Output, LabError> {
    if output.status.success() {
        Ok(output)
    } else {
        Err(LabError::new(format!(
            "`{}` failed ({}): {}{}",
            describe(cmd),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

/// Runs `cmd` with a time limit and collects its output. On timeout the command gets SIGTERM
/// (which `sudo` passes on), then SIGKILL.
fn run(cmd: &mut Command, timeout: Duration) -> Result<Output, LabError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| LabError::new(format!("cannot start `{}`: {e}", describe(cmd))))?;
    let stdout = reader(child.stdout.take());
    let stderr = reader(child.stderr.take());
    let status = match wait(&mut child, timeout)? {
        Some(status) => status,
        None => {
            terminate(&mut child);
            return Err(LabError::new(format!(
                "`{}` did not finish within {timeout:?}",
                describe(cmd)
            )));
        }
    };
    Ok(Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

fn reader(pipe: Option<impl Read + Send + 'static>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    })
}

fn wait(child: &mut Child, timeout: Duration) -> Result<Option<ExitStatus>, LabError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| LabError::new(e.to_string()))? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn terminate(child: &mut Child) {
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();
    if !matches!(wait(child, Duration::from_secs(3)), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests;
