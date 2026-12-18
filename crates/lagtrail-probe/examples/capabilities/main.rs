//! S02 spike: which low-level probes work without administrator or root privileges on this OS.
//!
//! Prints a Markdown matrix (works / no answer / needs privileges / unsupported / fails) for:
//! ICMP echo, ICMP with a set TTL, UDP and TCP from a fixed source port, UDP and TCP with a set
//! TTL plus receiving the ICMP Time Exceeded attributed to that flow, and a raw socket for
//! reference. Results and the decisions based on them: docs/adr/004-probes-and-privileges.md.
//!
//! ```text
//! cargo run -p lagtrail-probe --example capabilities -- [--target 1.1.1.1] [--first-ttl 1]
//!     [--max-ttl 10]
//!     [--timeout-ms 1000] [--udp-port N] [--tcp-port N] [--show-addresses]
//!     [--only icmp-echo,tcp-ttl]
//! ```
//!
//! Network etiquette: targets are limited to three public resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9)
//! and to RFC 5737 documentation ranges (used by the network-namespace lab in CI). Probes are
//! sent one at a time, each with a hard timeout; a full run sends well under 100 packets.
//!
//! Router addresses are redacted by default, so that the output can be pasted into issues.
//! This is a developer tool: its English output is not translated (like `xtask`).

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
compile_error!("the capabilities spike supports macOS, Linux and Windows");

mod portable;
mod report;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(unix)]
mod unix;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
use macos as os;
#[cfg(target_os = "windows")]
use windows as os;

use std::net::Ipv4Addr;
use std::time::Duration;

// The packet parser lives in the library since S05 (one copy for the spike and the probes).
use lagtrail_probe::packet;
use report::{Redactor, Row, Status};

/// Public resolvers the spike may probe (task rules: no other public hosts).
const ALLOWED_TARGETS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
];
pub const UDP_PORT: u16 = 53;
pub const TCP_PORT: u16 = 443;
/// Pause between consecutive probes, to keep the packet rate low.
pub const PACE: Duration = Duration::from_millis(100);
/// Pause before each TTL check. Routers rate-limit the ICMP errors they generate (Linux:
/// a burst of 6, then 1 per second per destination), so back-to-back TTL checks would see
/// silent hops that are not packet loss.
pub const COOLDOWN: Duration = Duration::from_secs(4);
/// Probes sent at the first answering TTL to check that the flow is repeatable.
pub const REPEATS: u8 = 3;

/// Settings shared by all checks.
#[derive(Debug, Clone, Copy)]
pub struct Ctx {
    pub target: Ipv4Addr,
    /// First TTL of a sweep; 2 skips the home gateway and tests attribution through NAT.
    pub first_ttl: u8,
    pub max_ttl: u8,
    /// Fixed source ports (`--udp-port`, `--tcp-port`); a free port is picked when unset.
    pub udp_port: Option<u16>,
    pub tcp_port: Option<u16>,
    pub timeout: Duration,
    pub redact: Redactor,
    /// ICMP identifier; also a seed for DNS query ids.
    pub id: u16,
}

/// The answer to one TTL-limited probe.
pub enum Hop {
    /// A router answered with Time Exceeded attributed to this probe; `how` says how it was
    /// attributed (quoted ports, error queue, API).
    TimeExceeded { router: Ipv4Addr, how: String },
    /// The probe reached the target (reply, RST, port unreachable).
    Reached(String),
    /// An ICMP message arrived that could not be attributed to this probe.
    Unattributed(String),
    /// Nothing within the timeout.
    Silent,
    /// The OS refused a step: the check ends with this row.
    Refused(Row),
}

impl Hop {
    fn summary(&self) -> String {
        match self {
            Hop::TimeExceeded { .. } => "Time Exceeded".into(),
            Hop::Reached(detail) => format!("reached: {detail}"),
            Hop::Unattributed(detail) => format!("unattributed: {detail}"),
            Hop::Silent => "no answer".into(),
            Hop::Refused(row) => format!("refused: {}", row.detail),
        }
    }
}

/// Sends probes with TTL 1, 2, … until a router answers, then repeats that TTL to check that
/// the same source port gets the same kind of answer every time.
pub fn ttl_sweep(id: &'static str, ctx: &Ctx, mut probe: impl FnMut(u8, u16) -> Hop) -> Row {
    let mut seq: u16 = 0;
    let mut next = |ttl| {
        seq += 1;
        std::thread::sleep(PACE);
        probe(ttl, seq)
    };
    let mut unattributed = Vec::new();
    for ttl in ctx.first_ttl..=ctx.max_ttl {
        match next(ttl) {
            Hop::TimeExceeded { router, how } => {
                let mut answered = 1;
                let mut misses = Vec::new();
                for _ in 1..REPEATS {
                    match next(ttl) {
                        Hop::TimeExceeded { .. } => answered += 1,
                        other => misses.push(other.summary()),
                    }
                }
                let status = if answered == REPEATS {
                    Status::Works
                } else {
                    Status::Fails
                };
                return Row::new(
                    id,
                    status,
                    format!(
                        "Time Exceeded from {} at TTL {ttl}, attributed via {how}; \
                         {answered}/{REPEATS} probes at that TTL answered{}",
                        ctx.redact.addr(router),
                        if misses.is_empty() {
                            String::new()
                        } else {
                            format!(" (others: {})", misses.join(", "))
                        }
                    ),
                );
            }
            Hop::Reached(detail) => {
                return Row::new(
                    id,
                    Status::NoAnswer,
                    format!(
                        "target reached at TTL {ttl} ({detail}), but no router answered \
                         TTL {}–{}{}",
                        ctx.first_ttl,
                        ttl - 1,
                        unattributed_note(&unattributed)
                    ),
                );
            }
            Hop::Unattributed(detail) => unattributed.push(detail),
            Hop::Silent => {}
            Hop::Refused(row) => return row,
        }
    }
    let status = if unattributed.is_empty() {
        Status::NoAnswer
    } else {
        Status::Fails
    };
    Row::new(
        id,
        status,
        format!(
            "no attributable Time Exceeded for TTL {}–{}{}",
            ctx.first_ttl,
            ctx.max_ttl,
            unattributed_note(&unattributed)
        ),
    )
}

fn unattributed_note(unattributed: &[String]) -> String {
    match unattributed.first() {
        None => String::new(),
        Some(first) => format!(
            "; {} unattributed ICMP message(s), first: {first}",
            unattributed.len()
        ),
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: capabilities [--target 1.1.1.1|8.8.8.8|9.9.9.9|<RFC 5737 address>] \
         [--first-ttl N] [--max-ttl 1-30] [--timeout-ms 100-5000] [--udp-port N] [--tcp-port N] [--show-addresses] [--only id,id]"
    );
    std::process::exit(2)
}

fn parse_args() -> (Ctx, Option<Vec<String>>) {
    let mut target = ALLOWED_TARGETS[0];
    let mut first_ttl = 1;
    let mut max_ttl = 10;
    let mut timeout_ms = 1000;
    let mut show_addresses = false;
    let mut only = None;
    let mut udp_port = None;
    let mut tcp_port = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--target" => target = value().parse().unwrap_or_else(|_| usage()),
            "--first-ttl" => first_ttl = value().parse().unwrap_or_else(|_| usage()),
            "--max-ttl" => max_ttl = value().parse().unwrap_or_else(|_| usage()),
            "--timeout-ms" => timeout_ms = value().parse().unwrap_or_else(|_| usage()),
            "--udp-port" => udp_port = Some(value().parse().unwrap_or_else(|_| usage())),
            "--tcp-port" => tcp_port = Some(value().parse().unwrap_or_else(|_| usage())),
            "--show-addresses" => show_addresses = true,
            "--only" => only = Some(value().split(',').map(str::to_owned).collect()),
            _ => usage(),
        }
    }
    if !(ALLOWED_TARGETS.contains(&target) || report::is_documentation(target))
        || !(1..=30).contains(&max_ttl)
        || !(1..=max_ttl).contains(&first_ttl)
        || !(100..=5000).contains(&timeout_ms)
    {
        usage();
    }
    let ctx = Ctx {
        target,
        first_ttl,
        max_ttl,
        udp_port,
        tcp_port,
        timeout: Duration::from_millis(timeout_ms),
        redact: Redactor {
            show_addresses,
            target,
        },
        id: (std::process::id() as u16) | 0x8000,
    };
    (ctx, only)
}

fn main() {
    let (ctx, only) = parse_args();
    println!("## Probe capabilities ({})", std::env::consts::OS);
    println!();
    for (key, value) in os::environment() {
        println!("- {key}: {value}");
    }
    println!("- target: {}", ctx.target);
    println!(
        "- TTL {}–{}, timeout per probe: {} ms",
        ctx.first_ttl,
        ctx.max_ttl,
        ctx.timeout.as_millis()
    );
    println!();

    let mut rows = Vec::new();
    type Check = fn(&Ctx) -> Row;
    let checks: [(&str, Check); 8] = [
        ("raw-icmp-socket", portable::raw_icmp_socket),
        ("icmp-dgram-socket", |_| portable::icmp_dgram_socket()),
        ("icmp-echo", os::icmp_echo),
        ("icmp-ttl", os::icmp_ttl),
        ("udp-fixed-port", portable::udp_fixed_port),
        ("udp-ttl", os::udp_ttl),
        ("tcp-fixed-port", portable::tcp_fixed_port),
        ("tcp-ttl", os::tcp_ttl),
    ];
    for (id, check) in checks {
        if only
            .as_ref()
            .is_some_and(|only| !only.iter().any(|o| o == id))
        {
            continue;
        }
        if id.ends_with("-ttl") && !rows.is_empty() {
            std::thread::sleep(COOLDOWN);
        }
        let row = check(&ctx);
        eprintln!("checked {}: {}", row.id, row.status);
        rows.push(row);
    }
    report::print_table(&rows);
}
