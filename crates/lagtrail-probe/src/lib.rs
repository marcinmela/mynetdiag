//! Network probes (DESIGN §5.2, §5.3; ADR 004 and ADR 009): ICMP echo, UDP, TCP connect and
//! DNS, each from a fixed source port if asked, with an optional TTL.
//!
//! - [`ProbeSpec`] says what to send; [`Prober::run`] sends it and returns a [`ProbeResult`]
//!   with one of the statuses `ok`, `timeout`, `error(code)`, `skipped(reason)` and
//!   `blocked(permission)`.
//! - Every probe has a hard timeout and a cancellation token, takes its packet from a global
//!   packets-per-second budget ([`PacketLimiter`]), and is tracked by a [`Watchdog`].
//! - Durations are measured on the monotonic clock; [`ProbeResult::started_at`] is the only
//!   wall-clock value.
//! - Answers after the timeout are told apart from missing ones ([`ProbeResult::late`]), and
//!   answers to earlier probes on the same flow are never taken for this probe's answer
//!   ([`ProbeResult::stale_replies`]).
//!
//! The crate has no user-visible text: statuses and codes are enums, translated by the UI and
//! the CLI.
//!
//! On top of the probes (S07, ADR 011), generic over [`ProbeRunner`]:
//! - [`flow`]: the flow test (D3) and its statistics: share of dead flows, consistency and an
//!   exact p-value against random loss;
//! - [`trace`]: traceroute and MTR over one fixed flow (D1, D2), hop classification with silent
//!   hops and ICMP rate limits (§8.4), the path of a dead flow (D4) and multipath hops (D6);
//! - [`direction`]: loss direction from interface receive counters (D5).
//!
//! For the manual tools of the Tools tab (S14, ADR 018), on the same packet budget:
//! - [`dig`]: a DNS query over UDP or TCP that keeps every record;
//! - [`http_timing`]: an HTTP(S) request with a DNS → TCP → TLS → first byte → body breakdown
//!   (F5), with the system's certificate verifier. The HTTP monitor uses it too (S15).
//!
//! For the monitors (S15, ADR 019): [`ntp`], one SNTP query on its own socket, taking one packet
//! from the prober's budget.
//!
//! For the speed test (S22, ADR 027): [`speed`], download and upload transfers over M-Lab's ndt7
//! protocol or against an HTTP server of the user's own, with byte and time limits.

pub mod dig;
pub mod direction;
pub mod dns_checks;
mod engine;
pub mod flow;
pub mod http_timing;
mod limiter;
mod net;
pub mod net_checks;
pub mod ntp;
pub mod packet;
mod probes;
mod result;
mod runner;
mod spec;
pub mod speed;
mod sys;
mod tls;
pub mod trace;
mod watchdog;

pub use engine::{Prober, ProberConfig};
pub use limiter::PacketLimiter;
pub use result::{
    Attribution, DnsAnswer, ErrorCode, Feature, IcmpReport, Permission, ProbeResult, ProbeStatus,
    Reply, SkipReason, icmp_error_code,
};
pub use runner::ProbeRunner;
pub use spec::{
    DEFAULT_ECHO_PAYLOAD, DEFAULT_TIMEOUT, DnsClass, DnsRecordType, MAX_ECHO_PAYLOAD, MAX_TIMEOUT,
    ProbeKind, ProbeSpec, Protocol, SpecError,
};
pub use tokio_util::sync::CancellationToken;
pub use watchdog::{Overdue, WatchGuard, Watchdog, WatchdogEvent};

#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;
