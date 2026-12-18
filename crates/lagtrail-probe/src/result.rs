//! What a probe found: [`ProbeResult`] with one of the statuses from DESIGN §5.3 (`ok`,
//! `timeout`, `error(code)`, `skipped(reason)`, `blocked(permission)`).
//!
//! Nothing here is user-visible text: statuses, codes and reasons are enums, and the UI and the
//! CLI turn them into translated messages (`.ftl`).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::spec::{Protocol, SpecError};

/// The outcome of one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub protocol: Protocol,
    pub status: ProbeStatus,
    /// Wall-clock time when the probe started (for timestamps only, never for durations).
    pub started_at: SystemTime,
    /// Time spent waiting for the packet budget before the first packet was sent (monotonic).
    pub queued: Duration,
    /// Time from the first packet sent to the answer (monotonic). Present for `ok` and for
    /// errors that came back from the network (RST, ICMP errors).
    pub rtt: Option<Duration>,
    /// Time from the start of [`Prober::run`](crate::Prober::run) until the probe finished,
    /// including `queued` (monotonic).
    pub elapsed: Duration,
    /// The local address and port the probe used, once a socket was bound.
    pub local_addr: Option<SocketAddr>,
    /// What came back, for `ok`.
    pub reply: Option<Reply>,
    /// An ICMP error attributed to this probe (Time Exceeded, Destination Unreachable).
    pub icmp: Option<IcmpReport>,
    /// An answer that arrived after `timeout` but within `late_window` (status `timeout`):
    /// its round-trip time.
    pub late: Option<Duration>,
    /// Answers on the same flow that belonged to earlier probes (other DNS id or ICMP
    /// sequence number) and were therefore ignored: late replies to previous probes.
    pub stale_replies: u16,
    /// The watchdog had to stop the probe because it overran its hard limit. Always a bug in a
    /// probe; the status is then `timeout`.
    pub watchdog_fired: bool,
}

/// DESIGN §5.3: "no measurement ≠ loss".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum ProbeStatus {
    /// The expected answer arrived within the timeout.
    Ok,
    /// Nothing attributable arrived within the timeout.
    Timeout,
    /// A definite negative answer from the network, or a local failure.
    Error(ErrorCode),
    /// The probe did not run.
    Skipped(SkipReason),
    /// The OS refused the probe for lack of a permission.
    Blocked(Permission),
}

impl ProbeStatus {
    pub fn is_ok(self) -> bool {
        self == ProbeStatus::Ok
    }
}

/// Why a probe failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "code", content = "value", rename_all = "snake_case")]
pub enum ErrorCode {
    /// TCP: the target answered with RST.
    ConnectionRefused,
    /// UDP/DNS: ICMP port unreachable (or the OS reported it as a refused connection).
    PortUnreachable,
    /// ICMP host unreachable, or the OS has no route to the host.
    HostUnreachable,
    /// ICMP network unreachable, or the OS has no route to the network.
    NetworkUnreachable,
    /// ICMP destination unreachable "administratively prohibited" (codes 9, 10, 13).
    AdminProhibited,
    /// Another ICMP destination unreachable code.
    Unreachable(u8),
    /// A router answered with ICMP Time Exceeded: the TTL ran out on the way.
    TimeExceeded,
    /// The fixed source port is in use.
    AddrInUse,
    /// The source address is not available.
    AddrNotAvailable,
    /// The network is down (no interface up).
    NetworkDown,
    /// The answer matched the probe but could not be parsed.
    MalformedReply,
    /// The server's TLS certificate was not accepted (DNS over TLS, HTTPS or QUIC).
    Certificate,
    /// Another TLS or QUIC handshake failure (no common protocol, an alert from the server).
    Tls,
    /// DNS over HTTPS: the server answered with this HTTP status instead of 200.
    HttpStatus(u16),
    /// The spec was rejected before anything was sent.
    InvalidSpec(SpecError),
    /// Another OS error (raw `errno` / `WSAGetLastError` / IP Helper status).
    Os(i32),
}

/// Why a probe did not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", content = "feature", rename_all = "snake_case")]
pub enum SkipReason {
    /// Cancelled through its cancellation token.
    Cancelled,
    /// This OS or address family does not offer the probe.
    Unsupported(Feature),
}

/// Features that may be missing on some systems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    /// ICMP echo over IPv6 (not implemented yet).
    IcmpV6Echo,
    /// ICMP echo on this OS.
    IcmpEcho,
    /// A TTL on ICMP echo requests on this OS.
    IcmpTtl,
    /// Whole-message DNS queries ([`crate::dig`]): a runner that only sends probes.
    DnsMessage,
}

/// The permission that was missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "permission", content = "errno", rename_all = "snake_case")]
pub enum Permission {
    /// Linux: the user's group is outside `net.ipv4.ping_group_range`, so ICMP datagram
    /// sockets are refused (DESIGN §6: fix with a sysctl or the helper).
    IcmpSocket,
    /// The OS refused a socket operation (EPERM/EACCES/WSAEACCES), e.g. a sandbox or firewall.
    Os(i32),
}

/// What came back for an `ok` probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reply {
    /// ICMP echo reply.
    IcmpEcho { from: IpAddr, bytes: usize },
    /// A UDP datagram on the probe's flow.
    Udp { bytes: usize },
    /// The TCP handshake completed (and the connection was reset at once).
    TcpConnected,
    /// A DNS response carrying the query's id and question.
    Dns(DnsAnswer),
}

/// The parts of a DNS response a diagnosis needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAnswer {
    /// RCODE (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, …), including the EDNS extended bits.
    pub rcode: u16,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_available: bool,
    /// Number of records in the answer section.
    pub answer_count: u16,
    /// A and AAAA addresses in the answer section.
    pub addresses: Vec<IpAddr>,
    /// TXT records in the answer section, each record's strings joined (S08: Team Cymru and
    /// `whoami.cloudflare`).
    #[serde(default)]
    pub txt: Vec<String>,
    /// Size of the response in bytes.
    pub bytes: usize,
}

/// An ICMP error attributed to a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IcmpReport {
    /// Who sent it (a router for Time Exceeded), when the OS reports it.
    pub from: Option<IpAddr>,
    pub icmp_type: u8,
    pub code: u8,
    /// How it was attributed.
    pub via: Attribution,
}

/// How an ICMP error was matched to its probe (ADR 004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attribution {
    /// macOS: the per-process ICMP listener matched the quoted ports or echo id/sequence.
    QuotedHeader,
    /// Linux: the probe socket's own `IP_RECVERR` error queue.
    ErrorQueue,
    /// Windows: `IcmpSendEcho2` status.
    IcmpApi,
    /// Windows: `IP_RECVERR` control message or `TCP_ICMP_ERROR_INFO` (experimental).
    Winsock,
    /// Only the socket error was seen (e.g. ECONNREFUSED); no sender address.
    SocketError,
}

impl IcmpReport {
    /// The [`ErrorCode`] for this ICMP error (IPv4 type/code numbers).
    pub fn error_code(&self) -> ErrorCode {
        icmp_error_code(self.icmp_type, self.code)
    }
}

/// Maps an ICMPv4 error type/code to an [`ErrorCode`].
pub fn icmp_error_code(icmp_type: u8, code: u8) -> ErrorCode {
    use crate::packet::{ICMP_DEST_UNREACHABLE, ICMP_TIME_EXCEEDED};
    match (icmp_type, code) {
        (ICMP_TIME_EXCEEDED, _) => ErrorCode::TimeExceeded,
        (ICMP_DEST_UNREACHABLE, 0 | 6) => ErrorCode::NetworkUnreachable,
        (ICMP_DEST_UNREACHABLE, 1 | 7) => ErrorCode::HostUnreachable,
        (ICMP_DEST_UNREACHABLE, 3) => ErrorCode::PortUnreachable,
        (ICMP_DEST_UNREACHABLE, 9 | 10 | 13) => ErrorCode::AdminProhibited,
        (_, code) => ErrorCode::Unreachable(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_codes_map_to_error_codes() {
        assert_eq!(icmp_error_code(11, 0), ErrorCode::TimeExceeded);
        assert_eq!(icmp_error_code(3, 0), ErrorCode::NetworkUnreachable);
        assert_eq!(icmp_error_code(3, 1), ErrorCode::HostUnreachable);
        assert_eq!(icmp_error_code(3, 3), ErrorCode::PortUnreachable);
        assert_eq!(icmp_error_code(3, 13), ErrorCode::AdminProhibited);
        assert_eq!(icmp_error_code(3, 4), ErrorCode::Unreachable(4));
    }

    #[test]
    fn statuses_serialize_with_stable_names() {
        let cases = [
            (ProbeStatus::Ok, r#"{"status":"ok"}"#),
            (ProbeStatus::Timeout, r#"{"status":"timeout"}"#),
            (
                ProbeStatus::Error(ErrorCode::PortUnreachable),
                r#"{"status":"error","detail":{"code":"port_unreachable"}}"#,
            ),
            (
                ProbeStatus::Error(ErrorCode::Os(61)),
                r#"{"status":"error","detail":{"code":"os","value":61}}"#,
            ),
            (
                ProbeStatus::Skipped(SkipReason::Cancelled),
                r#"{"status":"skipped","detail":{"reason":"cancelled"}}"#,
            ),
            (
                ProbeStatus::Blocked(Permission::IcmpSocket),
                r#"{"status":"blocked","detail":{"permission":"icmp_socket"}}"#,
            ),
        ];
        for (status, json) in cases {
            assert_eq!(serde_json::to_string(&status).unwrap(), json);
            assert_eq!(serde_json::from_str::<ProbeStatus>(json).unwrap(), status);
        }
    }
}
