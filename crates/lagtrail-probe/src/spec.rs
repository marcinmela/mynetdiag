//! What a probe does: [`ProbeSpec`] (DESIGN §5.2: target, protocol, source port, TTL, timeout).

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Default answer timeout of a probe.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// Upper bound for [`ProbeSpec::timeout`] and [`ProbeSpec::late_window`] each: a probe never
/// runs longer than twice this.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);
/// Default payload of an ICMP echo request, in bytes (after the 8-byte ICMP header).
pub const DEFAULT_ECHO_PAYLOAD: u16 = 24;
/// Largest ICMP echo payload a probe sends (no fragmentation on a 1500-byte path).
pub const MAX_ECHO_PAYLOAD: u16 = 1400;

/// One probe: where to, over which protocol, from which source port, with which TTL, and how
/// long to wait.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub kind: ProbeKind,
    /// The destination (for DNS, the server).
    pub target: IpAddr,
    /// Fixed local port for UDP, TCP and DNS (the flow test needs the same port every time).
    /// For ICMP echo it is the echo identifier, which is the "port" of an ICMP flow. `None`
    /// lets the OS (UDP, TCP, Linux ICMP) or the engine (macOS ICMP) choose.
    pub source_port: Option<u16>,
    /// IP TTL (hop limit) of the probe's packets; `None` keeps the OS default.
    pub ttl: Option<u8>,
    /// How long after sending an answer still counts. Measured from the first packet sent, not
    /// from the start of the wait for the packet budget.
    pub timeout: Duration,
    /// How long after `timeout` the probe keeps listening to tell a **late** answer from a
    /// missing one. The probe's status is `timeout` either way; a late answer is recorded in
    /// [`ProbeResult::late`](crate::ProbeResult::late). Zero (the default) stops at `timeout`.
    pub late_window: Duration,
}

/// The protocol of a probe and its protocol-specific parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ProbeKind {
    /// ICMP echo request (ping). IPv4 only for now.
    IcmpEcho { payload_len: u16 },
    /// One UDP datagram; any datagram that comes back on the same flow is the answer.
    Udp { port: u16, payload: Vec<u8> },
    /// TCP connect (SYN → SYN-ACK or RST), closed with RST.
    TcpConnect { port: u16 },
    /// One DNS query over UDP. The answer must carry the query's id and question.
    Dns {
        port: u16,
        name: String,
        record_type: DnsRecordType,
        /// Query class; `IN` unless set (S08 asks `whoami.cloudflare` in class `CH`).
        #[serde(default, skip_serializing_if = "DnsClass::is_internet")]
        class: DnsClass,
    },
}

/// DNS query classes the probe can ask in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DnsClass {
    /// Internet, the class of every ordinary query.
    #[default]
    In,
    /// Chaos: server-specific information such as `whoami.cloudflare` (the address the
    /// server sees, ADR 013).
    Ch,
}

impl DnsClass {
    pub fn is_internet(&self) -> bool {
        *self == DnsClass::In
    }
}

/// DNS record types the probe can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DnsRecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Ptr,
    Soa,
    Txt,
    /// A zone's keys: with DNSSEC signatures a large answer (the root's is about 1.1 kB, E8).
    Dnskey,
}

/// The protocol of a probe, without parameters (for the watchdog and logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    IcmpEcho,
    Udp,
    TcpConnect,
    Dns,
}

impl ProbeKind {
    pub fn protocol(&self) -> Protocol {
        match self {
            ProbeKind::IcmpEcho { .. } => Protocol::IcmpEcho,
            ProbeKind::Udp { .. } => Protocol::Udp,
            ProbeKind::TcpConnect { .. } => Protocol::TcpConnect,
            ProbeKind::Dns { .. } => Protocol::Dns,
        }
    }
}

impl ProbeSpec {
    fn new(kind: ProbeKind, target: IpAddr) -> Self {
        Self {
            kind,
            target,
            source_port: None,
            ttl: None,
            timeout: DEFAULT_TIMEOUT,
            late_window: Duration::ZERO,
        }
    }

    /// ICMP echo request with the default payload size.
    pub fn icmp_echo(target: IpAddr) -> Self {
        Self::new(
            ProbeKind::IcmpEcho {
                payload_len: DEFAULT_ECHO_PAYLOAD,
            },
            target,
        )
    }

    /// One UDP datagram with `payload` to `target:port`.
    pub fn udp(target: IpAddr, port: u16, payload: impl Into<Vec<u8>>) -> Self {
        Self::new(
            ProbeKind::Udp {
                port,
                payload: payload.into(),
            },
            target,
        )
    }

    /// TCP connect to `target:port`.
    pub fn tcp_connect(target: IpAddr, port: u16) -> Self {
        Self::new(ProbeKind::TcpConnect { port }, target)
    }

    /// DNS query for `name` / `record_type` to the server `server:53`.
    pub fn dns(server: IpAddr, name: impl Into<String>, record_type: DnsRecordType) -> Self {
        Self::new(
            ProbeKind::Dns {
                port: 53,
                name: name.into(),
                record_type,
                class: DnsClass::In,
            },
            server,
        )
    }

    /// Sets the query class of a DNS probe; other probes are left as they are.
    pub fn with_dns_class(mut self, dns_class: DnsClass) -> Self {
        if let ProbeKind::Dns { class, .. } = &mut self.kind {
            *class = dns_class;
        }
        self
    }

    pub fn with_source_port(mut self, port: u16) -> Self {
        self.source_port = Some(port);
        self
    }

    pub fn with_ttl(mut self, ttl: u8) -> Self {
        self.ttl = Some(ttl);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_late_window(mut self, late_window: Duration) -> Self {
        self.late_window = late_window;
        self
    }

    pub fn protocol(&self) -> Protocol {
        self.kind.protocol()
    }

    /// The longest a probe may take once its first packet is sent: `timeout + late_window`.
    pub fn hard_limit(&self) -> Duration {
        self.timeout + self.late_window
    }

    /// Checks the limits that keep a probe bounded and polite. `Err` names the first problem.
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.timeout.is_zero() || self.timeout > MAX_TIMEOUT {
            return Err(SpecError::Timeout);
        }
        if self.late_window > MAX_TIMEOUT {
            return Err(SpecError::LateWindow);
        }
        if self.ttl == Some(0) {
            return Err(SpecError::Ttl);
        }
        match &self.kind {
            ProbeKind::IcmpEcho { payload_len } if *payload_len > MAX_ECHO_PAYLOAD => {
                Err(SpecError::Payload)
            }
            ProbeKind::Udp { port: 0, .. }
            | ProbeKind::TcpConnect { port: 0 }
            | ProbeKind::Dns { port: 0, .. } => Err(SpecError::Port),
            ProbeKind::Udp { payload, .. } if payload.len() > usize::from(MAX_ECHO_PAYLOAD) => {
                Err(SpecError::Payload)
            }
            ProbeKind::Dns { name, .. } if hickory_proto::rr::Name::from_ascii(name).is_err() => {
                Err(SpecError::DnsName)
            }
            _ => Ok(()),
        }
    }
}

/// Why a [`ProbeSpec`] was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecError {
    /// `timeout` is zero or longer than [`MAX_TIMEOUT`].
    Timeout,
    /// `late_window` is longer than [`MAX_TIMEOUT`].
    LateWindow,
    /// TTL 0.
    Ttl,
    /// Destination port 0.
    Port,
    /// Payload longer than [`MAX_ECHO_PAYLOAD`].
    Payload,
    /// The DNS name does not parse.
    DnsName,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    #[test]
    fn builders_set_defaults_and_options() {
        let spec = ProbeSpec::tcp_connect(TARGET, 443)
            .with_source_port(40_000)
            .with_ttl(3)
            .with_timeout(Duration::from_millis(500))
            .with_late_window(Duration::from_millis(250));
        assert_eq!(spec.protocol(), Protocol::TcpConnect);
        assert_eq!(spec.source_port, Some(40_000));
        assert_eq!(spec.ttl, Some(3));
        assert_eq!(spec.hard_limit(), Duration::from_millis(750));
        assert_eq!(spec.validate(), Ok(()));
        assert_eq!(
            ProbeSpec::icmp_echo(TARGET).late_window,
            Duration::ZERO,
            "late detection is opt-in"
        );
    }

    #[test]
    fn validation_rejects_unbounded_or_invalid_specs() {
        let base = ProbeSpec::udp(TARGET, 9, b"x".to_vec());
        assert_eq!(
            base.clone().with_timeout(Duration::ZERO).validate(),
            Err(SpecError::Timeout)
        );
        assert_eq!(
            base.clone()
                .with_timeout(MAX_TIMEOUT + Duration::from_millis(1))
                .validate(),
            Err(SpecError::Timeout)
        );
        assert_eq!(
            base.clone().with_late_window(MAX_TIMEOUT * 2).validate(),
            Err(SpecError::LateWindow)
        );
        assert_eq!(base.clone().with_ttl(0).validate(), Err(SpecError::Ttl));
        assert_eq!(
            ProbeSpec::tcp_connect(TARGET, 0).validate(),
            Err(SpecError::Port)
        );
        assert_eq!(
            ProbeSpec::udp(TARGET, 9, vec![0; 2000]).validate(),
            Err(SpecError::Payload)
        );
        assert_eq!(
            ProbeSpec::dns(TARGET, "bad name..example", DnsRecordType::A).validate(),
            Err(SpecError::DnsName)
        );
        assert_eq!(
            ProbeSpec::dns(TARGET, "example.com", DnsRecordType::Aaaa).validate(),
            Ok(())
        );
    }

    #[test]
    fn spec_round_trips_through_json() {
        let spec = ProbeSpec::dns(TARGET, "example.com", DnsRecordType::Txt).with_source_port(5353);
        let json = serde_json::to_string(&spec).unwrap();
        assert!(json.contains(r#""protocol":"dns""#), "{json}");
        assert!(json.contains(r#""record_type":"TXT""#), "{json}");
        assert_eq!(serde_json::from_str::<ProbeSpec>(&json).unwrap(), spec);
        // The default class is not written, so older JSON still reads.
        assert!(!json.contains("class"), "{json}");
        let chaos = spec.with_dns_class(DnsClass::Ch);
        let json = serde_json::to_string(&chaos).unwrap();
        assert!(json.contains(r#""class":"CH""#), "{json}");
        assert_eq!(serde_json::from_str::<ProbeSpec>(&json).unwrap(), chaos);
        // Not a DNS probe: unchanged.
        let tcp = ProbeSpec::tcp_connect(TARGET, 443);
        assert_eq!(tcp.clone().with_dns_class(DnsClass::Ch), tcp);
    }
}
