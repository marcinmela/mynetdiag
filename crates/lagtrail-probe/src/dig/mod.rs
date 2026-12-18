//! A DNS query that keeps the whole answer, over UDP, TCP, TLS (DoT), HTTPS (DoH) or QUIC
//! (DoQ): the DNS tool of the Tools tab (S14, ADR 018; DESIGN §7 H) and the extended DNS tests
//! (S21, ADR 026; DESIGN §7 E2–E8).
//!
//! The probe engine's DNS probe ([`crate::ProbeSpec::dns`]) keeps what a diagnosis needs
//! (rcode, flags, addresses, TXT) and runs over UDP from a fixed source port. A person asking a
//! server by hand wants to see every record (MX, NS, SOA, …) and to choose the transport, so
//! this module sends its own query. It still takes its packet from the prober's budget, has a
//! hard timeout and stops when cancelled.
//!
//! - **Encrypted transports** use the crate's one TLS configuration (the system's certificate
//!   verifier, [`crate::tls`]) and run on a thread of their own with a small runtime, because
//!   the verifier may block (ADR 018) and the engine's thread must not. The packet is still
//!   taken from the shared budget before the thread starts.
//! - **DoH** is one `POST` of `application/dns-message` over HTTP/1.1 (RFC 8484) to the server's
//!   address, with the TLS name as SNI and `Host`. HTTP/2 is not offered (ADR 026).
//! - **DoQ** is one query on one bidirectional QUIC stream with message id 0 (RFC 9250).

pub(crate) mod secure;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::Record;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::engine::Prober;
use crate::result::{ErrorCode, ProbeStatus, SkipReason};
use crate::spec::{DnsClass, DnsRecordType, MAX_TIMEOUT, SpecError};

pub use crate::http_timing::TlsInfo;

/// How the query travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Udp,
    /// RFC 7766: a two-byte length before the message, one query per connection.
    Tcp,
    /// DNS over TLS (RFC 7858): TCP framing inside TLS, port 853.
    Dot,
    /// DNS over HTTPS (RFC 8484), port 443.
    Doh,
    /// DNS over QUIC (RFC 9250), UDP port 853.
    Doq,
}

impl Transport {
    /// Every transport, in the order the tests and the UI list them.
    pub const ALL: [Transport; 5] = [
        Transport::Udp,
        Transport::Tcp,
        Transport::Dot,
        Transport::Doh,
        Transport::Doq,
    ];

    /// The port a server listens on for this transport.
    pub fn default_port(self) -> u16 {
        match self {
            Transport::Udp | Transport::Tcp => 53,
            Transport::Dot | Transport::Doq => 853,
            Transport::Doh => 443,
        }
    }

    /// Whether the query is encrypted (and the server's certificate checked).
    pub fn encrypted(self) -> bool {
        matches!(self, Transport::Dot | Transport::Doh | Transport::Doq)
    }
}

/// The path DoH queries go to when none is given (RFC 8484's example, used by the public
/// resolvers).
pub const DEFAULT_DOH_PATH: &str = "/dns-query";

/// An EDNS(0) record in the query (RFC 6891).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Edns {
    /// The largest UDP answer the client accepts (at least 512).
    pub udp_size: u16,
    /// DNSSEC OK (RFC 3225): ask for signatures, and for the AD bit of a validating resolver.
    pub dnssec_ok: bool,
}

/// One query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigQuery {
    pub server: IpAddr,
    pub port: u16,
    pub transport: Transport,
    pub name: String,
    pub record_type: DnsRecordType,
    pub class: DnsClass,
    /// For the whole exchange (TCP: connect, send and answer; encrypted: with the handshake).
    pub timeout: Duration,
    /// Encrypted transports: the name the certificate must carry, also sent as SNI (DoH: and
    /// as `Host`). Without it the server's address is checked against the certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    /// DoH: the path of the query (default [`DEFAULT_DOH_PATH`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh_path: Option<String>,
    /// An EDNS(0) record; none by default (as `dig +noedns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edns: Option<Edns>,
}

impl DigQuery {
    pub fn new(server: IpAddr, name: impl Into<String>, record_type: DnsRecordType) -> Self {
        DigQuery {
            server,
            port: 53,
            transport: Transport::Udp,
            name: name.into(),
            record_type,
            class: DnsClass::In,
            timeout: crate::DEFAULT_TIMEOUT,
            tls_name: None,
            doh_path: None,
            edns: None,
        }
    }

    /// The same query over `transport`, on that transport's default port.
    pub fn over(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self.port = transport.default_port();
        self
    }

    pub fn validate(&self) -> Result<(), SpecError> {
        if self.timeout.is_zero() || self.timeout > MAX_TIMEOUT {
            return Err(SpecError::Timeout);
        }
        if self.port == 0 {
            return Err(SpecError::Port);
        }
        if hickory_proto::rr::Name::from_ascii(&self.name).is_err() {
            return Err(SpecError::DnsName);
        }
        if let Some(name) = &self.tls_name
            && rustls::pki_types::ServerName::try_from(name.as_str()).is_err()
        {
            return Err(SpecError::DnsName);
        }
        if let Some(path) = &self.doh_path
            && (!path.starts_with('/') || path.parse::<http::uri::PathAndQuery>().is_err())
        {
            return Err(SpecError::DnsName);
        }
        Ok(())
    }
}

/// One resource record, as text (zone-file style, as `dig` prints it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigRecord {
    pub name: String,
    pub ttl: u32,
    pub class: String,
    pub record_type: String,
    pub data: String,
}

/// The header flags of an answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigFlags {
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub authentic_data: bool,
    pub checking_disabled: bool,
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigResult {
    /// `ok` when an answer arrived (whatever its rcode); otherwise why not.
    pub status: ProbeStatus,
    pub transport: Transport,
    /// From sending the query (TCP and encrypted: from the start of the connect) to the answer.
    pub rtt: Option<Duration>,
    /// TCP and encrypted transports: the TCP handshake (DoQ: none).
    pub connect: Option<Duration>,
    /// Response code (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, …) and its name.
    pub rcode: Option<u16>,
    pub rcode_name: Option<String>,
    pub flags: DigFlags,
    pub answers: Vec<DigRecord>,
    pub authority: Vec<DigRecord>,
    pub additional: Vec<DigRecord>,
    /// Size of the answer.
    pub bytes: usize,
    /// Datagrams with another id or question, ignored (UDP).
    pub stale: u16,
    /// Encrypted transports: the TLS (or QUIC) handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake: Option<Duration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
    /// The EDNS record of the answer, if it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edns: Option<Edns>,
    /// A technical detail of a failure (not translated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl DigResult {
    pub fn new(transport: Transport, status: ProbeStatus) -> Self {
        DigResult {
            status,
            transport,
            rtt: None,
            connect: None,
            rcode: None,
            rcode_name: None,
            flags: DigFlags::default(),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            bytes: 0,
            stale: 0,
            handshake: None,
            tls: None,
            edns: None,
            detail: None,
        }
    }

    /// A query that was not sent because `reason`.
    pub fn skipped(transport: Transport, reason: SkipReason) -> Self {
        DigResult::new(transport, ProbeStatus::Skipped(reason))
    }

    /// Whether an answer arrived.
    pub fn answered(&self) -> bool {
        self.status == ProbeStatus::Ok
    }

    fn failed(transport: Transport, status: ProbeStatus, detail: Option<String>) -> Self {
        let mut result = DigResult::new(transport, status);
        result.detail = detail;
        result
    }
}

/// The largest answer read over UDP.
const MAX_UDP: usize = 65_535;

/// Sends `query` and waits for its answer, at most `query.timeout`.
pub async fn query(prober: &Prober, query: &DigQuery, cancel: &CancellationToken) -> DigResult {
    if let Err(err) = query.validate() {
        return DigResult::new(
            query.transport,
            ProbeStatus::Error(ErrorCode::InvalidSpec(err)),
        );
    }
    if query.transport.encrypted() {
        return secure::off_thread(prober, query, cancel).await;
    }
    let id = next_id();
    let Ok((question, wire)) = crate::probes::query_message_with(
        id,
        &query.name,
        query.record_type,
        query.class,
        query.edns,
    ) else {
        return DigResult::new(
            query.transport,
            ProbeStatus::Error(ErrorCode::InvalidSpec(SpecError::DnsName)),
        );
    };
    let exchange = async {
        prober.limiter().acquire().await;
        let deadline = Instant::now() + query.timeout;
        let target = SocketAddr::new(query.server, query.port);
        let body = async {
            match query.transport {
                Transport::Udp => udp(target, id, &question, &wire).await,
                _ => tcp(target, id, &wire).await,
            }
        };
        match tokio::time::timeout_at(deadline, body).await {
            Ok(result) => result,
            Err(_) => DigResult::new(query.transport, ProbeStatus::Timeout),
        }
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => {
            DigResult::new(query.transport, ProbeStatus::Skipped(SkipReason::Cancelled))
        }
        result = exchange => result,
    }
}

async fn udp(
    target: SocketAddr,
    id: u16,
    question: &hickory_proto::op::Query,
    wire: &[u8],
) -> DigResult {
    let failed =
        |err: std::io::Error| DigResult::new(Transport::Udp, crate::net::classify(&err, true));
    let local: SocketAddr = match target {
        SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = match UdpSocket::bind(local).await {
        Ok(socket) => socket,
        Err(err) => return failed(err),
    };
    if let Err(err) = socket.connect(target).await {
        return failed(err);
    }
    let sent = Instant::now();
    if let Err(err) = socket.send(wire).await {
        return failed(err);
    }
    let mut buf = vec![0u8; MAX_UDP];
    let mut stale = 0u16;
    loop {
        let n = match socket.recv(&mut buf).await {
            Ok(n) => n,
            Err(err) => {
                let mut result = failed(err);
                result.stale = stale;
                return result;
            }
        };
        let rtt = sent.elapsed();
        let data = &buf[..n];
        if data.len() < 2 || data[..2] != id.to_be_bytes() {
            stale = stale.saturating_add(1);
            continue;
        }
        let Ok(message) = Message::from_vec(data) else {
            let mut result = DigResult::new(
                Transport::Udp,
                ProbeStatus::Error(ErrorCode::MalformedReply),
            );
            result.rtt = Some(rtt);
            return result;
        };
        if message.metadata.message_type != MessageType::Response
            || (!message.queries.is_empty() && message.queries.first() != Some(question))
        {
            stale = stale.saturating_add(1);
            continue;
        }
        let mut result = from_message(Transport::Udp, &message, n);
        result.rtt = Some(rtt);
        result.stale = stale;
        return result;
    }
}

async fn tcp(target: SocketAddr, id: u16, wire: &[u8]) -> DigResult {
    let started = Instant::now();
    let stream = match TcpStream::connect(target).await {
        Ok(stream) => stream,
        Err(err) => {
            return DigResult::new(Transport::Tcp, crate::net::classify(&err, false));
        }
    };
    let connect = started.elapsed();
    let mut result = framed_exchange(Transport::Tcp, stream, id, wire).await;
    result.rtt = result.rtt.map(|_| started.elapsed());
    result.connect = Some(connect);
    result
}

/// One length-prefixed query and its answer over an open stream (TCP, TLS or a QUIC stream;
/// RFC 7766 §8). `rtt` is set to a placeholder the caller replaces.
async fn framed_exchange<S>(transport: Transport, mut stream: S, id: u16, wire: &[u8]) -> DigResult
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(len) = u16::try_from(wire.len()) else {
        return DigResult::new(
            transport,
            ProbeStatus::Error(ErrorCode::InvalidSpec(SpecError::DnsName)),
        );
    };
    let mut framed = Vec::with_capacity(wire.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(wire);
    if let Err(err) = stream.write_all(&framed).await {
        return io_failure(transport, &err);
    }
    let mut len = [0u8; 2];
    let read = async {
        stream.read_exact(&mut len).await?;
        let mut data = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut data).await?;
        Ok::<_, std::io::Error>(data)
    };
    let data = match read.await {
        Ok(data) => data,
        Err(err) => return io_failure(transport, &err),
    };
    let mut result = parse_answer(transport, id, &data);
    result.rtt = Some(Duration::ZERO);
    result
}

/// A failed read or write on a stream: an early end is a malformed answer, a TLS error keeps
/// its kind, the rest is the socket's error.
fn io_failure(transport: Transport, err: &std::io::Error) -> DigResult {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return DigResult::failed(
            transport,
            ProbeStatus::Error(ErrorCode::MalformedReply),
            Some(err.to_string()),
        );
    }
    let (failure, detail) = crate::tls::classify(err);
    let status = match failure {
        crate::tls::TlsFailure::Certificate => ProbeStatus::Error(ErrorCode::Certificate),
        crate::tls::TlsFailure::Tls => ProbeStatus::Error(ErrorCode::Tls),
        crate::tls::TlsFailure::Io => crate::net::classify(err, false),
    };
    DigResult::failed(transport, status, Some(detail))
}

/// An answer read in one piece (TCP framing, an HTTP body): it must carry the query's id.
fn parse_answer(transport: Transport, id: u16, data: &[u8]) -> DigResult {
    let parsed = Message::from_vec(data)
        .ok()
        .filter(|m| m.metadata.id == id && m.metadata.message_type == MessageType::Response);
    match parsed {
        Some(message) => from_message(transport, &message, data.len()),
        None => DigResult::new(transport, ProbeStatus::Error(ErrorCode::MalformedReply)),
    }
}

fn record(r: &Record) -> DigRecord {
    DigRecord {
        name: r.name.to_string(),
        ttl: r.ttl,
        class: r.dns_class.to_string(),
        record_type: r.record_type().to_string(),
        data: r.data.to_string(),
    }
}

/// The parts of an answer the tool shows.
fn from_message(transport: Transport, message: &Message, bytes: usize) -> DigResult {
    let meta = &message.metadata;
    let mut result = DigResult::new(transport, ProbeStatus::Ok);
    result.rcode = Some(u16::from(meta.response_code));
    result.rcode_name = Some(meta.response_code.to_string());
    result.flags = DigFlags {
        authoritative: meta.authoritative,
        truncated: meta.truncation,
        recursion_desired: meta.recursion_desired,
        recursion_available: meta.recursion_available,
        authentic_data: meta.authentic_data,
        checking_disabled: meta.checking_disabled,
    };
    result.answers = message.answers.iter().map(record).collect();
    result.authority = message.authorities.iter().map(record).collect();
    result.additional = message.additionals.iter().map(record).collect();
    result.bytes = bytes;
    result.edns = message.edns.as_ref().map(|e| Edns {
        udp_size: e.max_payload(),
        dnssec_ok: e.flags().dnssec_ok,
    });
    result
}

fn next_id() -> u16 {
    use std::hash::{BuildHasher, RandomState};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEED: OnceLock<RandomState> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    SEED.get_or_init(RandomState::new).hash_one(n) as u16
}

#[cfg(test)]
mod tests;
