//! DNS over TLS, HTTPS and QUIC (DESIGN §7 E2; ADR 026).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{DEFAULT_DOH_PATH, DigQuery, DigResult, TlsInfo, Transport, framed_exchange};
use crate::engine::Prober;
use crate::result::{ErrorCode, ProbeStatus, SkipReason};
use crate::spec::SpecError;
use crate::tls;

/// The largest DoH or DoQ answer read (a DNS message is at most 64 KiB).
const MAX_ANSWER: usize = 65_537;

const USER_AGENT: &str = concat!("Lagtrail/", env!("CARGO_PKG_VERSION"));

/// Runs an encrypted query on a thread of its own with a small runtime: the system's certificate
/// verifier may block (ADR 018). The packet comes from the prober's budget first, and a cancel
/// returns at once, leaving the thread to finish on its own.
pub(super) async fn off_thread(
    prober: &Prober,
    query: &DigQuery,
    cancel: &CancellationToken,
) -> DigResult {
    let transport = query.transport;
    let cancelled = || DigResult::skipped(transport, SkipReason::Cancelled);
    tokio::select! {
        biased;
        () = cancel.cancelled() => return cancelled(),
        _ = prober.limiter().acquire() => {}
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    let owned = query.clone();
    let stop = cancel.clone();
    let spawned = std::thread::Builder::new()
        .name("mnd-dig-tls".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let result = runtime.block_on(async {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => DigResult::skipped(owned.transport, SkipReason::Cancelled),
                    result = tokio::time::timeout(owned.timeout, exchange(&owned)) => {
                        result.unwrap_or_else(|_| DigResult::new(owned.transport, ProbeStatus::Timeout))
                    }
                }
            });
            runtime.shutdown_background();
            let _ = tx.send(result);
        });
    if spawned.is_err() {
        return DigResult::failed(
            transport,
            ProbeStatus::Error(ErrorCode::Os(0)),
            Some("could not start a thread".into()),
        );
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => cancelled(),
        result = rx => result.unwrap_or_else(|_| DigResult::new(transport, ProbeStatus::Timeout)),
    }
}

async fn exchange(query: &DigQuery) -> DigResult {
    let target = SocketAddr::new(query.server, query.port);
    // RFC 8484 and RFC 9250 ask for id 0 (it helps HTTP caches; QUIC streams need no id).
    let id = match query.transport {
        Transport::Doh | Transport::Doq => 0,
        _ => super::next_id(),
    };
    let Ok((_, wire)) = crate::probes::query_message_with(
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
    let name = server_name(query);
    match query.transport {
        Transport::Dot => dot(target, &name, id, &wire).await,
        Transport::Doh => doh(query, target, &name, &wire).await,
        Transport::Doq => doq(target, &name, &wire).await,
        Transport::Udp | Transport::Tcp => DigResult::new(
            query.transport,
            ProbeStatus::Error(ErrorCode::InvalidSpec(SpecError::Port)),
        ),
    }
}

/// The name checked against the certificate: the TLS name, or the server's address.
fn server_name(query: &DigQuery) -> String {
    query
        .tls_name
        .clone()
        .unwrap_or_else(|| query.server.to_string())
}

/// A TCP connect and a TLS handshake offering `alpn`.
async fn tls_connect(
    transport: Transport,
    target: SocketAddr,
    name: &str,
    alpn: &[u8],
    result: &mut DigResult,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let started = Instant::now();
    let stream = match TcpStream::connect(target).await {
        Ok(stream) => stream,
        Err(err) => {
            *result = DigResult::new(transport, crate::net::classify(&err, false));
            return None;
        }
    };
    let _ = stream.set_nodelay(true);
    result.connect = Some(started.elapsed());
    let config = match tls::client_config(&[alpn]) {
        Ok(config) => config,
        Err(err) => {
            result.status = ProbeStatus::Error(ErrorCode::Tls);
            result.detail = Some(err);
            return None;
        }
    };
    let Ok(server) = rustls::pki_types::ServerName::try_from(name.to_owned()) else {
        result.status = ProbeStatus::Error(ErrorCode::InvalidSpec(SpecError::DnsName));
        return None;
    };
    let handshake = Instant::now();
    match tokio_rustls::TlsConnector::from(config)
        .connect(server, stream)
        .await
    {
        Ok(tls) => {
            result.handshake = Some(handshake.elapsed());
            let (version, cipher) = tls::session_info(tls.get_ref().1);
            result.tls = Some(TlsInfo { version, cipher });
            Some(tls)
        }
        Err(err) => {
            let failed = super::io_failure(transport, &err);
            result.status = failed.status;
            result.detail = failed.detail;
            None
        }
    }
}

/// Keeps what the handshake measured in the answer's result.
fn carry(from: &DigResult, mut to: DigResult, started: Instant) -> DigResult {
    to.connect = from.connect;
    to.handshake = from.handshake;
    to.tls = from.tls.clone();
    if to.rtt.is_some() || to.answered() {
        to.rtt = Some(started.elapsed());
    }
    to
}

async fn dot(target: SocketAddr, name: &str, id: u16, wire: &[u8]) -> DigResult {
    let started = Instant::now();
    let mut setup = DigResult::new(Transport::Dot, ProbeStatus::Ok);
    let Some(tls) = tls_connect(Transport::Dot, target, name, tls::ALPN_DOT, &mut setup).await
    else {
        return setup;
    };
    let answer = framed_exchange(Transport::Dot, tls, id, wire).await;
    carry(&setup, answer, started)
}

async fn doh(query: &DigQuery, target: SocketAddr, name: &str, wire: &[u8]) -> DigResult {
    use hyper::header;

    let started = Instant::now();
    let mut setup = DigResult::new(Transport::Doh, ProbeStatus::Ok);
    let Some(tls) = tls_connect(Transport::Doh, target, name, tls::ALPN_HTTP1, &mut setup).await
    else {
        return setup;
    };
    let fail = |status, detail: String| {
        carry(
            &setup,
            DigResult::failed(Transport::Doh, status, Some(detail)),
            started,
        )
    };
    let host = match (query.tls_name.as_deref(), query.server) {
        (Some(name), _) => name.to_owned(),
        (None, IpAddr::V6(v6)) => format!("[{v6}]"),
        (None, IpAddr::V4(v4)) => v4.to_string(),
    };
    let authority = if query.port == 443 {
        host
    } else {
        format!("{host}:{}", query.port)
    };
    let path = query.doh_path.as_deref().unwrap_or(DEFAULT_DOH_PATH);
    let request = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri(path)
        .header(header::HOST, authority)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(header::ACCEPT, "application/dns-message")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::copy_from_slice(wire)));
    let request = match request {
        Ok(request) => request,
        Err(err) => {
            return fail(
                ProbeStatus::Error(ErrorCode::InvalidSpec(SpecError::DnsName)),
                err.to_string(),
            );
        }
    };
    let io = hyper_util::rt::TokioIo::new(tls);
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(pair) => pair,
        Err(err) => {
            return fail(
                ProbeStatus::Error(ErrorCode::MalformedReply),
                err.to_string(),
            );
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let response = match sender.send_request(request).await {
        Ok(response) => response,
        Err(err) => return fail(hyper_status(&err), err.to_string()),
    };
    let status = response.status().as_u16();
    if status != 200 {
        return fail(
            ProbeStatus::Error(ErrorCode::HttpStatus(status)),
            format!("HTTP {status}"),
        );
    }
    let body = match Limited::new(response.into_body(), MAX_ANSWER)
        .collect()
        .await
    {
        Ok(body) => body.to_bytes(),
        Err(err) => {
            return fail(
                ProbeStatus::Error(ErrorCode::MalformedReply),
                err.to_string(),
            );
        }
    };
    let mut answer = super::parse_answer(Transport::Doh, 0, &body);
    answer.rtt = Some(Duration::ZERO);
    carry(&setup, answer, started)
}

fn hyper_status(err: &hyper::Error) -> ProbeStatus {
    let mut source = std::error::Error::source(err);
    while let Some(inner) = source {
        if let Some(io) = inner.downcast_ref::<std::io::Error>() {
            return super::io_failure(Transport::Doh, io).status;
        }
        source = inner.source();
    }
    if err.is_parse() || err.is_incomplete_message() {
        ProbeStatus::Error(ErrorCode::MalformedReply)
    } else {
        ProbeStatus::Error(ErrorCode::ConnectionRefused)
    }
}

async fn doq(target: SocketAddr, name: &str, wire: &[u8]) -> DigResult {
    let started = Instant::now();
    let mut result = DigResult::new(Transport::Doq, ProbeStatus::Ok);
    let endpoint = match quic_endpoint(target, &[tls::ALPN_DOQ]) {
        Ok(endpoint) => endpoint,
        Err(status) => {
            result.status = status;
            return result;
        }
    };
    let connection = match endpoint.connect(target, name) {
        Ok(connecting) => connecting.await,
        Err(err) => {
            result.status = ProbeStatus::Error(ErrorCode::InvalidSpec(SpecError::DnsName));
            result.detail = Some(err.to_string());
            return result;
        }
    };
    let connection = match connection {
        Ok(connection) => connection,
        Err(err) => {
            result.status = quic_status(&err);
            result.detail = Some(err.to_string());
            return result;
        }
    };
    result.handshake = Some(started.elapsed());
    result.tls = Some(TlsInfo {
        version: Some("TLSv1_3".into()),
        cipher: None,
    });
    let exchange = async {
        let (mut send, mut recv) = connection.open_bi().await?;
        let len = u16::try_from(wire.len()).unwrap_or(u16::MAX);
        send.write_all(&len.to_be_bytes()).await?;
        send.write_all(wire).await?;
        send.finish()?;
        let data = recv.read_to_end(MAX_ANSWER).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(data)
    };
    let data = match exchange.await {
        Ok(data) => data,
        Err(err) => {
            result.status = match err.downcast_ref::<quinn::ConnectionError>() {
                Some(err) => quic_status(err),
                None => ProbeStatus::Error(ErrorCode::MalformedReply),
            };
            result.detail = Some(err.to_string());
            return result;
        }
    };
    connection.close(0u32.into(), b"");
    let framed_len = data
        .get(..2)
        .map(|l| usize::from(u16::from_be_bytes([l[0], l[1]])));
    let mut answer = match framed_len {
        Some(len) if data.len() == len + 2 => super::parse_answer(Transport::Doq, 0, &data[2..]),
        _ => DigResult::new(
            Transport::Doq,
            ProbeStatus::Error(ErrorCode::MalformedReply),
        ),
    };
    answer.rtt = Some(started.elapsed());
    answer.handshake = result.handshake;
    answer.tls = result.tls;
    answer
}

/// A client QUIC endpoint for one connection to `target`, offering `alpn`.
pub(crate) fn quic_endpoint(
    target: SocketAddr,
    alpn: &[&[u8]],
) -> Result<quinn::Endpoint, ProbeStatus> {
    let crypto = tls::client_config(alpn).map_err(|_| ProbeStatus::Error(ErrorCode::Tls))?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|_| ProbeStatus::Error(ErrorCode::Tls))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    // One query: no keep-alives; the caller's time limit ends a silent connection.
    transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
        30_000,
    ))));
    config.transport_config(Arc::new(transport));
    let local: SocketAddr = match target {
        SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let mut endpoint =
        quinn::Endpoint::client(local).map_err(|err| crate::net::classify(&err, true))?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

/// What a failed QUIC connection means.
pub(crate) fn quic_status(err: &quinn::ConnectionError) -> ProbeStatus {
    use quinn::ConnectionError as E;
    match err {
        E::TimedOut => ProbeStatus::Timeout,
        E::TransportError(t) => {
            let reason = t.to_string().to_ascii_lowercase();
            if reason.contains("certificate") {
                ProbeStatus::Error(ErrorCode::Certificate)
            } else {
                ProbeStatus::Error(ErrorCode::Tls)
            }
        }
        E::ConnectionClosed(_) | E::VersionMismatch => ProbeStatus::Error(ErrorCode::Tls),
        E::ApplicationClosed(_) | E::Reset => ProbeStatus::Error(ErrorCode::ConnectionRefused),
        E::LocallyClosed | E::CidsExhausted => ProbeStatus::Error(ErrorCode::Os(0)),
    }
}
