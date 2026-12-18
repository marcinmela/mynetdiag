//! An HTTP(S) request with a timing breakdown: DNS → TCP → TLS → first byte → body (DESIGN §4.3
//! and §7 F5, H; S14, ADR 018).
//!
//! `reqwest` does not expose its phases, so each one is done here: the system resolver
//! (`getaddrinfo`, as a browser would), a TCP connect, a TLS handshake with `rustls` and the
//! system's certificate verifier, then one HTTP/1.1 request with `hyper`. The first byte is the
//! first read that returns data after the request was written, measured under hyper.
//!
//! - One request, no redirects (a `3xx` is reported with its `Location`), `Connection: close`.
//! - The body is read up to [`HttpSpec::max_body`] bytes, then the connection is dropped.
//! - The connect takes one packet from the prober's budget; the whole request has one hard
//!   timeout and stops at once when cancelled.
//! - **Threads.** On some systems the certificate verifier blocks (macOS may check revocation
//!   over the network), so callers that share a runtime with timing-sensitive probes should run
//!   this on its own thread (the app does; ADR 018).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::limiter::PacketLimiter;
use crate::spec::MAX_TIMEOUT;

/// The default for [`HttpSpec::max_body`]: 1 MiB.
pub const DEFAULT_MAX_BODY: u64 = 1 << 20;
/// The default for [`HttpSpec::timeout`].
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

const USER_AGENT: &str = concat!("Lagtrail/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpMethod {
    Get,
    Head,
}

/// One request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpSpec {
    /// `http://` or `https://` URL.
    pub url: String,
    pub method: HttpMethod,
    /// For the whole request, all phases together.
    pub timeout: Duration,
    /// The most body bytes read.
    pub max_body: u64,
    /// Send this body with `POST` instead of `method` (S21: SOAP to a router's UPnP service).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post: Option<PostBody>,
    /// Keep the body read in [`HttpResult::body`] (S21: a router's UPnP description).
    #[serde(default)]
    pub keep_body: bool,
}

/// A request body and its headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostBody {
    pub content_type: String,
    /// Extra headers, e.g. `SOAPAction`.
    pub headers: Vec<(String, String)>,
    pub data: Vec<u8>,
}

impl HttpSpec {
    pub fn get(url: impl Into<String>) -> Self {
        HttpSpec {
            url: url.into(),
            method: HttpMethod::Get,
            timeout: DEFAULT_TIMEOUT,
            max_body: DEFAULT_MAX_BODY,
            post: None,
            keep_body: false,
        }
    }
}

/// A part of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpPhase {
    /// Checking the URL.
    Url,
    Dns,
    Connect,
    Tls,
    /// Writing the request and waiting for the first byte of the answer.
    Request,
    /// Reading the status line and headers.
    Response,
    Body,
}

/// Why the request did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpErrorKind {
    /// Not an `http://` or `https://` URL with a host.
    InvalidUrl,
    /// The time limit ran out in this phase.
    Timeout,
    Cancelled,
    /// The name has no address (or the resolver failed).
    NameNotResolved,
    ConnectionRefused,
    /// Host or network unreachable, or the network is down.
    Unreachable,
    /// The connection was reset or closed early.
    ConnectionReset,
    /// The server's certificate was not accepted (expired, wrong name, unknown issuer, …).
    Certificate,
    /// Another TLS failure (no common protocol or cipher, alert from the server).
    Tls,
    /// The answer is not valid HTTP/1.x.
    Protocol,
    /// The system refused (a firewall or missing permission).
    Blocked,
    Other,
}

/// A failed request: where it stopped and why. `detail` is technical text, not translated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpError {
    pub phase: HttpPhase,
    pub kind: HttpErrorKind,
    pub detail: Option<String>,
}

/// Durations of the phases that ran. The first byte is measured from the moment the request
/// was written; the body from the end of the headers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTimings {
    pub dns: Option<Duration>,
    pub connect: Option<Duration>,
    pub tls: Option<Duration>,
    pub first_byte: Option<Duration>,
    pub body: Option<Duration>,
    pub total: Duration,
}

/// The TLS session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfo {
    /// For example `TLSv1_3`.
    pub version: Option<String>,
    /// For example `TLS13_AES_128_GCM_SHA256`.
    pub cipher: Option<String>,
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResult {
    pub error: Option<HttpError>,
    /// The address connected to.
    pub address: Option<SocketAddr>,
    pub timings: HttpTimings,
    pub tls: Option<TlsInfo>,
    /// Status code and HTTP version of the answer.
    pub status: Option<u16>,
    pub version: Option<String>,
    /// A few headers worth showing.
    pub location: Option<String>,
    pub server: Option<String>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    /// Body bytes read, and whether more were left unread.
    pub body_bytes: u64,
    pub body_truncated: bool,
    /// The body read, with [`HttpSpec::keep_body`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Vec<u8>>,
}

impl HttpResult {
    fn empty() -> Self {
        HttpResult {
            error: None,
            address: None,
            timings: HttpTimings::default(),
            tls: None,
            status: None,
            version: None,
            location: None,
            server: None,
            content_type: None,
            content_length: None,
            body_bytes: 0,
            body_truncated: false,
            body: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn default_for_tests() -> Self {
        Self::empty()
    }

    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }
}

/// A checked URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub https: bool,
    /// Host name or address (IPv6 without brackets).
    pub host: String,
    pub port: u16,
    /// The `Host` header.
    pub authority: String,
    pub path: String,
}

/// Splits `url` into what the request needs. `None` unless it is an `http://` or `https://`
/// URL with a host and no user name.
pub fn parse_url(url: &str) -> Option<Target> {
    let uri: http::Uri = url.trim().parse().ok()?;
    let https = match uri.scheme_str()? {
        s if s.eq_ignore_ascii_case("https") => true,
        s if s.eq_ignore_ascii_case("http") => false,
        _ => return None,
    };
    let authority = uri.authority()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.is_empty() {
        return None;
    }
    let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
    let path = uri
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| !p.is_empty())
        .unwrap_or("/")
        .to_owned();
    Some(Target {
        https,
        host: host.to_owned(),
        port,
        authority: authority.as_str().to_owned(),
        path,
    })
}

/// Sends the request of `spec`. Takes one packet from `limiter` before connecting.
pub async fn request(
    limiter: &PacketLimiter,
    spec: &HttpSpec,
    cancel: &CancellationToken,
) -> HttpResult {
    request_into(limiter, spec, cancel, None).await
}

/// Like [`request`], and also returns the body read (up to [`HttpSpec::max_body`] bytes). For
/// small documents such as M-Lab's server list (S22, ADR 027).
pub async fn fetch(
    limiter: &PacketLimiter,
    spec: &HttpSpec,
    cancel: &CancellationToken,
) -> (HttpResult, Vec<u8>) {
    let sink = Mutex::new(Vec::new());
    let result = request_into(limiter, spec, cancel, Some(&sink)).await;
    (result, sink.into_inner().unwrap_or_else(|e| e.into_inner()))
}

async fn request_into(
    limiter: &PacketLimiter,
    spec: &HttpSpec,
    cancel: &CancellationToken,
    sink: Option<&Mutex<Vec<u8>>>,
) -> HttpResult {
    let begun = Instant::now();
    let fail = |phase, kind, detail: Option<String>| HttpError {
        phase,
        kind,
        detail,
    };
    let Some(target) = parse_url(&spec.url) else {
        let mut result = HttpResult::empty();
        result.error = Some(fail(HttpPhase::Url, HttpErrorKind::InvalidUrl, None));
        return result;
    };
    if spec.timeout.is_zero() || spec.timeout > MAX_TIMEOUT {
        let mut result = HttpResult::empty();
        result.error = Some(fail(
            HttpPhase::Url,
            HttpErrorKind::InvalidUrl,
            Some("timeout".into()),
        ));
        return result;
    }
    // The body records progress into `state`, so a timeout or cancel keeps what was measured.
    let state = Mutex::new((HttpResult::empty(), HttpPhase::Dns));
    let body = run(limiter, spec, &target, &state, sink);
    let deadline = begun + spec.timeout;
    let stopped = tokio::select! {
        biased;
        () = cancel.cancelled() => Some(HttpErrorKind::Cancelled),
        () = tokio::time::sleep_until(deadline) => Some(HttpErrorKind::Timeout),
        () = body => None,
    };
    let (mut result, phase) = state.into_inner().unwrap_or_else(|e| e.into_inner());
    if let Some(kind) = stopped {
        result.error = Some(fail(phase, kind, None));
    }
    result.timings.total = begun.elapsed();
    result
}

type State = Mutex<(HttpResult, HttpPhase)>;

fn update(state: &State, f: impl FnOnce(&mut HttpResult, &mut HttpPhase)) {
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    let (result, phase) = &mut *guard;
    f(result, phase);
}

fn set_error(state: &State, kind: HttpErrorKind, detail: Option<String>) {
    update(state, |r, phase| {
        r.error = Some(HttpError {
            phase: *phase,
            kind,
            detail,
        });
    });
}

async fn run(
    limiter: &PacketLimiter,
    spec: &HttpSpec,
    target: &Target,
    state: &State,
    sink: Option<&Mutex<Vec<u8>>>,
) {
    // DNS.
    let address = match target.host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, target.port),
        Err(_) => {
            let started = Instant::now();
            let found = tokio::net::lookup_host((target.host.as_str(), target.port)).await;
            let took = started.elapsed();
            update(state, |r, _| r.timings.dns = Some(took));
            match found.map(|mut addrs| addrs.next()) {
                Ok(Some(addr)) => addr,
                Ok(None) => return set_error(state, HttpErrorKind::NameNotResolved, None),
                Err(err) => {
                    return set_error(state, HttpErrorKind::NameNotResolved, Some(err.to_string()));
                }
            }
        }
    };
    // TCP.
    update(state, |r, phase| {
        r.address = Some(address);
        *phase = HttpPhase::Connect;
    });
    limiter.acquire().await;
    let started = Instant::now();
    let stream = match TcpStream::connect(address).await {
        Ok(stream) => stream,
        Err(err) => return set_error(state, io_kind(&err), Some(err.to_string())),
    };
    let _ = stream.set_nodelay(true);
    update(state, |r, _| r.timings.connect = Some(started.elapsed()));
    if !target.https {
        return exchange(stream, spec, target, state, sink).await;
    }
    // TLS.
    update(state, |_, phase| *phase = HttpPhase::Tls);
    let config = match crate::tls::client_config(&[crate::tls::ALPN_HTTP1]) {
        Ok(config) => config,
        Err(err) => return set_error(state, HttpErrorKind::Tls, Some(err)),
    };
    let name = match rustls::pki_types::ServerName::try_from(target.host.clone()) {
        Ok(name) => name,
        Err(err) => {
            return set_error(state, HttpErrorKind::InvalidUrl, Some(err.to_string()));
        }
    };
    let started = Instant::now();
    let tls = match tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await
    {
        Ok(tls) => tls,
        Err(err) => {
            let (kind, detail) = tls_error(&err);
            return set_error(state, kind, Some(detail));
        }
    };
    let (version, cipher) = crate::tls::session_info(tls.get_ref().1);
    let info = TlsInfo { version, cipher };
    update(state, |r, _| {
        r.timings.tls = Some(started.elapsed());
        r.tls = Some(info);
    });
    exchange(tls, spec, target, state, sink).await;
}

/// The request and its answer over an open connection.
async fn exchange<S>(
    stream: S,
    spec: &HttpSpec,
    target: &Target,
    state: &State,
    sink: Option<&Mutex<Vec<u8>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use hyper::header;

    update(state, |_, phase| *phase = HttpPhase::Request);
    let marks = Arc::new(Mutex::new(Marks::default()));
    let io = hyper_util::rt::TokioIo::new(Timed {
        inner: stream,
        marks: marks.clone(),
    });
    let method = match (&spec.post, spec.method) {
        (Some(_), _) => hyper::Method::POST,
        (None, HttpMethod::Get) => hyper::Method::GET,
        (None, HttpMethod::Head) => hyper::Method::HEAD,
    };
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(target.path.as_str())
        .header(header::HOST, target.authority.as_str())
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, "*/*")
        .header(header::CONNECTION, "close");
    let payload = match &spec.post {
        Some(post) => {
            builder = builder.header(header::CONTENT_TYPE, post.content_type.as_str());
            for (name, value) in &post.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            Bytes::copy_from_slice(&post.data)
        }
        None => Bytes::new(),
    };
    let request = builder.body(http_body_util::Full::new(payload));
    let request = match request {
        Ok(request) => request,
        Err(err) => return set_error(state, HttpErrorKind::InvalidUrl, Some(err.to_string())),
    };
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(pair) => pair,
        Err(err) => return set_error(state, HttpErrorKind::Protocol, Some(err.to_string())),
    };
    let mut conn = std::pin::pin!(conn);
    let mut conn_done = false;
    // The connection may finish (`Connection: close`) in the same poll that delivers the
    // answer, so its end is noted and the answer still awaited.
    let send = sender.send_request(request);
    let mut send = std::pin::pin!(send);
    let response = loop {
        tokio::select! {
            biased;
            response = &mut send => break response,
            ended = &mut conn, if !conn_done => {
                conn_done = true;
                if let Err(err) = ended {
                    update(state, |r, _| {
                        r.timings.first_byte =
                            marks.lock().unwrap_or_else(|e| e.into_inner()).first_byte();
                    });
                    return set_error(state, hyper_kind(&err), Some(err.to_string()));
                }
            }
        }
    };
    let first_byte = marks.lock().unwrap_or_else(|e| e.into_inner()).first_byte();
    let response = match response {
        Ok(response) => response,
        Err(err) => {
            update(state, |r, phase| {
                r.timings.first_byte = first_byte;
                if first_byte.is_some() {
                    *phase = HttpPhase::Response;
                }
            });
            return set_error(state, hyper_kind(&err), Some(err.to_string()));
        }
    };
    let headers_at = Instant::now();
    let text = |name: header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let location = text(header::LOCATION);
    let server = text(header::SERVER);
    let content_type = text(header::CONTENT_TYPE);
    let content_length = text(header::CONTENT_LENGTH).and_then(|v| v.parse().ok());
    let status = response.status().as_u16();
    let version = format!("{:?}", response.version());
    update(state, |r, phase| {
        *phase = HttpPhase::Body;
        r.timings.first_byte = first_byte;
        r.status = Some(status);
        r.version = Some(version);
        r.location = location;
        r.server = server;
        r.content_type = content_type;
        r.content_length = content_length;
    });
    let mut body = response.into_body();
    let mut read: u64 = 0;
    loop {
        tokio::select! {
            frame = body.frame() => match frame {
                None => break,
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        read += data.len() as u64;
                        if let Some(sink) = sink {
                            sink.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(data);
                        }
                        update(state, |r, _| {
                            r.body_bytes = read;
                            if spec.keep_body {
                                r.body.get_or_insert_with(Vec::new).extend_from_slice(data);
                            }
                        });
                        if read >= spec.max_body {
                            update(state, |r, _| r.body_truncated = true);
                            break;
                        }
                    }
                }
                Some(Err(err)) => {
                    update(state, |r, _| r.timings.body = Some(headers_at.elapsed()));
                    return set_error(state, hyper_kind(&err), Some(err.to_string()));
                }
            },
            ended = &mut conn, if !conn_done => {
                conn_done = true;
                if let Err(err) = ended {
                    update(state, |r, _| r.timings.body = Some(headers_at.elapsed()));
                    return set_error(state, hyper_kind(&err), Some(err.to_string()));
                }
            }
        }
    }
    update(state, |r, _| r.timings.body = Some(headers_at.elapsed()));
}

/// When the request was first written and the answer first read.
#[derive(Debug, Default)]
struct Marks {
    written: Option<Instant>,
    first_read: Option<Instant>,
}

impl Marks {
    fn first_byte(&self) -> Option<Duration> {
        Some(self.first_read?.saturating_duration_since(self.written?))
    }
}

/// A stream that notes when the request leaves and the first byte of the answer arrives.
struct Timed<S> {
    inner: S,
    marks: Arc<Mutex<Marks>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Timed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            let mut marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
            if marks.written.is_some() && marks.first_read.is_none() {
                marks.first_read = Some(Instant::now());
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            let mut marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
            if marks.written.is_none() {
                marks.written = Some(Instant::now());
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) fn tls_error(err: &io::Error) -> (HttpErrorKind, String) {
    let (failure, detail) = crate::tls::classify(err);
    let kind = match failure {
        crate::tls::TlsFailure::Certificate => HttpErrorKind::Certificate,
        crate::tls::TlsFailure::Tls => HttpErrorKind::Tls,
        crate::tls::TlsFailure::Io => io_kind(err),
    };
    (kind, detail)
}

pub(crate) fn io_kind(err: &io::Error) -> HttpErrorKind {
    use io::ErrorKind as K;
    match err.kind() {
        K::ConnectionRefused => HttpErrorKind::ConnectionRefused,
        K::HostUnreachable | K::NetworkUnreachable | K::NetworkDown | K::AddrNotAvailable => {
            HttpErrorKind::Unreachable
        }
        K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof => {
            HttpErrorKind::ConnectionReset
        }
        K::TimedOut => HttpErrorKind::Timeout,
        K::PermissionDenied => HttpErrorKind::Blocked,
        _ => match crate::net::classify(err, false) {
            crate::ProbeStatus::Blocked(_) => HttpErrorKind::Blocked,
            crate::ProbeStatus::Error(
                crate::ErrorCode::HostUnreachable | crate::ErrorCode::NetworkUnreachable,
            ) => HttpErrorKind::Unreachable,
            _ => HttpErrorKind::Other,
        },
    }
}

pub(crate) fn hyper_kind(err: &hyper::Error) -> HttpErrorKind {
    if err.is_parse() || err.is_parse_status() {
        HttpErrorKind::Protocol
    } else if err.is_incomplete_message() || err.is_canceled() || err.is_closed() {
        HttpErrorKind::ConnectionReset
    } else if err.is_timeout() {
        HttpErrorKind::Timeout
    } else {
        // An I/O error underneath (reset, TLS alert after the handshake).
        let mut source = std::error::Error::source(err);
        while let Some(inner) = source {
            if let Some(io) = inner.downcast_ref::<io::Error>() {
                return io_kind(io);
            }
            source = inner.source();
        }
        HttpErrorKind::Other
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn urls_are_checked_and_split() {
        let t = parse_url("https://example.com/a?b=1").unwrap();
        assert!(t.https);
        assert_eq!((t.host.as_str(), t.port), ("example.com", 443));
        assert_eq!(t.path, "/a?b=1");
        assert_eq!(t.authority, "example.com");
        let t = parse_url("http://[2001:db8::1]:8080").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("2001:db8::1", 8080, "/")
        );
        assert_eq!(t.authority, "[2001:db8::1]:8080");
        assert!(parse_url("ftp://example.com/").is_none());
        assert!(parse_url("example.com").is_none());
        assert!(parse_url("https://user@example.com/").is_none());
    }

    /// A one-shot HTTP server on loopback that waits `delay` before answering with `answer`.
    async fn server(answer: &'static [u8], delay: Duration) -> u16 {
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    return;
                }
                got.extend_from_slice(&buf[..n]);
            }
            let request = String::from_utf8_lossy(&got).to_string();
            assert!(request.starts_with("GET /path HTTP/1.1\r\n"), "{request}");
            assert!(request.contains("connection: close"), "{request}");
            tokio::time::sleep(delay).await;
            let _ = stream.write_all(answer).await;
            let _ = stream.shutdown().await;
        });
        port
    }

    #[tokio::test]
    async fn a_plain_request_is_timed_phase_by_phase() {
        let answer = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/\r\nServer: test\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        let port = server(answer, Duration::from_millis(50)).await;
        let spec = HttpSpec::get(format!("http://127.0.0.1:{port}/path"));
        let result = request(
            &PacketLimiter::new(100, 10),
            &spec,
            &CancellationToken::new(),
        )
        .await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(result.status, Some(301));
        assert_eq!(result.version.as_deref(), Some("HTTP/1.1"));
        assert_eq!(result.location.as_deref(), Some("https://example.com/"));
        assert_eq!(result.server.as_deref(), Some("test"));
        assert_eq!(result.content_length, Some(5));
        assert_eq!(result.body_bytes, 5);
        assert!(!result.body_truncated);
        assert_eq!(result.timings.dns, None, "an address needs no lookup");
        assert!(result.timings.connect.is_some());
        assert_eq!(result.timings.tls, None);
        assert!(result.timings.first_byte.unwrap() >= Duration::from_millis(40));
        assert!(result.timings.body.is_some());
        assert!(result.timings.total >= result.timings.first_byte.unwrap());
    }

    #[tokio::test]
    async fn the_body_is_cut_at_the_limit() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789";
        let port = server(answer, Duration::ZERO).await;
        let mut spec = HttpSpec::get(format!("http://127.0.0.1:{port}/path"));
        spec.max_body = 8;
        let result = request(
            &PacketLimiter::new(100, 10),
            &spec,
            &CancellationToken::new(),
        )
        .await;
        assert!(result.is_ok(), "{result:?}");
        assert!(result.body_truncated);
        assert!(result.body_bytes >= 8);
    }

    #[tokio::test]
    async fn a_silent_server_times_out_in_the_request_phase_and_cancel_stops_it() {
        let port = server(b"", Duration::from_secs(30)).await;
        let mut spec = HttpSpec::get(format!("http://127.0.0.1:{port}/path"));
        spec.timeout = Duration::from_millis(300);
        let result = request(
            &PacketLimiter::new(100, 10),
            &spec,
            &CancellationToken::new(),
        )
        .await;
        let error = result.error.unwrap();
        assert_eq!(error.kind, HttpErrorKind::Timeout);
        assert_eq!(error.phase, HttpPhase::Request);
        assert!(result.timings.connect.is_some());

        let port = server(b"", Duration::from_secs(30)).await;
        let mut spec = HttpSpec::get(format!("http://127.0.0.1:{port}/path"));
        spec.timeout = Duration::from_secs(30);
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            stop.cancel();
        });
        let begun = std::time::Instant::now();
        let result = request(&PacketLimiter::new(100, 10), &spec, &cancel).await;
        assert_eq!(result.error.unwrap().kind, HttpErrorKind::Cancelled);
        assert!(begun.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn refused_and_garbage_answers_are_reported_with_their_phase() {
        let port = TcpListener::bind((LOOPBACK, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let spec = HttpSpec::get(format!("http://127.0.0.1:{port}/path"));
        let result = request(
            &PacketLimiter::new(100, 10),
            &spec,
            &CancellationToken::new(),
        )
        .await;
        let error = result.error.unwrap();
        assert_eq!(
            (error.phase, error.kind),
            (HttpPhase::Connect, HttpErrorKind::ConnectionRefused)
        );

        let port = server(b"SSH-2.0-nope\r\n\r\n", Duration::ZERO).await;
        let spec = HttpSpec::get(format!("http://127.0.0.1:{port}/path"));
        let result = request(
            &PacketLimiter::new(100, 10),
            &spec,
            &CancellationToken::new(),
        )
        .await;
        let error = result.error.unwrap();
        assert_eq!(error.kind, HttpErrorKind::Protocol, "{error:?}");
        assert!(result.timings.first_byte.is_some());

        let spec = HttpSpec::get("gopher://example.com/");
        let result = request(
            &PacketLimiter::new(100, 10),
            &spec,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(result.error.unwrap().kind, HttpErrorKind::InvalidUrl);
    }

    #[tokio::test]
    async fn a_server_that_does_not_speak_tls_fails_in_the_tls_phase() {
        // Answers plain HTTP to the client hello.
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        let mut spec = HttpSpec::get(format!("https://127.0.0.1:{port}/path"));
        spec.timeout = Duration::from_secs(5);
        let result = request(
            &PacketLimiter::new(100, 10),
            &spec,
            &CancellationToken::new(),
        )
        .await;
        let error = result.error.unwrap();
        assert_eq!(error.phase, HttpPhase::Tls, "{error:?}");
        assert_ne!(error.kind, HttpErrorKind::Timeout, "{error:?}");
    }
}
