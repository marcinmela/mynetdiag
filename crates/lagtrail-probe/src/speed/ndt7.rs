//! An ndt7 client (M-Lab's speed test protocol, spec v0.11): server discovery through the Locate
//! API v2, then a download and an upload over a WebSocket each (subprotocol
//! `net.measurementlab.ndt.v7`, paths `/ndt/v7/download` and `/ndt/v7/upload`).
//!
//! - **Download:** the server sends binary messages for up to 10 s; the client counts them and
//!   reads the server's text measurements (TCP_INFO).
//! - **Upload:** the client sends binary messages, starting at 8 KiB and doubling while a message
//!   is smaller than 1/16 of what was sent so far (the spec's appendix), up to 1 MiB here (the spec
//!   allows 16 MiB; 1 MiB keeps memory small and is enough to fill a gigabit link). The rate is the
//!   server's (`BytesReceived / ElapsedTime`): the client's count includes data still in its
//!   socket buffer.
//! - Measurements carry the client's address (`ConnectionInfo`); it is not parsed.
//! - M-Lab publishes every test with the client's address: callers must have the user's consent
//!   (DESIGN §15, ADR 027). Nothing here checks it.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::conn::{self, BoxIo, fail};
use super::ws::{self, Event, Reader};
use super::{
    Direction, HANDSHAKE_TIMEOUT, HttpError, HttpErrorKind, HttpPhase, Meter, PROGRESS_EVERY,
    Progress, ServerTcpInfo, StopReason, TransferResult, TransferSpec, random_bytes,
};
use crate::http_timing::{self, HttpSpec};
use crate::limiter::PacketLimiter;

/// The WebSocket subprotocol.
pub const PROTOCOL: &str = "net.measurementlab.ndt.v7";
/// M-Lab's Locate API v2: the nearest ndt7 servers, with access tokens.
pub const LOCATE_URL: &str = "https://locate.measurementlab.net/v2/nearest/ndt/ndt7";
/// How the client names itself to M-Lab (query parameters, kept in M-Lab's data).
pub const CLIENT_NAME: &str = "lagtrail";

const MIN_MESSAGE: usize = 1 << 13;
const MAX_MESSAGE: usize = 1 << 20;
/// Time to finish the closing handshake and read the last measurements.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// One ndt7 server: its name and the URLs of its two tests. The URLs hold access tokens:
/// they are never logged (`Debug` leaves them out) or stored.
#[derive(Clone, PartialEq, Eq)]
pub struct Ndt7Server {
    /// The machine's name (M-Lab's names encode the site, for example a metro code).
    pub machine: String,
    pub download_url: String,
    pub upload_url: String,
}

impl fmt::Debug for Ndt7Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ndt7Server")
            .field("machine", &self.machine)
            .finish_non_exhaustive()
    }
}

impl Ndt7Server {
    /// A server of the user's own (an ndt-server), from its base URL, for example
    /// `wss://ndt.example.com` or `ws://192.0.2.10:8080`.
    pub fn custom(base: &str) -> Option<Ndt7Server> {
        let base = base.trim().trim_end_matches('/');
        let target = conn::parse(base)?;
        let lower = base.to_ascii_lowercase();
        if !(lower.starts_with("ws://") || lower.starts_with("wss://")) || target.path != "/" {
            return None;
        }
        Some(Ndt7Server {
            machine: target.host,
            download_url: format!("{base}/ndt/v7/download"),
            upload_url: format!("{base}/ndt/v7/upload"),
        })
    }
}

/// Why no server was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LocateError {
    /// The request failed.
    Request { error: HttpError },
    /// `204`: M-Lab has no capacity now (or this client is over its daily limit).
    NoCapacity,
    /// Another status code.
    Status { code: u16 },
    /// The answer is not the expected JSON, or lists no server.
    Format,
}

#[derive(Deserialize)]
struct LocateAnswer {
    #[serde(default)]
    results: Vec<LocateResult>,
}

#[derive(Deserialize)]
struct LocateResult {
    machine: String,
    #[serde(default)]
    urls: std::collections::BTreeMap<String, String>,
}

/// The query parameters that identify this client.
pub fn client_query(version: &str) -> String {
    format!("client_name={CLIENT_NAME}&client_version={version}")
}

/// Appends `query` unless the URL already names the client (the spec forbids duplicate keys).
fn with_query(url: &str, query: &str) -> String {
    if url.contains("client_name=") {
        return url.to_owned();
    }
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{query}")
}

/// Parses Locate's answer; keeps servers that offer both `wss` tests.
pub fn parse_locate(body: &[u8], version: &str) -> Result<Vec<Ndt7Server>, LocateError> {
    let answer: LocateAnswer = serde_json::from_slice(body).map_err(|_| LocateError::Format)?;
    let query = client_query(version);
    let servers: Vec<Ndt7Server> = answer
        .results
        .into_iter()
        .filter_map(|r| {
            let download = r.urls.get("wss:///ndt/v7/download")?;
            let upload = r.urls.get("wss:///ndt/v7/upload")?;
            Some(Ndt7Server {
                machine: r.machine,
                download_url: with_query(download, &query),
                upload_url: with_query(upload, &query),
            })
        })
        .collect();
    if servers.is_empty() {
        Err(LocateError::Format)
    } else {
        Ok(servers)
    }
}

/// Asks the Locate API for the nearest servers (up to four, best first). Follows one redirect.
pub async fn locate(
    limiter: &PacketLimiter,
    url: &str,
    version: &str,
    cancel: &CancellationToken,
) -> Result<Vec<Ndt7Server>, LocateError> {
    let mut url = with_query(url, &client_query(version));
    for _ in 0..2 {
        let mut spec = HttpSpec::get(url.clone());
        spec.max_body = 64 * 1024;
        spec.timeout = Duration::from_secs(10);
        let (result, body) = http_timing::fetch(limiter, &spec, cancel).await;
        if let Some(error) = result.error {
            return Err(LocateError::Request { error });
        }
        match result.status {
            Some(200) => return parse_locate(&body, version),
            Some(204) => return Err(LocateError::NoCapacity),
            Some(code @ 300..=399) => match result.location {
                Some(location) => url = location,
                None => return Err(LocateError::Status { code }),
            },
            Some(code) => return Err(LocateError::Status { code }),
            None => return Err(LocateError::Format),
        }
    }
    Err(LocateError::Format)
}

#[derive(Deserialize)]
struct Measurement {
    #[serde(rename = "TCPInfo")]
    tcp_info: Option<RawTcpInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawTcpInfo {
    elapsed_time: Option<i64>,
    #[serde(rename = "MinRTT")]
    min_rtt: Option<i64>,
    #[serde(rename = "RTT")]
    rtt: Option<i64>,
    #[serde(rename = "RTTVar")]
    rtt_var: Option<i64>,
    bytes_acked: Option<i64>,
    bytes_received: Option<i64>,
    bytes_sent: Option<i64>,
    bytes_retrans: Option<i64>,
}

/// The TCP_INFO of a server measurement, if it has one.
pub fn parse_measurement(text: &str) -> Option<ServerTcpInfo> {
    let m: Measurement = serde_json::from_str(text).ok()?;
    let t = m.tcp_info?;
    let us = |v: Option<i64>| v.map(|v| Duration::from_micros(v.max(0) as u64));
    let bytes = |v: Option<i64>| v.map(|v| v.max(0) as u64);
    Some(ServerTcpInfo {
        elapsed: us(t.elapsed_time),
        min_rtt: us(t.min_rtt),
        rtt: us(t.rtt),
        rtt_var: us(t.rtt_var),
        bytes_acked: bytes(t.bytes_acked),
        bytes_received: bytes(t.bytes_received),
        bytes_sent: bytes(t.bytes_sent),
        bytes_retrans: bytes(t.bytes_retrans),
    })
}

/// Connects and upgrades, within [`HANDSHAKE_TIMEOUT`] or until cancelled.
async fn open(
    limiter: &PacketLimiter,
    url: &str,
    cancel: &CancellationToken,
) -> Result<(BoxIo, Vec<u8>), Result<HttpError, StopReason>> {
    let target = conn::parse(url)
        .ok_or_else(|| Ok(fail(HttpPhase::Url, HttpErrorKind::InvalidUrl, None)))?;
    let work = async {
        let (mut io, _) = conn::open(limiter, &target).await?;
        let rest = ws::handshake(&mut io, &target, PROTOCOL).await?;
        Ok::<_, HttpError>((io, rest))
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(Err(StopReason::Cancelled)),
        r = tokio::time::timeout(HANDSHAKE_TIMEOUT, work) => match r {
            Ok(Ok(pair)) => Ok(pair),
            Ok(Err(e)) => Err(Ok(e)),
            Err(_) => Err(Ok(fail(HttpPhase::Connect, HttpErrorKind::Timeout, None))),
        },
    }
}

fn opened(
    result: &mut TransferResult,
    begun: Instant,
    opened: Result<(BoxIo, Vec<u8>), Result<HttpError, StopReason>>,
) -> Option<(BoxIo, Vec<u8>)> {
    match opened {
        Ok(pair) => {
            result.connect = Some(begun.elapsed());
            Some(pair)
        }
        Err(Ok(error)) => {
            result.stop = StopReason::Failed;
            result.error = Some(error);
            None
        }
        Err(Err(stop)) => {
            result.stop = stop;
            None
        }
    }
}

fn read_error(e: &std::io::Error) -> HttpError {
    fail(
        HttpPhase::Body,
        http_timing::io_kind(e),
        Some(e.to_string()),
    )
}

/// The download test.
pub async fn download(
    limiter: &PacketLimiter,
    server: &Ndt7Server,
    spec: TransferSpec,
    cancel: &CancellationToken,
    progress: &mut (dyn FnMut(Progress) + Send),
) -> TransferResult {
    let mut result = TransferResult::new(Direction::Download, 1);
    let begun = Instant::now();
    let Some((mut io, rest)) = opened(
        &mut result,
        begun,
        open(limiter, &server.download_url, cancel).await,
    ) else {
        return result;
    };
    let mut meter = Meter::new(Direction::Download, progress);
    // The test's time runs from the end of the handshake (spec).
    let deadline = meter.start() + spec.duration;
    let mut reader = Reader::default();
    let mut events = Vec::new();
    let mut last: Option<ServerTcpInfo> = None;
    let mut buf = vec![0u8; 64 * 1024];
    let mut ticker = tokio::time::interval(PROGRESS_EVERY);
    let mut pending = rest;
    let mut closed_by_server = false;
    let stop = 'outer: loop {
        if !pending.is_empty() {
            if let Err(e) = reader.feed(&pending, &mut events) {
                result.error = Some(fail(HttpPhase::Body, HttpErrorKind::Protocol, Some(e)));
                break StopReason::Failed;
            }
            pending.clear();
            for event in events.drain(..) {
                match event {
                    Event::Binary(n) => meter.add(n as u64),
                    Event::Text(text) => {
                        if let Some(info) = parse_measurement(&text) {
                            last = Some(info);
                        }
                    }
                    Event::Ping(payload) => {
                        let mut pong = Vec::new();
                        ws::frame(ws::OP_PONG, &payload, &mut pong);
                        let _ = io.write_all(&pong).await;
                    }
                    Event::Close => {
                        closed_by_server = true;
                        break 'outer StopReason::Completed;
                    }
                }
            }
            if meter.bytes() >= spec.max_bytes {
                break StopReason::ByteLimit;
            }
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break StopReason::Cancelled,
            () = tokio::time::sleep_until(deadline) => break StopReason::Completed,
            _ = ticker.tick() => meter.tick(),
            read = io.read(&mut buf) => match read {
                Ok(0) => {
                    closed_by_server = true;
                    break StopReason::Completed;
                }
                Ok(n) => pending.extend_from_slice(&buf[..n]),
                Err(e) => {
                    // An abrupt end after data is a finished test (spec); before any, a failure.
                    if meter.bytes() == 0 {
                        result.error = Some(read_error(&e));
                        break StopReason::Failed;
                    }
                    closed_by_server = true;
                    break StopReason::Completed;
                }
            },
        }
    };
    let end = meter.elapsed();
    meter.finish(&mut result, Some(end));
    if !closed_by_server && stop != StopReason::Failed {
        close(&mut io, &mut reader, &mut last).await;
    }
    result.stop = stop;
    result.server_tcp = last;
    result.server_bps = last.and_then(|t| t.rate_bps(Direction::Download));
    result
}

/// Sends a close frame and reads until the server closes (or [`CLOSE_WAIT`]), keeping any last
/// measurement.
async fn close(io: &mut BoxIo, reader: &mut Reader, last: &mut Option<ServerTcpInfo>) {
    let mut frame = Vec::new();
    ws::frame(ws::OP_CLOSE, &1000u16.to_be_bytes(), &mut frame);
    let drain = async {
        if io.write_all(&frame).await.is_err() {
            return;
        }
        let _ = io.flush().await;
        let mut buf = vec![0u8; 64 * 1024];
        let mut events = Vec::new();
        loop {
            match io.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if reader.feed(&buf[..n], &mut events).is_err() {
                        return;
                    }
                    for event in events.drain(..) {
                        match event {
                            Event::Text(text) => {
                                if let Some(info) = parse_measurement(&text) {
                                    *last = Some(info);
                                }
                            }
                            Event::Close => return,
                            _ => {}
                        }
                    }
                }
            }
        }
    };
    let _ = tokio::time::timeout(CLOSE_WAIT, drain).await;
    let _ = io.shutdown().await;
}

/// The size of the next upload message (spec appendix: double while smaller than 1/16 of the
/// bytes sent so far).
pub fn next_message_size(current: usize, sent: u64) -> usize {
    if current < MAX_MESSAGE && (current as u64) < sent / 16 {
        (current * 2).min(MAX_MESSAGE)
    } else {
        current
    }
}

/// The upload test.
pub async fn upload(
    limiter: &PacketLimiter,
    server: &Ndt7Server,
    spec: TransferSpec,
    cancel: &CancellationToken,
    progress: &mut (dyn FnMut(Progress) + Send),
) -> TransferResult {
    let mut result = TransferResult::new(Direction::Upload, 1);
    let begun = Instant::now();
    let Some((io, rest)) = opened(
        &mut result,
        begun,
        open(limiter, &server.upload_url, cancel).await,
    ) else {
        return result;
    };
    let (mut rd, mut wr) = tokio::io::split(io);
    let mut payload = vec![0u8; MAX_MESSAGE];
    random_bytes(&mut payload);
    let mut meter = Meter::new(Direction::Upload, progress);
    let deadline = meter.start() + spec.duration;
    let mut reader = Reader::default();
    let mut events = Vec::new();
    let mut last: Option<ServerTcpInfo> = None;
    let mut size = MIN_MESSAGE;
    let mut out: Vec<u8> = Vec::with_capacity(MAX_MESSAGE + 16);
    let mut written = 0usize;
    let mut header_left = 0usize;
    let mut control: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    let mut ticker = tokio::time::interval(PROGRESS_EVERY);
    let mut server_closed = false;
    if let Err(e) = reader.feed(&rest, &mut events) {
        result.error = Some(fail(HttpPhase::Body, HttpErrorKind::Protocol, Some(e)));
        return result;
    }
    let stop = loop {
        for event in events.drain(..) {
            match event {
                Event::Text(text) => {
                    if let Some(info) = parse_measurement(&text) {
                        last = Some(info);
                    }
                }
                Event::Ping(p) => ws::frame(ws::OP_PONG, &p, &mut control),
                Event::Close => server_closed = true,
                Event::Binary(_) => {}
            }
        }
        if server_closed {
            break StopReason::Completed;
        }
        if written == out.len() {
            // Between messages: control frames first, then the next message.
            out.clear();
            written = 0;
            if !control.is_empty() {
                out.append(&mut control);
                header_left = out.len();
            } else {
                if meter.bytes() >= spec.max_bytes {
                    break StopReason::ByteLimit;
                }
                size = next_message_size(size, meter.bytes());
                let len = size.min(
                    usize::try_from(spec.max_bytes - meter.bytes())
                        .unwrap_or(usize::MAX)
                        .max(1 << 10),
                );
                ws::frame(ws::OP_BINARY, &payload[..len], &mut out);
                header_left = out.len() - len;
            }
        }
        tokio::select! {
            biased;
            () = cancel.cancelled() => break StopReason::Cancelled,
            () = tokio::time::sleep_until(deadline) => break StopReason::Completed,
            _ = ticker.tick() => meter.tick(),
            read = rd.read(&mut buf) => match read {
                Ok(0) => {
                    server_closed = true;
                }
                Ok(n) => {
                    if let Err(e) = reader.feed(&buf[..n], &mut events) {
                        result.error =
                            Some(fail(HttpPhase::Body, HttpErrorKind::Protocol, Some(e)));
                        break StopReason::Failed;
                    }
                }
                Err(e) => {
                    if meter.bytes() == 0 {
                        result.error = Some(read_error(&e));
                        break StopReason::Failed;
                    }
                    server_closed = true;
                }
            },
            w = wr.write(&out[written..]) => match w {
                Ok(0) => server_closed = true,
                Ok(n) => {
                    written += n;
                    let header = n.min(header_left);
                    header_left -= header;
                    if n > header {
                        meter.add((n - header) as u64);
                    }
                }
                Err(e) => {
                    if meter.bytes() == 0 {
                        result.error = Some(read_error(&e));
                        break StopReason::Failed;
                    }
                    server_closed = true;
                }
            },
        }
    };
    let end = meter.elapsed();
    meter.finish(&mut result, Some(end));
    if stop != StopReason::Failed && !server_closed {
        // Finish the message on the wire, close, and read the server's last measurements.
        let finish = async {
            if written < out.len() {
                wr.write_all(&out[written..]).await?;
            }
            let mut frame = Vec::new();
            ws::frame(ws::OP_CLOSE, &1000u16.to_be_bytes(), &mut frame);
            wr.write_all(&frame).await?;
            wr.flush().await
        };
        let drain = async {
            if finish.await.is_err() {
                return;
            }
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        if reader.feed(&buf[..n], &mut events).is_err() {
                            return;
                        }
                        for event in events.drain(..) {
                            match event {
                                Event::Text(text) => {
                                    if let Some(info) = parse_measurement(&text) {
                                        last = Some(info);
                                    }
                                }
                                Event::Close => return,
                                _ => {}
                            }
                        }
                    }
                }
            }
        };
        let _ = tokio::time::timeout(CLOSE_WAIT, drain).await;
    }
    let _ = wr.shutdown().await;
    result.stop = stop;
    result.server_tcp = last;
    result.server_bps = last.and_then(|t| t.rate_bps(Direction::Upload));
    result
}
