//! A speed test against an HTTP(S) server of the user's own, the alternative to M-Lab (DESIGN §15,
//! ADR 027). Nothing is published; the server only has to:
//!
//! - answer `GET <download URL>` with a large body (a big file, or an endpoint that streams);
//!   when a body ends before the test does, the same connection asks again;
//! - accept `POST <upload URL>` with a chunked body and answer once it has read it.
//!
//! Several connections run in parallel ([`HttpServer::streams`], 4 by default), as one HTTP/1.1
//! connection rarely fills a fast link.
//!
//! **Upload rate.** Bytes written to a socket are not bytes delivered: socket buffers (and any
//! proxy on the way) hold seconds of data on a slow uplink. So each connection uploads in
//! requests that start at 256 KiB and double while one takes under a second, and the rate counts
//! only the bodies the server has answered, up to the time of the last answer. Data still in
//! flight when the test stops is used (it counts against the data limit) but not credited.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Frame};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::conn::{self, fail};
use super::{
    Direction, HANDSHAKE_TIMEOUT, HttpError, HttpErrorKind, HttpPhase, Meter, Progress, StopReason,
    TransferResult, TransferSpec, USER_AGENT, random_bytes,
};
use crate::http_timing::{Target, hyper_kind};
use crate::limiter::PacketLimiter;

pub const DEFAULT_STREAMS: u8 = 4;
pub const MAX_STREAMS: u8 = 8;
/// Bytes of the first upload request of a connection, and the most of any.
const UPLOAD_FIRST_REQUEST: u64 = 256 << 10;
const UPLOAD_MAX_REQUEST: u64 = 64 << 20;
/// An upload request answered sooner than this doubles the next one.
const UPLOAD_GROW_BELOW: Duration = Duration::from_secs(1);
const UPLOAD_CHUNK: usize = 256 * 1024;
/// How long the servers have to answer the last upload requests.
const UPLOAD_ANSWER_WAIT: Duration = Duration::from_secs(5);
/// How often the streams' byte counters are read.
const POLL: Duration = Duration::from_millis(50);

/// A server of the user's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpServer {
    pub download_url: String,
    /// No upload test without it.
    pub upload_url: Option<String>,
    pub streams: u8,
}

impl HttpServer {
    /// Checks the URLs and the number of streams.
    pub fn validate(&self) -> Result<(), &'static str> {
        crate::http_timing::parse_url(&self.download_url).ok_or("downloadUrl")?;
        if let Some(up) = &self.upload_url {
            crate::http_timing::parse_url(up).ok_or("uploadUrl")?;
        }
        if self.streams == 0 || self.streams > MAX_STREAMS {
            return Err("streams");
        }
        Ok(())
    }
}

#[derive(Default)]
struct Shared {
    bytes: AtomicU64,
    /// The transfer's byte limit: streams stop on their own when it is reached.
    limit: u64,
    /// Streams that have ended (their last upload answered, or given up).
    ended: AtomicU64,
    /// Upload bytes the server has answered for, and when it last answered (nanoseconds since
    /// the transfer began).
    answered_bytes: AtomicU64,
    last_answer_ns: AtomicU64,
    error: std::sync::Mutex<Option<HttpError>>,
}

impl Shared {
    fn failed(&self, e: HttpError) {
        let mut slot = self.error.lock().unwrap_or_else(|e| e.into_inner());
        slot.get_or_insert(e);
    }
}

/// The download test.
pub async fn download(
    limiter: &PacketLimiter,
    server: &HttpServer,
    spec: TransferSpec,
    cancel: &CancellationToken,
    progress: &mut (dyn FnMut(Progress) + Send),
) -> TransferResult {
    run(limiter, server, Direction::Download, spec, cancel, progress).await
}

/// The upload test. Fails with an invalid URL when the server has no upload URL.
pub async fn upload(
    limiter: &PacketLimiter,
    server: &HttpServer,
    spec: TransferSpec,
    cancel: &CancellationToken,
    progress: &mut (dyn FnMut(Progress) + Send),
) -> TransferResult {
    run(limiter, server, Direction::Upload, spec, cancel, progress).await
}

async fn run(
    limiter: &PacketLimiter,
    server: &HttpServer,
    direction: Direction,
    spec: TransferSpec,
    cancel: &CancellationToken,
    progress: &mut (dyn FnMut(Progress) + Send),
) -> TransferResult {
    let streams = server.streams.clamp(1, MAX_STREAMS);
    let mut result = TransferResult::new(direction, streams);
    let url = match direction {
        Direction::Download => Some(&server.download_url),
        Direction::Upload => server.upload_url.as_ref(),
    };
    let Some(target) = url.and_then(|u| conn::parse(u)) else {
        result.error = Some(fail(HttpPhase::Url, HttpErrorKind::InvalidUrl, None));
        return result;
    };
    let shared = Arc::new(Shared {
        limit: spec.max_bytes,
        ..Shared::default()
    });
    // `stop` ends the requests gracefully (an upload body ends, its answer is awaited); `kill`
    // drops them.
    let stop = CancellationToken::new();
    let kill = CancellationToken::new();
    let begun = Instant::now();
    let connected = std::sync::Mutex::new(None::<Duration>);
    let streams_done = join_all(
        (0..streams)
            .map(|_| {
                stream(
                    limiter, &target, direction, &shared, &stop, &kill, begun, &connected,
                )
            })
            .collect(),
    );
    let mut meter = Meter::new(direction, progress);
    let control = async {
        let mut counted = 0u64;
        let mut deadline: Option<Instant> = None;
        let mut data_start: Option<Instant> = None;
        let handshake_deadline = begun + HANDSHAKE_TIMEOUT;
        let mut error = None;
        let reason = loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break StopReason::Cancelled,
                () = tokio::time::sleep(POLL) => {}
            }
            let now_bytes = shared.bytes.load(Ordering::Relaxed);
            if now_bytes > counted {
                meter.add(now_bytes - counted);
                counted = now_bytes;
                if deadline.is_none() {
                    data_start = Some(meter.start());
                    deadline = Some(meter.start() + spec.duration);
                }
            } else {
                meter.tick();
            }
            if counted >= spec.max_bytes {
                break StopReason::ByteLimit;
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                break StopReason::Completed;
            }
            if deadline.is_none() {
                let failed = shared
                    .error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if failed.is_some() {
                    error = failed;
                    break StopReason::Failed;
                }
                if Instant::now() >= handshake_deadline {
                    error = Some(fail(HttpPhase::Connect, HttpErrorKind::Timeout, None));
                    break StopReason::Failed;
                }
            }
        };
        let mut end = meter.elapsed();
        stop.cancel();
        if direction == Direction::Upload && reason != StopReason::Cancelled && counted > 0 {
            // Data counted as sent may still sit in socket buffers: time runs until the servers
            // have read it and answered.
            let waited = Instant::now();
            while shared.ended.load(Ordering::Relaxed) < u64::from(streams)
                && waited.elapsed() < UPLOAD_ANSWER_WAIT
            {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(POLL) => {}
                }
            }
            end = meter.elapsed();
            let late = shared.bytes.load(Ordering::Relaxed);
            if late > counted {
                meter.add(late - counted);
            }
        }
        kill.cancel();
        (reason, end, error, data_start)
    };
    let ((), (reason, end, error, data_start)) = tokio::join!(streams_done, control);
    meter.finish(&mut result, Some(end));
    if direction == Direction::Upload {
        // Only answered bodies count, up to the last answer (see the module documentation).
        let answered = shared.answered_bytes.load(Ordering::Relaxed);
        let last = begun + Duration::from_nanos(shared.last_answer_ns.load(Ordering::Relaxed));
        result.client_bps = data_start
            .map(|start| last.saturating_duration_since(start).as_secs_f64())
            .filter(|secs| answered > 0 && *secs > 0.05)
            .map(|secs| answered as f64 * 8.0 / secs);
    }
    result.connect = *connected.lock().unwrap_or_else(|e| e.into_inner());
    result.stop = reason;
    result.error = error;
    result
}

/// Polls every future until all have finished (on the caller's task, so they may borrow).
async fn join_all<F: std::future::Future<Output = ()>>(futures: Vec<F>) {
    let mut futures: Vec<Option<Pin<Box<F>>>> =
        futures.into_iter().map(|f| Some(Box::pin(f))).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for slot in &mut futures {
            if let Some(f) = slot {
                if f.as_mut().poll(cx).is_ready() {
                    *slot = None;
                } else {
                    pending = true;
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// Connections one stream may open in a test: a server that closes after each request (no
/// keep-alive) gets a new connection, a server that fails at once does not.
const MAX_CONNECTIONS: u32 = 64;

/// One stream: requests until `stop`, on a new connection whenever the server closes one after
/// at least one complete request.
#[allow(clippy::too_many_arguments)]
async fn stream(
    limiter: &PacketLimiter,
    target: &Target,
    direction: Direction,
    shared: &Arc<Shared>,
    stop: &CancellationToken,
    kill: &CancellationToken,
    begun: Instant,
    connected: &std::sync::Mutex<Option<Duration>>,
) {
    struct Ended<'a>(&'a Shared);
    impl Drop for Ended<'_> {
        fn drop(&mut self) {
            self.0.ended.fetch_add(1, Ordering::Relaxed);
        }
    }
    let _ended = Ended(shared);
    let mut request_size = UPLOAD_FIRST_REQUEST;
    for _ in 0..MAX_CONNECTIONS {
        let completed = connection(
            limiter,
            target,
            direction,
            shared,
            stop,
            kill,
            begun,
            connected,
            &mut request_size,
        )
        .await;
        if completed == 0 || stop.is_cancelled() || kill.is_cancelled() {
            break;
        }
    }
}

/// One connection, making requests until `stop` or an error. Returns the requests completed.
#[allow(clippy::too_many_arguments)]
async fn connection(
    limiter: &PacketLimiter,
    target: &Target,
    direction: Direction,
    shared: &Arc<Shared>,
    stop: &CancellationToken,
    kill: &CancellationToken,
    begun: Instant,
    connected: &std::sync::Mutex<Option<Duration>>,
    request_size: &mut u64,
) -> u32 {
    let opened = tokio::select! {
        biased;
        () = stop.cancelled() => return 0,
        r = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn::open(limiter, target)) => r,
    };
    let io = match opened {
        Ok(Ok((io, _))) => io,
        Ok(Err(e)) => {
            shared.failed(e);
            return 0;
        }
        Err(_) => {
            shared.failed(fail(HttpPhase::Connect, HttpErrorKind::Timeout, None));
            return 0;
        }
    };
    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await {
            Ok(pair) => pair,
            Err(e) => {
                shared.failed(fail(
                    HttpPhase::Request,
                    HttpErrorKind::Protocol,
                    Some(e.to_string()),
                ));
                return 0;
            }
        };
    {
        let mut slot = connected.lock().unwrap_or_else(|e| e.into_inner());
        let took = begun.elapsed();
        *slot = Some(slot.map_or(took, |t: Duration| t.max(took)));
    }
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut chunk = vec![0u8; UPLOAD_CHUNK];
    random_bytes(&mut chunk);
    let chunk = Bytes::from(chunk);
    let mut completed = 0u32;
    loop {
        if stop.is_cancelled() {
            break;
        }
        let ready = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            r = sender.ready() => r,
        };
        if ready.is_err() {
            break;
        }
        let base = hyper::Request::builder()
            .uri(target.path.as_str())
            .header(hyper::header::HOST, target.authority.as_str())
            .header(hyper::header::USER_AGENT, USER_AGENT)
            .header(hyper::header::ACCEPT, "*/*");
        let outcome = match direction {
            Direction::Download => {
                let Ok(request) = base
                    .method(hyper::Method::GET)
                    .body(Body::Empty(Empty::new()))
                else {
                    break;
                };
                download_one(&mut sender, request, shared, stop).await
            }
            Direction::Upload => {
                let sent = Arc::new(AtomicU64::new(0));
                let asked = Instant::now();
                let body = Body::Upload(UploadBody {
                    chunk: chunk.clone(),
                    left: *request_size,
                    shared: shared.clone(),
                    sent: sent.clone(),
                    stop: stop.clone(),
                });
                let Ok(request) = base
                    .method(hyper::Method::POST)
                    .header(hyper::header::CONTENT_TYPE, "application/octet-stream")
                    .body(body)
                else {
                    break;
                };
                let answered = tokio::select! {
                    biased;
                    () = kill.cancelled() => break,
                    r = sender.send_request(request) => r,
                };
                match answered {
                    Ok(response) => {
                        tokio::select! {
                            biased;
                            () = kill.cancelled() => break,
                            _ = response.into_body().collect() => {}
                        }
                        // The server has read this body: its bytes were delivered.
                        shared
                            .answered_bytes
                            .fetch_add(sent.load(Ordering::Relaxed), Ordering::Relaxed);
                        shared.last_answer_ns.store(
                            u64::try_from(begun.elapsed().as_nanos()).unwrap_or(u64::MAX),
                            Ordering::Relaxed,
                        );
                        if asked.elapsed() < UPLOAD_GROW_BELOW {
                            *request_size = (*request_size * 2).min(UPLOAD_MAX_REQUEST);
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
        };
        match outcome {
            // A refused request (a status that is not 2xx) is recorded as the error: stop.
            Ok(())
                if shared
                    .error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some() =>
            {
                break;
            }
            Ok(()) => completed += 1,
            Err(e) => {
                // A server may close a connection after a request; that is only a failure when
                // nothing was completed on it.
                if !stop.is_cancelled() && completed == 0 {
                    shared.failed(fail(HttpPhase::Body, hyper_kind(&e), Some(e.to_string())));
                }
                break;
            }
        }
    }
    driver.abort();
    completed
}

async fn download_one(
    sender: &mut hyper::client::conn::http1::SendRequest<Body>,
    request: hyper::Request<Body>,
    shared: &Shared,
    stop: &CancellationToken,
) -> Result<(), hyper::Error> {
    let response = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(()),
        r = sender.send_request(request) => r?,
    };
    if !response.status().is_success() {
        shared.failed(fail(
            HttpPhase::Response,
            HttpErrorKind::Protocol,
            Some(format!("status {}", response.status().as_u16())),
        ));
        return Ok(());
    }
    let mut body = response.into_body();
    loop {
        let frame = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(()),
            f = body.frame() => f,
        };
        match frame {
            None => return Ok(()),
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    let total = shared.bytes.fetch_add(data.len() as u64, Ordering::Relaxed)
                        + data.len() as u64;
                    if total >= shared.limit {
                        return Ok(());
                    }
                }
            }
            Some(Err(e)) => return Err(e),
        }
    }
}

/// A request body: none (GET) or upload data.
enum Body {
    Empty(Empty<Bytes>),
    Upload(UploadBody),
}

/// Upload data: the same random chunk, counted as hyper takes it, until `stop` or `left` runs out.
struct UploadBody {
    chunk: Bytes,
    left: u64,
    shared: Arc<Shared>,
    /// Bytes of this request so far.
    sent: Arc<AtomicU64>,
    stop: CancellationToken,
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.get_mut() {
            Body::Empty(e) => Pin::new(e).poll_frame(cx),
            Body::Upload(u) => {
                let budget = u
                    .shared
                    .limit
                    .saturating_sub(u.shared.bytes.load(Ordering::Relaxed));
                if u.stop.is_cancelled() || u.left == 0 || budget == 0 {
                    return Poll::Ready(None);
                }
                let n = (u.chunk.len() as u64).min(u.left).min(budget) as usize;
                u.left -= n as u64;
                u.shared.bytes.fetch_add(n as u64, Ordering::Relaxed);
                u.sent.fetch_add(n as u64, Ordering::Relaxed);
                Poll::Ready(Some(Ok(Frame::data(u.chunk.slice(..n)))))
            }
        }
    }
}
