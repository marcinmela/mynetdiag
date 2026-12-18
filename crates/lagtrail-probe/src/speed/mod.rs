//! Throughput transfers for the speed test (DESIGN §7 F2; S22, ADR 027): M-Lab's ndt7 protocol
//! ([`ndt7`]) and a plain HTTP server of the user's own ([`http`]).
//!
//! A transfer moves bytes in one direction for at most [`TransferSpec::duration`] and at most
//! [`TransferSpec::max_bytes`], stops at once when cancelled, and reports what it measured even
//! when it stops early. Latency under load (F3) is measured by the caller with ordinary probes
//! while a transfer runs (`lagtrail_core::speed`).
//!
//! - The connection takes one packet from the prober's budget, as an HTTP request does; the
//!   bulk data is not counted in packets, but in bytes against the caller's data limit.
//! - **Threads.** A transfer keeps its runtime busy; the app runs it on its own thread, so the
//!   engine thread that times latency probes never waits for it (ADR 027).
//! - **Privacy.** ndt7 servers report the client's address in every measurement
//!   (`ConnectionInfo`); it is never parsed or kept. Access tokens in URLs are never logged.

mod conn;
pub mod http;
pub mod ndt7;
mod ws;

#[cfg(test)]
mod tests;

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::Instant;

pub use crate::http_timing::{HttpError, HttpErrorKind, HttpPhase};

/// Most bytes a single transfer may move, whatever the caller asks (2 GiB).
pub const MAX_TRANSFER_BYTES: u64 = 2 << 30;
/// Longest a transfer may run (ndt7 servers stop at 10 s and may close at 13 s).
pub const MAX_TRANSFER_DURATION: Duration = Duration::from_secs(15);
/// Time for the connection: TCP, TLS and the HTTP or WebSocket handshake (ndt7 asks 5–10 s).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// How often progress is reported and the throughput timeline sampled.
pub const PROGRESS_EVERY: Duration = Duration::from_millis(250);

const USER_AGENT: &str = concat!("Lagtrail/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Download,
    Upload,
}

/// What one transfer may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSpec {
    /// How long to move data (clamped to [`MAX_TRANSFER_DURATION`]).
    pub duration: Duration,
    /// Stop after this many bytes (clamped to [`MAX_TRANSFER_BYTES`]).
    pub max_bytes: u64,
}

impl TransferSpec {
    pub fn new(duration: Duration, max_bytes: u64) -> Self {
        TransferSpec {
            duration: duration.min(MAX_TRANSFER_DURATION),
            max_bytes: max_bytes.min(MAX_TRANSFER_BYTES),
        }
    }
}

/// Why a transfer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The planned time ran out, or the server ended the test.
    Completed,
    /// [`TransferSpec::max_bytes`] was reached: the rate so far still stands.
    ByteLimit,
    Cancelled,
    /// The connection failed; see [`TransferResult::error`].
    Failed,
}

/// The server's view of the connection: the last TCP_INFO an ndt7 server sent (µs → durations).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerTcpInfo {
    pub elapsed: Option<Duration>,
    pub min_rtt: Option<Duration>,
    pub rtt: Option<Duration>,
    pub rtt_var: Option<Duration>,
    pub bytes_acked: Option<u64>,
    pub bytes_received: Option<u64>,
    pub bytes_sent: Option<u64>,
    pub bytes_retrans: Option<u64>,
}

impl ServerTcpInfo {
    /// The rate the server saw, bits per second: bytes acknowledged (download) or received
    /// (upload) over the server's elapsed time (ndt7 spec, appendix).
    pub fn rate_bps(&self, direction: Direction) -> Option<f64> {
        let bytes = match direction {
            Direction::Download => self.bytes_acked?,
            Direction::Upload => self.bytes_received?,
        };
        let secs = self.elapsed?.as_secs_f64();
        (secs > 0.0).then(|| bytes as f64 * 8.0 / secs)
    }

    /// Share of bytes sent again (download only).
    pub fn retrans_share(&self) -> Option<f64> {
        let sent = self.bytes_sent?;
        (sent > 0).then(|| self.bytes_retrans.unwrap_or(0) as f64 / sent as f64)
    }
}

/// One point of the throughput timeline.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RatePoint {
    /// Since the transfer's data started.
    pub at_ms: u32,
    /// Over the preceding interval, bits per second.
    pub bps: f64,
}

/// What a transfer measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferResult {
    pub direction: Direction,
    pub stop: StopReason,
    pub error: Option<HttpError>,
    /// Parallel connections used.
    pub streams: u8,
    /// Time of the connection handshake(s), the longest of them.
    pub connect: Option<Duration>,
    /// From the first byte moved to the end of the measurement.
    pub elapsed: Duration,
    /// Application bytes moved: the data this test used, give or take headers.
    pub bytes: u64,
    /// The client's rate: `bytes` over `elapsed`, bits per second.
    pub client_bps: Option<f64>,
    /// The server's rate, when it reports one (ndt7).
    pub server_bps: Option<f64>,
    pub server_tcp: Option<ServerTcpInfo>,
    pub timeline: Vec<RatePoint>,
}

impl TransferResult {
    pub(crate) fn new(direction: Direction, streams: u8) -> Self {
        TransferResult {
            direction,
            stop: StopReason::Failed,
            error: None,
            streams,
            connect: None,
            elapsed: Duration::ZERO,
            bytes: 0,
            client_bps: None,
            server_bps: None,
            server_tcp: None,
            timeline: Vec::new(),
        }
    }

    /// The rate to report: on upload the server's when known (the client's count includes data
    /// still in its socket buffer), otherwise the client's (ndt7 reference client).
    pub fn rate_bps(&self) -> Option<f64> {
        match self.direction {
            Direction::Upload => self.server_bps.or(self.client_bps),
            Direction::Download => self.client_bps.or(self.server_bps),
        }
    }
}

/// Progress of a running transfer.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub direction: Direction,
    pub elapsed: Duration,
    pub bytes: u64,
    /// Over the whole transfer so far.
    pub bps: f64,
}

/// Counts bytes, keeps the timeline and reports progress.
pub(crate) struct Meter<'a> {
    direction: Direction,
    started: Option<Instant>,
    bytes: u64,
    last_mark: (Duration, u64),
    timeline: Vec<RatePoint>,
    progress: &'a mut (dyn FnMut(Progress) + Send),
}

impl<'a> Meter<'a> {
    pub(crate) fn new(
        direction: Direction,
        progress: &'a mut (dyn FnMut(Progress) + Send),
    ) -> Self {
        Meter {
            direction,
            started: None,
            bytes: 0,
            last_mark: (Duration::ZERO, 0),
            timeline: Vec::new(),
            progress,
        }
    }

    /// When data started moving (the clock starts at the first call to [`start`](Self::start)).
    pub(crate) fn start(&mut self) -> Instant {
        *self.started.get_or_insert_with(Instant::now)
    }

    pub(crate) fn add(&mut self, n: u64) {
        self.start();
        self.bytes += n;
        self.tick();
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.started.map_or(Duration::ZERO, |s| s.elapsed())
    }

    /// Samples the timeline when [`PROGRESS_EVERY`] has passed.
    pub(crate) fn tick(&mut self) {
        let elapsed = self.elapsed();
        if elapsed < self.last_mark.0 + PROGRESS_EVERY {
            return;
        }
        self.mark(elapsed);
    }

    fn mark(&mut self, elapsed: Duration) {
        let span = (elapsed - self.last_mark.0).as_secs_f64();
        if span > 0.0 {
            self.timeline.push(RatePoint {
                at_ms: u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX),
                bps: (self.bytes - self.last_mark.1) as f64 * 8.0 / span,
            });
        }
        self.last_mark = (elapsed, self.bytes);
        let secs = elapsed.as_secs_f64();
        (self.progress)(Progress {
            direction: self.direction,
            elapsed,
            bytes: self.bytes,
            bps: if secs > 0.0 {
                self.bytes as f64 * 8.0 / secs
            } else {
                0.0
            },
        });
    }

    /// Ends the measurement at `elapsed` (or now) and fills in the result.
    pub(crate) fn finish(mut self, result: &mut TransferResult, end: Option<Duration>) {
        let elapsed = end.unwrap_or_else(|| self.elapsed());
        if self.started.is_some() && elapsed > self.last_mark.0 {
            self.mark(elapsed);
        }
        result.elapsed = elapsed;
        result.bytes = self.bytes;
        let secs = elapsed.as_secs_f64();
        result.client_bps = (secs > 0.05 && self.bytes > 0).then(|| self.bytes as f64 * 8.0 / secs);
        result.timeline = self.timeline;
    }
}

/// Random bytes for upload payloads and WebSocket keys (`ring`, already the TLS provider).
pub(crate) fn random_bytes(buf: &mut [u8]) {
    use ring::rand::SecureRandom;
    if ring::rand::SystemRandom::new().fill(buf).is_err() {
        // The system's generator failed: any pattern does for payload; keys stay unique enough
        // for a handshake that is checked anyway.
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let mut x = seed | 1;
        for b in buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
    }
}
