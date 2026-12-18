//! [`Prober`]: runs probes under one packet budget and one watchdog.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::limiter::PacketLimiter;
use crate::probes::{self, Ctx};
use crate::result::{ErrorCode, ProbeResult, ProbeStatus, SkipReason};
use crate::spec::ProbeSpec;
use crate::sys;
use crate::watchdog::Watchdog;

/// Settings of a [`Prober`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProberConfig {
    /// Global budget: packets per second across all probes of the prober.
    pub packets_per_second: u32,
    /// Packets that may leave back to back before pacing starts (at most
    /// `packets_per_second`).
    pub burst: u32,
    /// How long past its hard limit (`timeout + late_window`) a probe may run before the
    /// watchdog stops it.
    pub watchdog_grace: Duration,
}

impl Default for ProberConfig {
    /// 100 packets per second in bursts of 10: a flow test of 100–200 packets (DESIGN §15)
    /// takes one to two seconds.
    fn default() -> Self {
        Self {
            packets_per_second: 100,
            burst: 10,
            watchdog_grace: Duration::from_millis(500),
        }
    }
}

struct Inner {
    config: ProberConfig,
    limiter: PacketLimiter,
    watchdog: Watchdog,
    sys: sys::Shared,
}

/// Runs probes. Every probe takes one packet from the global budget before it sends,
/// has a hard timeout, can be cancelled at any point, and is tracked by the watchdog.
///
/// Cheap to clone; clones share the budget, the watchdog and (on macOS) the ICMP listener.
/// The ICMP listener starts on first use and runs on that runtime, so use one prober per
/// runtime.
#[derive(Clone)]
pub struct Prober {
    inner: Arc<Inner>,
}

impl Default for Prober {
    fn default() -> Self {
        Self::new(ProberConfig::default())
    }
}

impl Prober {
    // `sys::Shared` is a unit struct on some systems only.
    #[allow(clippy::default_constructed_unit_structs)]
    pub fn new(config: ProberConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                limiter: PacketLimiter::new(config.packets_per_second, config.burst),
                watchdog: Watchdog::new(),
                sys: sys::Shared::default(),
                config,
            }),
        }
    }

    pub fn config(&self) -> ProberConfig {
        self.inner.config
    }

    pub fn limiter(&self) -> &PacketLimiter {
        &self.inner.limiter
    }

    pub fn watchdog(&self) -> &Watchdog {
        &self.inner.watchdog
    }

    /// Runs one probe.
    ///
    /// Order: validate the spec, wait for the packet budget (cancellable; not counted in
    /// the timeout), send, then wait at most `timeout + late_window`. The watchdog stops
    /// the probe if it ever overruns that by more than `watchdog_grace`. Cancelling
    /// `cancel` returns `skipped(cancelled)` at once.
    pub async fn run(&self, spec: &ProbeSpec, cancel: &CancellationToken) -> ProbeResult {
        let begun = Instant::now();
        let mut result = ProbeResult::new(spec.protocol(), SystemTime::now());
        if let Err(err) = spec.validate() {
            result.status = ProbeStatus::Error(ErrorCode::InvalidSpec(err));
            return result;
        }
        if let Some(feature) = probes::unsupported(spec) {
            result.status = ProbeStatus::Skipped(SkipReason::Unsupported(feature));
            return result;
        }
        let inner = &*self.inner;
        let limit = spec.hard_limit() + inner.config.watchdog_grace;
        let body = async {
            let granted = inner.limiter.acquire().await;
            let _watch = inner.watchdog.watch(spec.protocol(), granted + limit);
            let ctx = Ctx {
                spec,
                sys: &inner.sys,
                watchdog: &inner.watchdog,
                granted,
                limit,
            };
            let outcome = guarded(granted + limit, probes::run(&ctx)).await;
            (granted, outcome)
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                result.status = ProbeStatus::Skipped(SkipReason::Cancelled);
            }
            (granted, outcome) = body => {
                result.queued = granted.saturating_duration_since(begun);
                match outcome {
                    Some(outcome) => outcome.fill(&mut result),
                    None => {
                        result.status = ProbeStatus::Timeout;
                        result.watchdog_fired = true;
                        inner.watchdog.report_overrun(spec.protocol(), limit);
                    }
                }
            }
        }
        result.elapsed = begun.elapsed();
        result
    }
}

/// The watchdog's hard stop: `None` if `body` is still running at `deadline`.
async fn guarded<T>(deadline: Instant, body: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout_at(deadline, body).await.ok()
}

impl ProbeResult {
    pub(crate) fn new(protocol: crate::spec::Protocol, started_at: SystemTime) -> Self {
        Self {
            protocol,
            status: ProbeStatus::Skipped(SkipReason::Cancelled),
            started_at,
            queued: Duration::ZERO,
            rtt: None,
            elapsed: Duration::ZERO,
            local_addr: None,
            reply: None,
            icmp: None,
            late: None,
            stale_replies: 0,
            watchdog_fired: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_hard_stop_ends_a_probe_that_never_returns() {
        let deadline = Instant::now() + Duration::from_millis(700);
        assert_eq!(guarded(deadline, std::future::pending::<()>()).await, None);
        assert_eq!(Instant::now(), deadline);
        let quick = Instant::now() + Duration::from_secs(1);
        assert_eq!(guarded(quick, async { 7 }).await, Some(7));
    }
}
