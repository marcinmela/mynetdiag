//! [`ProbeRunner`]: what the S07 measurements (flow test, traceroute, loss direction) need from
//! the engine. [`Prober`] implements it; the unit tests use a simulated network instead, so the
//! sweeps and statistics are tested without sending a packet.

use std::future::Future;

use tokio_util::sync::CancellationToken;

use crate::dig::{DigQuery, DigResult};
use crate::engine::Prober;
use crate::net_checks::{NetRequest, NetResponse};
use crate::result::{Feature, ProbeResult, SkipReason};
use crate::spec::ProbeSpec;

/// Runs one probe. Implementations keep the guarantees of [`Prober::run`]: a hard timeout, the
/// packet budget, and `skipped(cancelled)` as soon as `cancel` fires.
pub trait ProbeRunner: Clone + Send + Sync + 'static {
    fn run(
        &self,
        spec: &ProbeSpec,
        cancel: &CancellationToken,
    ) -> impl Future<Output = ProbeResult> + Send;

    /// Sends one whole DNS query ([`crate::dig::query`], S21). A runner that only sends probes
    /// skips it (`unsupported(dns_message)`), so measurements built on it report "not measured".
    fn dig(
        &self,
        query: &DigQuery,
        cancel: &CancellationToken,
    ) -> impl Future<Output = DigResult> + Send {
        let _ = cancel;
        let transport = query.transport;
        async move { DigResult::skipped(transport, SkipReason::Unsupported(Feature::DnsMessage)) }
    }

    /// Runs one request that is not a single probe ([`crate::net_checks`], S21: the router's
    /// services, HTTP, QUIC). A runner that only sends probes skips it.
    fn net(
        &self,
        request: &NetRequest,
        cancel: &CancellationToken,
    ) -> impl Future<Output = NetResponse> + Send {
        let _ = (request, cancel);
        async { NetResponse::Skipped }
    }
}

impl ProbeRunner for Prober {
    fn run(
        &self,
        spec: &ProbeSpec,
        cancel: &CancellationToken,
    ) -> impl Future<Output = ProbeResult> + Send {
        Prober::run(self, spec, cancel)
    }

    fn dig(
        &self,
        query: &DigQuery,
        cancel: &CancellationToken,
    ) -> impl Future<Output = DigResult> + Send {
        crate::dig::query(self, query, cancel)
    }

    fn net(
        &self,
        request: &NetRequest,
        cancel: &CancellationToken,
    ) -> impl Future<Output = NetResponse> + Send {
        crate::net_checks::serve(self, request, cancel)
    }
}

/// Sleeps until `deadline` unless `cancel` fires first; `false` if cancelled.
pub(crate) async fn sleep_until(
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        () = tokio::time::sleep_until(deadline) => true,
    }
}
