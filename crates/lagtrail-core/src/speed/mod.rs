//! The speed test: download, upload and latency under load (DESIGN §7 F2–F4; S22, ADR 027).
//!
//! - [`policy`]: consent, metered connections and data limits: whether a test may start.
//! - [`grade`]: the A–F bufferbloat grade and responsiveness (RPM), pure functions.
//! - [`run`]: one test: server lookup, idle latency, download and upload with latency probes.
//!
//! [`start`] is the one way in: it checks the policy, then runs. Nothing is sent when the policy
//! refuses, not even the server lookup.

pub mod grade;
pub mod policy;
pub mod run;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use lagtrail_probe::{CancellationToken, ProbeRunner};

pub use grade::{Grade, LatencyStats};
pub use policy::{
    Allowed, Consent, ConsentRecord, Origin, Refusal, ServerChoice, ServerKind, SpeedSettings,
};
pub use run::{Phase, Plan, SpeedEvent, SpeedReport, ThreadTransfers, Transfers};

/// The state [`start`] checks, read by the caller from its store and the network.
#[derive(Debug, Clone)]
pub struct Context {
    pub settings: SpeedSettings,
    pub consent: Consent,
    pub metered: Option<bool>,
    pub used_today: u64,
    /// M-Lab tests since local midnight.
    pub mlab_today: policy::MlabCount,
}

/// How a caller wants the test run.
#[derive(Debug, Clone)]
pub struct Options {
    pub origin: Origin,
    /// The user confirmed this one test on a metered connection (manual tests only).
    pub allow_metered: bool,
    /// Instead of the settings' server.
    pub server: Option<ServerChoice>,
    /// Per direction, instead of [`run::DURATION`].
    pub duration: Option<std::time::Duration>,
}

/// Checks the policy for `options` in `context`, then builds the plan. `latency_target` is the
/// settings' target, already resolved by the caller.
pub fn plan(context: &Context, options: &Options, latency_target: IpAddr) -> Result<Plan, Refusal> {
    let server = options
        .server
        .clone()
        .unwrap_or_else(|| context.settings.server.clone());
    let allowed = policy::check(&policy::Request {
        server: server.kind(),
        origin: options.origin,
        consent: &context.consent,
        metered: context.metered,
        allow_metered: options.allow_metered,
        settings: &context.settings,
        used_today: context.used_today,
        mlab_today: context.mlab_today,
    })?;
    let mut plan = Plan::new(server, allowed.max_bytes, latency_target);
    if let Some(d) = options.duration {
        plan.duration = d.min(lagtrail_probe::speed::MAX_TRANSFER_DURATION);
    }
    Ok(plan)
}

/// Checks the policy, then runs the test.
pub async fn start<R: ProbeRunner, T: Transfers>(
    runner: &R,
    transfers: &T,
    context: &Context,
    options: &Options,
    latency_target: IpAddr,
    cancel: &CancellationToken,
    events: &mut dyn FnMut(SpeedEvent),
) -> Result<SpeedReport, Refusal> {
    let plan = plan(context, options, latency_target)?;
    Ok(run::run(runner, transfers, &plan, cancel, events).await)
}
