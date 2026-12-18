//! Continuous monitoring (DESIGN §10; S15, ADR 019).
//!
//! - [`config`]: the monitor types and their limits (intervals, packets per run, the monitors'
//!   20 packets/s budget).
//! - [`schedule`]: when each monitor runs: staggered grids, skip-not-burst, the packet bucket.
//! - [`scheduler`]: the loop on the engine thread: runs, pauses (sleep, network change,
//!   metered, offline, user), gaps, and what it writes.
//! - [`exec`]: the real executor on the app's prober.
//! - [`identity`]: the network key that gives samples their `network_id`.
//!
//! The loop is generic over its clock/network ([`scheduler::Environment`]), executor and sink, so
//! tests run it on `tokio`'s paused clock with a simulated wall clock: a day in a few seconds,
//! sleeps included.

pub mod alerts;
pub mod config;
pub mod exec;
pub mod identity;
pub mod schedule;
pub mod scheduler;

#[cfg(test)]
mod speed_tests;
#[cfg(test)]
mod tests;

/// The ten monitors of the 24-hour soak run (ADR 019, "Verification"): name and configuration.
/// The app's `--monitors-soak` mode creates them; the simulated-day test runs the same set.
/// Targets are the gateway, the system resolver, public resolvers and `example.com`.
pub fn soak_set() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Gateway (ICMP)", r#"{"kind":"icmp","target":"gateway"}"#),
        ("Cloudflare (ICMP)", r#"{"kind":"icmp","target":"1.1.1.1"}"#),
        ("Quad9 (ICMP)", r#"{"kind":"icmp","target":"9.9.9.9"}"#),
        (
            "Cloudflare (TCP 443)",
            r#"{"kind":"tcp","target":"1.1.1.1","port":443}"#,
        ),
        (
            "System DNS",
            r#"{"kind":"dns","server":"system","name":"example.com"}"#,
        ),
        (
            "HTTPS example.com",
            r#"{"kind":"http","url":"https://example.com/"}"#,
        ),
        ("MTR to Cloudflare", r#"{"kind":"mtr","target":"1.1.1.1"}"#),
        ("Flow test", r#"{"kind":"flowTest","target":"1.1.1.1"}"#),
        ("Public IP", r#"{"kind":"publicIp"}"#),
        (
            "Clock (NTP)",
            r#"{"kind":"ntp","server":"time.cloudflare.com"}"#,
        ),
    ]
}

pub use config::{BUDGET_PACKETS_PER_SECOND, ConfigError, MonitorConfig, Target};
pub use schedule::{Budget, Monitor, Schedule};
pub use scheduler::{
    Control, Counters, Environment, Executor, Measurement, NetworkContext, Record, SchedulerStatus,
    SharedStatus, Sink,
};
