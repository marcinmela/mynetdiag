//! Lagtrail core (DESIGN §5.2): what the CLI and the app share above the probes and the
//! platform adapters.
//!
//! - [`fingerprint`] (S08): the network fingerprint (DESIGN §9.1): gateway and its MAC, DHCP
//!   and DNS servers, VPN and proxy, the public address and its AS (Team Cymru), the first
//!   public hop.
//! - [`suite`] (S08): declarative test suites and the "Quick scan" suite (with its targets as a
//!   parameter since S10, so the fault lab can run it).
//! - [`scan`] (S08): running a suite, and invalidating the run when the network changes.
//! - [`network`] (S12): recognizing a network again, for the names the user gives networks.
//! - [`changes`] (S11): the network change watcher bridged into a run, for the CLI and the app.
//! - [`monitor`] (S15): monitors, the scheduler and its executor (ADR 019); alerts with
//!   hysteresis (S17, ADR 022).
//! - [`speed`] (S22): the speed test: consent, metered connections and data limits, download and
//!   upload over ndt7 or an own HTTP server, latency under load with an A–F grade (ADR 027).
//! - [`export`] (S17): CSV, NDJSON and JSON export of samples, aggregates, runs and the timeline
//!   (ADR 022).
//! - [`wifi`] (S20): the Wi-Fi connection, the Wi-Fi monitor's samples, roaming and disconnects,
//!   the radio environment (ADR 025).
//!
//! Results are measurements and statuses (enums and numbers); findings and evidence levels are
//! the diagnosis engine's job (`lagtrail-diagnosis`, ADR 014).

pub mod changes;
pub mod export;
pub mod fingerprint;
pub mod monitor;
pub mod network;
pub mod scan;
pub mod speed;
pub mod suite;
pub mod wifi;

#[cfg(test)]
mod testnet;
