//! Platform adapters for macOS / Windows / Linux (DESIGN §5.2, §6).
//!
//! - [`local`] (S06): the local connection (interfaces, addresses, routes, DNS, proxy, VPN,
//!   counters, UDP/TCP statistics), the permission checks of test A10 and network change events.
//! - [`activity`] (S06): the macOS App Nap guard for monitoring (ADR 006).
//! - [`wifi`] and [`permissions`] come from the S03 spike (ADR 005): read paths for the Wi-Fi
//!   connection and checks for the OS permissions that hide data or block LAN traffic.
//! - [`report`] is the redacted S03 spike report (`examples/wifi_spike.rs`, the app's
//!   `wifi-spike` feature).
//!
//! The adapters are free functions behind `cfg`, not the trait objects sketched in DESIGN §5.2:
//! each OS has exactly one implementation, chosen at compile time (ADR 010).

pub mod activity;
pub mod local;
pub mod notify;
pub mod permissions;
pub mod process;
pub mod report;
pub mod wifi;
