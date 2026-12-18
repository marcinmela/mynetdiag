//! S03 spike (ADR 005): prints a redacted JSON report of the Wi-Fi connection and the OS
//! permissions, as seen by a command-line process.
//!
//! ```bash
//! cargo run -p lagtrail-platform --example wifi_spike
//! ```
//!
//! On macOS a CLI tool cannot hold Location authorization itself, and Local Network access is
//! decided for the *responsible* app (the terminal). Run the app with the `wifi-spike` feature for
//! the bundle's view (see ADR 005).

use lagtrail_platform::permissions::{local_network, location_state};
use lagtrail_platform::report::{SpikeReport, WifiReading, in_app_bundle, os_version};

fn main() {
    let report = SpikeReport {
        runner: "example",
        os: std::env::consts::OS,
        os_version: os_version(),
        in_app_bundle: in_app_bundle(),
        location_before: location_state(),
        location_after: None,
        location_wait_s: None,
        wifi_before: WifiReading::read(),
        wifi_after: None,
        local_network_before: local_network::check(),
        local_network_after: None,
        notices: Vec::new(),
    }
    .finish();
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("report serializes")
    );
}
