//! Runs a scan suite (a `Suite` as JSON, the only argument) on the lab's computer with the real
//! probe engine and the computer's own network state (`SystemEnv`), and prints the
//! `ScanReport` as JSON.
//!
//! `Lab::scan` runs it through `lab.sh run-host`. It is `lagtrail scan` without the change
//! watcher and the public lookups (the lab has no route to Cloudflare or Team Cymru), and with
//! the lab's own targets (ADR 014).

use std::process::ExitCode;

use lagtrail_core::scan::{self, ScanOptions, SystemEnv};
use lagtrail_core::suite::Suite;
use lagtrail_probe::{CancellationToken, Prober};
use tokio::sync::mpsc::unbounded_channel;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(json), None) = (args.next(), args.next()) else {
        eprintln!("usage: lab-scan '<Suite as JSON>'");
        return ExitCode::from(2);
    };
    let suite: Suite = match serde_json::from_str(&json) {
        Ok(suite) => suite,
        Err(e) => {
            eprintln!("lab-scan: invalid suite: {e}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("lab-scan: {e}");
            return ExitCode::FAILURE;
        }
    };
    let options = ScanOptions {
        local_network_check: false,
        public_lookup: false,
    };
    let report = runtime.block_on(async {
        // The sender stays alive for the whole run: no network changes are reported.
        let (_changes, rx) = unbounded_channel();
        let prober = Prober::default();
        let cancel = CancellationToken::new();
        let mut report = scan::run(&prober, &SystemEnv, &suite, options, rx, &cancel, |p| {
            eprintln!("lab-scan: {p:?}");
        })
        .await;
        report.watchdog_overruns = Some(prober.watchdog().overruns());
        report
    });
    match serde_json::to_string(&report) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lab-scan: {e}");
            ExitCode::FAILURE
        }
    }
}
