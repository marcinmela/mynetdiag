//! Runs the network tests ([`lagtrail_probe::net_checks`]) of a `NetCheckConfig` (JSON, the only
//! argument) with one `Prober` and prints the `NetCheckReport` as JSON.
//!
//! `Lab::net` runs it on the lab's computer (`lab.sh run-host`, which trusts the lab's CA).

use std::process::ExitCode;

use lagtrail_probe::net_checks::{self, NetCheckConfig};
use lagtrail_probe::{CancellationToken, Prober};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(json), None) = (args.next(), args.next()) else {
        eprintln!("usage: lab-net '<NetCheckConfig as JSON>'");
        return ExitCode::from(2);
    };
    let config: NetCheckConfig = match serde_json::from_str(&json) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("lab-net: invalid config: {e}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("lab-net: {e}");
            return ExitCode::FAILURE;
        }
    };
    let report = runtime.block_on(async {
        net_checks::run(&Prober::default(), &config, &CancellationToken::new()).await
    });
    match serde_json::to_string(&report) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lab-net: {e}");
            ExitCode::FAILURE
        }
    }
}
