//! Runs whole-message DNS queries ([`lagtrail_probe::dig`]: UDP, TCP, DoT, DoH, DoQ) one after
//! another with one `Prober` and prints the results as a JSON array. The argument is a JSON
//! array of `DigQuery`.
//!
//! `Lab::dig` runs it on the lab's computer (`lab.sh run-host`, which trusts the lab's CA).

use std::process::ExitCode;

use lagtrail_probe::dig::{self, DigQuery};
use lagtrail_probe::{CancellationToken, Prober};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(json), None) = (args.next(), args.next()) else {
        eprintln!("usage: lab-dig '<[DigQuery] as JSON>'");
        return ExitCode::from(2);
    };
    let queries: Vec<DigQuery> = match serde_json::from_str(&json) {
        Ok(queries) => queries,
        Err(e) => {
            eprintln!("lab-dig: invalid queries: {e}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("lab-dig: {e}");
            return ExitCode::FAILURE;
        }
    };
    let results = runtime.block_on(async {
        let prober = Prober::default();
        let cancel = CancellationToken::new();
        let mut results = Vec::new();
        for q in &queries {
            results.push(dig::query(&prober, q, &cancel).await);
        }
        results
    });
    match serde_json::to_string(&results) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lab-dig: {e}");
            ExitCode::FAILURE
        }
    }
}
