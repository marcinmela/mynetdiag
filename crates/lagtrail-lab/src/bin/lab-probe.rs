//! Runs a [`ProbeBatch`] (JSON, the only argument) with one `Prober` and prints the results
//! as JSON: one array per round, in the order of the specs. Rounds run one after another; the
//! probes of a round run at the same time, under the batch's packet budget.
//!
//! `Lab::probe` runs it on the lab's computer (`lab.sh run-host`).

use std::process::ExitCode;

use lagtrail_lab::ProbeBatch;
use lagtrail_probe::{CancellationToken, ProbeResult, Prober, ProberConfig};
use tokio::task::JoinSet;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(json), None) = (args.next(), args.next()) else {
        eprintln!("usage: lab-probe '<ProbeBatch as JSON>'");
        return ExitCode::from(2);
    };
    let batch: ProbeBatch = match serde_json::from_str(&json) {
        Ok(batch) => batch,
        Err(e) => {
            eprintln!("lab-probe: invalid batch: {e}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("lab-probe: {e}");
            return ExitCode::FAILURE;
        }
    };
    let results = runtime.block_on(run(batch));
    match serde_json::to_string(&results) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("lab-probe: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(batch: ProbeBatch) -> Vec<Vec<ProbeResult>> {
    let prober = Prober::new(ProberConfig {
        packets_per_second: batch.packets_per_second,
        burst: batch.burst,
        ..ProberConfig::default()
    });
    let cancel = CancellationToken::new();
    let mut out = Vec::with_capacity(batch.rounds.len());
    for round in batch.rounds {
        let mut tasks = JoinSet::new();
        let len = round.len();
        for (index, spec) in round.into_iter().enumerate() {
            let prober = prober.clone();
            let cancel = cancel.clone();
            tasks.spawn(async move { (index, prober.run(&spec, &cancel).await) });
        }
        let mut results: Vec<Option<ProbeResult>> = vec![None; len];
        while let Some(joined) = tasks.join_next().await {
            let (index, result) = joined.expect("a probe task panicked");
            results[index] = Some(result);
        }
        out.push(
            results
                .into_iter()
                .map(|r| r.expect("every probe returns"))
                .collect(),
        );
    }
    out
}
