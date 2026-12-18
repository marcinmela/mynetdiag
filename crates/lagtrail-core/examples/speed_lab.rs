//! Runs one speed test against a server of your own (the lab's `lab/servers/speedsrv.py`, or an
//! ndt-server) and prints what the client measured next to what the server reported (S22,
//! ADR 027). For development: it skips the consent and data checks, so it refuses M-Lab.
//!
//! ```sh
//! cargo run -p lagtrail-core --example speed_lab -- ndt7 ws://127.0.0.1:18080 127.0.0.1 10
//! cargo run -p lagtrail-core --example speed_lab -- http http://127.0.0.1:18080 127.0.0.1 10
//! ```
//!
//! Arguments: the kind (`ndt7` or `http`), the base URL, the latency target (an address), the
//! seconds each way and the most MB the test may use (default 4096). For an HTTP server with
//! other paths, `urls <download URL> <upload URL> <latency address> [seconds] [MB]`. Prints
//! counts and rates only: no addresses beyond the ones given.

use std::net::IpAddr;
use std::time::Duration;

use lagtrail_core::speed::run::{self, Plan, ThreadTransfers};
use lagtrail_core::speed::{ServerChoice, SpeedReport};
use lagtrail_probe::speed::Direction;
use lagtrail_probe::{CancellationToken, Prober, ProberConfig};

fn usage() -> ! {
    eprintln!(
        "usage: speed_lab ndt7|http <base URL> <latency address> [seconds] [MB]\n       \
         speed_lab urls <download URL> <upload URL> <latency address> [seconds] [MB]"
    );
    std::process::exit(2);
}

fn mbit(bps: Option<f64>) -> String {
    bps.map_or("-".into(), |b| format!("{:.2}", b / 1e6))
}

fn print(report: &SpeedReport) {
    println!(
        "outcome {:?}  idle p50 {:?} ms  grade {:?}  increase {:?} ms  rpm {:?}  bytes {}",
        report.outcome,
        report.idle.p50_ms,
        report.grade,
        report.increase_ms,
        report.rpm,
        report.bytes
    );
    for d in [Direction::Download, Direction::Upload] {
        let Some(p) = report.phase(d) else { continue };
        let t = &p.transfer;
        let tcp = t.server_tcp.unwrap_or_default();
        println!(
            "{d:?}: stop {:?}  client {} Mbit/s  server {} Mbit/s  reported {} Mbit/s  \
             bytes {}  elapsed {:.2} s  server rtt {:?} min {:?}  loaded p50 {:?} ms (+{:?})  \
             lost {}/{}",
            t.stop,
            mbit(t.client_bps),
            mbit(t.server_bps),
            mbit(p.bps),
            t.bytes,
            t.elapsed.as_secs_f64(),
            tcp.rtt,
            tcp.min_rtt,
            p.latency.p50_ms,
            p.increase_ms,
            p.latency.lost,
            p.latency.sent,
        );
        if let Some(e) = &t.error {
            println!("  error: {:?} {:?} {:?}", e.phase, e.kind, e.detail);
        }
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        usage();
    }
    let kind = args.remove(0);
    let server = match kind.as_str() {
        "ndt7" => ServerChoice::Ndt7 {
            url: args.remove(0).trim_end_matches('/').to_owned(),
        },
        "http" => {
            let base = args.remove(0).trim_end_matches('/').to_owned();
            ServerChoice::Http {
                download_url: format!("{base}/download?bytes=4294967296"),
                upload_url: Some(format!("{base}/upload")),
                streams: 4,
            }
        }
        "urls" if args.len() >= 3 => ServerChoice::Http {
            download_url: args.remove(0),
            upload_url: Some(args.remove(0)),
            streams: 4,
        },
        _ => usage(),
    };
    // Now: <latency address> [seconds] [MB].
    let target: IpAddr = args
        .first()
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| usage());
    let seconds: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let max_mb: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(4096);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let report = runtime.block_on(async {
        let prober = Prober::new(ProberConfig::default());
        let transfers = ThreadTransfers {
            prober: prober.clone(),
        };
        let mut plan = Plan::new(server, max_mb * 1_000_000, target);
        plan.duration = Duration::from_secs(seconds);
        run::run(
            &prober,
            &transfers,
            &plan,
            &CancellationToken::new(),
            &mut |_| {},
        )
        .await
    });
    print(&report);
}
