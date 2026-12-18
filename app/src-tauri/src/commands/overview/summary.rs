//! What the Overview tab shows, computed from the newest stored scan and the live connection
//! (ADR 016). Pure functions over a report and its stored findings: the path is coloured with
//! the findings as they were stored, not with a new diagnosis (ADR 015, history shows what was
//! said at the time).

use std::net::IpAddr;
use std::time::Duration;

use lagtrail_core::fingerprint::{Fingerprint, LocalFingerprint};
use lagtrail_core::scan::{ScanReport, Series, SkipReason, StepResult, StepStatus};
use lagtrail_core::suite::{Probe, StepKind, Target};
use lagtrail_diagnosis::{Finding, FindingId, Kind, Level, Segment, messages};
use lagtrail_platform::local::LocalSnapshot;
use lagtrail_platform::local::interfaces::{Duplex, InterfaceKind};
use lagtrail_probe::{ProbeResult, ProbeStatus};
use lagtrail_store::RunId;
use serde::Serialize;

use crate::commands::connection::{Current, NetworkView, gateway};
use crate::scan::OutcomeKind;
use crate::scan::persist::unix_ms;

/// The colour of a box on the connection path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    /// Measured, and no finding blames it.
    Ok,
    /// A finding blames it with circumstantial evidence, or cannot tell.
    Warning,
    /// A finding blames it with certain or strong evidence.
    Problem,
    /// Not measured (no scan yet, or the step was skipped).
    Unknown,
}

/// Counts and times of probe series to one kind of target.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SeriesStats {
    /// Probes sent (skipped and blocked ones are not).
    pub sent: u32,
    pub answered: u32,
    /// Nothing came back.
    pub lost: u32,
    /// Answered after the timeout: a timeout, not loss.
    pub late: u32,
    pub median_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    /// Mean difference between consecutive answers to the same target (RFC 3550 style).
    pub jitter_ms: Option<f64>,
}

/// One box of the connection path, from this computer to DNS (mockup 01).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(
    tag = "segment",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum PathNode {
    Computer {
        health: Health,
        os: String,
        os_version: Option<String>,
        /// Probes the watchdog had to stop in the scan (a stalled computer).
        watchdog_overruns: Option<u64>,
    },
    Connection {
        health: Health,
        interface: Option<String>,
        kind: Option<InterfaceKind>,
        speed_bps: Option<u64>,
        duplex: Option<Duplex>,
        /// Receive and send errors of the interface since the system started.
        errors: Option<u64>,
    },
    Router {
        health: Health,
        gateway: Option<IpAddr>,
        stats: Option<SeriesStats>,
        /// Why the scan did not probe it.
        skipped: Option<SkipReason>,
    },
    Isp {
        health: Health,
        /// The first public hop of the scan's traceroute.
        hop: Option<IpAddr>,
        hop_rtt_ms: Option<f64>,
        asn: Option<u32>,
        as_name: Option<String>,
    },
    Internet {
        health: Health,
        targets: u32,
        stats: Option<SeriesStats>,
    },
    Dns {
        health: Health,
        servers: Vec<String>,
        stats: Option<SeriesStats>,
    },
}

/// A finding with its message ids (`findings.ftl`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingRef {
    pub id: String,
    pub kind: Option<Kind>,
    pub title_id: Option<&'static str>,
    pub level_id: Option<&'static str>,
}

impl FindingRef {
    pub fn new(id: &str, level: &str) -> FindingRef {
        fn parse<T: serde::de::DeserializeOwned>(text: &str) -> Option<T> {
            serde_json::from_value(serde_json::Value::String(text.into())).ok()
        }
        let finding = parse::<FindingId>(id);
        FindingRef {
            id: id.to_owned(),
            kind: finding.map(FindingId::kind),
            title_id: finding.map(|f| messages::finding(f).0),
            level_id: parse::<Level>(level).map(messages::level),
        }
    }
}

/// The scan the Overview is fed from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunRef {
    pub id: RunId,
    /// Unix milliseconds.
    pub started: i64,
    pub outcome: OutcomeKind,
    /// The scan was made on the network the computer is on now. `None` when either is unknown.
    pub same_network: Option<bool>,
}

/// One point of a chart line: Unix milliseconds and a value; `None` is a gap (nothing answered).
pub type Point = (i64, Option<f64>);

/// "Latency and loss" of the scan, one point per round of probes (ADR 006: lost probes are
/// gaps, not zeros).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Chart {
    /// Round-trip times in milliseconds.
    pub gateway: Vec<Point>,
    /// The median over the internet targets of each round.
    pub internet: Vec<Point>,
    /// The median over the system DNS servers of each round.
    pub dns: Vec<Point>,
    /// Internet probes lost in each round, in percent.
    pub loss: Vec<Point>,
}

/// One entry of the Events list: a stored scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventItem {
    pub run_id: RunId,
    /// Unix milliseconds.
    pub started: i64,
    /// `None` while the run is in progress.
    pub outcome: Option<OutcomeKind>,
    pub finding: Option<FindingRef>,
}

/// The origin AS of the public address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Origin {
    pub asn: u32,
    pub name: Option<String>,
}

/// What `overview_summary` returns.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewSummary {
    /// The stored network the computer is on, if the user named it.
    pub network: Option<NetworkView>,
    /// The network has a gateway, so it can be named (in the Connection tab).
    pub recognizable: bool,
    pub origin: Option<Origin>,
    pub run: Option<RunRef>,
    /// The main finding of that scan.
    pub main: Option<FindingRef>,
    /// Computer, connection, router, ISP, internet, DNS.
    pub path: Vec<PathNode>,
    pub chart: Option<Chart>,
    pub events: Vec<EventItem>,
}

/// The newest stored scan with measurements.
pub struct LastRun {
    pub id: RunId,
    pub started: i64,
    pub outcome: OutcomeKind,
    pub report: ScanReport,
    pub findings: Vec<Finding>,
    pub main: Option<usize>,
}

/// What the Computer and Connection boxes show, read now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Live {
    pub os: String,
    pub os_version: Option<String>,
    pub interface: Option<String>,
    pub kind: Option<InterfaceKind>,
    pub speed_bps: Option<u64>,
    pub duplex: Option<Duplex>,
    pub errors: Option<u64>,
}

impl Live {
    /// The primary interface of `snapshot` (the default route's).
    pub fn from_snapshot(snapshot: &LocalSnapshot) -> Live {
        let route = snapshot.default_route.ok().and_then(Option::as_ref);
        let name = route.map(|r| r.interface.clone());
        let interface = name.as_deref().and_then(|name| {
            snapshot
                .interfaces
                .ok()
                .and_then(|all| all.iter().find(|i| i.name == name))
        });
        let errors = name.as_deref().and_then(|name| {
            let counters = snapshot
                .counters
                .ok()?
                .iter()
                .find(|c| c.interface == name)?;
            match (counters.rx_errors, counters.tx_errors) {
                (None, None) => None,
                (rx, tx) => Some(rx.unwrap_or(0) + tx.unwrap_or(0)),
            }
        });
        Live {
            os: snapshot.os.to_owned(),
            os_version: snapshot.os_version.as_deref().map(version_number),
            kind: route.map(|r| r.kind),
            speed_bps: interface.and_then(|i| i.link.transmit_bps.or(i.link.receive_bps)),
            duplex: interface.and_then(|i| i.link.duplex),
            interface: name,
            errors,
        }
    }
}

/// The version number of an OS version text: macOS says "Version 27.0.1 (Build 25A123)", in
/// English whatever the UI's language. The text as is when it has no number.
pub fn version_number(text: &str) -> String {
    text.split_whitespace()
        .find(|word| word.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(text)
        .to_owned()
}

/// The Overview from the live state, the newest usable scan and the recent scans.
pub fn build(current: &Current, last: Option<&LastRun>, events: Vec<EventItem>) -> OverviewSummary {
    let live = Live::from_snapshot(&current.snapshot);
    summarize(
        &live,
        &current.fingerprint,
        current.network.clone(),
        last,
        events,
    )
}

/// [`build`] without the snapshot (for tests).
pub fn summarize(
    live: &Live,
    fingerprint: &Fingerprint,
    network: Option<NetworkView>,
    last: Option<&LastRun>,
    events: Vec<EventItem>,
) -> OverviewSummary {
    let origin = fingerprint.public.origin.value().map(|o| Origin {
        asn: o.asn,
        name: o.name.clone(),
    });
    let run = last.map(|l| RunRef {
        id: l.id,
        started: l.started,
        outcome: l.outcome,
        same_network: l.report.fingerprint.as_ref().and_then(|scanned| {
            gateway(fingerprint)?;
            gateway(scanned)?;
            Some(lagtrail_core::network::same_network(fingerprint, scanned))
        }),
    });
    let main = last.and_then(|l| {
        let finding = l.findings.get(l.main?)?;
        Some(FindingRef::new(&tag(&finding.id), &tag(&finding.level)))
    });
    OverviewSummary {
        network,
        recognizable: gateway(fingerprint).is_some(),
        origin,
        run,
        main,
        path: path(live, local_part(fingerprint), last),
        chart: last.and_then(|l| chart(&l.report)),
        events,
    }
}

fn local_part(f: &Fingerprint) -> &LocalFingerprint {
    &f.local
}

/// A serde enum as its string.
fn tag<T: Serialize>(value: &T) -> String {
    crate::scan::persist::tag(value)
}

/// The six boxes of the connection path.
fn path(live: &Live, local: &LocalFingerprint, last: Option<&LastRun>) -> Vec<PathNode> {
    let findings = last.map_or(&[][..], |l| l.findings.as_slice());
    let report = last.map(|l| &l.report);
    let scanned = report.and_then(|r| r.fingerprint.as_ref());
    let health = |segments: &[Segment], measured: bool| {
        if last.is_none() {
            Health::Unknown
        } else {
            segment_health(findings, segments, measured)
        }
    };

    let gateway = report.and_then(|r| step_series(r, is_gateway));
    let gateway_skipped = report.and_then(gateway_skip);
    let internet = report.and_then(|r| step_series(r, is_internet));
    let dns = report.and_then(|r| step_series(r, is_system_dns));
    let stats = |series: &Option<Vec<&Series>>| series.as_deref().map(series_stats);
    let measured = |s: &Option<SeriesStats>| s.as_ref().is_some_and(|s| s.sent > 0);

    let gateway_stats = stats(&gateway);
    let internet_stats = stats(&internet);
    let dns_stats = stats(&dns);
    let hop = scanned.and_then(|f| f.public.first_public_hop);
    let origin = scanned.and_then(|f| f.public.origin.value());

    vec![
        PathNode::Computer {
            health: health(&[Segment::Computer], true),
            os: live.os.clone(),
            os_version: live.os_version.clone(),
            watchdog_overruns: report.and_then(|r| r.watchdog_overruns),
        },
        PathNode::Connection {
            health: health(&[Segment::LocalLink], true),
            interface: live.interface.clone(),
            kind: live.kind,
            speed_bps: live.speed_bps,
            duplex: live.duplex,
            errors: live.errors,
        },
        PathNode::Router {
            health: health(
                &[Segment::RouterLan, Segment::RouterWanNat],
                measured(&gateway_stats),
            ),
            gateway: local.gateway(),
            stats: gateway_stats.filter(|s| s.sent > 0),
            skipped: gateway_skipped,
        },
        PathNode::Isp {
            health: health(&[Segment::Isp], hop.is_some()),
            hop,
            hop_rtt_ms: report
                .zip(hop)
                .and_then(|(report, hop)| hop_rtt_ms(report, hop)),
            asn: origin.map(|o| o.asn),
            as_name: origin.and_then(|o| o.name.clone()),
        },
        PathNode::Internet {
            health: health(&[Segment::Internet], measured(&internet_stats)),
            targets: internet.as_ref().map_or(0, |s| s.len() as u32),
            stats: internet_stats.filter(|s| s.sent > 0),
        },
        PathNode::Dns {
            health: health(&[Segment::Services], measured(&dns_stats)),
            servers: local.dns_servers.clone(),
            stats: dns_stats.filter(|s| s.sent > 0),
        },
    ]
}

/// The strongest blame on any of `segments` (as `Diagnosis::segments` computes it).
fn segment_health(findings: &[Finding], segments: &[Segment], measured: bool) -> Health {
    let blamed = findings
        .iter()
        .filter(|f| matches!(f.kind, Kind::Problem | Kind::Location))
        .filter(|f| f.suspects.iter().any(|s| segments.contains(s)))
        .map(|f| f.level)
        .min();
    match blamed {
        Some(Level::Certain | Level::Strong) => Health::Problem,
        Some(Level::Circumstantial | Level::CannotDetermine) => Health::Warning,
        None if measured => Health::Ok,
        None => Health::Unknown,
    }
}

fn is_gateway(target: &Target, probe: &Probe) -> bool {
    matches!((target, probe), (Target::Gateway, Probe::IcmpEcho))
}

fn is_internet(target: &Target, probe: &Probe) -> bool {
    matches!((target, probe), (Target::Address { .. }, Probe::IcmpEcho))
}

fn is_system_dns(target: &Target, probe: &Probe) -> bool {
    matches!((target, probe), (Target::SystemDns, Probe::Dns { .. }))
}

/// Every series of the series steps that match `wanted`.
fn step_series(
    report: &ScanReport,
    wanted: impl Fn(&Target, &Probe) -> bool,
) -> Option<Vec<&Series>> {
    let mut found = None::<Vec<&Series>>;
    for step in &report.steps {
        let StepKind::Series { target, probe, .. } = &step.step.kind else {
            continue;
        };
        if !wanted(target, probe) {
            continue;
        }
        let list = found.get_or_insert_with(Vec::new);
        if let Some(StepResult::Series { series }) = &step.result {
            list.extend(series.iter());
        }
    }
    found
}

/// Why the gateway series did not run, if it was skipped.
fn gateway_skip(report: &ScanReport) -> Option<SkipReason> {
    report
        .steps
        .iter()
        .find_map(|step| match (&step.step.kind, step.status) {
            (StepKind::Series { target, probe, .. }, StepStatus::Skipped(reason))
                if is_gateway(target, probe) =>
            {
                Some(reason)
            }
            _ => None,
        })
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Nearest-rank percentile of sorted values (`p` in 0..=100).
fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    Some(sorted[rank.clamp(1, sorted.len()) - 1])
}

fn median(values: &mut [f64]) -> Option<f64> {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(values[n / 2]),
        _ => Some((values[n / 2 - 1] + values[n / 2]) / 2.0),
    }
}

fn series_stats(series: &[&Series]) -> SeriesStats {
    let mut rtts = Vec::new();
    let mut jitters = Vec::new();
    let mut stats = SeriesStats {
        sent: 0,
        answered: 0,
        lost: 0,
        late: 0,
        median_ms: None,
        p95_ms: None,
        jitter_ms: None,
    };
    for s in series {
        stats.sent += s.summary.sent;
        stats.answered += s.summary.answered;
        stats.lost += s.summary.lost;
        stats.late += s.summary.late;
        let answers: Vec<f64> = s
            .results
            .iter()
            .filter(|r| r.status == ProbeStatus::Ok)
            .filter_map(|r| r.rtt.map(ms))
            .collect();
        jitters.extend(answers.windows(2).map(|w| (w[1] - w[0]).abs()));
        rtts.extend(answers);
    }
    stats.median_ms = median(&mut rtts);
    stats.p95_ms = percentile(&rtts, 95.0);
    if !jitters.is_empty() {
        stats.jitter_ms = Some(jitters.iter().sum::<f64>() / jitters.len() as f64);
    }
    stats
}

/// The average round-trip time of `hop` in the scan's first ICMP traceroute.
fn hop_rtt_ms(report: &ScanReport, hop: IpAddr) -> Option<f64> {
    report.steps.iter().find_map(|step| {
        let Some(StepResult::Trace { trace }) = &step.result else {
            return None;
        };
        trace
            .analysis
            .hops
            .iter()
            .find(|h| h.responders.iter().any(|r| r.addr == hop))
            .and_then(|h| h.rtt.as_ref())
            .map(|rtt| ms(rtt.avg))
    })
}

/// One round: the `i`-th probe of every series.
struct Round {
    at: i64,
    sent: u32,
    lost: u32,
    median_ms: Option<f64>,
}

fn rounds(series: &[&Series]) -> Vec<Round> {
    let count = series.iter().map(|s| s.results.len()).max().unwrap_or(0);
    (0..count)
        .filter_map(|i| {
            let results: Vec<&ProbeResult> =
                series.iter().filter_map(|s| s.results.get(i)).collect();
            let measured: Vec<&&ProbeResult> = results
                .iter()
                .filter(|r| !matches!(r.status, ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_)))
                .collect();
            if measured.is_empty() {
                return None;
            }
            let mut rtts: Vec<f64> = measured
                .iter()
                .filter(|r| r.status == ProbeStatus::Ok)
                .filter_map(|r| r.rtt.map(ms))
                .collect();
            Some(Round {
                at: measured.iter().map(|r| unix_ms(r.started_at)).min()?,
                sent: measured.len() as u32,
                lost: measured
                    .iter()
                    .filter(|r| r.status == ProbeStatus::Timeout && r.late.is_none())
                    .count() as u32,
                median_ms: median(&mut rtts),
            })
        })
        .collect()
}

fn line(series: Option<&Vec<&Series>>) -> Vec<Point> {
    series
        .map(|s| rounds(s).iter().map(|r| (r.at, r.median_ms)).collect())
        .unwrap_or_default()
}

/// The scan's latency and loss, `None` when it measured none of the three.
fn chart(report: &ScanReport) -> Option<Chart> {
    let gateway = step_series(report, is_gateway);
    let internet = step_series(report, is_internet);
    let dns = step_series(report, is_system_dns);
    let chart = Chart {
        gateway: line(gateway.as_ref()),
        internet: line(internet.as_ref()),
        dns: line(dns.as_ref()),
        loss: internet
            .as_deref()
            .map(|s| {
                rounds(s)
                    .iter()
                    .map(|r| (r.at, Some(100.0 * f64::from(r.lost) / f64::from(r.sent))))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let empty = chart.gateway.is_empty() && chart.internet.is_empty() && chart.dns.is_empty();
    (!empty).then_some(chart)
}

#[cfg(test)]
mod tests;
