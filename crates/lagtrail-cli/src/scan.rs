//! `lagtrail scan`: the "Quick scan" suite (S08, ADR 013), as text or JSON.
//!
//! The run itself is `lagtrail-core::scan::run`. This module starts the network change
//! watcher (S06) and bridges its events into the run, so a change of the path stops the scan,
//! and turns the report into text: every status, verdict and reason is an enum mapped to a
//! message of `locales/*/cli.ftl`. After the measurements it prints the findings of the
//! diagnosis (S10, ADR 014) with their evidence level, the segments they blame, the evidence
//! ("Why do we think so?") and what to do next, from `locales/*/findings.ftl`. `--json` prints
//! the report with the diagnosis under the key `diagnosis`.
//!
//! Exit status: 0 completed, 1 stopped by the time limit, 3 invalidated by a network change,
//! 4 the local network state could not be read, 130 interrupted (Ctrl+C).

use std::process::ExitCode;
use std::time::Duration;

use fluent_bundle::{FluentArgs, FluentValue};
use lagtrail_core::changes;
use lagtrail_core::fingerprint::{Dhcp, Fingerprint, FingerprintField, Lookup};
use lagtrail_core::scan::{
    self, Invalidation, Progress, ScanOptions, ScanOutcome, ScanReport, Series, SkipReason,
    StepFailure, StepReport, StepResult, StepStatus, SystemEnv,
};
use lagtrail_core::suite::{self, Probe, StepKind, Target};
use lagtrail_diagnosis::{Diagnosis, Finding, Kind, Value, messages as diag};
use lagtrail_i18n::Localizer;
use lagtrail_probe::direction::{LossDirection, RxInconclusive, RxVerdict};
use lagtrail_probe::flow::{GroupReport, GroupVerdict};
use lagtrail_probe::trace::{DeadFlowPath, HopVerdict, PathTrace};
use lagtrail_probe::{
    CancellationToken, ErrorCode, Feature, Permission, ProbeKind, ProbeSpec, ProbeStatus, Prober,
};
use serde::Serialize;
use tokio::sync::mpsc::unbounded_channel;

use crate::local::{interface, join, msg, render_change, state};

/// Options of `lagtrail scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Args {
    pub json: bool,
    /// Run the macOS Local Network check (`--no-lan-check` turns it off).
    pub lan_check: bool,
    /// Look up the public address and its AS (`--no-public-lookup` turns it off).
    pub public_lookup: bool,
    /// Run the Full diagnostics: the Quick scan and the DNS tests (`--full`, S21).
    pub full: bool,
}

impl Default for Args {
    fn default() -> Self {
        Args {
            json: false,
            lan_check: true,
            public_lookup: true,
            full: false,
        }
    }
}

/// Exit status of a run.
pub fn exit_status(outcome: &ScanOutcome) -> u8 {
    match outcome {
        ScanOutcome::Completed => 0,
        ScanOutcome::TimeLimit => 1,
        ScanOutcome::Invalidated { .. } => 3,
        ScanOutcome::NoFingerprint => 4,
        ScanOutcome::Cancelled => 130,
    }
}

pub fn run(l10n: &Localizer, args: Args) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!(
                "{}",
                msg(l10n, "cli-scan-error-runtime", &[("error", e.to_string())])
            );
            return ExitCode::FAILURE;
        }
    };
    // The watcher reads its first state before the fingerprint, so a change while the
    // fingerprint is read is caught.
    let (bridge, rx) = match changes::watch() {
        Ok((bridge, rx)) => (Some(bridge), rx),
        Err(e) => {
            eprintln!(
                "{}",
                msg(
                    l10n,
                    "cli-scan-watch-unavailable",
                    &[("error", e.to_string())]
                )
            );
            // No sender: the run waits for no change.
            (None, unbounded_channel().1)
        }
    };
    let suite = if args.full {
        let dns = suite::DnsCheckTargets::public();
        let dns = if args.public_lookup {
            dns
        } else {
            dns.without_identity()
        };
        suite::full_diagnostics_with(
            &suite::QuickScanTargets::public(),
            &dns,
            &suite::NetCheckTargets::public(),
        )
    } else {
        suite::quick_scan()
    };
    let options = ScanOptions {
        local_network_check: args.lan_check,
        public_lookup: args.public_lookup,
    };
    let quiet = args.json;
    let mut report = runtime.block_on(async {
        // The engine binds its ICMP listener to this runtime (ADR 009).
        let prober = Prober::default();
        let cancel = CancellationToken::new();
        let interrupt = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                interrupt.cancel();
            }
        });
        let mut report = scan::run(&prober, &SystemEnv, &suite, options, rx, &cancel, |p| {
            if !quiet {
                eprintln!("{}", progress(l10n, p));
            }
        })
        .await;
        report.watchdog_overruns = Some(prober.watchdog().overruns());
        report
    });
    drop(bridge);
    if report.fingerprint.is_none() {
        report.steps.clear();
    }
    if args.json {
        let diagnosis = lagtrail_diagnosis::diagnose(&report);
        let output = JsonOutput {
            report: &report,
            diagnosis: &diagnosis,
        };
        match serde_json::to_string_pretty(&output) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        for line in render(l10n, &report) {
            println!("{line}");
        }
    }
    ExitCode::from(exit_status(&report.outcome))
}

/// The JSON of `scan --json`: the report's fields (it still reads back as a `ScanReport`,
/// ADR 013) and the diagnosis.
#[derive(Serialize)]
pub struct JsonOutput<'a> {
    #[serde(flatten)]
    pub report: &'a ScanReport,
    pub diagnosis: &'a Diagnosis,
}

/// A Fluent argument.
fn n(value: impl Into<FluentValue<'static>>) -> FluentValue<'static> {
    value.into()
}

/// Formats message `id` with string or number arguments.
fn m(l10n: &Localizer, id: &str, args: Vec<(&str, FluentValue<'static>)>) -> String {
    let mut fargs = FluentArgs::new();
    for (name, value) in args {
        fargs.set(name, value);
    }
    l10n.format(id, Some(&fargs))
}

fn s(value: impl ToString) -> FluentValue<'static> {
    FluentValue::from(value.to_string())
}

fn progress(l10n: &Localizer, p: Progress) -> String {
    match p {
        Progress::Fingerprint => msg(l10n, "cli-scan-progress-fingerprint", &[]),
        Progress::Stage { index, of, limit } => m(
            l10n,
            "cli-scan-progress-stage",
            vec![
                ("index", n(index as u64 + 1)),
                ("count", n(of as u64)),
                ("seconds", n(limit.as_secs())),
            ],
        ),
        Progress::FinalCheck => msg(l10n, "cli-scan-progress-final", &[]),
    }
}

/// Milliseconds with one decimal.
fn ms(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64() * 1000.0)
}

fn percent(share: f64) -> String {
    format!("{:.0}", share * 100.0)
}

/// The text of a probe status.
pub fn status(l10n: &Localizer, status: ProbeStatus) -> String {
    match status {
        ProbeStatus::Ok => msg(l10n, "cli-status-ok", &[]),
        ProbeStatus::Timeout => msg(l10n, "cli-status-timeout", &[]),
        ProbeStatus::Error(code) => error_code(l10n, code),
        ProbeStatus::Skipped(lagtrail_probe::SkipReason::Cancelled) => {
            msg(l10n, "cli-status-cancelled", &[])
        }
        ProbeStatus::Skipped(lagtrail_probe::SkipReason::Unsupported(feature)) => {
            let feature = match feature {
                Feature::IcmpV6Echo => msg(l10n, "cli-feature-icmp-v6-echo", &[]),
                Feature::IcmpEcho => msg(l10n, "cli-feature-icmp-echo", &[]),
                Feature::IcmpTtl => msg(l10n, "cli-feature-icmp-ttl", &[]),
                Feature::DnsMessage => msg(l10n, "cli-feature-dns-message", &[]),
            };
            msg(l10n, "cli-status-unsupported", &[("feature", feature)])
        }
        ProbeStatus::Blocked(Permission::IcmpSocket) => {
            msg(l10n, "cli-status-blocked-icmp-socket", &[])
        }
        ProbeStatus::Blocked(Permission::Os(errno)) => msg(
            l10n,
            "cli-status-blocked-os",
            &[("code", errno.to_string())],
        ),
    }
}

fn error_code(l10n: &Localizer, code: ErrorCode) -> String {
    match code {
        ErrorCode::ConnectionRefused => msg(l10n, "cli-error-connection-refused", &[]),
        ErrorCode::PortUnreachable => msg(l10n, "cli-error-port-unreachable", &[]),
        ErrorCode::HostUnreachable => msg(l10n, "cli-error-host-unreachable", &[]),
        ErrorCode::NetworkUnreachable => msg(l10n, "cli-error-network-unreachable", &[]),
        ErrorCode::AdminProhibited => msg(l10n, "cli-error-admin-prohibited", &[]),
        ErrorCode::Unreachable(c) => msg(l10n, "cli-error-unreachable", &[("code", c.to_string())]),
        ErrorCode::TimeExceeded => msg(l10n, "cli-error-time-exceeded", &[]),
        ErrorCode::AddrInUse => msg(l10n, "cli-error-addr-in-use", &[]),
        ErrorCode::AddrNotAvailable => msg(l10n, "cli-error-addr-not-available", &[]),
        ErrorCode::NetworkDown => msg(l10n, "cli-error-network-down", &[]),
        ErrorCode::MalformedReply => msg(l10n, "cli-error-malformed-reply", &[]),
        ErrorCode::Certificate => msg(l10n, "cli-error-certificate", &[]),
        ErrorCode::Tls => msg(l10n, "cli-error-tls", &[]),
        ErrorCode::HttpStatus(c) => msg(l10n, "cli-error-http-status", &[("code", c.to_string())]),
        ErrorCode::InvalidSpec(_) => msg(l10n, "cli-error-invalid-spec", &[]),
        ErrorCode::Os(c) => msg(l10n, "cli-error-os", &[("code", c.to_string())]),
    }
}

fn probe(l10n: &Localizer, p: &Probe) -> String {
    match p {
        Probe::IcmpEcho => msg(l10n, "cli-scan-probe-icmp", &[]),
        Probe::TcpConnect { port } => {
            msg(l10n, "cli-scan-probe-tcp", &[("port", port.to_string())])
        }
        Probe::Dns { .. } => msg(l10n, "cli-scan-probe-dns", &[]),
    }
}

/// The probe of a concrete flow (flow-test groups, sweeps).
fn probe_of(l10n: &Localizer, spec: &ProbeSpec) -> String {
    match &spec.kind {
        ProbeKind::IcmpEcho { .. } => msg(l10n, "cli-scan-probe-icmp", &[]),
        ProbeKind::TcpConnect { port } => {
            msg(l10n, "cli-scan-probe-tcp", &[("port", port.to_string())])
        }
        ProbeKind::Dns { .. } => msg(l10n, "cli-scan-probe-dns", &[]),
        ProbeKind::Udp { port, .. } => {
            msg(l10n, "cli-scan-probe-udp", &[("port", port.to_string())])
        }
    }
}

fn target(l10n: &Localizer, t: &Target, address: Option<std::net::IpAddr>) -> String {
    match (t, address) {
        (Target::Gateway, Some(a)) => msg(
            l10n,
            "cli-scan-target-gateway",
            &[("address", a.to_string())],
        ),
        (Target::Gateway, None) => msg(l10n, "cli-scan-target-gateway-none", &[]),
        (Target::SystemDns, Some(a)) => {
            msg(l10n, "cli-scan-target-dns", &[("address", a.to_string())])
        }
        (Target::SystemDns, None) => msg(l10n, "cli-scan-target-dns-none", &[]),
        (Target::Address { address }, _) => address.to_string(),
    }
}

fn skip_reason(l10n: &Localizer, reason: SkipReason) -> String {
    match reason {
        SkipReason::NoGateway => msg(l10n, "cli-scan-skip-no-gateway", &[]),
        SkipReason::LocalNetworkBlocked => msg(l10n, "cli-scan-skip-local-network", &[]),
        SkipReason::NoDnsServers => msg(l10n, "cli-scan-skip-no-dns", &[]),
        SkipReason::NoDeadFlows => msg(l10n, "cli-scan-skip-no-dead-flows", &[]),
        SkipReason::NotReached => msg(l10n, "cli-scan-skip-not-reached", &[]),
    }
}

/// A note for steps that did not finish normally; `None` for `done`.
fn step_note(l10n: &Localizer, status: StepStatus) -> Option<String> {
    match status {
        StepStatus::Done => None,
        StepStatus::TimeLimit => Some(msg(l10n, "cli-scan-step-time-limit", &[])),
        StepStatus::Cancelled => Some(msg(l10n, "cli-scan-step-cancelled", &[])),
        StepStatus::Skipped(reason) => Some(msg(
            l10n,
            "cli-scan-step-skipped",
            &[("reason", skip_reason(l10n, reason))],
        )),
        StepStatus::Failed(reason) => {
            let reason = match reason {
                StepFailure::NoFreeSourcePorts => msg(l10n, "cli-scan-fail-no-ports", &[]),
                StepFailure::InvalidFlowTest => msg(l10n, "cli-scan-fail-invalid", &[]),
            };
            Some(msg(l10n, "cli-scan-step-failed", &[("reason", reason)]))
        }
    }
}

fn group_verdict(l10n: &Localizer, v: GroupVerdict) -> String {
    match v {
        GroupVerdict::NoLoss => msg(l10n, "cli-flow-no-loss", &[]),
        GroupVerdict::RandomLoss => msg(l10n, "cli-flow-random-loss", &[]),
        GroupVerdict::FlowDependent => msg(l10n, "cli-flow-flow-dependent", &[]),
        GroupVerdict::AllFlowsDead => msg(l10n, "cli-flow-all-flows-dead", &[]),
        GroupVerdict::Inconclusive => msg(l10n, "cli-flow-inconclusive", &[]),
    }
}

fn hop_verdict(l10n: &Localizer, v: HopVerdict) -> String {
    match v {
        HopVerdict::Responding => msg(l10n, "cli-hop-responding", &[]),
        HopVerdict::Silent => msg(l10n, "cli-hop-silent", &[]),
        HopVerdict::RateLimited => msg(l10n, "cli-hop-rate-limited", &[]),
        HopVerdict::Lossy => msg(l10n, "cli-hop-lossy", &[]),
        HopVerdict::Destination => msg(l10n, "cli-hop-destination", &[]),
        HopVerdict::Inconclusive => msg(l10n, "cli-hop-inconclusive", &[]),
        HopVerdict::BeyondReach => msg(l10n, "cli-hop-beyond-reach", &[]),
    }
}

fn rx_verdict(l10n: &Localizer, v: RxVerdict) -> String {
    match v {
        RxVerdict::RepliesReachInterface => msg(l10n, "cli-rx-replies-reach", &[]),
        RxVerdict::NoRepliesReachInterface => msg(l10n, "cli-rx-no-replies", &[]),
        RxVerdict::Inconclusive(reason) => {
            let reason = match reason {
                RxInconclusive::CounterUnavailable => msg(l10n, "cli-rx-counter-unavailable", &[]),
                RxInconclusive::NoFlows => msg(l10n, "cli-rx-no-flows", &[]),
                RxInconclusive::Cancelled => msg(l10n, "cli-rx-cancelled", &[]),
                RxInconclusive::GoodFlowsSilent => msg(l10n, "cli-rx-good-flows-silent", &[]),
                RxInconclusive::CounterMissesReplies => {
                    msg(l10n, "cli-rx-counter-misses-replies", &[])
                }
                RxInconclusive::TooNoisy => msg(l10n, "cli-rx-too-noisy", &[]),
                RxInconclusive::DeadFlowsAnswer => msg(l10n, "cli-rx-dead-flows-answer", &[]),
                RxInconclusive::Partial => msg(l10n, "cli-rx-partial", &[]),
            };
            msg(l10n, "cli-rx-inconclusive", &[("reason", reason)])
        }
    }
}

fn loss_direction(l10n: &Localizer, d: LossDirection) -> String {
    match d {
        LossDirection::OnThisComputer => msg(l10n, "cli-direction-on-this-computer", &[]),
        LossDirection::RepliesLost => msg(l10n, "cli-direction-replies-lost", &[]),
        LossDirection::PathEndsAfter { ttl } => m(
            l10n,
            "cli-direction-path-ends-after",
            vec![("hop", n(u64::from(ttl)))],
        ),
        LossDirection::BeforeThisComputer => msg(l10n, "cli-direction-before-this-computer", &[]),
        LossDirection::Undetermined => msg(l10n, "cli-direction-undetermined", &[]),
    }
}

fn field(l10n: &Localizer, f: FingerprintField) -> String {
    match f {
        FingerprintField::Interface => msg(l10n, "cli-scan-field-interface", &[]),
        FingerprintField::Gateway => msg(l10n, "cli-scan-field-gateway", &[]),
        FingerprintField::GatewayMac => msg(l10n, "cli-scan-field-gateway-mac", &[]),
        FingerprintField::DhcpServer => msg(l10n, "cli-scan-field-dhcp-server", &[]),
        FingerprintField::Vpn => msg(l10n, "cli-scan-field-vpn", &[]),
        FingerprintField::WifiNetwork => msg(l10n, "cli-scan-field-wifi-network", &[]),
    }
}

fn lookup_failure<T>(l10n: &Localizer, lookup: &Lookup<T>) -> String {
    match lookup {
        Lookup::Found { .. } => String::new(),
        Lookup::NotFound => msg(l10n, "cli-scan-lookup-not-found", &[]),
        Lookup::Failed { status: st } => status(l10n, *st),
        Lookup::Skipped => msg(l10n, "cli-scan-lookup-skipped", &[]),
        Lookup::Disabled => msg(l10n, "cli-scan-lookup-disabled", &[]),
    }
}

fn render_fingerprint(l10n: &Localizer, f: &Fingerprint, out: &mut Vec<String>) {
    let local = &f.local;
    out.push(msg(l10n, "cli-scan-network", &[]));
    let line = |text: String| format!("  {text}");
    out.push(line(match &local.interface {
        Some(i) => msg(
            l10n,
            "cli-scan-connection",
            &[("interface", interface(l10n, &i.name, i.kind))],
        ),
        None => msg(l10n, "cli-scan-offline", &[]),
    }));
    let gateways = join(&local.gateways);
    out.push(line(
        match (&local.gateways.is_empty(), &local.gateway_mac) {
            (true, _) => msg(l10n, "cli-scan-no-gateway", &[]),
            (false, Some(mac)) => msg(
                l10n,
                "cli-scan-gateway-mac",
                &[("gateway", gateways), ("mac", mac.clone())],
            ),
            (false, None) => msg(l10n, "cli-scan-gateway", &[("gateway", gateways)]),
        },
    ));
    out.push(line(match local.dhcp {
        Dhcp::Server { address } => msg(
            l10n,
            "cli-scan-dhcp-server",
            &[("server", address.to_string())],
        ),
        Dhcp::NoLease => msg(l10n, "cli-scan-dhcp-none", &[]),
        Dhcp::Unknown => msg(l10n, "cli-scan-dhcp-unknown", &[]),
    }));
    out.push(line(if local.dns_servers.is_empty() {
        msg(l10n, "cli-scan-dns-none", &[])
    } else {
        msg(
            l10n,
            "cli-scan-dns-servers",
            &[("servers", join(&local.dns_servers))],
        )
    }));
    if let Some(vpn) = local.vpn {
        out.push(line(match (vpn.active, vpn.full_tunnel) {
            (false, _) => msg(l10n, "cli-scan-vpn-off", &[]),
            (true, false) => msg(l10n, "cli-scan-vpn-split", &[]),
            (true, true) => msg(l10n, "cli-scan-vpn-full", &[]),
        }));
    }
    if let Some(proxy) = local.proxy {
        out.push(line(if proxy {
            msg(l10n, "cli-scan-proxy-on", &[])
        } else {
            msg(l10n, "cli-scan-proxy-off", &[])
        }));
    }
    out.push(line(msg(
        l10n,
        "cli-scan-local-network",
        &[("state", state(l10n, local.local_network))],
    )));
    let public = &f.public;
    out.push(line(match &public.address {
        Lookup::Found { value } => msg(
            l10n,
            "cli-scan-public-address",
            &[("address", value.to_string())],
        ),
        other => msg(
            l10n,
            "cli-scan-public-unknown",
            &[("reason", lookup_failure(l10n, other))],
        ),
    }));
    // Without an address there is no origin to show, unless the lookups were turned off.
    if matches!(public.address, Lookup::Found { .. } | Lookup::Disabled) {
        out.push(line(match &public.origin {
            Lookup::Found { value } => {
                let mut args = vec![
                    ("asn", s(value.asn)),
                    ("prefix", s(&value.prefix)),
                    ("country", s(&value.country)),
                ];
                match &value.name {
                    Some(name) => {
                        args.push(("name", s(name)));
                        m(l10n, "cli-scan-as", args)
                    }
                    None => m(l10n, "cli-scan-as-unnamed", args),
                }
            }
            other => msg(
                l10n,
                "cli-scan-as-unknown",
                &[("reason", lookup_failure(l10n, other))],
            ),
        }));
    }
    out.push(line(match public.first_public_hop {
        Some(hop) => msg(l10n, "cli-scan-first-hop", &[("address", hop.to_string())]),
        None => msg(l10n, "cli-scan-first-hop-none", &[]),
    }));
}

fn render_series(
    l10n: &Localizer,
    step: &StepReport,
    gateway: Option<std::net::IpAddr>,
    out: &mut Vec<String>,
) {
    let StepKind::Series {
        target: t,
        probe: p,
        ..
    } = &step.step.kind
    else {
        return;
    };
    let series: &[Series] = match &step.result {
        Some(StepResult::Series { series }) => series,
        _ => &[],
    };
    if series.is_empty() {
        // A skipped gateway step still names the gateway, when there is one.
        let address = match t {
            Target::Gateway => gateway,
            _ => None,
        };
        let label = msg(
            l10n,
            "cli-scan-series-label",
            &[
                ("target", target(l10n, t, address)),
                ("probe", probe(l10n, p)),
            ],
        );
        let note = step_note(l10n, step.status).unwrap_or_default();
        out.push(format!("  {label}: {note}"));
        return;
    }
    for one in series {
        let label = msg(
            l10n,
            "cli-scan-series-label",
            &[
                ("target", target(l10n, t, Some(one.target))),
                ("probe", probe(l10n, p)),
            ],
        );
        let sm = &one.summary;
        let mut parts = vec![m(
            l10n,
            "cli-scan-series-counts",
            vec![
                ("sent", n(u64::from(sm.sent))),
                ("answered", n(u64::from(sm.answered))),
            ],
        )];
        if let Some(rtt) = &sm.rtt {
            parts.push(msg(
                l10n,
                "cli-scan-series-rtt",
                &[
                    ("min", ms(rtt.min)),
                    ("avg", ms(rtt.avg)),
                    ("max", ms(rtt.max)),
                    ("jitter", ms(rtt.stdev)),
                ],
            ));
        }
        if sm.late > 0 {
            parts.push(m(
                l10n,
                "cli-scan-series-late",
                vec![("count", n(u64::from(sm.late)))],
            ));
        }
        for c in &sm.statuses {
            // The timeout count includes late answers, shown above: show only the missing ones.
            let count = if c.status == ProbeStatus::Timeout {
                sm.lost
            } else {
                c.count
            };
            if count > 0 {
                parts.push(m(
                    l10n,
                    "cli-scan-series-status",
                    vec![
                        ("count", n(u64::from(count))),
                        ("status", s(status(l10n, c.status))),
                    ],
                ));
            }
        }
        if let Some(note) = step_note(l10n, step.status) {
            parts.push(note);
        }
        out.push(format!("  {label}: {}", parts.join("; ")));
    }
}

fn render_group(l10n: &Localizer, g: &GroupReport, out: &mut Vec<String>) {
    let mut targets: Vec<String> = g.flows.iter().map(|f| f.target.to_string()).collect();
    targets.dedup();
    let mut unique = Vec::new();
    for t in targets {
        if !unique.contains(&t) {
            unique.push(t);
        }
    }
    let st = &g.stats;
    let mut line = msg(
        l10n,
        "cli-flow-group",
        &[
            ("probe", probe_of(l10n, &g.template)),
            ("targets", unique.join(", ")),
            ("verdict", group_verdict(l10n, st.verdict)),
        ],
    );
    line.push_str("; ");
    line.push_str(&m(
        l10n,
        "cli-flow-counts",
        vec![
            ("flows", n(u64::from(st.flows))),
            ("alive", n(u64::from(st.alive))),
            ("dead", n(u64::from(st.dead))),
            ("mixed", n(u64::from(st.mixed))),
            ("answered", n(u64::from(st.attempts - st.failed))),
            ("attempts", n(u64::from(st.attempts))),
        ],
    ));
    if let Some(p) = st.p_value
        && st.dead > 0
    {
        line.push_str("; ");
        line.push_str(&msg(l10n, "cli-flow-p-value", &[("p", format!("{p:.1e}"))]));
    }
    out.push(format!("  {line}"));
}

fn render_trace(l10n: &Localizer, label: String, trace: &PathTrace, out: &mut Vec<String>) {
    let a = &trace.analysis;
    let mut parts = vec![match a.destination_ttl {
        Some(ttl) => m(l10n, "cli-path-reached", vec![("hops", n(u64::from(ttl)))]),
        None => msg(l10n, "cli-path-not-reached", &[]),
    }];
    if let Some(loss) = a.destination_loss {
        parts.push(msg(
            l10n,
            "cli-path-destination-loss",
            &[("percent", percent(loss))],
        ));
    }
    if let Some(ttl) = a.loss_from_ttl {
        parts.push(m(
            l10n,
            "cli-path-loss-from",
            vec![("hop", n(u64::from(ttl)))],
        ));
    }
    if let Some(stopped) = trace.stopped {
        parts.push(msg(
            l10n,
            "cli-path-stopped",
            &[("status", status(l10n, stopped))],
        ));
    }
    out.push(format!("  {label}: {}", parts.join("; ")));
    for hop in &a.hops {
        let responder = match hop.responders.iter().max_by_key(|r| r.answers) {
            Some(r) => r.addr.to_string(),
            // The destination's own answers (a reply, RST, port unreachable) carry no router.
            None if hop.verdict == HopVerdict::Destination => trace.flow.target.to_string(),
            None => "*".to_owned(),
        };
        let rtt = hop.rtt.map_or_else(String::new, |r| {
            msg(l10n, "cli-path-hop-rtt", &[("avg", ms(r.avg))])
        });
        let more = if hop.responders.len() > 1 {
            m(
                l10n,
                "cli-path-hop-routers",
                vec![("count", n(hop.responders.len() as u64))],
            )
        } else {
            String::new()
        };
        out.push(format!(
            "    {:>2}  {:<39} {:>5}/{:<3} {:>12}  {}{}",
            hop.ttl,
            responder,
            hop.answered,
            hop.sent,
            rtt,
            hop_verdict(l10n, hop.verdict),
            more
        ));
    }
}

fn render_dead_path(l10n: &Localizer, path: &DeadFlowPath, out: &mut Vec<String>) {
    let c = &path.comparison;
    let text = if c.dead_reaches_destination {
        msg(l10n, "cli-dead-path-reaches-destination", &[])
    } else if let Some(ttl) = c.stops_after {
        m(
            l10n,
            "cli-dead-path-stops-after",
            vec![("hop", n(u64::from(ttl)))],
        )
    } else if c.reaches_last_hop {
        msg(l10n, "cli-dead-path-reaches-last-hop", &[])
    } else {
        msg(l10n, "cli-dead-path-unclear", &[])
    };
    out.push(format!(
        "  {}",
        msg(
            l10n,
            "cli-dead-path",
            &[("probe", probe_of(l10n, &path.dead.flow)), ("result", text)]
        )
    ));
}

/// The text report.
pub fn render(l10n: &Localizer, r: &ScanReport) -> Vec<String> {
    let mut out = vec![msg(l10n, "cli-scan-title", &[]), String::new()];
    if let Some(f) = &r.fingerprint {
        render_fingerprint(l10n, f, &mut out);
        out.push(String::new());
    }
    if let ScanOutcome::Invalidated { reason } = &r.outcome {
        let why = match reason {
            Invalidation::NetworkChange { change } => render_change(l10n, change),
            Invalidation::FingerprintChanged { fields } => msg(
                l10n,
                "cli-scan-fingerprint-changed",
                &[(
                    "fields",
                    fields
                        .iter()
                        .map(|f| field(l10n, *f))
                        .collect::<Vec<_>>()
                        .join(", "),
                )],
            ),
        };
        out.push(msg(l10n, "cli-scan-invalidated", &[("reason", why)]));
        return out;
    }
    if r.fingerprint.is_none() {
        out.push(msg(l10n, "cli-scan-no-fingerprint", &[]));
        return out;
    }

    out.push(msg(l10n, "cli-scan-latency", &[]));
    let gateway = r.fingerprint.as_ref().and_then(|f| f.local.gateway());
    for step in &r.steps {
        if matches!(step.step.kind, StepKind::Series { .. }) {
            render_series(l10n, step, gateway, &mut out);
        }
    }
    out.push(String::new());

    for step in &r.steps {
        let StepKind::FlowTest {
            flows, repetitions, ..
        } = &step.step.kind
        else {
            continue;
        };
        out.push(m(
            l10n,
            "cli-flow-title",
            vec![
                ("flows", n(u64::from(*flows))),
                ("attempts", n(u64::from(*repetitions))),
            ],
        ));
        match &step.result {
            Some(StepResult::FlowTest { report }) => {
                for g in &report.groups {
                    render_group(l10n, g, &mut out);
                }
            }
            _ => out.push(format!("  {}", msg(l10n, "cli-flow-not-run", &[]))),
        }
        if let Some(note) = step_note(l10n, step.status) {
            out.push(format!("  {note}"));
        }
        out.push(String::new());
    }

    out.push(msg(l10n, "cli-path-title", &[]));
    for step in &r.steps {
        let StepKind::Trace {
            target: t,
            probe: p,
            rounds,
            ..
        } = &step.step.kind
        else {
            continue;
        };
        let address = match &step.result {
            Some(StepResult::Trace { trace }) => Some(trace.flow.target),
            _ => None,
        };
        let id = if *rounds > 3 {
            "cli-path-mtr"
        } else {
            "cli-path-traceroute"
        };
        let label = m(
            l10n,
            id,
            vec![
                ("target", s(target(l10n, t, address))),
                ("probe", s(probe(l10n, p))),
                ("rounds", n(u64::from(*rounds))),
            ],
        );
        match &step.result {
            Some(StepResult::Trace { trace }) => render_trace(l10n, label, trace, &mut out),
            _ => out.push(format!(
                "  {label}: {}",
                step_note(l10n, step.status).unwrap_or_default()
            )),
        }
        if let (Some(note), Some(_)) = (step_note(l10n, step.status), &step.result) {
            out.push(format!("    {note}"));
        }
    }
    for mp in r.multipath.iter().filter(|mp| !mp.ttls.is_empty()) {
        out.push(format!(
            "  {}",
            msg(
                l10n,
                "cli-path-multipath",
                &[
                    ("target", mp.destination.to_string()),
                    ("hops", join(&mp.ttls)),
                ],
            )
        ));
    }
    out.push(String::new());

    out.push(msg(l10n, "cli-dead-title", &[]));
    for step in &r.steps {
        match (&step.step.kind, &step.result) {
            (StepKind::DeadFlowPath { .. }, Some(StepResult::DeadFlowPath { path, .. })) => {
                render_dead_path(l10n, path, &mut out);
            }
            (
                StepKind::LossDirection,
                Some(StepResult::LossDirection {
                    measurement,
                    direction,
                    ..
                }),
            ) => {
                out.push(format!(
                    "  {}",
                    msg(
                        l10n,
                        "cli-direction",
                        &[
                            ("direction", loss_direction(l10n, *direction)),
                            ("counters", rx_verdict(l10n, measurement.analysis.verdict)),
                        ],
                    )
                ));
            }
            (StepKind::DeadFlowPath { .. }, None) => out.push(format!(
                "  {}",
                msg(
                    l10n,
                    "cli-dead-path-not-run",
                    &[("reason", step_note(l10n, step.status).unwrap_or_default())],
                )
            )),
            (StepKind::LossDirection, None) => out.push(format!(
                "  {}",
                msg(
                    l10n,
                    "cli-direction-not-run",
                    &[("reason", step_note(l10n, step.status).unwrap_or_default())],
                )
            )),
            _ => continue,
        }
    }
    out.push(String::new());

    let seconds = r.duration.as_secs();
    let id = match r.outcome {
        ScanOutcome::Completed => "cli-scan-finished",
        ScanOutcome::TimeLimit => "cli-scan-time-limit",
        ScanOutcome::Cancelled => "cli-scan-cancelled",
        ScanOutcome::Invalidated { .. } | ScanOutcome::NoFingerprint => {
            unreachable!("handled above")
        }
    };
    out.push(m(l10n, id, vec![("seconds", n(seconds))]));
    if let Some(overruns) = r.watchdog_overruns.filter(|o| *o > 0) {
        out.push(m(l10n, "cli-scan-watchdog", vec![("count", n(overruns))]));
    }
    out.push(String::new());
    out.extend(render_diagnosis(l10n, &lagtrail_diagnosis::diagnose(r)));
    out
}

/// A fact's value as a Fluent argument: counts and hops as numbers (for plural forms), flags
/// as `true`/`false` (for selectors), the rest already formatted.
fn fact_value(value: Value) -> FluentValue<'static> {
    match value {
        Value::Count(c) => n(c),
        Value::Hop(h) => n(u64::from(h)),
        other => s(other.display()),
    }
}

/// The findings of a diagnosis: problems and where they sit first (the main finding leads),
/// then warnings about the measurement, then notes that are not faults.
pub fn render_diagnosis(l10n: &Localizer, d: &Diagnosis) -> Vec<String> {
    let mut args = FluentArgs::new();
    for (fact, v) in d.facts.iter() {
        args.set(diag::fact_arg(fact), fact_value(v.value));
    }
    let mut out = vec![msg(l10n, "cli-diag-title", &[])];
    if d.findings.is_empty() {
        out.push(format!("  {}", msg(l10n, "cli-diag-none", &[])));
        return out;
    }
    let order = |f: &Finding| match f.kind {
        Kind::Problem | Kind::Location | Kind::Healthy => 0,
        Kind::Warning => 1,
        Kind::Note => 2,
    };
    let mut findings: Vec<(usize, &Finding)> = d.findings.iter().enumerate().collect();
    findings.sort_by_key(|(i, f)| (Some(*i) != d.main, order(f), *i));
    for (_, f) in findings {
        let (title, detail) = diag::finding(f.id);
        let heading = m(
            l10n,
            "cli-diag-finding",
            vec![
                ("title", s(l10n.format(title, Some(&args)))),
                ("level", s(l10n.format(diag::level(f.level), None))),
            ],
        );
        let marker = match f.kind {
            Kind::Problem => "!",
            Kind::Location => ">",
            Kind::Warning => "?",
            Kind::Note | Kind::Healthy => "-",
        };
        out.push(format!("  {marker} {heading}"));
        out.push(format!("    {}", l10n.format(detail, Some(&args))));
        let segments = |list: &[lagtrail_diagnosis::Segment]| {
            list.iter()
                .map(|seg| l10n.format(diag::segment(*seg), None))
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !f.suspects.is_empty() {
            out.push(format!(
                "    {}",
                m(
                    l10n,
                    "cli-diag-suspects",
                    vec![("segments", s(segments(&f.suspects)))]
                )
            ));
        }
        if !f.cleared.is_empty() {
            out.push(format!(
                "    {}",
                m(
                    l10n,
                    "cli-diag-cleared",
                    vec![("segments", s(segments(&f.cleared)))]
                )
            ));
        }
        if matches!(f.kind, Kind::Problem | Kind::Location) && !f.evidence.is_empty() {
            out.push(format!("    {}", msg(l10n, "cli-diag-why", &[])));
            for e in &f.evidence {
                out.push(format!(
                    "      - {}",
                    m(
                        l10n,
                        diag::fact(e.fact),
                        vec![("value", fact_value(e.value))]
                    )
                ));
            }
        }
        if !f.next.is_empty() && f.kind != Kind::Note {
            out.push(format!("    {}", msg(l10n, "cli-diag-next", &[])));
            for next in &f.next {
                out.push(format!("      - {}", l10n.format(diag::next(*next), None)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
