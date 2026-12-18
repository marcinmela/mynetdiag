//! The Comparisons tab's view model (mockup 04, ADR 021): the matrix, the conclusions and the
//! catalog of changes, built in Rust from an experiment's runs, with literal Fluent ids
//! (ADR 001). The UI types (`tabs/comparisons/types.ts`) mirror only this.

use std::net::IpAddr;

use lagtrail_diagnosis::experiments::{
    self, Change, Column, Comparison, ConclusionId, ConclusionKind, Expect, NetworkRelation, Part,
    RunInput, Verdict,
};
use lagtrail_diagnosis::{FindingId, Kind, Level, messages};
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_store::{ExperimentId, RunId};
use serde::Serialize;

use crate::scan::RunDetail;

/// The experiment shown.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExperimentHeader {
    /// `None` in demo mode.
    pub id: Option<ExperimentId>,
    pub name: String,
    /// Unix milliseconds.
    pub created: i64,
}

/// The home network: the first run's.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HomeView {
    pub gateway: Option<IpAddr>,
    pub asn: Option<u32>,
    pub as_name: Option<String>,
}

/// The main finding of a run, as stored.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingRef {
    pub id: FindingId,
    pub kind: Kind,
    pub level: Level,
    pub title_id: &'static str,
    pub level_id: &'static str,
}

/// The rows of the matrix for one run. Not measured is `null`, never zero.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasuresView {
    pub interface: Option<String>,
    pub interface_kind: Option<InterfaceKind>,
    pub gateway: Option<IpAddr>,
    pub first_public_hop: Option<IpAddr>,
    pub asn: Option<u32>,
    pub as_name: Option<String>,
    pub dns_flows: Option<Part>,
    pub tcp_flows: Option<Part>,
    pub icmp_flows: Option<Part>,
    pub ping_targets: Option<Part>,
    pub system_dns: Option<Part>,
    pub dead_flows: Option<Part>,
}

/// One column of the matrix.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnView {
    pub letter: String,
    /// `None` in demo mode.
    pub run_id: Option<RunId>,
    /// Unix milliseconds.
    pub started: i64,
    pub duration_ms: Option<i64>,
    pub change: Change,
    pub change_id: &'static str,
    pub network: NetworkRelation,
    pub unexpected_network: bool,
    pub unexpected_interface: bool,
    pub after_restart: bool,
    pub verdict: Verdict,
    pub main_finding: Option<FindingRef>,
    pub measures: MeasuresView,
}

/// One automatic conclusion: `textId` takes `$runs`, `$others` (letters) and `$change` (the
/// change's title, translated by the UI from `changeId`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConclusionView {
    pub id: ConclusionId,
    pub kind: ConclusionKind,
    pub text_id: &'static str,
    pub runs: Vec<String>,
    pub others: Vec<String>,
    pub change_id: Option<&'static str>,
}

/// A change the user can make next, with its instructions (attributes `.how` and `.tests` of
/// `titleId`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeView {
    pub change: Change,
    pub title_id: &'static str,
    pub expect: Option<Expect>,
    pub expect_interface: Option<InterfaceKind>,
    pub waits_for_network: bool,
    /// Save the evidence first (a router restart).
    pub wipes_state: bool,
    /// Suggested now: the most information for the least effort (DESIGN §9.2).
    pub recommended: bool,
}

/// Everything the tab shows for one experiment.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonsView {
    pub experiment: ExperimentHeader,
    pub demo: bool,
    pub home: Option<HomeView>,
    pub columns: Vec<ColumnView>,
    pub conclusions: Vec<ConclusionView>,
    /// Empty until the experiment has its first run; then [`Change::CATALOG`].
    pub catalog: Vec<ChangeView>,
    /// A router restart happened in this experiment, so columns say "before / after restart".
    pub restarted: bool,
}

/// The message id of a change's title (with `.how` and `.tests` attributes).
pub fn change_id(change: Change) -> &'static str {
    experiments::messages::change(change)
}

/// The message id of a conclusion.
pub fn conclusion_id(id: ConclusionId) -> &'static str {
    experiments::messages::conclusion(id)
}

/// A stored run of an experiment, or one of the demo.
pub struct ViewRun<'a> {
    pub run_id: Option<RunId>,
    pub change: Change,
    pub detail: &'a RunDetail,
}

/// The change a run label stands for. An unknown label (a newer version's change) reads as a
/// plain repeat, which expects the same network.
pub fn parse_change(label: Option<&str>) -> Change {
    label
        .and_then(|l| serde_json::from_value(serde_json::Value::String(l.into())).ok())
        .unwrap_or(Change::Repeat)
}

/// The label stored for a change.
pub fn change_label(change: Change) -> String {
    match serde_json::to_value(change) {
        Ok(serde_json::Value::String(s)) => s,
        _ => unreachable!("a change serializes as a string"),
    }
}

fn letters(indexes: &[usize]) -> Vec<String> {
    indexes.iter().map(|&i| experiments::letter(i)).collect()
}

fn finding_ref(detail: &RunDetail) -> Option<FindingRef> {
    let f = detail.main.and_then(|i| detail.findings.get(i))?;
    Some(FindingRef {
        id: f.id,
        kind: f.kind,
        level: f.level,
        title_id: messages::finding(f.id).0,
        level_id: messages::level(f.level),
    })
}

fn column_view(index: usize, run: &ViewRun, column: &Column) -> ColumnView {
    let m = &column.measures;
    let report = run.detail.report.as_ref();
    ColumnView {
        letter: experiments::letter(index),
        run_id: run.run_id,
        started: run.detail.summary.started,
        duration_ms: run.detail.summary.duration_ms,
        change: column.change,
        change_id: change_id(column.change),
        network: column.network,
        unexpected_network: column.unexpected_network,
        unexpected_interface: column.unexpected_interface,
        after_restart: column.after_restart,
        verdict: column.verdict,
        main_finding: report.and(finding_ref(run.detail)),
        measures: MeasuresView {
            interface: m.interface.clone(),
            interface_kind: m.interface_kind,
            gateway: m.gateway,
            first_public_hop: m.first_public_hop,
            asn: m.asn,
            as_name: m.as_name.clone(),
            dns_flows: m.dns_flows,
            tcp_flows: m.tcp_flows,
            icmp_flows: m.icmp_flows,
            ping_targets: m.ping_targets,
            system_dns: m.system_dns,
            dead_flows: m.dead_flows,
        },
    }
}

/// Which changes to suggest now. Only while the newest home run shows the fault: first the
/// other connection kind, then another network, then the router restart and bypassing the
/// router, skipping what was already done since the last restart.
fn recommended(columns: &[Column]) -> Vec<Change> {
    let home: Vec<&Column> = columns
        .iter()
        .filter(|c| c.network == NetworkRelation::Same && c.verdict != Verdict::NotUsable)
        .collect();
    let Some(last) = home.last() else {
        return Vec::new();
    };
    if last.verdict != Verdict::Fault {
        return Vec::new();
    }
    let since_restart: Vec<&Column> = {
        let start = columns
            .iter()
            .rposition(|c| c.change == Change::RouterRestart)
            .unwrap_or(0);
        columns[start..].iter().collect()
    };
    let has_kind = |k: InterfaceKind| {
        since_restart.iter().any(|c| {
            c.network == NetworkRelation::Same
                && c.verdict != Verdict::NotUsable
                && c.measures.interface_kind == Some(k)
        })
    };
    let done = |change: Change| since_restart.iter().any(|c| c.change == change);
    let elsewhere = since_restart
        .iter()
        .any(|c| c.network == NetworkRelation::Different && c.verdict != Verdict::NotUsable);
    let mut out = Vec::new();
    match last.measures.interface_kind {
        Some(InterfaceKind::WiFi) if !has_kind(InterfaceKind::Ethernet) => {
            out.push(Change::ToCable);
        }
        Some(InterfaceKind::Ethernet) if !has_kind(InterfaceKind::WiFi) => {
            out.push(Change::ToWifi);
        }
        _ => {}
    }
    if !elsewhere {
        out.push(Change::OtherNetwork);
    }
    if !done(Change::BypassRouter) && !done(Change::OtherRouter) {
        out.push(Change::RouterRestart);
        out.push(Change::BypassRouter);
    }
    out.truncate(2);
    out
}

/// Builds the view of an experiment from its runs, oldest first.
pub fn build(header: ExperimentHeader, runs: &[ViewRun], demo: bool) -> ComparisonsView {
    let inputs: Vec<RunInput> = runs
        .iter()
        .map(|r| RunInput {
            change: r.change,
            report: r.detail.report.as_ref(),
            main: r.detail.main.and_then(|i| r.detail.findings.get(i)),
        })
        .collect();
    let Comparison {
        home,
        columns,
        conclusions,
    } = experiments::compare(&inputs);
    let suggest = recommended(&columns);
    let catalog = if runs.is_empty() {
        Vec::new()
    } else {
        Change::CATALOG
            .iter()
            .map(|&change| ChangeView {
                change,
                title_id: change_id(change),
                expect: change.expect(),
                expect_interface: change.expect_interface(),
                waits_for_network: change.waits_for_network(),
                wipes_state: change.wipes_state(),
                recommended: suggest.contains(&change),
            })
            .collect()
    };
    ComparisonsView {
        experiment: header,
        demo,
        home: home.map(|h| {
            let origin = h.public.origin.value();
            HomeView {
                gateway: h.local.gateway(),
                asn: origin.map(|o| o.asn),
                as_name: origin.and_then(|o| o.name.clone()),
            }
        }),
        restarted: columns.iter().any(|c| c.change == Change::RouterRestart),
        columns: runs
            .iter()
            .zip(&columns)
            .enumerate()
            .map(|(i, (run, column))| column_view(i, run, column))
            .collect(),
        conclusions: conclusions
            .iter()
            .map(|c| ConclusionView {
                id: c.id,
                kind: c.kind,
                text_id: conclusion_id(c.id),
                runs: letters(&c.runs),
                others: letters(&c.others),
                change_id: c.change.map(change_id),
            })
            .collect(),
        catalog,
    }
}

#[cfg(test)]
mod tests;
