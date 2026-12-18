//! Builds the report from stored runs (DESIGN §13, ADR 023 §2): the S10 diagnosis of each run,
//! the S18 comparison of an experiment's runs, and the texts of `reports.ftl`, `findings.ftl` and
//! `comparisons.ftl` in the report's language.
//!
//! Anonymisation happens here, before any renderer sees a value: typed addresses go through
//! [`Anonymizer::ip`], and every finished text goes through [`Anonymizer::text`] once more.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::UNIX_EPOCH;

use fluent_bundle::{FluentArgs, FluentValue};
use lagtrail_core::export;
use lagtrail_core::fingerprint::Fingerprint;
use lagtrail_core::scan::ScanReport;
use lagtrail_diagnosis::experiments::{
    self, Change, Column, Comparison, ConclusionKind, Experiment, NetworkRelation, Part, RunInput,
    Verdict, messages as xmsg,
};
use lagtrail_diagnosis::{
    Diagnosis, Fact, Facts, Finding, FindingId, Kind, Segment, SegmentState, Value, diagnose,
    facts, messages,
};
use lagtrail_i18n::{Catalog, Localizer};
use lagtrail_platform::local::interfaces::InterfaceKind;
use serde::{Deserialize, Serialize};

use crate::anonymize::{AnonymizeOptions, Anonymizer, IdentifierKind};
use crate::document::{Block, DOCUMENT_FORMAT, Document, Field, FindingBlock, Section, SectionId};
use crate::time;

/// One stored run, as the report needs it.
#[derive(Debug, Clone)]
pub struct SourceRun {
    /// The change made before it (`Baseline` for a single run).
    pub change: Change,
    /// Unix milliseconds.
    pub started: i64,
    pub duration_ms: Option<i64>,
    /// `None` if the run did not finish.
    pub report: Option<ScanReport>,
    /// The findings as stored with the run (S11), in the diagnosis order.
    pub findings: Vec<Finding>,
    pub main: Option<usize>,
}

impl SourceRun {
    /// A run diagnosed now (fixtures, the demo).
    pub fn diagnosed(change: Change, report: ScanReport) -> SourceRun {
        let d = diagnose(&report);
        let started = report
            .started_at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        SourceRun {
            change,
            started,
            duration_ms: Some(report.duration.as_millis() as i64),
            report: Some(report),
            findings: d.findings,
            main: d.main,
        }
    }

    fn main_finding(&self) -> Option<&Finding> {
        self.main.and_then(|i| self.findings.get(i))
    }

    fn fingerprint(&self) -> Option<&Fingerprint> {
        self.report.as_ref().and_then(|r| r.fingerprint.as_ref())
    }
}

/// What the report is about: an experiment's runs (oldest first) or one run.
#[derive(Debug, Clone)]
pub struct Source {
    /// The experiment's name; empty for a single run.
    pub name: String,
    pub runs: Vec<SourceRun>,
}

impl Source {
    pub fn single(run: SourceRun) -> Source {
        Source {
            name: String::new(),
            runs: vec![run],
        }
    }

    /// An experiment diagnosed now (fixtures, the demo).
    pub fn from_experiment(e: &Experiment) -> Source {
        Source {
            name: e.name.clone(),
            runs: e
                .runs
                .iter()
                .map(|r| SourceRun::diagnosed(r.change, r.report.clone()))
                .collect(),
        }
    }
}

/// The report's options.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportOptions {
    /// `en` or `pl` (any language of the catalog).
    pub language: String,
    pub anonymize: AnonymizeOptions,
    /// Add the appendix of measured facts, and the raw data to a bundle.
    pub raw_data: bool,
    /// When the report is made, Unix milliseconds (passed in, so a report is reproducible).
    pub generated: i64,
    /// The offset of the times shown, minutes east of UTC.
    pub utc_offset_minutes: i32,
    /// The app's version, for the footer and the bundle's manifest.
    pub app_version: String,
}

/// A built report: the document, the short ticket text and the bundle's data files.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub document: Document,
    /// "Copy report text": the short version for a support chat or a ticket form.
    pub ticket: String,
    /// The comparison matrix as CSV (`None` for a single run).
    pub matrix_csv: Option<String>,
    /// One JSON line per run, anonymised (`None` unless raw data was asked for).
    pub runs_ndjson: Option<String>,
    /// How many distinct values of each class were replaced.
    pub replaced: BTreeMap<IdentifierKind, usize>,
}

/// Builds the report.
pub fn build(source: &Source, options: &ReportOptions, catalog: &Catalog) -> Report {
    let mut cx = Cx {
        l10n: Localizer::new(catalog, &options.language),
        anon: Anonymizer::new(options.anonymize),
        offset: options.utc_offset_minutes,
    };
    for run in &source.runs {
        if let Some(fp) = run.fingerprint() {
            cx.anon.learn_fingerprint(fp);
        }
        if let Some(report) = &run.report
            && let Ok(json) = serde_json::to_value(report)
        {
            cx.anon.learn_own_addresses(&json);
        }
    }
    let model = Model::new(source);
    let mut sections = vec![
        cx.summary(source, &model),
        cx.technical(source, &model),
        cx.environment(source, &model),
        cx.evidence(source, &model),
    ];
    let mut matrix_csv = None;
    if source.runs.len() > 1 {
        let section = cx.experiment(source, &model);
        matrix_csv = section.blocks.iter().find_map(|b| match b {
            Block::Table { columns, rows, .. } => Some(csv(columns, rows)),
            _ => None,
        });
        sections.push(section);
    }
    sections.push(cx.timeline(source, &model));
    sections.push(cx.requests(source, &model));
    let mut runs_ndjson = None;
    if options.raw_data {
        sections.push(cx.appendix(source, &model));
        runs_ndjson = Some(cx.ndjson(source, &model, options));
    }

    let first = source.runs.iter().map(|r| r.started).min();
    let name = source.name.trim();
    let subtitle = cx.t(
        if name.is_empty() {
            "reports-doc-subtitle-run"
        } else {
            "reports-doc-subtitle"
        },
        &[
            ("name", name.to_owned().into()),
            (
                "date",
                time::date(first.unwrap_or(options.generated), cx.offset).into(),
            ),
            ("offset", time::offset_label(cx.offset).into()),
        ],
    );
    let mut document = Document {
        format: DOCUMENT_FORMAT,
        language: options.language.clone(),
        title: cx.t("reports-doc-title", &[]),
        subtitle,
        generated: options.generated,
        anonymized: options.anonymize,
        anonymized_note: options
            .anonymize
            .any()
            .then(|| cx.t("reports-doc-anonymized", &[])),
        sections,
        footer: cx.t(
            "reports-doc-footer",
            &[
                ("version", options.app_version.clone().into()),
                ("date", time::date_time(options.generated, cx.offset).into()),
            ],
        ),
    };
    let ticket = cx.ticket(source, &model, options);
    // The safety net: every text once more, whatever produced it.
    scrub(&mut document, &mut cx.anon);
    let ticket = cx.anon.text(&ticket);
    let matrix_csv = matrix_csv.map(|c| cx.anon.text(&c));
    Report {
        document,
        ticket,
        matrix_csv,
        runs_ndjson,
        replaced: cx.anon.counts(),
    }
}

fn scrub(doc: &mut Document, anon: &mut Anonymizer) {
    let mut fix = |s: &mut String| *s = anon.text(s);
    fix(&mut doc.title);
    fix(&mut doc.subtitle);
    fix(&mut doc.footer);
    if let Some(n) = &mut doc.anonymized_note {
        fix(n);
    }
    for section in &mut doc.sections {
        fix(&mut section.title);
        for block in &mut section.blocks {
            match block {
                Block::Paragraph { text } => fix(text),
                Block::List { items } => items.iter_mut().for_each(&mut fix),
                Block::Fields { fields } => {
                    for f in fields {
                        fix(&mut f.label);
                        fix(&mut f.value);
                    }
                }
                Block::Table {
                    columns,
                    rows,
                    note,
                } => {
                    columns.iter_mut().for_each(&mut fix);
                    rows.iter_mut().flatten().for_each(&mut fix);
                    if let Some(n) = note {
                        fix(n);
                    }
                }
                Block::Finding(f) => {
                    fix(&mut f.title);
                    fix(&mut f.level);
                    fix(&mut f.detail);
                    f.evidence.iter_mut().for_each(&mut fix);
                }
            }
        }
    }
}

/// RFC 4180 CSV.
fn csv(columns: &[String], rows: &[Vec<String>]) -> String {
    let cell = |s: &str| {
        if s.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_owned()
        }
    };
    let line = |cells: &[String]| cells.iter().map(|c| cell(c)).collect::<Vec<_>>().join(",");
    let mut out = line(columns);
    out.push_str("\r\n");
    for row in rows {
        out.push_str(&line(row));
        out.push_str("\r\n");
    }
    out
}

/// What the sections share: the comparison, each run's facts, and the run the evidence comes
/// from.
struct Model {
    comparison: Comparison,
    facts: Vec<Option<Facts>>,
    /// The run whose diagnosis the report shows: the newest home run with the fault, else the
    /// newest run with the fault, else the newest usable run.
    evidence: Option<usize>,
}

impl Model {
    fn new(source: &Source) -> Model {
        let inputs: Vec<RunInput> = source
            .runs
            .iter()
            .map(|r| RunInput {
                change: r.change,
                report: r.report.as_ref(),
                main: r.main_finding(),
            })
            .collect();
        let comparison = experiments::compare(&inputs);
        let columns = &comparison.columns;
        let last = |pred: &dyn Fn(&Column) -> bool| columns.iter().rposition(pred);
        let evidence =
            last(&|c| c.verdict == Verdict::Fault && c.network != NetworkRelation::Different)
                .or_else(|| last(&|c| c.verdict == Verdict::Fault))
                .or_else(|| last(&|c| c.verdict != Verdict::NotUsable))
                .or(columns.len().checked_sub(1));
        Model {
            facts: source
                .runs
                .iter()
                .map(|r| r.report.as_ref().map(facts::extract))
                .collect(),
            comparison,
            evidence,
        }
    }

    fn faults(&self) -> Vec<usize> {
        (0..self.comparison.columns.len())
            .filter(|&i| self.comparison.columns[i].verdict == Verdict::Fault)
            .collect()
    }
}

type Args<'a> = [(&'a str, FluentValue<'static>)];

struct Cx {
    l10n: Localizer,
    anon: Anonymizer,
    offset: i32,
}

/// A fact's value as a Fluent argument (as the CLI passes it, ADR 014).
fn fact_value(value: Value) -> FluentValue<'static> {
    match value {
        Value::Count(c) => FluentValue::from(c),
        Value::Hop(h) => FluentValue::from(u64::from(h)),
        other => FluentValue::from(other.display()),
    }
}

fn fact_args(facts: Option<&Facts>) -> FluentArgs<'static> {
    let mut args = FluentArgs::new();
    if let Some(facts) = facts {
        for (fact, v) in facts.iter() {
            args.set(messages::fact_arg(fact), fact_value(v.value));
        }
    }
    args
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Problem => "problem",
        Kind::Location => "location",
        Kind::Warning => "warning",
        Kind::Note => "note",
        Kind::Healthy => "healthy",
    }
}

/// The request to the provider for a main finding (DESIGN §13: observations and requests, no
/// accusations).
fn request_id(id: FindingId) -> &'static str {
    match id {
        FindingId::FlowDependentLoss | FindingId::IcmpSplitIntoFlows => {
            "reports-request-flow-dependent-loss"
        }
        FindingId::RouterOrIsp | FindingId::PathEndsAfterHop | FindingId::RepliesLost => {
            "reports-request-router-or-isp"
        }
        FindingId::RandomLoss | FindingId::LossBeforeThisComputer => "reports-request-random-loss",
        FindingId::LossStartsAtHop => "reports-request-loss-at-hop",
        FindingId::InternetUnreachable => "reports-request-internet-unreachable",
        FindingId::TrafficRestricted => "reports-request-traffic-restricted",
        FindingId::SystemDnsFailing
        | FindingId::OneDnsServerFailing
        | FindingId::DnsBlocked
        | FindingId::DnsIntercepted => "reports-request-dns",
        _ => "reports-request-generic",
    }
}

fn link_id(kind: Option<InterfaceKind>) -> &'static str {
    match kind {
        Some(InterfaceKind::Ethernet) => "comparisons-link-cable",
        Some(InterfaceKind::WiFi) => "comparisons-link-wifi",
        Some(InterfaceKind::Cellular) => "comparisons-link-cellular",
        _ => "comparisons-link-other",
    }
}

impl Cx {
    fn t(&self, id: &str, args: &Args) -> String {
        if args.is_empty() {
            return self.l10n.format(id, None);
        }
        let mut a = FluentArgs::new();
        for (k, v) in args {
            a.set(*k, v.clone());
        }
        self.l10n.format(id, Some(&a))
    }

    fn date_time(&self, ms: i64) -> String {
        time::date_time(ms, self.offset)
    }

    fn letter(i: usize) -> String {
        experiments::letter(i)
    }

    fn letters(indexes: &[usize]) -> String {
        indexes
            .iter()
            .map(|&i| Self::letter(i))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn finding_title(&self, f: &Finding, facts: Option<&Facts>) -> String {
        self.l10n
            .format(messages::finding(f.id).0, Some(&fact_args(facts)))
    }

    fn finding_detail(&self, f: &Finding, facts: Option<&Facts>) -> String {
        self.l10n
            .format(messages::finding(f.id).1, Some(&fact_args(facts)))
    }

    fn level(&self, f: &Finding) -> String {
        self.l10n.format(messages::level(f.level), None)
    }

    fn evidence_lines(&self, f: &Finding) -> Vec<String> {
        f.evidence
            .iter()
            .map(|e| self.fact_line(e.fact, e.value))
            .collect()
    }

    fn fact_line(&self, fact: Fact, value: Value) -> String {
        let mut a = FluentArgs::new();
        a.set("value", fact_value(value));
        self.l10n.format(messages::fact(fact), Some(&a))
    }

    fn change(&self, change: Change) -> String {
        self.l10n.format(xmsg::change(change), None)
    }

    /// "B · Wi-Fi" — a column's name.
    fn column_name(&self, i: usize, column: &Column) -> String {
        let link = if column.network == NetworkRelation::Different {
            self.t("comparisons-column-other-network", &[])
        } else {
            self.t(link_id(column.measures.interface_kind), &[])
        };
        format!("{} · {}", Self::letter(i), link)
    }

    fn part_share(p: Option<Part>) -> String {
        match p {
            Some(p) => format!(
                "{:.0}% ({}/{})",
                f64::from(p.part) * 100.0 / f64::from(p.whole),
                p.part,
                p.whole
            ),
            None => "—".into(),
        }
    }

    fn part_count(p: Option<Part>) -> String {
        p.map_or("—".into(), |p| format!("{} / {}", p.part, p.whole))
    }

    fn ip(&mut self, ip: Option<IpAddr>) -> String {
        ip.map_or("—".into(), |ip| self.anon.ip(ip))
    }

    fn provider(fp: Option<&Fingerprint>) -> Option<String> {
        let origin = fp?.public.origin.value()?;
        Some(match &origin.name {
            Some(name) => format!("AS{} {}", origin.asn, name),
            None => format!("AS{}", origin.asn),
        })
    }

    fn diagnosis_of(source: &Source, model: &Model, i: usize) -> Diagnosis {
        let run = &source.runs[i];
        Diagnosis {
            findings: run.findings.clone(),
            main: run.main,
            facts: model.facts[i].clone().unwrap_or_default(),
        }
    }

    // ---- Sections ----

    fn summary(&mut self, source: &Source, model: &Model) -> Section {
        let mut blocks = Vec::new();
        let starts: Vec<i64> = source.runs.iter().map(|r| r.started).collect();
        let (from, to) = (
            starts.iter().min().copied().unwrap_or(0),
            starts.iter().max().copied().unwrap_or(0),
        );
        blocks.push(Block::Paragraph {
            text: self.t(
                "reports-doc-summary-runs",
                &[
                    ("count", FluentValue::from(source.runs.len() as u64)),
                    ("from", self.date_time(from).into()),
                    ("to", self.date_time(to).into()),
                ],
            ),
        });
        let main = model
            .evidence
            .and_then(|i| source.runs[i].main_finding().map(|f| (i, f)));
        match main {
            Some((i, f)) if f.kind == Kind::Problem => {
                let facts = model.facts[i].as_ref();
                blocks.push(Block::Paragraph {
                    text: self.t(
                        "reports-doc-summary-fault",
                        &[
                            ("finding", self.finding_title(f, facts).into()),
                            ("level", self.level(f).into()),
                            ("faults", FluentValue::from(model.faults().len() as u64)),
                            ("count", FluentValue::from(source.runs.len() as u64)),
                        ],
                    ),
                });
                blocks.push(Block::Paragraph {
                    text: self.finding_detail(f, facts),
                });
            }
            _ => blocks.push(Block::Paragraph {
                text: self.t("reports-doc-summary-no-fault", &[]),
            }),
        }
        let key: Vec<String> = model
            .comparison
            .conclusions
            .iter()
            .filter(|c| matches!(c.kind, ConclusionKind::RuledOut | ConclusionKind::Cause))
            .map(|c| self.conclusion(c))
            .collect();
        if source.runs.len() > 1 && !key.is_empty() {
            blocks.push(Block::Paragraph {
                text: self.t("reports-doc-summary-experiments", &[]),
            });
            blocks.push(Block::List { items: key });
        }
        // The fault seen earlier is gone in the newest home run.
        let columns = &model.comparison.columns;
        let home_last = columns
            .iter()
            .rposition(|c| c.network == NetworkRelation::Same && c.verdict != Verdict::NotUsable);
        if let Some(last) = home_last
            && columns[last].verdict == Verdict::Ok
            && columns[..last].iter().any(|c| c.verdict == Verdict::Fault)
        {
            blocks.push(Block::Paragraph {
                text: self.t(
                    "reports-doc-summary-cleared",
                    &[
                        ("run", Self::letter(last).into()),
                        ("date", self.date_time(source.runs[last].started).into()),
                    ],
                ),
            });
        }
        Section {
            id: SectionId::Summary,
            title: self.t("reports-doc-section-summary", &[]),
            blocks,
        }
    }

    fn conclusion(&self, c: &experiments::Conclusion) -> String {
        let change = c.change.map(|ch| self.change(ch)).unwrap_or_default();
        self.t(
            xmsg::conclusion(c.id),
            &[
                ("runs", Self::letters(&c.runs).into()),
                ("others", Self::letters(&c.others).into()),
                ("change", change.into()),
            ],
        )
    }

    fn technical(&mut self, source: &Source, model: &Model) -> Section {
        let mut fields = vec![Field {
            label: self.t("reports-doc-field-suite", &[]),
            value: self.t("reports-doc-suite-quick-scan", &[]),
        }];
        let mut blocks = Vec::new();
        if let Some(i) = model.evidence {
            let run = &source.runs[i];
            let column = &model.comparison.columns[i];
            fields.push(Field {
                label: self.t("reports-doc-field-run", &[]),
                value: format!(
                    "{} · {}",
                    self.column_name(i, column),
                    self.date_time(run.started)
                ),
            });
            let facts = model.facts[i].as_ref();
            if let Some(f) = run.main_finding() {
                fields.push(Field {
                    label: self.t("reports-doc-field-main-finding", &[]),
                    value: format!("{} ({})", self.finding_title(f, facts), self.level(f)),
                });
            }
            let d = Self::diagnosis_of(source, model, i);
            let segments = d.segments();
            let suspects: Vec<String> = segments
                .iter()
                .filter_map(|(s, state)| match state {
                    SegmentState::Suspect(level) => Some(format!(
                        "{} ({})",
                        self.l10n.format(messages::segment(*s), None),
                        self.l10n.format(messages::level(*level), None)
                    )),
                    _ => None,
                })
                .collect();
            let cleared: Vec<String> = segments
                .iter()
                .filter(|(_, state)| *state == SegmentState::Cleared)
                .map(|(s, _)| self.l10n.format(messages::segment(*s), None))
                .collect();
            let join = |v: Vec<String>| {
                if v.is_empty() {
                    "—".to_owned()
                } else {
                    v.join(", ")
                }
            };
            fields.push(Field {
                label: self.t("reports-doc-field-suspects", &[]),
                value: join(suspects),
            });
            fields.push(Field {
                label: self.t("reports-doc-field-cleared", &[]),
                value: join(cleared),
            });
            blocks.push(Block::Fields { fields });
            // Where the problem sits, in the engine's words.
            let locations: Vec<String> = run
                .findings
                .iter()
                .filter(|f| f.kind == Kind::Location)
                .map(|f| {
                    format!(
                        "{}: {}",
                        self.finding_title(f, facts),
                        self.finding_detail(f, facts)
                    )
                })
                .collect();
            if !locations.is_empty() {
                blocks.push(Block::Paragraph {
                    text: self.t("reports-doc-technical-location", &[]),
                });
                blocks.push(Block::List { items: locations });
            }
            if let Some(f) = run.main_finding()
                && matches!(f.kind, Kind::Problem | Kind::Location)
                && !f.evidence.is_empty()
            {
                blocks.push(Block::Paragraph {
                    text: self.t("reports-doc-technical-why", &[]),
                });
                blocks.push(Block::List {
                    items: self.evidence_lines(f),
                });
            }
        } else {
            blocks.push(Block::Fields { fields });
        }
        Section {
            id: SectionId::Technical,
            title: self.t("reports-doc-section-technical", &[]),
            blocks,
        }
    }

    fn environment(&mut self, source: &Source, model: &Model) -> Section {
        let columns = &model.comparison.columns;
        let home: Vec<usize> = (0..columns.len())
            .filter(|&i| columns[i].network != NetworkRelation::Different)
            .collect();
        let fp_index = model
            .evidence
            .filter(|&i| source.runs[i].fingerprint().is_some())
            .or_else(|| {
                home.iter()
                    .rev()
                    .copied()
                    .find(|&i| source.runs[i].fingerprint().is_some())
            });
        let fp = fp_index.and_then(|i| source.runs[i].fingerprint());
        let mut fields = Vec::new();

        // How the computer was connected, in the home runs.
        let mut links: Vec<String> = Vec::new();
        for &i in &home {
            let m = &columns[i].measures;
            if let Some(name) = &m.interface {
                let link = format!("{} ({})", self.t(link_id(m.interface_kind), &[]), name);
                if !links.contains(&link) {
                    links.push(link);
                }
            }
        }
        // The Wi-Fi networks of the home runs (S20), by name: hidden as `[wifi-n]` by default.
        let mut ssids: Vec<String> = Vec::new();
        for &i in &home {
            for ssid in source.runs[i]
                .fingerprint()
                .map(|f| f.local.ssids.as_slice())
                .unwrap_or_default()
                .iter()
                .take(1)
            {
                let shown = self.anon.ssid(ssid);
                if !ssids.contains(&shown) {
                    ssids.push(shown);
                }
            }
        }
        if !links.is_empty() && !ssids.is_empty() {
            links.push(format!(
                "{}: {}",
                self.t("reports-doc-field-wifi-network", &[]),
                ssids.join(", ")
            ));
        }
        fields.push(Field {
            label: self.t("reports-doc-field-connection", &[]),
            value: if links.is_empty() {
                "—".into()
            } else {
                links.join(", ")
            },
        });
        fields.push(Field {
            label: self.t("reports-doc-field-provider", &[]),
            value: Self::provider(fp).unwrap_or_else(|| "—".into()),
        });
        let public = fp.and_then(|f| f.public.address.value().copied());
        let public = self.ip(public);
        fields.push(Field {
            label: self.t("reports-doc-field-public-address", &[]),
            value: public,
        });
        let gateway = fp.and_then(|f| f.local.gateway());
        let mut router = self.ip(gateway);
        if let Some(mac) = fp.and_then(|f| f.local.gateway_mac.as_deref()) {
            router = format!("{router} · MAC {}", self.anon.text(mac));
        }
        fields.push(Field {
            label: self.t("reports-doc-field-gateway", &[]),
            value: router,
        });
        let hop = fp.and_then(|f| f.public.first_public_hop);
        let hop = self.ip(hop);
        fields.push(Field {
            label: self.t("reports-doc-field-first-hop", &[]),
            value: hop,
        });
        let dns = fp.map(|f| f.local.dns_servers.clone()).unwrap_or_default();
        let dns = if dns.is_empty() {
            "—".into()
        } else {
            dns.iter()
                .map(|s| self.anon.text(s))
                .collect::<Vec<_>>()
                .join(", ")
        };
        fields.push(Field {
            label: self.t("reports-doc-field-dns", &[]),
            value: dns,
        });
        let vpn = match fp.and_then(|f| f.local.vpn) {
            Some(v) if v.active && v.full_tunnel => "reports-doc-vpn-full",
            Some(v) if v.active => "reports-doc-vpn-split",
            Some(_) => "reports-doc-vpn-none",
            None => "reports-doc-vpn-unknown",
        };
        fields.push(Field {
            label: self.t("reports-doc-field-vpn", &[]),
            value: self.t(vpn, &[]),
        });
        let faults = model.faults();
        let period = match (faults.first(), faults.last()) {
            (Some(&a), Some(&b)) => self.t(
                "reports-doc-period",
                &[
                    ("from", self.date_time(source.runs[a].started).into()),
                    ("to", self.date_time(source.runs[b].started).into()),
                    ("runs", Self::letters(&faults).into()),
                ],
            ),
            _ => self.t("reports-doc-period-none", &[]),
        };
        fields.push(Field {
            label: self.t("reports-doc-field-period", &[]),
            value: period,
        });
        Section {
            id: SectionId::Environment,
            title: self.t("reports-doc-section-environment", &[]),
            blocks: vec![Block::Fields { fields }],
        }
    }

    fn evidence(&mut self, source: &Source, model: &Model) -> Section {
        let mut blocks = Vec::new();
        if let Some(i) = model.evidence {
            let run = &source.runs[i];
            let facts = model.facts[i].as_ref();
            blocks.push(Block::Paragraph {
                text: self.t(
                    "reports-doc-evidence-intro",
                    &[
                        ("run", Self::letter(i).into()),
                        ("date", self.date_time(run.started).into()),
                    ],
                ),
            });
            let order = |k: Kind| match k {
                Kind::Problem | Kind::Location | Kind::Healthy => 0,
                Kind::Warning => 1,
                Kind::Note => 2,
            };
            let mut findings: Vec<(usize, &Finding)> = run.findings.iter().enumerate().collect();
            findings.sort_by_key(|(j, f)| (Some(*j) != run.main, order(f.kind), *j));
            let mut notes = Vec::new();
            for (_, f) in findings {
                if f.kind == Kind::Note {
                    notes.push(format!(
                        "{}: {}",
                        self.finding_title(f, facts),
                        self.finding_detail(f, facts)
                    ));
                    continue;
                }
                let evidence = if matches!(f.kind, Kind::Problem | Kind::Location) {
                    self.evidence_lines(f)
                } else {
                    Vec::new()
                };
                blocks.push(Block::Finding(FindingBlock {
                    title: self.finding_title(f, facts),
                    level: self.level(f),
                    kind: kind_name(f.kind).into(),
                    detail: self.finding_detail(f, facts),
                    evidence,
                }));
            }
            if !notes.is_empty() {
                blocks.push(Block::Paragraph {
                    text: self.t("reports-doc-evidence-notes", &[]),
                });
                blocks.push(Block::List { items: notes });
            }
        } else {
            blocks.push(Block::Paragraph {
                text: self.t("reports-doc-evidence-none", &[]),
            });
        }
        Section {
            id: SectionId::Evidence,
            title: self.t("reports-doc-section-evidence", &[]),
            blocks,
        }
    }

    fn experiment(&mut self, source: &Source, model: &Model) -> Section {
        let columns = &model.comparison.columns;
        let restarted = columns.iter().any(|c| c.change == Change::RouterRestart);
        let mut header = vec![self.t("comparisons-row-test", &[])];
        header.extend(
            columns
                .iter()
                .enumerate()
                .map(|(i, c)| self.column_name(i, c)),
        );
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut row = |label: String, cells: Vec<String>| {
            let mut r = vec![label];
            r.extend(cells);
            rows.push(r);
        };
        row(
            self.t("reports-doc-row-change", &[]),
            columns.iter().map(|c| self.change(c.change)).collect(),
        );
        row(
            self.t("reports-doc-row-network", &[]),
            columns
                .iter()
                .map(|c| {
                    let mut parts = Vec::new();
                    if let Some(id) = xmsg::relation(c.network) {
                        parts.push(self.t(id, &[]));
                    } else {
                        parts.push(self.t("reports-doc-network-home", &[]));
                    }
                    if restarted && c.network != NetworkRelation::Different {
                        parts.push(self.t(
                            if c.after_restart {
                                "comparisons-column-after-restart"
                            } else {
                                "comparisons-column-before-restart"
                            },
                            &[],
                        ));
                    }
                    parts.join(", ")
                })
                .collect(),
        );
        let gateways: Vec<String> = columns
            .iter()
            .map(|c| {
                let gw = self.ip(c.measures.gateway);
                match &c.measures.interface {
                    Some(iface) => format!("{gw} · {iface}"),
                    None => gw,
                }
            })
            .collect();
        row(self.t("comparisons-row-gateway", &[]), gateways);
        let hops: Vec<String> = columns
            .iter()
            .map(|c| self.ip(c.measures.first_public_hop))
            .collect();
        row(self.t("comparisons-row-first-hop", &[]), hops);
        row(
            self.t("comparisons-row-provider", &[]),
            columns
                .iter()
                .map(|c| match (c.measures.asn, &c.measures.as_name) {
                    (Some(asn), Some(name)) => format!("AS{asn} {name}"),
                    (Some(asn), None) => format!("AS{asn}"),
                    _ => "—".into(),
                })
                .collect(),
        );
        row(
            self.t("comparisons-row-dns-flows", &[]),
            columns
                .iter()
                .map(|c| Self::part_share(c.measures.dns_flows))
                .collect(),
        );
        row(
            self.t("comparisons-row-tcp-flows", &[]),
            columns
                .iter()
                .map(|c| Self::part_share(c.measures.tcp_flows))
                .collect(),
        );
        row(
            self.t("comparisons-row-icmp-flows", &[]),
            columns
                .iter()
                .map(|c| Self::part_share(c.measures.icmp_flows))
                .collect(),
        );
        row(
            self.t("comparisons-row-ping-targets", &[]),
            columns
                .iter()
                .map(|c| Self::part_count(c.measures.ping_targets))
                .collect(),
        );
        row(
            self.t("comparisons-row-system-dns", &[]),
            columns
                .iter()
                .map(|c| Self::part_count(c.measures.system_dns))
                .collect(),
        );
        row(
            self.t("comparisons-row-dead-flows", &[]),
            columns
                .iter()
                .map(|c| match c.measures.dead_flows {
                    Some(p) if p.part > 0 => self.t(
                        "comparisons-dead-flows-yes",
                        &[
                            ("dead", FluentValue::from(u64::from(p.part))),
                            ("whole", FluentValue::from(u64::from(p.whole))),
                        ],
                    ),
                    Some(_) => self.t("comparisons-dead-flows-no", &[]),
                    None => "—".into(),
                })
                .collect(),
        );
        row(
            self.t("comparisons-row-verdict", &[]),
            columns
                .iter()
                .map(|c| self.t(xmsg::verdict(c.verdict), &[]))
                .collect(),
        );
        let mut blocks = vec![
            Block::Paragraph {
                text: self.t(
                    "reports-doc-experiment-intro",
                    &[
                        ("name", source.name.trim().to_owned().into()),
                        ("count", FluentValue::from(columns.len() as u64)),
                    ],
                ),
            },
            Block::Table {
                columns: header,
                rows,
                note: Some(self.t("reports-doc-matrix-note", &[])),
            },
        ];
        let conclusions: Vec<String> = model
            .comparison
            .conclusions
            .iter()
            .map(|c| self.conclusion(c))
            .collect();
        if !conclusions.is_empty() {
            blocks.push(Block::Paragraph {
                text: self.t("comparisons-conclusions-title", &[]),
            });
            blocks.push(Block::List { items: conclusions });
        }
        Section {
            id: SectionId::Experiment,
            title: self.t("reports-doc-section-experiment", &[]),
            blocks,
        }
    }

    fn timeline(&mut self, source: &Source, model: &Model) -> Section {
        let columns = &model.comparison.columns;
        let header = vec![
            self.t("reports-doc-col-run", &[]),
            self.t("reports-doc-col-time", &[]),
            self.t("reports-doc-col-change", &[]),
            self.t("reports-doc-col-network", &[]),
            self.t("reports-doc-col-result", &[]),
        ];
        let mut rows = Vec::new();
        for (i, run) in source.runs.iter().enumerate() {
            let c = &columns[i];
            let network = match xmsg::relation(c.network) {
                Some(id) => self.t(id, &[]),
                None => self.t("reports-doc-network-home", &[]),
            };
            let link = self.t(link_id(c.measures.interface_kind), &[]);
            let result = match run.main_finding() {
                Some(f) if c.verdict != Verdict::NotUsable => format!(
                    "{}: {}",
                    self.t(xmsg::verdict(c.verdict), &[]),
                    self.finding_title(f, model.facts[i].as_ref())
                ),
                _ => self.t(xmsg::verdict(c.verdict), &[]),
            };
            rows.push(vec![
                Self::letter(i),
                self.date_time(run.started),
                self.change(run.change),
                format!("{network} · {link}"),
                result,
            ]);
        }
        let mut blocks = vec![Block::Table {
            columns: header,
            rows,
            note: None,
        }];
        let tried: Vec<String> = source
            .runs
            .iter()
            .enumerate()
            .filter(|(_, r)| !matches!(r.change, Change::Baseline | Change::Repeat))
            .map(|(i, r)| {
                let verdict = self.t(xmsg::verdict(columns[i].verdict), &[]);
                format!(
                    "{} ({}): {}",
                    self.change(r.change),
                    Self::letter(i),
                    verdict
                )
            })
            .collect();
        if !tried.is_empty() {
            blocks.push(Block::Paragraph {
                text: self.t("reports-doc-timeline-tried", &[]),
            });
            blocks.push(Block::List { items: tried });
        }
        Section {
            id: SectionId::Timeline,
            title: self.t("reports-doc-section-timeline", &[]),
            blocks,
        }
    }

    fn requests_list(&self, model: &Model, source_main: Option<&Finding>) -> Vec<String> {
        let mut items = Vec::new();
        let fault = source_main.filter(|f| f.kind == Kind::Problem);
        match fault {
            Some(f) => {
                // Evidence pointing at this side of the router: the provider is asked only to
                // keep it on file.
                let beyond = f.suspects.iter().any(|s| {
                    matches!(
                        s,
                        Segment::RouterWanNat
                            | Segment::Isp
                            | Segment::Internet
                            | Segment::Services
                    )
                });
                if beyond {
                    items.push(self.t(request_id(f.id), &[]));
                } else {
                    items.push(self.t("reports-request-local", &[]));
                }
            }
            None => items.push(self.t("reports-request-no-fault", &[])),
        }
        let restart_cleared = model.comparison.conclusions.iter().any(|c| {
            matches!(
                c.id,
                experiments::ConclusionId::ClearedByRestart
                    | experiments::ConclusionId::RouterOrIspSession
            )
        });
        if restart_cleared {
            items.push(self.t("reports-request-session", &[]));
        }
        items
    }

    fn requests(&mut self, source: &Source, model: &Model) -> Section {
        let main = model.evidence.and_then(|i| source.runs[i].main_finding());
        Section {
            id: SectionId::Requests,
            title: self.t("reports-doc-section-requests", &[]),
            blocks: vec![
                Block::Paragraph {
                    text: self.t("reports-doc-requests-intro", &[]),
                },
                Block::List {
                    items: self.requests_list(model, main),
                },
            ],
        }
    }

    fn appendix(&mut self, source: &Source, model: &Model) -> Section {
        let mut blocks = vec![Block::Paragraph {
            text: self.t("reports-doc-appendix-intro", &[]),
        }];
        for (i, run) in source.runs.iter().enumerate() {
            let column = &model.comparison.columns[i];
            blocks.push(Block::Paragraph {
                text: format!(
                    "{} · {} · {}",
                    self.column_name(i, column),
                    self.change(run.change),
                    self.date_time(run.started)
                ),
            });
            let items: Vec<String> = match &model.facts[i] {
                Some(facts) => facts
                    .iter()
                    .map(|(fact, v)| self.fact_line(fact, v.value))
                    .collect(),
                None => vec![self.t("reports-doc-appendix-no-data", &[])],
            };
            blocks.push(Block::List { items });
        }
        Section {
            id: SectionId::Appendix,
            title: self.t("reports-doc-section-appendix", &[]),
            blocks,
        }
    }

    /// One line per run: the change, the times, the stored findings and the report, every string
    /// anonymised. The format is ADR 023 §4.
    /// The runs in S17's export format (ADR 022): its header line, then one `reportRun` record per
    /// run.
    fn ndjson(&mut self, source: &Source, model: &Model, options: &ReportOptions) -> String {
        let starts = source.runs.iter().map(|r| r.started);
        let from = starts.clone().min().unwrap_or(0);
        let to = starts.max().unwrap_or(0);
        let header = export::header(
            "report-runs",
            from,
            to,
            options.generated,
            &options.app_version,
        );
        let mut w = export::JsonWriter::new(Vec::new(), export::Format::Ndjson, &header)
            .expect("writing to memory");
        for (i, run) in source.runs.iter().enumerate() {
            let mut record = serde_json::json!({
                "type": "reportRun",
                "letter": Self::letter(i),
                "change": run.change,
                "started": run.started,
                "durationMs": run.duration_ms,
                "verdict": model.comparison.columns[i].verdict,
                "main": run.main,
                "findings": run.findings,
                "report": run.report,
            });
            self.anon.json(&mut record);
            w.record(&record).expect("writing to memory");
        }
        let bytes = w.finish().expect("writing to memory");
        String::from_utf8(bytes).expect("JSON is UTF-8")
    }

    fn ticket(&mut self, source: &Source, model: &Model, options: &ReportOptions) -> String {
        let mut lines = vec![self.t("reports-ticket-title", &[]), String::new()];
        let main = model
            .evidence
            .and_then(|i| source.runs[i].main_finding().map(|f| (i, f)));
        let starts: Vec<i64> = source.runs.iter().map(|r| r.started).collect();
        let from = starts.iter().min().copied().unwrap_or(0);
        let to = starts.iter().max().copied().unwrap_or(0);
        match main {
            Some((i, f)) if f.kind == Kind::Problem => {
                lines.push(self.t(
                    "reports-ticket-problem",
                    &[
                        (
                            "finding",
                            self.finding_title(f, model.facts[i].as_ref()).into(),
                        ),
                        ("level", self.level(f).into()),
                        ("faults", FluentValue::from(model.faults().len() as u64)),
                        ("count", FluentValue::from(source.runs.len() as u64)),
                        ("from", self.date_time(from).into()),
                        ("to", self.date_time(to).into()),
                    ],
                ));
                let evidence = self.evidence_lines(f);
                if !evidence.is_empty() {
                    lines.push(self.t("reports-ticket-evidence", &[]));
                    lines.extend(evidence.into_iter().take(4).map(|l| format!("- {l}")));
                }
            }
            _ => lines.push(self.t(
                "reports-ticket-no-problem",
                &[
                    ("count", FluentValue::from(source.runs.len() as u64)),
                    ("from", self.date_time(from).into()),
                    ("to", self.date_time(to).into()),
                ],
            )),
        }
        let fp = model
            .evidence
            .and_then(|i| source.runs[i].fingerprint())
            .or_else(|| source.runs.iter().rev().find_map(SourceRun::fingerprint));
        let provider = Self::provider(fp).unwrap_or_else(|| "—".into());
        let public = fp.and_then(|f| f.public.address.value().copied());
        let public = self.ip(public);
        lines.push(self.t(
            "reports-ticket-connection",
            &[("provider", provider.into()), ("address", public.into())],
        ));
        let columns = &model.comparison.columns;
        let tried: Vec<String> = source
            .runs
            .iter()
            .enumerate()
            .filter(|(_, r)| !matches!(r.change, Change::Baseline | Change::Repeat))
            .map(|(i, r)| {
                format!(
                    "- {}: {}",
                    self.change(r.change),
                    self.t(xmsg::verdict(columns[i].verdict), &[])
                )
            })
            .collect();
        if !tried.is_empty() {
            lines.push(self.t("reports-ticket-tried", &[]));
            lines.extend(tried);
        }
        let requests = self.requests_list(model, main.map(|(_, f)| f));
        lines.push(self.t("reports-ticket-request", &[]));
        lines.extend(requests.into_iter().map(|r| format!("- {r}")));
        lines.push(String::new());
        lines.push(self.t(
            "reports-ticket-footer",
            &[
                ("version", options.app_version.clone().into()),
                ("date", self.date_time(options.generated).into()),
            ],
        ));
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }
}
