//! Diagnosis engine (DESIGN §8, ADR 014): turns the measurements of a scan into findings with
//! an evidence level, the path segments they blame or clear, what to do next, and the evidence
//! behind each one ("Why do we think so?").
//!
//! Two layers, both pure:
//!
//! 1. [`facts::extract`] reads a [`ScanReport`] into a flat map of [`Fact`]s (numbers and
//!    flags). It is the only code that knows the report's layout.
//! 2. [`engine::evaluate`] walks the decision tree of DESIGN §8.2 stage by stage and applies
//!    the declarative [`rules::RULES`] (a small Rust DSL, ADR 014) to the facts.
//!
//! The result has no text: every enum maps to a Fluent message in `locales/<lang>/findings.ftl`
//! through [`messages`]. The network fingerprint (§9.1) is measured in `lagtrail-core`
//! (ADR 013).

pub mod engine;
pub mod experiments;
pub mod facts;
pub mod fixture;
pub mod messages;
pub mod model;
pub mod rules;

pub use facts::{Fact, Facts, Value};
use lagtrail_core::scan::ScanReport;
pub use model::{
    Diagnosis, Evidence, Finding, FindingId, Kind, Level, Next, Segment, SegmentState, Stage,
};

/// Diagnoses a scan.
pub fn diagnose(report: &ScanReport) -> Diagnosis {
    engine::evaluate_builtin(&facts::extract(report))
}

/// Diagnoses a speed test: latency and loss under load (F3; S22, ADR 027). Only the load
/// stage's rules can hold: the scan's facts are absent.
pub fn diagnose_load(report: &lagtrail_core::speed::SpeedReport) -> Diagnosis {
    engine::evaluate_builtin(&facts::extract_load(report))
}

/// Diagnoses a scan together with a speed test run on the same network: the decision tree's
/// "loss grows under load?" branch (DESIGN §8.2) then has its answer.
pub fn diagnose_with_load(
    report: &ScanReport,
    load: &lagtrail_core::speed::SpeedReport,
) -> Diagnosis {
    let mut facts = facts::extract(report);
    for (fact, value) in facts::extract_load(load).iter() {
        facts.set(fact, value.value, value.step);
    }
    engine::evaluate_builtin(&facts)
}

#[cfg(test)]
mod tests;
