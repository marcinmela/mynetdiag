//! Walks the decision tree (DESIGN §8.2) over the facts with the rules.

use crate::facts::Facts;
use crate::model::{Diagnosis, Evidence, Finding, FindingId, Kind, Level, Stage};
use crate::rules::{RULES, Rule};

/// Applies `rules` to `facts`, stage by stage.
pub fn evaluate(facts: &Facts, rules: &[Rule]) -> Diagnosis {
    let mut findings: Vec<Finding> = Vec::new();
    for stage in Stage::ALL {
        for (index, rule) in rules.iter().enumerate() {
            if rule.finding.stage() != stage || findings.iter().any(|f| f.id == rule.finding) {
                continue;
            }
            let found = |id: FindingId| findings.iter().any(|f| f.id == id);
            let problem = findings.iter().any(|f| f.kind == Kind::Problem);
            if rule.when.iter().all(|c| c.holds(facts, &found, problem)) {
                findings.push(finding(facts, rule, index, &findings));
            }
        }
        if findings
            .iter()
            .any(|f| f.id.stage() == stage && f.id.stops())
        {
            break;
        }
    }
    let main = findings
        .iter()
        .position(|f| f.kind == Kind::Problem)
        .or_else(|| findings.iter().position(|f| f.kind == Kind::Healthy));
    Diagnosis {
        findings,
        main,
        facts: facts.clone(),
    }
}

/// [`evaluate`] with the built-in [`RULES`].
pub fn evaluate_builtin(facts: &Facts) -> Diagnosis {
    evaluate(facts, RULES)
}

fn finding(facts: &Facts, rule: &Rule, index: usize, earlier: &[Finding]) -> Finding {
    let mut evidence: Vec<Evidence> = Vec::new();
    let facts_of_rule = rule
        .when
        .iter()
        .filter_map(|c| c.fact())
        .chain(rule.show.iter().copied());
    for fact in facts_of_rule {
        if evidence.iter().any(|e| e.fact == fact) {
            continue;
        }
        if let Some(v) = facts.get(fact) {
            evidence.push(Evidence {
                fact,
                value: v.value,
                step: v.step,
            });
        }
    }
    let kind = rule.finding.kind();
    let mut level = rule.level;
    // §8.4: a run the watchdog had to interrupt, or one cut short, makes nothing certain.
    if matches!(kind, Kind::Problem | Kind::Location)
        && let Some(cap) = earlier.iter().filter_map(|f| f.id.caps_level()).max()
        && level < cap
        && level != Level::CannotDetermine
    {
        level = cap;
    }
    Finding {
        id: rule.finding,
        kind,
        level,
        suspects: rule.suspects.to_vec(),
        cleared: rule.cleared.to_vec(),
        next: rule.next.to_vec(),
        evidence,
        rule: index,
    }
}
