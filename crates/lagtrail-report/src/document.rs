//! The report as a document: translated, anonymised text in sections and blocks (ADR 023 §2).
//!
//! Every renderer (HTML, Markdown, Typst for the PDF) and the app's preview read only this. It is
//! also the canonical content of an evidence bundle (`report.json`): an imported bundle is shown
//! from it and never re-derived from raw measurements. Every field is plain text, so a document
//! from someone else cannot carry markup or code.

use serde::{Deserialize, Serialize};

use crate::anonymize::AnonymizeOptions;

/// The version of the document format. A reader rejects a newer major version.
pub const DOCUMENT_FORMAT: u32 = 1;

/// A whole report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    pub format: u32,
    /// The report's language code (`en`, `pl`).
    pub language: String,
    pub title: String,
    /// The experiment's name or the run, and when the report was made.
    pub subtitle: String,
    /// Unix milliseconds.
    pub generated: i64,
    /// What was anonymised.
    pub anonymized: AnonymizeOptions,
    /// Says that values in brackets replace addresses (`None` when nothing was anonymised).
    pub anonymized_note: Option<String>,
    pub sections: Vec<Section>,
    /// The last line: which app made it. Never names a person, a machine or a tool vendor.
    pub footer: String,
}

/// Sections in DESIGN §13 order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SectionId {
    Summary,
    Technical,
    Environment,
    Evidence,
    Experiment,
    Timeline,
    Requests,
    Appendix,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Section {
    pub id: SectionId,
    pub title: String,
    pub blocks: Vec<Block>,
}

/// A label and a value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Field {
    pub label: String,
    pub value: String,
}

/// One finding with its evidence (DESIGN §8.3, "Why do we think so?").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingBlock {
    pub title: String,
    /// The evidence level, translated.
    pub level: String,
    /// `problem`, `location`, `warning`, `note` or `healthy` (for styling only).
    pub kind: String,
    pub detail: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Block {
    Paragraph {
        text: String,
    },
    List {
        items: Vec<String>,
    },
    Fields {
        fields: Vec<Field>,
    },
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        /// A short line under the table.
        note: Option<String>,
    },
    Finding(FindingBlock),
}

impl Document {
    /// Every text of the document, in reading order (for tests and checks).
    pub fn texts(&self) -> Vec<&str> {
        let mut out = vec![
            self.language.as_str(),
            self.title.as_str(),
            self.subtitle.as_str(),
            self.footer.as_str(),
        ];
        out.extend(self.anonymized_note.as_deref());
        for section in &self.sections {
            out.push(&section.title);
            for block in &section.blocks {
                match block {
                    Block::Paragraph { text } => out.push(text),
                    Block::List { items } => out.extend(items.iter().map(String::as_str)),
                    Block::Fields { fields } => {
                        for f in fields {
                            out.push(&f.label);
                            out.push(&f.value);
                        }
                    }
                    Block::Table {
                        columns,
                        rows,
                        note,
                    } => {
                        out.extend(columns.iter().map(String::as_str));
                        out.extend(rows.iter().flatten().map(String::as_str));
                        out.extend(note.as_deref());
                    }
                    Block::Finding(f) => {
                        out.extend([f.title.as_str(), f.level.as_str(), f.kind.as_str()]);
                        out.push(&f.detail);
                        out.extend(f.evidence.iter().map(String::as_str));
                    }
                }
            }
        }
        out
    }
}
