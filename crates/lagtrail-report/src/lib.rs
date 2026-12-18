//! Reports for the internet provider, anonymisation and evidence bundles (DESIGN §13, §12.2;
//! ADR 023).
//!
//! 1. [`compose::build`] turns stored runs (one run, or an experiment's runs) into a
//!    [`Report`]: a [`Document`] in the chosen language, already anonymised, plus the short
//!    ticket text and the bundle's data files.
//! 2. Renderers read only the document: [`render::html`], [`render::markdown`] and, with the
//!    `pdf` feature, [`pdf::pdf`] (Typst as a library).
//! 3. [`bundle::write`] packs everything into a `.zip` with a manifest; [`bundle::read`] opens
//!    one from someone else for display, never into the live database.
//!
//! [`anonymize`] is the reusable part: which values are identifiers and how they are replaced
//! consistently within one report.

pub mod anonymize;
pub mod bundle;
pub mod compose;
pub mod document;
#[cfg(feature = "pdf")]
pub mod pdf;
pub mod render;
pub mod time;

pub use anonymize::{AnonymizeOptions, Anonymizer, IdentifierKind};
pub use compose::{Report, ReportOptions, Source, SourceRun, build};
pub use document::Document;

#[cfg(test)]
mod tests;
