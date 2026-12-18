//! Translations for Lagtrail (DESIGN §4.5).
//!
//! * Languages shipped with the app live in the repository's `locales/` folder and are
//!   embedded at build time ([`Catalog::builtin`]). `locales/languages.toml` lists them.
//! * Translation packs: a `<code>/` folder with `.ftl` files placed in the app data
//!   `translations/` folder adds a language or overrides texts of an existing one
//!   ([`Catalog::merge_packs`]). No rebuild is needed.
//! * English is the default and fallback language: a missing message is taken from the
//!   next language in [`Catalog::fallback_chain`].
//! * [`Localizer`] formats messages for Rust code (CLI, later findings and reports);
//!   the UI receives the whole [`Catalog`] and builds its own bundles.

mod analysis;
mod catalog;
mod localizer;
mod manifest;
mod negotiate;
mod pseudo;

pub use analysis::{Entry, ResourceInfo, SyntaxIssue, analyze};
pub use catalog::{Catalog, Language, Origin, PackIssue, PackIssueKind, Resource};
/// Arguments of [`Localizer::format`] (S17: notifications made in Rust).
pub use fluent_bundle::FluentArgs;
pub use localizer::Localizer;
pub use manifest::{Direction, LanguageEntry, LanguagesManifest, ManifestError, PackManifest};
pub use negotiate::{is_valid_code, negotiate};
pub use pseudo::pseudolocalize;

/// Name of the folder for translation packs inside the app data directory.
pub const TRANSLATIONS_DIR_NAME: &str = "translations";

/// Files embedded from `locales/` by `build.rs`.
pub mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded.rs"));
}
