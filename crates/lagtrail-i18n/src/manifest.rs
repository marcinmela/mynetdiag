//! `locales/languages.toml` and the optional `language.toml` of a translation pack.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Writing direction of a language.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    #[default]
    Ltr,
    Rtl,
}

/// Contents of `locales/languages.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanguagesManifest {
    /// Default and fallback language. Its files are the reference for all others.
    pub default: String,
    #[serde(rename = "language", default)]
    pub languages: Vec<LanguageEntry>,
}

/// One `[[language]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanguageEntry {
    /// BCP 47 code, the same as the folder name in `locales/`.
    pub code: String,
    /// Name of the language in that language ("Polski", "Deutsch").
    pub name: String,
    #[serde(default)]
    pub dir: Direction,
    /// Fully supported language: `i18n check` fails when a message is missing.
    /// Other languages may be partial and fall back to the default language.
    #[serde(default)]
    pub required: bool,
    /// Pseudo-language generated at run time from the given language (no folder).
    #[serde(default)]
    pub pseudo: Option<String>,
}

/// Optional `language.toml` inside a translation pack folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackManifest {
    pub name: Option<String>,
    #[serde(default)]
    pub dir: Option<Direction>,
}

/// A manifest file that cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError(pub String);

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ManifestError {}

impl LanguagesManifest {
    /// Parses and validates `languages.toml`.
    pub fn parse(source: &str) -> Result<Self, ManifestError> {
        let manifest: Self =
            toml::from_str(source).map_err(|e| ManifestError(format!("languages.toml: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), ManifestError> {
        let mut seen = Vec::new();
        for entry in &self.languages {
            if !crate::is_valid_code(&entry.code) {
                return Err(ManifestError(format!(
                    "languages.toml: invalid language code {:?}",
                    entry.code
                )));
            }
            if seen.contains(&entry.code.as_str()) {
                return Err(ManifestError(format!(
                    "languages.toml: language {:?} is listed twice",
                    entry.code
                )));
            }
            seen.push(entry.code.as_str());
        }
        if !seen.contains(&self.default.as_str()) {
            return Err(ManifestError(format!(
                "languages.toml: default language {:?} has no [[language]] entry",
                self.default
            )));
        }
        for entry in &self.languages {
            if let Some(base) = &entry.pseudo
                && !seen.contains(&base.as_str())
            {
                return Err(ManifestError(format!(
                    "languages.toml: pseudo-language {:?} is based on unknown language {base:?}",
                    entry.code
                )));
            }
        }
        Ok(())
    }

    /// Entry for `code`, if listed.
    pub fn entry(&self, code: &str) -> Option<&LanguageEntry> {
        self.languages.iter().find(|entry| entry.code == code)
    }
}

impl PackManifest {
    pub fn parse(source: &str) -> Result<Self, ManifestError> {
        toml::from_str(source).map_err(|e| ManifestError(format!("language.toml: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_shipped_manifest() {
        let manifest = LanguagesManifest::parse(crate::embedded::LANGUAGES_TOML).unwrap();
        assert_eq!(manifest.default, "en");
        let en = manifest.entry("en").unwrap();
        assert!(en.required);
        assert_eq!(manifest.entry("pl").unwrap().name, "Polski");
        assert_eq!(
            manifest.entry("en-XA").unwrap().pseudo.as_deref(),
            Some("en")
        );
    }

    #[test]
    fn rejects_unknown_default_and_duplicates() {
        let err = LanguagesManifest::parse(
            "default = \"de\"\n[[language]]\ncode = \"en\"\nname = \"English\"\n",
        )
        .unwrap_err();
        assert!(err.0.contains("default language"));

        let err = LanguagesManifest::parse(
            "default = \"en\"\n[[language]]\ncode = \"en\"\nname = \"A\"\n[[language]]\ncode = \"en\"\nname = \"B\"\n",
        )
        .unwrap_err();
        assert!(err.0.contains("twice"));
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(
            LanguagesManifest::parse(
                "default = \"en\"\n[[language]]\ncode = \"en\"\nname = \"English\"\ncomplete = true\n"
            )
            .is_err()
        );
    }
}
