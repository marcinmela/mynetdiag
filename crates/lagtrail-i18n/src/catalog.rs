//! Built-in languages plus translation packs.

use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::manifest::{Direction, LanguagesManifest, ManifestError, PackManifest};

/// Where a resource comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// Shipped with the app (`locales/`).
    Builtin,
    /// Translation pack from the app data `translations/` folder.
    Pack,
}

/// One `.ftl` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resource {
    pub file: String,
    pub origin: Origin,
    pub source: String,
}

/// A language that can be selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Language {
    pub code: String,
    /// Own name of the language; `None` for a pack without `language.toml`
    /// (the UI then asks `Intl.DisplayNames`).
    pub name: Option<String>,
    pub dir: Direction,
    /// Listed as fully supported in `languages.toml`.
    pub required: bool,
    /// Pseudo-language generated from this language.
    pub pseudo_of: Option<String>,
    /// Resources in load order; later ones override earlier ones (packs come last).
    pub resources: Vec<Resource>,
}

/// What is wrong with a translation pack. The UI shows a translated text for each kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackIssueKind {
    /// The folder name is not a language code; the folder is skipped.
    InvalidFolderName,
    /// `language.toml` cannot be parsed; the pack is used without it.
    InvalidManifest,
    /// A file cannot be read; it is skipped.
    UnreadableFile,
    /// The folder has no `.ftl` files; it is skipped.
    NoFtlFiles,
}

/// A problem with a translation pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackIssue {
    pub path: String,
    pub kind: PackIssueKind,
    /// Technical detail (parser or I/O error), not translated.
    pub detail: Option<String>,
}

/// All languages available to the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    pub default_language: String,
    pub languages: Vec<Language>,
}

impl Catalog {
    /// Languages embedded from `locales/` at build time.
    pub fn builtin() -> Result<Self, ManifestError> {
        Self::from_parts(
            crate::embedded::LANGUAGES_TOML,
            crate::embedded::FILES.iter().copied(),
        )
    }

    /// Builds a catalog from a `languages.toml` and `(code, file, source)` triples.
    /// Only languages listed in the manifest are included.
    pub fn from_parts<'a>(
        languages_toml: &str,
        files: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    ) -> Result<Self, ManifestError> {
        let manifest = LanguagesManifest::parse(languages_toml)?;
        let mut languages: Vec<Language> = manifest
            .languages
            .iter()
            .map(|entry| Language {
                code: entry.code.clone(),
                name: Some(entry.name.clone()),
                dir: entry.dir,
                required: entry.required,
                pseudo_of: entry.pseudo.clone(),
                resources: Vec::new(),
            })
            .collect();
        for (code, file, source) in files {
            if let Some(language) = languages
                .iter_mut()
                .find(|l| l.code == code && l.pseudo_of.is_none())
            {
                language.resources.push(Resource {
                    file: file.to_owned(),
                    origin: Origin::Builtin,
                    source: source.to_owned(),
                });
            }
        }
        Ok(Self {
            default_language: manifest.default,
            languages,
        })
    }

    /// Adds translation packs from `translations_dir` (`<code>/*.ftl`, optional
    /// `<code>/language.toml`). A pack for a known language overrides its texts; a
    /// pack for a new language adds it. A missing folder is not an error.
    pub fn merge_packs(&mut self, translations_dir: &Path) -> Vec<PackIssue> {
        let mut issues = Vec::new();
        let Ok(entries) = fs::read_dir(translations_dir) else {
            return issues;
        };
        let mut dirs: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();

        for dir in dirs {
            let code = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !crate::is_valid_code(&code) {
                issues.push(issue(&dir, PackIssueKind::InvalidFolderName, None));
                continue;
            }
            let manifest = match fs::read_to_string(dir.join("language.toml")) {
                Ok(source) => match PackManifest::parse(&source) {
                    Ok(manifest) => manifest,
                    Err(e) => {
                        issues.push(issue(
                            &dir.join("language.toml"),
                            PackIssueKind::InvalidManifest,
                            Some(e.0),
                        ));
                        PackManifest::default()
                    }
                },
                Err(_) => PackManifest::default(),
            };

            let mut resources = Vec::new();
            let mut files: Vec<_> = fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|ext| ext == "ftl"))
                .collect();
            files.sort();
            for file in files {
                match fs::read_to_string(&file) {
                    Ok(source) => resources.push(Resource {
                        file: file
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        origin: Origin::Pack,
                        source,
                    }),
                    Err(e) => issues.push(issue(
                        &file,
                        PackIssueKind::UnreadableFile,
                        Some(e.to_string()),
                    )),
                }
            }
            if resources.is_empty() {
                issues.push(issue(&dir, PackIssueKind::NoFtlFiles, None));
                continue;
            }

            match self
                .languages
                .iter_mut()
                .find(|l| l.code.eq_ignore_ascii_case(&code) && l.pseudo_of.is_none())
            {
                Some(language) => {
                    if let Some(name) = manifest.name {
                        language.name = Some(name);
                    }
                    if let Some(dir) = manifest.dir {
                        language.dir = dir;
                    }
                    language.resources.extend(resources);
                }
                None => self.languages.push(Language {
                    code,
                    name: manifest.name,
                    dir: manifest.dir.unwrap_or_default(),
                    required: false,
                    pseudo_of: None,
                    resources,
                }),
            }
        }
        issues
    }

    pub fn language(&self, code: &str) -> Option<&Language> {
        self.languages.iter().find(|l| l.code == code)
    }

    /// Codes of selectable, non-pseudo languages.
    pub fn codes(&self) -> Vec<&str> {
        self.languages
            .iter()
            .filter(|l| l.pseudo_of.is_none())
            .map(|l| l.code.as_str())
            .collect()
    }

    /// Languages to look a message up in, most specific first:
    /// `de-AT` → `de-AT`, `de`, `en`. Pseudo-languages resolve to their base.
    pub fn fallback_chain(&self, code: &str) -> Vec<String> {
        let mut chain: Vec<String> = Vec::new();
        let mut push = |c: &str| {
            if self.language(c).is_some() && !chain.iter().any(|x| x == c) {
                chain.push(c.to_owned());
            }
        };
        let base = self
            .language(code)
            .and_then(|l| l.pseudo_of.clone())
            .unwrap_or_else(|| code.to_owned());
        push(&base);
        if let Some((language, _)) = base.split_once('-') {
            push(language);
        }
        push(&self.default_language);
        chain
    }
}

fn issue(path: &Path, kind: PackIssueKind, detail: Option<String>) -> PackIssue {
    PackIssue {
        path: path.display().to_string(),
        kind,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = r#"
default = "en"

[[language]]
code = "en"
name = "English"
required = true

[[language]]
code = "pl"
name = "Polski"
required = true

[[language]]
code = "en-XA"
name = "Pseudo"
pseudo = "en"
"#;

    fn catalog() -> Catalog {
        Catalog::from_parts(
            MANIFEST,
            [
                ("en", "shell.ftl", "hello = Hello\nbye = Bye\n"),
                ("pl", "shell.ftl", "hello = Cześć\n"),
                ("de", "shell.ftl", "hello = Hallo\n"),
            ],
        )
        .unwrap()
    }

    #[test]
    fn builtin_catalog_has_english_and_polish() {
        let catalog = Catalog::builtin().unwrap();
        assert_eq!(catalog.default_language, "en");
        for code in ["en", "pl"] {
            let language = catalog.language(code).unwrap();
            assert!(language.required);
            assert!(!language.resources.is_empty(), "{code} has no files");
        }
    }

    #[test]
    fn only_listed_languages_are_included() {
        let catalog = catalog();
        assert_eq!(catalog.codes(), ["en", "pl"]);
        assert!(catalog.language("de").is_none());
        assert!(catalog.language("en-XA").unwrap().resources.is_empty());
    }

    #[test]
    fn fallback_chain_ends_in_english() {
        let catalog = catalog();
        assert_eq!(catalog.fallback_chain("pl"), ["pl", "en"]);
        assert_eq!(catalog.fallback_chain("en"), ["en"]);
        assert_eq!(catalog.fallback_chain("en-XA"), ["en"]);
        assert_eq!(catalog.fallback_chain("xx"), ["en"]);
    }

    #[test]
    fn packs_add_and_override_languages() {
        let dir = tempfile::tempdir().unwrap();
        let de = dir.path().join("de");
        fs::create_dir(&de).unwrap();
        fs::write(de.join("shell.ftl"), "hello = Hallo\n").unwrap();
        fs::write(de.join("language.toml"), "name = \"Deutsch\"\n").unwrap();
        let pl = dir.path().join("pl");
        fs::create_dir(&pl).unwrap();
        fs::write(pl.join("shell.ftl"), "hello = Witaj\n").unwrap();
        let fr = dir.path().join("fr");
        fs::create_dir(&fr).unwrap();
        fs::write(fr.join("shell.ftl"), "hello = Bonjour\n").unwrap();
        fs::create_dir(dir.path().join("not a code")).unwrap();
        fs::create_dir(dir.path().join("es")).unwrap();

        let mut catalog = catalog();
        let issues = catalog.merge_packs(dir.path());
        let kinds: Vec<_> = issues.iter().map(|i| i.kind).collect();
        assert_eq!(
            kinds,
            [PackIssueKind::NoFtlFiles, PackIssueKind::InvalidFolderName],
            "{issues:?}"
        );

        let de = catalog.language("de").unwrap();
        assert_eq!(de.name.as_deref(), Some("Deutsch"));
        assert!(!de.required);
        assert_eq!(de.resources[0].origin, Origin::Pack);
        assert_eq!(catalog.language("fr").unwrap().name, None);

        let pl = catalog.language("pl").unwrap();
        assert_eq!(pl.resources.len(), 2);
        assert_eq!(pl.resources.last().unwrap().origin, Origin::Pack);
        assert_eq!(catalog.fallback_chain("de"), ["de", "en"]);
    }

    #[test]
    fn missing_translations_folder_is_fine() {
        let mut catalog = catalog();
        assert!(
            catalog
                .merge_packs(Path::new("/nonexistent/lagtrail/translations"))
                .is_empty()
        );
    }
}
