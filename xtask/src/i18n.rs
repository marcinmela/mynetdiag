//! `cargo xtask i18n new` and `cargo xtask i18n check` (DESIGN §4.5).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use lagtrail_i18n::{Entry, LanguagesManifest, analyze, is_valid_code};

/// Result of `i18n check`. Errors fail the command (and CI).
#[derive(Debug, Default)]
pub struct Report {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

impl Report {
    pub fn print(&self) {
        for note in &self.notes {
            println!("{note}");
        }
        for warning in &self.warnings {
            println!("warning: {warning}");
        }
        for error in &self.errors {
            println!("error: {error}");
        }
        println!(
            "i18n check: {} error(s), {} warning(s)",
            self.errors.len(),
            self.warnings.len()
        );
    }
}

/// Messages of one language: id → (file, entry).
type Messages = BTreeMap<String, (String, Entry)>;

/// Source folders scanned for message ids (unused-key check), relative to the repo root.
const SOURCE_DIRS: &[&str] = &["app/ui/src", "app/src-tauri/src", "crates"];
const SOURCE_EXTENSIONS: &[&str] = &["rs", "ts", "tsx"];

/// Checks every language in `locales` against the default language, plus the given
/// translation packs (folders named after a language code).
pub fn check(repo_root: &Path, locales: &Path, packs: &[PathBuf]) -> Report {
    let mut report = Report::default();

    let manifest = match fs::read_to_string(locales.join("languages.toml"))
        .map_err(|e| format!("{}: {e}", locales.join("languages.toml").display()))
        .and_then(|s| LanguagesManifest::parse(&s).map_err(|e| e.0))
    {
        Ok(manifest) => manifest,
        Err(e) => {
            report.errors.push(e);
            return report;
        }
    };

    let default = manifest.default.clone();
    let Some(reference) = load_language(&locales.join(&default), &default, &mut report) else {
        report
            .errors
            .push(format!("default language folder {default}/ is missing"));
        return report;
    };
    let reference_files: BTreeSet<String> = reference.values().map(|(f, _)| f.clone()).collect();
    check_references(&default, &reference, &reference, &mut report);

    // Languages listed in languages.toml must have a folder (except pseudo-languages).
    for entry in &manifest.languages {
        let folder = locales.join(&entry.code);
        match (&entry.pseudo, folder.is_dir()) {
            (None, false) => report.errors.push(format!(
                "languages.toml lists {:?} but {}/ does not exist",
                entry.code, entry.code
            )),
            (Some(_), true) => report.errors.push(format!(
                "{:?} is a pseudo-language and must not have a folder",
                entry.code
            )),
            _ => {}
        }
    }

    for dir in subdirs(locales) {
        let code = file_name(&dir);
        if code == default {
            continue;
        }
        let required = match manifest.entry(&code) {
            Some(entry) => entry.required,
            None => {
                report.warnings.push(format!(
                    "{code}/ has no entry in languages.toml, so the app does not show it"
                ));
                false
            }
        };
        if !is_valid_code(&code) {
            report
                .errors
                .push(format!("{code}/: folder name is not a language code"));
            continue;
        }
        check_language(
            &dir,
            &code,
            required,
            &reference,
            &reference_files,
            &mut report,
        );
    }

    for pack in packs {
        let code = file_name(pack);
        if !is_valid_code(&code) {
            report.errors.push(format!(
                "{}: a translation pack folder must be named after a language code",
                pack.display()
            ));
            continue;
        }
        check_language(
            pack,
            &code,
            false,
            &reference,
            &reference_files,
            &mut report,
        );
    }

    check_unused(repo_root, &reference, &mut report);
    report
}

fn check_language(
    dir: &Path,
    code: &str,
    required: bool,
    reference: &Messages,
    reference_files: &BTreeSet<String>,
    report: &mut Report,
) {
    let Some(messages) = load_language(dir, code, report) else {
        report
            .errors
            .push(format!("{}: cannot read folder", dir.display()));
        return;
    };

    for (file, _) in messages.values() {
        if !reference_files.contains(file) {
            report.errors.push(format!(
                "{code}/{file}: file does not exist in the default language"
            ));
        }
    }

    for (id, (file, entry)) in &messages {
        let at = format!("{code}/{file}:{}", entry.line);
        let Some((_, original)) = reference.get(id) else {
            report.errors.push(format!(
                "{at}: unknown key {id:?} (not in the default language)"
            ));
            continue;
        };
        let extra: Vec<_> = entry.variables.difference(&original.variables).collect();
        if !extra.is_empty() {
            report.errors.push(format!(
                "{at}: {id:?} uses variables that the original does not provide: {}",
                list(extra.iter().map(|v| format!("${v}")))
            ));
        }
        let extra: Vec<_> = entry.attributes.difference(&original.attributes).collect();
        if !extra.is_empty() {
            report.errors.push(format!(
                "{at}: {id:?} has attributes missing in the original: {}",
                list(extra.iter().map(|a| format!(".{a}")))
            ));
        }
        let missing: Vec<_> = original.attributes.difference(&entry.attributes).collect();
        if !missing.is_empty() {
            let message = format!(
                "{at}: {id:?} lacks attributes: {}",
                list(missing.iter().map(|a| format!(".{a}")))
            );
            if required {
                report.errors.push(message);
            } else {
                report.warnings.push(message);
            }
        }
        if original.has_value && !entry.has_value {
            report.errors.push(format!(
                "{at}: {id:?} has no value, but the original has one"
            ));
        }
    }
    check_references(code, &messages, reference, report);

    let total = reference.len();
    let missing: Vec<&String> = reference
        .keys()
        .filter(|id| !messages.contains_key(*id))
        .collect();
    if required {
        for id in &missing {
            let (file, entry) = &reference[*id];
            report.errors.push(format!(
                "{code}: missing message {id:?} (from {file}:{})",
                entry.line
            ));
        }
    }
    let translated = total - missing.len();
    report.notes.push(format!(
        "{code}: {translated}/{total} messages translated ({}%)",
        (translated * 100).checked_div(total).unwrap_or(100)
    ));
}

/// Every referenced message or term must exist in the language or its fallback.
fn check_references(code: &str, messages: &Messages, reference: &Messages, report: &mut Report) {
    for (id, (file, entry)) in messages {
        for target in &entry.references {
            if !messages.contains_key(target) && !reference.contains_key(target) {
                report.errors.push(format!(
                    "{code}/{file}:{}: {id:?} refers to unknown {target:?}",
                    entry.line
                ));
            }
        }
    }
}

/// Default-language messages that no source file mentions as a string literal.
fn check_unused(repo_root: &Path, reference: &Messages, report: &mut Report) {
    let mut sources = String::new();
    for dir in SOURCE_DIRS {
        collect_sources(&repo_root.join(dir), &mut sources);
    }
    if sources.is_empty() {
        return;
    }
    let referenced: BTreeSet<&String> = reference
        .values()
        .flat_map(|(_, entry)| entry.references.iter())
        .collect();
    for (id, (file, entry)) in reference {
        if id.starts_with('-') || referenced.contains(id) {
            continue;
        }
        let used = ['"', '\'', '`']
            .iter()
            .any(|q| sources.contains(&format!("{q}{id}{q}")));
        if !used {
            report.warnings.push(format!(
                "{file}:{}: message {id:?} is not used in the source code",
                entry.line
            ));
        }
    }
}

fn collect_sources(dir: &Path, out: &mut String) {
    for path in subdirs_and_files(dir) {
        let name = file_name(&path);
        if path.is_dir() {
            if !matches!(name.as_str(), "target" | "node_modules" | "dist" | "gen") {
                collect_sources(&path, out);
            }
        } else if path
            .extension()
            .is_some_and(|ext| SOURCE_EXTENSIONS.iter().any(|e| ext == *e))
            && let Ok(text) = fs::read_to_string(&path)
        {
            out.push_str(&text);
            out.push('\n');
        }
    }
}

/// Parses all `.ftl` files of one language. Reports syntax errors and duplicates.
fn load_language(dir: &Path, code: &str, report: &mut Report) -> Option<Messages> {
    if !dir.is_dir() {
        return None;
    }
    let mut messages = Messages::new();
    for path in subdirs_and_files(dir) {
        if path.extension().is_none_or(|ext| ext != "ftl") {
            continue;
        }
        let file = file_name(&path);
        let source = match fs::read_to_string(&path) {
            Ok(source) => source,
            Err(e) => {
                report.errors.push(format!("{code}/{file}: {e}"));
                continue;
            }
        };
        match analyze(&source) {
            Ok(info) => {
                for entry in info.entries {
                    if let Some((other, _)) = messages.get(&entry.id) {
                        report.errors.push(format!(
                            "{code}/{file}:{}: {:?} is already defined in {other}",
                            entry.line, entry.id
                        ));
                        continue;
                    }
                    messages.insert(entry.id.clone(), (file.clone(), entry));
                }
            }
            Err(issues) => {
                for issue in issues {
                    report.errors.push(format!(
                        "{code}/{file}:{}: syntax error: {}",
                        issue.line, issue.message
                    ));
                }
            }
        }
    }
    Some(messages)
}

/// `cargo xtask i18n new <code>`: creates `locales/<code>/` with every default-language
/// file. The English messages are commented out, so the new language starts at 0%
/// and shows English until a message is translated.
pub fn new_language(locales: &Path, code: &str) -> Result<Vec<PathBuf>, String> {
    if !is_valid_code(code) {
        return Err(format!(
            "{code:?} is not a language code (examples: de, pt-BR)"
        ));
    }
    let manifest = fs::read_to_string(locales.join("languages.toml"))
        .map_err(|e| format!("{}: {e}", locales.join("languages.toml").display()))
        .and_then(|s| LanguagesManifest::parse(&s).map_err(|e| e.0))?;
    let target = locales.join(code);
    if target.exists() {
        return Err(format!("{} already exists", target.display()));
    }
    let source_dir = locales.join(&manifest.default);

    let mut created = Vec::new();
    fs::create_dir(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    for path in subdirs_and_files(&source_dir) {
        if path.extension().is_none_or(|ext| ext != "ftl") {
            continue;
        }
        let original = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = file_name(&path);
        let mut text = format!(
            "# {code} translation of {file}, created by `cargo xtask i18n new {code}`.\n\
             # The English originals are commented out below. To translate a message,\n\
             # remove \"# \" from all of its lines and replace the English text.\n\
             # Messages left commented out are shown in English. See docs/TRANSLATING.md.\n\n"
        );
        for line in original.lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                text.push_str(line);
            } else {
                text.push_str("# ");
                text.push_str(line);
            }
            text.push('\n');
        }
        let dest = target.join(&file);
        fs::write(&dest, text).map_err(|e| format!("{}: {e}", dest.display()))?;
        created.push(dest);
    }
    Ok(created)
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    subdirs_and_files(dir)
        .into_iter()
        .filter(|p| p.is_dir())
        .collect()
}

fn subdirs_and_files(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    paths.sort();
    paths
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn list(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = "default = \"en\"\n\
        [[language]]\ncode = \"en\"\nname = \"English\"\nrequired = true\n\
        [[language]]\ncode = \"pl\"\nname = \"Polski\"\nrequired = true\n\
        [[language]]\ncode = \"en-XA\"\nname = \"Pseudo\"\npseudo = \"en\"\n";

    const EN: &str = "-brand = Lagtrail\nhello = Hello { $user }\n    .title = Greeting\nbye = Bye from { -brand }\n";
    const PL: &str = "-brand = Lagtrail\nhello = Cześć { $user }\n    .title = Powitanie\nbye = Pa od { -brand }\n";

    fn setup(pl: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let locales = dir.path().join("locales");
        fs::create_dir_all(locales.join("en")).unwrap();
        fs::create_dir_all(locales.join("pl")).unwrap();
        fs::write(locales.join("languages.toml"), MANIFEST).unwrap();
        fs::write(locales.join("en/main.ftl"), EN).unwrap();
        fs::write(locales.join("pl/main.ftl"), pl).unwrap();
        dir
    }

    fn run(dir: &tempfile::TempDir) -> Report {
        check(dir.path(), &dir.path().join("locales"), &[])
    }

    #[test]
    fn complete_translation_passes() {
        let report = run(&setup(PL));
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    #[test]
    fn missing_key_in_required_language_fails() {
        let report = run(&setup(&PL.replace("bye = Pa od { -brand }\n", "")));
        assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
        assert!(report.errors[0].contains("missing message \"bye\""));
    }

    #[test]
    fn unknown_variable_attribute_and_key_fail() {
        let pl = PL
            .replace("Cześć { $user }", "Cześć { $name }")
            .replace(".title = Powitanie", ".title = Powitanie\n    .extra = X")
            + "nowy = Nie ma w angielskim\n";
        let report = run(&setup(&pl));
        let all = report.errors.join("\n");
        assert!(all.contains("$name"), "{all}");
        assert!(all.contains(".extra"), "{all}");
        assert!(all.contains("unknown key \"nowy\""), "{all}");
    }

    #[test]
    fn syntax_error_fails() {
        let report = run(&setup(&format!("{PL}broken = {{ $x\n")));
        assert!(
            report.errors.iter().any(|e| e.contains("syntax error")),
            "{:?}",
            report.errors
        );
    }

    #[test]
    fn listed_language_without_folder_fails() {
        let dir = setup(PL);
        let manifest = format!("{MANIFEST}[[language]]\ncode = \"de\"\nname = \"Deutsch\"\n");
        fs::write(dir.path().join("locales/languages.toml"), manifest).unwrap();
        assert!(
            run(&dir)
                .errors
                .iter()
                .any(|e| e.contains("de/ does not exist"))
        );
    }

    #[test]
    fn new_language_is_partial_and_passes_the_check() {
        let dir = setup(PL);
        let locales = dir.path().join("locales");
        let created = new_language(&locales, "de").unwrap();
        assert_eq!(created.len(), 1);
        let text = fs::read_to_string(&created[0]).unwrap();
        assert!(text.contains("# hello = Hello { $user }"));
        assert!(text.contains("#     .title = Greeting"));
        assert!(new_language(&locales, "de").is_err(), "must not overwrite");
        assert!(new_language(&locales, "../x").is_err());

        // Not in languages.toml yet: a warning, not an error.
        let report = run(&dir);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("de/ has no entry"))
        );

        let manifest = format!("{MANIFEST}[[language]]\ncode = \"de\"\nname = \"Deutsch\"\n");
        fs::write(locales.join("languages.toml"), manifest).unwrap();
        // Translate one message; the rest stays in English.
        fs::write(
            locales.join("de/main.ftl"),
            "hello = Hallo { $user }\n    .title = Gruß\n",
        )
        .unwrap();
        let report = run(&dir);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(
            report.notes.iter().any(|n| n.starts_with("de: 1/3")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn translation_pack_is_checked() {
        let dir = setup(PL);
        let pack = dir.path().join("de");
        fs::create_dir(&pack).unwrap();
        fs::write(pack.join("main.ftl"), "hello = Hallo { $nutzer }\n").unwrap();
        let report = check(dir.path(), &dir.path().join("locales"), &[pack]);
        assert!(
            report.errors.iter().any(|e| e.contains("$nutzer")),
            "{:?}",
            report.errors
        );
    }

    /// The repository's own translations pass, and removing one Polish key breaks them
    /// (acceptance criterion of S01).
    #[test]
    fn repository_locales_pass_and_a_removed_polish_key_fails() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let locales = root.join("locales");
        let report = check(root, &locales, &[]);
        assert!(report.errors.is_empty(), "{:?}", report.errors);

        let copy = tempfile::tempdir().unwrap();
        copy_dir(&locales, &copy.path().join("locales"));
        let settings = copy.path().join("locales/pl/settings.ftl");
        let text = fs::read_to_string(&settings).unwrap();
        let without = text
            .lines()
            .filter(|l| !l.starts_with("settings-theme-dark ="))
            .collect::<Vec<_>>()
            .join("\n");
        assert_ne!(text.lines().count(), without.lines().count());
        fs::write(&settings, without).unwrap();
        let report = check(copy.path(), &copy.path().join("locales"), &[]);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("pl: missing message \"settings-theme-dark\"")),
            "{:?}",
            report.errors
        );
    }

    fn copy_dir(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for path in subdirs_and_files(from) {
            let dest = to.join(path.file_name().unwrap());
            if path.is_dir() {
                copy_dir(&path, &dest);
            } else {
                fs::copy(&path, &dest).unwrap();
            }
        }
    }
}
