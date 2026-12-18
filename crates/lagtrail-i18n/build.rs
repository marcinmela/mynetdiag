//! Embeds the repository's `locales/` folder into the crate.
//!
//! The list of languages is not written anywhere in code: every `locales/<code>/*.ftl`
//! file found here is embedded, together with `locales/languages.toml`. Adding a
//! language therefore needs no code change, only a rebuild.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    // No `canonicalize()`: on Windows it returns `\\?\` paths. A plain joined path works
    // everywhere.
    let locales = manifest_dir.join("..").join("..").join("locales");
    assert!(
        locales.join("languages.toml").is_file(),
        "{} has no languages.toml",
        locales.display()
    );

    // A directory makes Cargo rescan everything below it, so a new `de/` folder
    // or an edited `.ftl` file triggers a rebuild.
    println!("cargo:rerun-if-changed={}", locales.display());

    let mut files: Vec<(String, String, PathBuf)> = Vec::new();
    for lang_dir in sorted_entries(&locales) {
        if !lang_dir.is_dir() {
            continue;
        }
        let code = file_name(&lang_dir);
        for file in sorted_entries(&lang_dir) {
            if file.extension().is_some_and(|ext| ext == "ftl") {
                files.push((code.clone(), file_name(&file), file));
            }
        }
    }

    let mut out = String::new();
    writeln!(
        out,
        "/// Contents of `locales/languages.toml`.\npub static LANGUAGES_TOML: &str = include_str!({:?});",
        locales.join("languages.toml").display().to_string()
    )
    .unwrap();
    out.push_str("/// `(language code, file name, contents)` for every embedded `.ftl` file.\n");
    out.push_str("pub static FILES: &[(&str, &str, &str)] = &[\n");
    for (code, name, path) in &files {
        writeln!(
            out,
            "    ({code:?}, {name:?}, include_str!({:?})),",
            path.display().to_string()
        )
        .unwrap();
    }
    out.push_str("];\n");

    let dest = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("embedded.rs");
    fs::write(dest, out).expect("write embedded.rs");
}

fn sorted_entries(dir: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    entries.sort();
    entries
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .expect("file name")
        .to_string_lossy()
        .into_owned()
}
