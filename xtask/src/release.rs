//! Release helpers for `.github/workflows/release.yml` (S25, ADR 028):
//!
//! - `version <tag>`: the tag must name the version in `Cargo.toml`, `package.json` and
//!   `tauri.conf.json`; prints `version=…` and `prerelease=…` for `$GITHUB_OUTPUT`;
//! - `manifest <dir>`: the Tauri updater's static manifest (`latest.json`) from the signed update
//!   bundles in `<dir>`;
//! - `checksums <dir>`: `SHA256SUMS` over every file in `<dir>`;
//! - `channel`: the newer of a channel's current manifest and a new one (the beta channel).
//!
//! Nothing here signs anything: the Tauri CLI writes the `.sig` files with the updater key, and
//! this only copies them into the manifest.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use semver::Version;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const USAGE: &str = "\
  cargo xtask release version <tag> [--github-output <file>]
                                          Check that the tag (v1.2.3[-beta.1]) names the app's version
  cargo xtask release manifest <dir> --tag <tag> --repo <owner/name> --pub-date <RFC 3339> [--out <file>]
                                          Write the updater manifest from the signed bundles in <dir>
  cargo xtask release checksums <dir> [--out <file>]
                                          Write SHA256SUMS for every file in <dir>
  cargo xtask release channel --new <manifest> [--current <manifest>] --out <file>
                                          Keep the newer of two manifests (beta channel)
";

/// Updater targets (`{os}-{arch}[-{installer}]`, tauri-plugin-updater) served by one bundle,
/// chosen by the bundle's file name. Both macOS architectures use the universal bundle. Linux
/// updates itself only as an AppImage; `.deb` and `.rpm` follow the package manager (ADR 028).
const TARGETS: &[(&str, &[&str])] = &[
    (
        ".app.tar.gz",
        &[
            "darwin-aarch64",
            "darwin-aarch64-app",
            "darwin-x86_64",
            "darwin-x86_64-app",
        ],
    ),
    ("-setup.exe", &["windows-x86_64", "windows-x86_64-nsis"]),
    (".msi", &["windows-x86_64-msi"]),
    (".AppImage", &["linux-x86_64", "linux-x86_64-appimage"]),
];

/// The file names the release workflow gives the updater bundles (it renames macOS's
/// `Lagtrail.app.tar.gz`, which carries no version).
pub fn targets_for(file: &str) -> Option<&'static [&'static str]> {
    TARGETS
        .iter()
        .find(|(suffix, _)| file.ends_with(suffix))
        .map(|(_, targets)| *targets)
}

pub fn run(args: &[&str], root: &Path) -> Result<(), String> {
    match args {
        ["version", rest @ ..] => {
            let (positional, options) = split(rest, &["--github-output"])?;
            let [tag] = positional.as_slice() else {
                return Err("release version needs exactly one tag".into());
            };
            let info = check_version(root, tag)?;
            let lines = format!("version={}\nprerelease={}\n", info.version, info.prerelease);
            print!("{lines}");
            if let Some(file) = options.get("--github-output") {
                append(Path::new(file), &lines)?;
            }
            Ok(())
        }
        ["manifest", rest @ ..] => {
            let (positional, options) = split(rest, &["--tag", "--repo", "--pub-date", "--out"])?;
            let [dir] = positional.as_slice() else {
                return Err("release manifest needs exactly one folder".into());
            };
            let need = |key: &str| {
                options
                    .get(key)
                    .cloned()
                    .ok_or_else(|| format!("release manifest needs {key}"))
            };
            let manifest = manifest(
                Path::new(dir),
                &need("--tag")?,
                &need("--repo")?,
                &need("--pub-date")?,
            )?;
            let text = to_pretty(&manifest);
            write_or_print(options.get("--out"), &text)
        }
        ["checksums", rest @ ..] => {
            let (positional, options) = split(rest, &["--out"])?;
            let [dir] = positional.as_slice() else {
                return Err("release checksums needs exactly one folder".into());
            };
            let out = options.get("--out").map(PathBuf::from);
            let text = checksums(Path::new(dir), out.as_deref())?;
            write_or_print(options.get("--out"), &text)
        }
        ["channel", rest @ ..] => {
            let (positional, options) = split(rest, &["--new", "--current", "--out"])?;
            if !positional.is_empty() {
                return Err("release channel takes only options".into());
            }
            let new = options.get("--new").ok_or("release channel needs --new")?;
            let out = options.get("--out").ok_or("release channel needs --out")?;
            let new: Value = read_json(Path::new(new))?;
            // A missing or broken current manifest is replaced (the first release of a channel).
            let current = options
                .get("--current")
                .and_then(|file| read_json(Path::new(file)).ok());
            let (chosen, changed) = newer(current, new)?;
            write_or_print(Some(out), &to_pretty(&chosen))?;
            println!("{}", if changed { "updated" } else { "kept" });
            Ok(())
        }
        _ => Err("unknown release command".into()),
    }
}

/// The version a release tag names.
#[derive(Debug, PartialEq, Eq)]
pub struct TagInfo {
    pub version: String,
    pub prerelease: bool,
}

/// `v1.2.3` or `v1.2.3-beta.1`, and the same version in every manifest of the app.
pub fn check_version(root: &Path, tag: &str) -> Result<TagInfo, String> {
    let text = tag
        .strip_prefix('v')
        .ok_or_else(|| format!("tag {tag:?} must start with v"))?;
    let version = Version::parse(text).map_err(|e| format!("tag {tag:?} is not v<semver>: {e}"))?;
    if !version.build.is_empty() {
        return Err(format!("tag {tag:?}: build metadata (+…) is not used"));
    }
    let found = [
        (
            "Cargo.toml",
            cargo_version(&read(&root.join("Cargo.toml"))?),
        ),
        (
            "package.json",
            json_version(&read_json(&root.join("package.json"))?),
        ),
        (
            "app/src-tauri/tauri.conf.json",
            json_version(&read_json(&root.join("app/src-tauri/tauri.conf.json"))?),
        ),
    ];
    let mismatches: Vec<String> = found
        .iter()
        .filter(|(_, v)| v.as_deref() != Some(text))
        .map(|(file, v)| format!("{file} has {}", v.as_deref().unwrap_or("no version")))
        .collect();
    if !mismatches.is_empty() {
        return Err(format!(
            "tag {tag} does not match the app's version: {} (docs/RELEASING.md, step 1)",
            mismatches.join(", ")
        ));
    }
    Ok(TagInfo {
        version: text.to_owned(),
        prerelease: !version.pre.is_empty(),
    })
}

/// `version = "…"` in `[workspace.package]`.
fn cargo_version(text: &str) -> Option<String> {
    let mut in_section = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_section = line == "[workspace.package]";
        } else if in_section && let Some(rest) = line.strip_prefix("version") {
            let value = rest.trim_start().strip_prefix('=')?.trim();
            return Some(value.trim_matches('"').to_owned());
        }
    }
    None
}

fn json_version(value: &Value) -> Option<String> {
    value.get("version")?.as_str().map(str::to_owned)
}

/// The static updater manifest: every signed update bundle in `dir` (a bundle with a `.sig`
/// next to it), under the targets it serves, with its download address in the tag's release.
pub fn manifest(dir: &Path, tag: &str, repo: &str, pub_date: &str) -> Result<Value, String> {
    let version = tag
        .strip_prefix('v')
        .and_then(|v| Version::parse(v).ok())
        .ok_or_else(|| format!("tag {tag:?} is not v<semver>"))?;
    if !is_rfc3339_utc(pub_date) {
        return Err(format!(
            "--pub-date {pub_date:?} must look like 2026-12-18T10:00:00Z"
        ));
    }
    if repo.split('/').count() != 2 || repo.contains(char::is_whitespace) {
        return Err(format!("--repo {repo:?} must be owner/name"));
    }
    let mut platforms = BTreeMap::new();
    for file in files(dir)? {
        let Some(targets) = targets_for(&file) else {
            continue;
        };
        let sig = dir.join(format!("{file}.sig"));
        let Ok(signature) = std::fs::read_to_string(&sig) else {
            continue;
        };
        let signature = signature.trim().to_owned();
        if signature.is_empty() {
            return Err(format!("{} is empty", sig.display()));
        }
        let url = format!("https://github.com/{repo}/releases/download/{tag}/{file}");
        for target in targets {
            if platforms.contains_key(*target) {
                return Err(format!("two bundles for {target} in {}", dir.display()));
            }
            platforms.insert(
                (*target).to_owned(),
                json!({ "signature": signature, "url": url }),
            );
        }
    }
    if platforms.is_empty() {
        return Err(format!(
            "no signed update bundles (*.app.tar.gz, *-setup.exe, *.msi, *.AppImage with .sig) in {}",
            dir.display()
        ));
    }
    Ok(json!({
        "version": version.to_string(),
        "notes": format!("https://github.com/{repo}/releases/tag/{tag}"),
        "pub_date": pub_date,
        "platforms": platforms,
    }))
}

/// `YYYY-MM-DDTHH:MM:SSZ`, as `date -u +%Y-%m-%dT%H:%M:%SZ` prints it.
fn is_rfc3339_utc(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// `SHA256SUMS` (`sha256sum -c` format) over the files in `dir`, by name; `skip` (the output
/// file itself, when it is written into `dir`) is left out.
pub fn checksums(dir: &Path, skip: Option<&Path>) -> Result<String, String> {
    let skip = skip.and_then(Path::file_name);
    let mut out = String::new();
    for file in files(dir)? {
        if skip == Some(std::ffi::OsStr::new(&file)) {
            continue;
        }
        let bytes = std::fs::read(dir.join(&file)).map_err(|e| format!("{file}: {e}"))?;
        let digest = Sha256::digest(&bytes);
        for byte in digest.iter() {
            let _ = write!(out, "{byte:02x}");
        }
        let _ = writeln!(out, "  {file}");
    }
    if out.is_empty() {
        return Err(format!("no files in {}", dir.display()));
    }
    Ok(out)
}

/// The newer of a channel's current manifest and a new one, and whether it changed.
pub fn newer(current: Option<Value>, new: Value) -> Result<(Value, bool), String> {
    let version = |m: &Value| {
        m.get("version")
            .and_then(Value::as_str)
            .and_then(|v| Version::parse(v.trim_start_matches('v')).ok())
    };
    let new_version = version(&new).ok_or("the new manifest has no semver version")?;
    match current.as_ref().and_then(|c| version(c).map(|v| (c, v))) {
        Some((current, current_version)) if current_version.cmp(&new_version) != Ordering::Less => {
            Ok((current.clone(), false))
        }
        _ => Ok((new, true)),
    }
}

/// Regular files in `dir` (not recursive), sorted by name.
fn files(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_type().map_err(|e| e.to_string())?.is_file() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Positional arguments and `--option value` pairs, with only `known` options allowed.
fn split<'a>(
    args: &[&'a str],
    known: &[&str],
) -> Result<(Vec<&'a str>, BTreeMap<String, String>), String> {
    let mut positional = Vec::new();
    let mut options = BTreeMap::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg.starts_with("--") {
            if !known.contains(arg) {
                return Err(format!("unknown option {arg}"));
            }
            let value = iter.next().ok_or_else(|| format!("{arg} needs a value"))?;
            options.insert((*arg).to_owned(), (*value).to_owned());
        } else {
            positional.push(*arg);
        }
    }
    Ok((positional, options))
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_json(path: &Path) -> Result<Value, String> {
    serde_json::from_str(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

fn to_pretty(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("JSON values serialize");
    text.push('\n');
    text
}

fn write_or_print(out: Option<&String>, text: &str) -> Result<(), String> {
    match out {
        Some(file) => std::fs::write(file, text).map_err(|e| format!("{file}: {e}")),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

fn append(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "example/lagtrail";

    fn write(dir: &Path, name: &str, text: &str) {
        std::fs::write(dir.join(name), text).unwrap();
    }

    fn app_root(cargo: &str, package: &str, tauri: &str) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("app/src-tauri")).unwrap();
        write(
            root.path(),
            "Cargo.toml",
            &format!(
                "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"{cargo}\"\nedition = \"2024\"\n\n[profile.release]\nlto = true\n"
            ),
        );
        write(
            root.path(),
            "package.json",
            &format!("{{\"name\": \"x\", \"version\": \"{package}\"}}"),
        );
        write(
            &root.path().join("app/src-tauri"),
            "tauri.conf.json",
            &format!("{{\"productName\": \"X\", \"version\": \"{tauri}\"}}"),
        );
        root
    }

    #[test]
    fn a_tag_must_match_every_manifest() {
        let root = app_root("1.2.0", "1.2.0", "1.2.0");
        assert_eq!(
            check_version(root.path(), "v1.2.0").unwrap(),
            TagInfo {
                version: "1.2.0".into(),
                prerelease: false
            }
        );
        let err = check_version(root.path(), "v1.3.0").unwrap_err();
        assert!(err.contains("Cargo.toml has 1.2.0"), "{err}");
        assert!(err.contains("package.json has 1.2.0"), "{err}");

        let root = app_root("1.3.0-beta.2", "1.3.0-beta.2", "1.3.0-beta.1");
        let err = check_version(root.path(), "v1.3.0-beta.2").unwrap_err();
        assert!(err.contains("tauri.conf.json has 1.3.0-beta.1"), "{err}");
        assert!(!err.contains("Cargo.toml"), "{err}");
    }

    #[test]
    fn a_prerelease_tag_is_a_prerelease() {
        let root = app_root("1.3.0-beta.1", "1.3.0-beta.1", "1.3.0-beta.1");
        assert!(
            check_version(root.path(), "v1.3.0-beta.1")
                .unwrap()
                .prerelease
        );
    }

    #[test]
    fn malformed_tags_are_refused() {
        let root = app_root("1.2.0", "1.2.0", "1.2.0");
        for tag in ["1.2.0", "v1.2", "release-1.2.0", "v1.2.0+build.5"] {
            assert!(check_version(root.path(), tag).is_err(), "{tag}");
        }
    }

    #[test]
    fn the_repository_version_is_read_from_the_workspace_section() {
        assert_eq!(
            cargo_version(
                "[package]\nversion = \"9.9.9\"\n[workspace.package]\nversion = \"0.1.0\"\n"
            ),
            Some("0.1.0".into())
        );
        assert_eq!(cargo_version("[package]\nversion = \"9.9.9\"\n"), None);
        // The real repository: the tag check in CI reads these three files.
        let real = super::super::repo_root();
        let version = cargo_version(&read(&real.join("Cargo.toml")).unwrap()).unwrap();
        assert!(check_version(&real, &format!("v{version}")).is_ok());
    }

    /// A release folder as the workflow stages it, with fake bundles and signatures.
    fn release_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (file, sig) in [
            (
                "Lagtrail_1.3.0-beta.1_universal.app.tar.gz",
                Some("c2lnLW1hYw=="),
            ),
            (
                "Lagtrail_1.3.0-beta.1_x64-setup.exe",
                Some("c2lnLW5zaXM=\n"),
            ),
            (
                "Lagtrail_1.3.0-beta.1_amd64.AppImage",
                Some("c2lnLWFwcGltYWdl"),
            ),
            ("Lagtrail_1.3.0-beta.1_amd64.deb", Some("c2lnLWRlYg==")),
            ("Lagtrail_1.3.0-beta.1_universal.dmg", None),
        ] {
            write(dir.path(), file, "bundle");
            if let Some(sig) = sig {
                write(dir.path(), &format!("{file}.sig"), sig);
            }
        }
        dir
    }

    #[test]
    fn the_manifest_lists_every_signed_update_bundle() {
        let dir = release_dir();
        let m = manifest(dir.path(), "v1.3.0-beta.1", REPO, "2026-12-18T10:00:00Z").unwrap();
        assert_eq!(m["version"], "1.3.0-beta.1");
        assert_eq!(m["pub_date"], "2026-12-18T10:00:00Z");
        assert_eq!(
            m["notes"],
            "https://github.com/example/lagtrail/releases/tag/v1.3.0-beta.1"
        );
        let platforms = m["platforms"].as_object().unwrap();
        let keys: Vec<&str> = platforms.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "darwin-aarch64",
                "darwin-aarch64-app",
                "darwin-x86_64",
                "darwin-x86_64-app",
                "linux-x86_64",
                "linux-x86_64-appimage",
                "windows-x86_64",
                "windows-x86_64-nsis",
            ]
        );
        assert_eq!(
            platforms["darwin-x86_64"]["url"],
            "https://github.com/example/lagtrail/releases/download/v1.3.0-beta.1/Lagtrail_1.3.0-beta.1_universal.app.tar.gz"
        );
        assert_eq!(platforms["windows-x86_64"]["signature"], "c2lnLW5zaXM=");
        // A .deb follows the package manager; the .dmg is not an update bundle.
        let text = m.to_string();
        assert!(!text.contains(".deb") && !text.contains(".dmg"), "{text}");
    }

    #[test]
    fn the_manifest_matches_the_shared_fixture() {
        // The app's tests read the same file with tauri-plugin-updater (app/src-tauri/src/updates.rs).
        let dir = release_dir();
        let m = manifest(dir.path(), "v1.3.0-beta.1", REPO, "2026-12-18T10:00:00Z").unwrap();
        let fixture =
            read_json(&super::super::repo_root().join("fixtures/updater/latest.json")).unwrap();
        assert_eq!(m, fixture);
    }

    #[test]
    fn a_manifest_needs_signed_bundles_and_valid_inputs() {
        let empty = tempfile::tempdir().unwrap();
        write(empty.path(), "Lagtrail_1.0.0_universal.dmg", "x");
        assert!(
            manifest(empty.path(), "v1.0.0", REPO, "2026-12-18T10:00:00Z")
                .unwrap_err()
                .contains("no signed update bundles")
        );
        let dir = release_dir();
        assert!(manifest(dir.path(), "1.0.0", REPO, "2026-12-18T10:00:00Z").is_err());
        assert!(manifest(dir.path(), "v1.0.0", REPO, "2026-12-18").is_err());
        assert!(manifest(dir.path(), "v1.0.0", "noslash", "2026-12-18T10:00:00Z").is_err());
        // Two bundles for one target: the staging went wrong.
        write(dir.path(), "Other_x64-setup.exe", "x");
        write(dir.path(), "Other_x64-setup.exe.sig", "c2ln");
        assert!(
            manifest(dir.path(), "v1.0.0", REPO, "2026-12-18T10:00:00Z")
                .unwrap_err()
                .contains("two bundles")
        );
        // An empty signature is an error, not a silent skip.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "A.msi", "x");
        write(dir.path(), "A.msi.sig", "\n");
        assert!(
            manifest(dir.path(), "v1.0.0", REPO, "2026-12-18T10:00:00Z")
                .unwrap_err()
                .contains("is empty")
        );
    }

    #[test]
    fn checksums_cover_every_file_but_the_output() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "b.txt", "abc");
        write(dir.path(), "a.txt", "");
        write(dir.path(), "SHA256SUMS", "old");
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let text = checksums(dir.path(), Some(&dir.path().join("SHA256SUMS"))).unwrap();
        assert_eq!(
            text,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.txt\n\
             ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  b.txt\n"
        );
        assert!(checksums(tempfile::tempdir().unwrap().path(), None).is_err());
    }

    #[test]
    fn a_channel_keeps_the_newer_manifest() {
        let m = |v: &str| json!({ "version": v, "platforms": {} });
        assert_eq!(newer(None, m("1.0.0")).unwrap(), (m("1.0.0"), true));
        assert_eq!(
            newer(Some(m("1.0.0")), m("1.1.0-beta.1")).unwrap(),
            (m("1.1.0-beta.1"), true)
        );
        // A stable release after its betas replaces them; an older one does not.
        assert_eq!(
            newer(Some(m("1.1.0-beta.2")), m("1.1.0")).unwrap(),
            (m("1.1.0"), true)
        );
        assert_eq!(
            newer(Some(m("1.1.0")), m("1.0.5")).unwrap(),
            (m("1.1.0"), false)
        );
        assert_eq!(
            newer(Some(m("1.1.0")), m("1.1.0")).unwrap(),
            (m("1.1.0"), false)
        );
        // A broken current manifest is replaced; a broken new one is an error.
        assert_eq!(
            newer(Some(json!({"x": 1})), m("1.0.0")).unwrap(),
            (m("1.0.0"), true)
        );
        assert!(newer(None, json!({"version": "one"})).is_err());
    }

    #[test]
    fn the_command_line_writes_files() {
        let dir = release_dir();
        let out = tempfile::tempdir().unwrap();
        let manifest_file = out.path().join("latest.json");
        let m = manifest_file.to_str().unwrap();
        run(
            &[
                "manifest",
                dir.path().to_str().unwrap(),
                "--tag",
                "v1.3.0-beta.1",
                "--repo",
                REPO,
                "--pub-date",
                "2026-12-18T10:00:00Z",
                "--out",
                m,
            ],
            Path::new("."),
        )
        .unwrap();
        let beta = out.path().join("beta.json");
        run(
            &[
                "channel",
                "--new",
                m,
                "--current",
                "/nonexistent.json",
                "--out",
                beta.to_str().unwrap(),
            ],
            Path::new("."),
        )
        .unwrap();
        assert_eq!(
            read_json(&beta).unwrap(),
            read_json(&manifest_file).unwrap()
        );
        assert!(run(&["manifest", "x", "--bogus", "1"], Path::new(".")).is_err());
        assert!(run(&["unknown"], Path::new(".")).is_err());
    }
}
