//! The evidence bundle (DESIGN §12.2, ADR 023 §4): a `.zip` with a manifest, the report in
//! every format and, optionally, the raw data, all anonymised as the report was.
//!
//! | Entry              | What                                                         |
//! | ------------------ | ------------------------------------------------------------ |
//! | `manifest.json`    | format, version, app version, when, language, what was anonymised, every other file with its size and SHA-256 |
//! | `report.json`      | the [`Document`]: what an import shows                       |
//! | `report.html`      | the report as a web page                                     |
//! | `report.md`        | the report in Markdown                                       |
//! | `ticket.txt`       | the short text for a support chat                            |
//! | `data/matrix.csv`  | the comparison matrix (experiments)                          |
//! | `data/runs.ndjson` | the runs in S17's NDJSON export format (raw data)            |
//!
//! **Reading is display only.** [`read`] works in memory: it extracts nothing to disk, accepts
//! only the files the manifest lists (with matching size and hash), caps every size, and
//! returns the document. Nothing in a bundle is executed, rendered as HTML or written to the
//! database (DESIGN §15).

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::anonymize::{AnonymizeOptions, IdentifierKind};
use crate::compose::Report;
use crate::document::{DOCUMENT_FORMAT, Document};
use crate::render;

/// The `format` of a manifest.
pub const BUNDLE_FORMAT: &str = "lagtrail-evidence-bundle";
/// The `format` written before the app was renamed from MyNetDiag (ADR 029). Still read.
pub const LEGACY_BUNDLE_FORMAT: &str = "mynetdiag-evidence-bundle";
/// The manifest's version. A reader accepts its own version and older ones.
pub const BUNDLE_VERSION: u32 = 1;

/// Limits for reading a bundle from someone else.
pub const MAX_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 64;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;

/// A file of the bundle, as the manifest lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestFile {
    pub path: String,
    pub size: u64,
    /// Lowercase hex.
    pub sha256: String,
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub format: String,
    pub version: u32,
    pub app: String,
    pub app_version: String,
    /// Unix milliseconds.
    pub created: i64,
    pub language: String,
    pub anonymized: AnonymizeOptions,
    /// How many different values of each class were replaced (never the values).
    #[serde(default)]
    pub replaced: BTreeMap<IdentifierKind, usize>,
    pub files: Vec<ManifestFile>,
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Writes the bundle of a report.
pub fn write(report: &Report, app_version: &str) -> Vec<u8> {
    let doc = &report.document;
    let mut files: Vec<(&str, Vec<u8>)> = vec![
        (
            "report.json",
            serde_json::to_vec_pretty(doc).expect("a document serializes"),
        ),
        ("report.html", render::html(doc).into_bytes()),
        ("report.md", render::markdown(doc).into_bytes()),
        ("ticket.txt", report.ticket.clone().into_bytes()),
    ];
    if let Some(csv) = &report.matrix_csv {
        files.push(("data/matrix.csv", csv.clone().into_bytes()));
    }
    if let Some(ndjson) = &report.runs_ndjson {
        files.push(("data/runs.ndjson", ndjson.clone().into_bytes()));
    }
    let manifest = Manifest {
        format: BUNDLE_FORMAT.into(),
        version: BUNDLE_VERSION,
        app: "Lagtrail".into(),
        app_version: app_version.into(),
        created: doc.generated,
        language: doc.language.clone(),
        anonymized: doc.anonymized,
        replaced: report.replaced.clone(),
        files: files
            .iter()
            .map(|(path, data)| ManifestFile {
                path: (*path).into(),
                size: data.len() as u64,
                sha256: sha256_hex(data),
            })
            .collect(),
    };
    let manifest = serde_json::to_vec_pretty(&manifest).expect("a manifest serializes");

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    // No times, owners or permissions of this computer: the same report gives the same bytes.
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default())
        .unix_permissions(0o644);
    let mut add = |path: &str, data: &[u8]| {
        zip.start_file(path, options).expect("writing to memory");
        zip.write_all(data).expect("writing to memory");
    };
    add("manifest.json", &manifest);
    for (path, data) in &files {
        add(path, data);
    }
    zip.finish().expect("writing to memory").into_inner()
}

/// Why a bundle cannot be opened. `code()` picks the UI's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    TooLarge,
    NotZip(String),
    NoManifest,
    /// The manifest is not one of ours.
    NotABundle,
    /// Made by a newer version of the app.
    Newer {
        version: u32,
    },
    /// A file is missing, too large, or its hash does not match.
    Corrupt(String),
}

impl BundleError {
    pub fn code(&self) -> &'static str {
        match self {
            BundleError::TooLarge => "reports-bundle-too-large",
            BundleError::NotZip(_) | BundleError::NoManifest | BundleError::NotABundle => {
                "reports-bundle-invalid"
            }
            BundleError::Newer { .. } => "reports-bundle-newer",
            BundleError::Corrupt(_) => "reports-bundle-corrupt",
        }
    }
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BundleError::TooLarge => write!(f, "the bundle is too large"),
            BundleError::NotZip(e) => write!(f, "not a zip file: {e}"),
            BundleError::NoManifest => write!(f, "no manifest.json"),
            BundleError::NotABundle => write!(f, "not an evidence bundle"),
            BundleError::Newer { version } => write!(f, "made by a newer version ({version})"),
            BundleError::Corrupt(e) => write!(f, "damaged: {e}"),
        }
    }
}

impl std::error::Error for BundleError {}

/// An opened bundle: what the app shows, read-only.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Imported {
    pub manifest: Manifest,
    pub document: Document,
    pub ticket: Option<String>,
    /// Entries in the zip the manifest does not list: ignored.
    pub ignored: Vec<String>,
}

fn read_entry<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>, BundleError> {
    let entry = archive
        .by_name(name)
        .map_err(|e| BundleError::Corrupt(format!("{name}: {e}")))?;
    if entry.size() > limit {
        return Err(BundleError::Corrupt(format!("{name}: too large")));
    }
    let mut data = Vec::new();
    // `take` guards against a header that lies about the size.
    entry
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| BundleError::Corrupt(format!("{name}: {e}")))?;
    if data.len() as u64 > limit {
        return Err(BundleError::Corrupt(format!("{name}: too large")));
    }
    Ok(data)
}

/// Opens a bundle for display.
pub fn read(bytes: &[u8]) -> Result<Imported, BundleError> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge);
    }
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| BundleError::NotZip(e.to_string()))?;
    if archive.len() > MAX_ENTRIES {
        return Err(BundleError::TooLarge);
    }
    let names: Vec<String> = archive
        .file_names()
        .map(|n| n.map(|n| n.into_owned()))
        .collect::<Result<_, _>>()
        .map_err(|e| BundleError::NotZip(e.to_string()))?;
    if !names.iter().any(|n| n == "manifest.json") {
        return Err(BundleError::NoManifest);
    }
    let manifest = read_entry(&mut archive, "manifest.json", 1024 * 1024)?;
    let value: serde_json::Value =
        serde_json::from_slice(&manifest).map_err(|_| BundleError::NotABundle)?;
    let format = value.get("format").and_then(|f| f.as_str());
    if format != Some(BUNDLE_FORMAT) && format != Some(LEGACY_BUNDLE_FORMAT) {
        return Err(BundleError::NotABundle);
    }
    match value.get("version").and_then(serde_json::Value::as_u64) {
        Some(v) if v > u64::from(BUNDLE_VERSION) => {
            return Err(BundleError::Newer {
                version: u32::try_from(v).unwrap_or(u32::MAX),
            });
        }
        Some(_) => {}
        None => return Err(BundleError::NotABundle),
    }
    let manifest: Manifest =
        serde_json::from_value(value).map_err(|e| BundleError::Corrupt(e.to_string()))?;

    let mut total = 0u64;
    let mut contents: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for file in &manifest.files {
        if file.path == "manifest.json"
            || file.path.starts_with('/')
            || file.path.split('/').any(|p| p == ".." || p.is_empty())
            || contents.contains_key(&file.path)
        {
            return Err(BundleError::Corrupt(format!("bad path {}", file.path)));
        }
        if file.size > MAX_ENTRY_BYTES {
            return Err(BundleError::Corrupt(format!("{}: too large", file.path)));
        }
        total += file.size;
        if total > MAX_TOTAL_BYTES {
            return Err(BundleError::TooLarge);
        }
        let data = read_entry(&mut archive, &file.path, file.size)?;
        if data.len() as u64 != file.size || sha256_hex(&data) != file.sha256 {
            return Err(BundleError::Corrupt(format!(
                "{}: does not match the manifest",
                file.path
            )));
        }
        contents.insert(file.path.clone(), data);
    }
    let report = contents
        .get("report.json")
        .ok_or_else(|| BundleError::Corrupt("no report.json".into()))?;
    let raw: serde_json::Value =
        serde_json::from_slice(report).map_err(|e| BundleError::Corrupt(e.to_string()))?;
    let format = raw.get("format").and_then(serde_json::Value::as_u64);
    if format.is_some_and(|f| f > u64::from(DOCUMENT_FORMAT)) {
        return Err(BundleError::Newer {
            version: u32::try_from(format.unwrap_or(0)).unwrap_or(u32::MAX),
        });
    }
    let document: Document =
        serde_json::from_value(raw).map_err(|e| BundleError::Corrupt(e.to_string()))?;
    let ticket = contents
        .get("ticket.txt")
        .map(|t| String::from_utf8_lossy(t).into_owned());
    let ignored = names
        .into_iter()
        .filter(|n| n != "manifest.json" && !contents.contains_key(n))
        .collect();
    Ok(Imported {
        manifest,
        document,
        ticket,
        ignored,
    })
}
