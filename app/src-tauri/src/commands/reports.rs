//! Commands of the Reports tab (`app/ui/src/tabs/reports/`; DESIGN §13, §12.2; ADR 023): the
//! report for the internet provider, the evidence bundle and opening a bundle from someone else.
//!
//! - `reports_preview` builds the report of a stored run, an experiment or the demo, in the
//!   chosen language and with the chosen anonymisation, and returns the document and the ticket
//!   text ("Copy report text").
//! - `reports_save` writes it as PDF, HTML, Markdown or an evidence bundle (`.zip`), to a file
//!   the user picks in the system's save dialog.
//! - `reports_import` opens a bundle the user picks, read-only and in memory: it is shown, never
//!   written to the database.
//!
//! Everything is built in `lagtrail-report`; this module only loads runs and talks to the
//! dialogs.

use std::path::PathBuf;
use std::time::SystemTime;

use lagtrail_diagnosis::experiments::Change;
use lagtrail_diagnosis::fixture;
use lagtrail_i18n::{Catalog, TRANSLATIONS_DIR_NAME};
use lagtrail_report::bundle::{self, Imported, MAX_BUNDLE_BYTES};
use lagtrail_report::{
    AnonymizeOptions, Document, Report, ReportOptions, Source, SourceRun, build, render,
};
use lagtrail_store::{ExperimentId, RunId};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, Runtime};
use tauri_plugin_dialog::DialogExt;

use super::comparisons::view::parse_change;
use super::i18n::builtin;
use super::{CommandError, CommandResult};
use crate::scan::RunDetail;
use crate::scan::persist::unix_ms;
use crate::state::AppState;

/// What the report is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ReportSource {
    Experiment {
        id: ExperimentId,
    },
    Run {
        id: RunId,
    },
    /// The original session's five runs (synthetic, ADR 021).
    Demo,
}

/// The report the user asked for.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRequest {
    pub source: ReportSource,
    pub language: String,
    pub anonymize: AnonymizeOptions,
    pub raw_data: bool,
    /// The computer's offset from UTC (the UI knows it), minutes east.
    pub utc_offset_minutes: i32,
}

/// The preview: the document as the renderers see it, and the ticket text.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportView {
    pub document: Document,
    pub ticket: String,
}

/// A file format of `reports_save`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SaveFormat {
    Pdf,
    Html,
    Markdown,
    Bundle,
}

impl SaveFormat {
    fn extension(self) -> &'static str {
        match self {
            SaveFormat::Pdf => "pdf",
            SaveFormat::Html => "html",
            SaveFormat::Markdown => "md",
            SaveFormat::Bundle => "zip",
        }
    }

    fn stem(self) -> &'static str {
        match self {
            SaveFormat::Bundle => "lagtrail-evidence",
            _ => "lagtrail-report",
        }
    }
}

/// An opened bundle, as the tab shows it.
pub type ImportedView = Imported;

fn storage(e: impl ToString) -> CommandError {
    CommandError::with_detail("storage-failed", e)
}

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Built-in languages and the user's translation packs, as the UI has them.
fn catalog<R: Runtime>(app: &AppHandle<R>) -> Catalog {
    let mut catalog = builtin().clone();
    if let Ok(dir) = app.path().app_data_dir() {
        let _ = catalog.merge_packs(&dir.join(TRANSLATIONS_DIR_NAME));
    }
    catalog
}

fn source_run(change: Change, detail: RunDetail) -> SourceRun {
    SourceRun {
        change,
        started: detail.summary.started,
        duration_ms: detail.summary.duration_ms,
        report: detail.report,
        findings: detail.findings,
        main: detail.main,
    }
}

/// The runs of a source, from the database (or the fixture for the demo).
fn load(state: &AppState, source: ReportSource) -> CommandResult<Source> {
    match source {
        ReportSource::Demo => Ok(Source::from_experiment(&fixture::original_experiment())),
        ReportSource::Run { id } => {
            let detail = state
                .scans
                .run(id)
                .map_err(storage)?
                .ok_or_else(|| CommandError::new("reports-not-found"))?;
            Ok(Source::single(source_run(Change::Baseline, detail)))
        }
        ReportSource::Experiment { id } => {
            let (row, rows) = {
                let db = state.db.lock();
                let row = db
                    .experiment(id)
                    .map_err(storage)?
                    .ok_or_else(|| CommandError::new("reports-not-found"))?;
                (row, db.experiment_runs(id).map_err(storage)?)
            };
            let mut runs = Vec::new();
            for r in rows {
                if let Some(detail) = state.scans.run(r.run_id).map_err(storage)? {
                    runs.push(source_run(parse_change(r.label.as_deref()), detail));
                }
            }
            if runs.is_empty() {
                return Err(CommandError::new("reports-empty"));
            }
            Ok(Source {
                name: row.name,
                runs,
            })
        }
    }
}

fn make(state: &AppState, catalog: &Catalog, request: &ReportRequest) -> CommandResult<Report> {
    let source = load(state, request.source)?;
    let language = if catalog.language(&request.language).is_some() {
        request.language.clone()
    } else {
        catalog.default_language.clone()
    };
    let options = ReportOptions {
        language,
        anonymize: request.anonymize,
        raw_data: request.raw_data,
        generated: unix_ms(SystemTime::now()),
        utc_offset_minutes: request.utc_offset_minutes.clamp(-14 * 60, 14 * 60),
        app_version: APP_VERSION.into(),
    };
    Ok(build(&source, &options, catalog))
}

/// Builds the report for the preview and "Copy report text".
#[tauri::command]
pub async fn reports_preview(app: AppHandle, request: ReportRequest) -> CommandResult<ReportView> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let report = make(&state, &catalog(&app), &request)?;
        Ok(ReportView {
            document: report.document,
            ticket: report.ticket,
        })
    })
    .await
    .map_err(|e| CommandError::with_detail("internal", e))?
}

fn file_bytes(report: &Report, format: SaveFormat) -> CommandResult<Vec<u8>> {
    Ok(match format {
        SaveFormat::Pdf => lagtrail_report::pdf::pdf(&report.document)
            .map_err(|e| CommandError::with_detail("reports-pdf-failed", e))?,
        SaveFormat::Html => render::html(&report.document).into_bytes(),
        SaveFormat::Markdown => render::markdown(&report.document).into_bytes(),
        SaveFormat::Bundle => bundle::write(report, APP_VERSION),
    })
}

/// The file name offered in the save dialog: `lagtrail-report-2026-12-15.pdf`.
fn default_name(format: SaveFormat, report: &Report, offset: i32) -> String {
    let date = lagtrail_report::time::date(report.document.generated, offset);
    format!("{}-{date}.{}", format.stem(), format.extension())
}

/// Saves the report in `format` where the user chooses. The file's name, or `None` when the
/// dialog was cancelled.
#[tauri::command]
pub async fn reports_save(
    app: AppHandle,
    request: ReportRequest,
    format: SaveFormat,
) -> CommandResult<Option<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let report = make(&state, &catalog(&app), &request)?;
        let bytes = file_bytes(&report, format)?;
        let mut dialog = app
            .dialog()
            .file()
            .set_file_name(default_name(format, &report, request.utc_offset_minutes))
            .add_filter(format.extension(), &[format.extension()]);
        if let Ok(dir) = app.path().download_dir() {
            dialog = dialog.set_directory(dir);
        }
        let Some(path) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let path: PathBuf = path
            .into_path()
            .map_err(|e| CommandError::with_detail("reports-write-failed", e))?;
        std::fs::write(&path, bytes)
            .map_err(|e| CommandError::with_detail("reports-write-failed", e))?;
        Ok(Some(
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ))
    })
    .await
    .map_err(|e| CommandError::with_detail("internal", e))?
}

/// Reads a bundle file (size-capped).
fn read_bundle_file(path: &std::path::Path) -> CommandResult<Imported> {
    let size = std::fs::metadata(path)
        .map_err(|e| CommandError::with_detail("reports-read-failed", e))?
        .len();
    if size > MAX_BUNDLE_BYTES as u64 {
        return Err(CommandError::new("reports-bundle-too-large"));
    }
    let bytes =
        std::fs::read(path).map_err(|e| CommandError::with_detail("reports-read-failed", e))?;
    bundle::read(&bytes).map_err(|e| CommandError::with_detail(e.code(), e))
}

/// Opens an evidence bundle the user picks, for display only. `None` when the dialog was
/// cancelled.
#[tauri::command]
pub async fn reports_import(app: AppHandle) -> CommandResult<Option<ImportedView>> {
    tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = app
            .dialog()
            .file()
            .add_filter("zip", &["zip"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let path = path
            .into_path()
            .map_err(|e| CommandError::with_detail("reports-read-failed", e))?;
        read_bundle_file(&path).map(Some)
    })
    .await
    .map_err(|e| CommandError::with_detail("internal", e))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_contract() {
        let r: ReportRequest = serde_json::from_value(serde_json::json!({
            "source": {"kind": "experiment", "id": 3},
            "language": "pl",
            "anonymize": {"localAddresses": true, "macAddresses": true, "ssid": true, "publicAddress": false},
            "rawData": true,
            "utcOffsetMinutes": 60
        }))
        .unwrap();
        assert_eq!(r.source, ReportSource::Experiment { id: 3 });
        assert!(!r.anonymize.public_address);
        let demo: ReportSource =
            serde_json::from_value(serde_json::json!({"kind": "demo"})).unwrap();
        assert_eq!(demo, ReportSource::Demo);
        let f: SaveFormat = serde_json::from_value(serde_json::json!("markdown")).unwrap();
        assert_eq!(f, SaveFormat::Markdown);
    }

    #[test]
    fn demo_report_builds_and_saves_in_every_format() {
        let source = Source::from_experiment(&fixture::original_experiment());
        let options = ReportOptions {
            language: "en".into(),
            anonymize: AnonymizeOptions::ALL,
            raw_data: false,
            generated: 1_797_314_400_000,
            utc_offset_minutes: 60,
            app_version: APP_VERSION.into(),
        };
        let report = build(&source, &options, builtin());
        for format in [
            SaveFormat::Pdf,
            SaveFormat::Html,
            SaveFormat::Markdown,
            SaveFormat::Bundle,
        ] {
            assert!(!file_bytes(&report, format).unwrap().is_empty());
        }
        assert_eq!(
            default_name(SaveFormat::Bundle, &report, 60),
            "lagtrail-evidence-2026-12-15.zip"
        );
    }

    #[test]
    fn reads_a_saved_bundle_and_refuses_others() {
        let source = Source::from_experiment(&fixture::original_experiment());
        let options = ReportOptions {
            language: "pl".into(),
            anonymize: AnonymizeOptions::ALL,
            raw_data: true,
            generated: 1_797_314_400_000,
            utc_offset_minutes: 60,
            app_version: APP_VERSION.into(),
        };
        let report = build(&source, &options, builtin());
        let dir = std::env::temp_dir().join(format!("lagtrail-reports-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.zip");
        std::fs::write(&good, bundle::write(&report, APP_VERSION)).unwrap();
        let imported = read_bundle_file(&good).unwrap();
        assert_eq!(imported.document, report.document);
        let bad = dir.join("bad.zip");
        std::fs::write(&bad, b"nope").unwrap();
        assert_eq!(
            read_bundle_file(&bad).unwrap_err().code,
            "reports-bundle-invalid"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The UI tests render an imported bundle from this file: it pins the Rust ↔ TypeScript
    /// contract. Regenerate with
    /// `UPDATE_DEMO_BUNDLE=1 cargo test -p lagtrail-app reports_demo_bundle_json`, then
    /// `npm run format`.
    #[test]
    fn reports_demo_bundle_json_matches_the_committed_file() {
        const PATH: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ui/src/tabs/reports/demo-bundle.json"
        );
        let source = Source::from_experiment(&fixture::original_experiment());
        let options = ReportOptions {
            language: "en".into(),
            anonymize: AnonymizeOptions::ALL,
            raw_data: false,
            generated: 1_797_314_400_000,
            utc_offset_minutes: 60,
            app_version: "0.1.0".into(),
        };
        let report = build(&source, &options, builtin());
        let imported = bundle::read(&bundle::write(&report, "0.1.0")).unwrap();
        let value = serde_json::to_value(&imported).unwrap();
        if std::env::var_os("UPDATE_DEMO_BUNDLE").is_some() {
            let json = serde_json::to_string_pretty(&value).unwrap() + "\n";
            std::fs::write(PATH, json).unwrap();
        }
        let committed = std::fs::read_to_string(PATH).unwrap_or_default();
        let committed: serde_json::Value = serde_json::from_str(&committed).unwrap_or_default();
        assert!(
            committed == value,
            "regenerate: UPDATE_DEMO_BUNDLE=1 cargo test -p lagtrail-app reports_demo_bundle_json"
        );
    }
}
