//! Export commands shared by the tabs (S17, ADR 022; DESIGN §12.2, §12.3): data to CSV, NDJSON
//! or JSON, chart images to a file or the clipboard, and a screenshot of the tab.
//!
//! A web view cannot save files (ADR 006, decision 7), so saving goes through Rust: the command
//! asks for the file with the system's save dialog and writes it. Data is written here from the
//! database by `lagtrail_core::export`, never sent through the UI. The plugins (dialog,
//! clipboard) are used from Rust only; the UI has no plugin permissions (ADR 003).

use std::collections::HashMap;
use std::io::BufWriter;
use std::path::PathBuf;

use base64::Engine as _;
use lagtrail_core::export::{self, CsvDialect, Format, MonitorName, Options, Written, Zone};
use lagtrail_store::{Level, Resolution};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, Runtime, WebviewWindow};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_dialog::DialogExt;

use super::history::{self, Timeline};
use super::{CommandError, CommandResult};
use crate::state::AppState;

/// What to export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Contents {
    /// Samples of `monitors` (raw), or their aggregates when `resolution` names a level.
    MonitorData,
    /// Diagnostic runs with results and findings.
    Runs,
    /// The History tab's timeline: alerts, annotations, gaps, runs, public address changes.
    Timeline,
}

/// `export_data`'s request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportRequest {
    pub contents: Contents,
    pub format: Format,
    pub from: i64,
    pub to: i64,
    /// Monitors with the names the UI shows (automatic names are the UI's, ADR 020).
    #[serde(default)]
    pub monitors: Vec<MonitorName>,
    /// `raw` (default), `1m`, `5m`, `1h`.
    pub resolution: Option<String>,
}

/// A saved file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Saved {
    /// The file's name (not its folder).
    pub file_name: String,
    pub records: u64,
    pub bytes: u64,
}

fn failed(e: impl ToString) -> CommandError {
    CommandError::with_detail("export-failed", e)
}

/// `lagtrail-samples-20261215-1430.csv`.
fn file_name(stem: &str, ext: &str) -> String {
    let now = export::format_time(crate::monitors::now_ms(), Zone::Local);
    let stamp: String = now
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == ' ')
        .collect::<String>()
        .replacen(' ', "-", 1)
        .chars()
        .take(13)
        .collect();
    format!("lagtrail-{stem}-{stamp}.{ext}")
}

/// Asks where to save; `None` when the user cancels.
fn ask_path<R: Runtime>(app: &AppHandle<R>, name: &str, ext: &str) -> Option<PathBuf> {
    app.dialog()
        .file()
        .set_file_name(name)
        .add_filter(ext.to_uppercase(), &[ext])
        .blocking_save_file()
        .and_then(|p| p.into_path().ok())
}

fn saved(path: &std::path::Path, records: u64) -> Saved {
    Saved {
        file_name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        records,
        bytes: std::fs::metadata(path).map_or(0, |m| m.len()),
    }
}

fn parse_resolution(text: Option<&str>) -> Result<Resolution, CommandError> {
    Ok(match text.unwrap_or("raw") {
        "raw" => Resolution::Raw,
        "1m" => Resolution::Agg(Level::Minute),
        "5m" => Resolution::Agg(Level::FiveMinutes),
        "1h" => Resolution::Agg(Level::Hour),
        _ => return Err(CommandError::with_detail("export-failed", "resolution")),
    })
}

/// The message of a CSV column's title (`shell.ftl`), by the exporter's column id.
fn column_message(id: &str) -> Option<&'static str> {
    Some(match id {
        "time" => "shell-export-column-time",
        "unix-ms" => "shell-export-column-unix-ms",
        "monitor" => "shell-export-column-monitor",
        "monitor-id" => "shell-export-column-monitor-id",
        "seq" => "shell-export-column-seq",
        "value-ms" => "shell-export-column-value-ms",
        "status" => "shell-export-column-status",
        "late-ms" => "shell-export-column-late-ms",
        "network-id" => "shell-export-column-network-id",
        "meta" => "shell-export-column-meta",
        "bucket" => "shell-export-column-bucket",
        "probes" => "shell-export-column-probes",
        "timeouts" => "shell-export-column-timeouts",
        "errors" => "shell-export-column-errors",
        "p10-ms" => "shell-export-column-p10-ms",
        "p50-ms" => "shell-export-column-p50-ms",
        "p90-ms" => "shell-export-column-p90-ms",
        "max-ms" => "shell-export-column-max-ms",
        "run-id" => "shell-export-column-run-id",
        "suite" => "shell-export-column-suite",
        "state" => "shell-export-column-state",
        "duration-ms" => "shell-export-column-duration-ms",
        "label" => "shell-export-column-label",
        "main-finding" => "shell-export-column-main-finding",
        "evidence-level" => "shell-export-column-evidence-level",
        "end-time" => "shell-export-column-end-time",
        "end-unix-ms" => "shell-export-column-end-unix-ms",
        "kind" => "shell-export-column-kind",
        "description" => "shell-export-column-description",
        _ => return None,
    })
}

/// Writes an export to `w` (the command's work, without the dialog; tests call it).
pub fn write_export(
    state: &AppState,
    request: &ExportRequest,
    w: impl std::io::Write,
) -> Result<Written, CommandError> {
    let l10n = state.localizer();
    let column = |id: &str| -> String {
        column_message(id).map_or_else(|| id.to_owned(), |key| l10n.format(key, None))
    };
    let options = Options {
        format: request.format,
        dialect: CsvDialect::for_language(l10n.language()),
        zone: Zone::Local,
        column: &column,
        created: crate::monitors::now_ms(),
        app_version: env!("CARGO_PKG_VERSION"),
    };
    let (from, to) = (request.from, request.to.max(request.from));
    match request.contents {
        Contents::MonitorData => {
            let resolution = parse_resolution(request.resolution.as_deref())?;
            let store = state.db.lock();
            export::monitor_data(&store, &request.monitors, from, to, resolution, &options, w)
        }
        Contents::Runs => export::runs(&state.db.lock(), from, to, &options, w),
        Contents::Timeline => {
            let Timeline { entries } = history::timeline(&state.db.lock(), from, to)?;
            let names: HashMap<i64, String> = request
                .monitors
                .iter()
                .map(|m| (m.id, m.name.clone()))
                .collect();
            let described: Vec<_> = entries
                .into_iter()
                .map(|mut e| {
                    e.text = history::describe(&l10n, &e);
                    e
                })
                .collect();
            export::timeline(&described, &names, from, to, &options, w)
        }
    }
    .map_err(failed)
}

/// Exports data to a file the user picks (DESIGN §12.2). `null` when the dialog is cancelled.
#[tauri::command]
pub async fn export_data(app: AppHandle, request: ExportRequest) -> CommandResult<Option<Saved>> {
    tauri::async_runtime::spawn_blocking(move || {
        let stem = match request.contents {
            Contents::MonitorData => {
                if parse_resolution(request.resolution.as_deref())? == Resolution::Raw {
                    "samples"
                } else {
                    "aggregates"
                }
            }
            Contents::Runs => "runs",
            Contents::Timeline => "timeline",
        };
        let ext = request.format.extension();
        let Some(path) = ask_path(&app, &file_name(stem, ext), ext) else {
            return Ok(None);
        };
        let state = app.state::<AppState>();
        let file = std::fs::File::create(&path).map_err(failed)?;
        let written = write_export(&state, &request, BufWriter::new(file))?;
        Ok(Some(saved(&path, written.records)))
    })
    .await
    .map_err(failed)?
}

/// An image made by the UI: a chart's PNG (base64) or SVG (text).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageInput {
    /// A name without extension, such as `monitors-latency`.
    pub name: String,
    pub png: Option<String>,
    pub svg: Option<String>,
}

fn decode_png(base64: &str) -> Result<Vec<u8>, CommandError> {
    let data = base64.split_once(',').map_or(base64, |(_, d)| d);
    base64::engine::general_purpose::STANDARD
        .decode(data.trim())
        .map_err(|e| CommandError::with_detail("export-failed", e))
}

/// A name the UI gave, reduced to safe characters.
fn clean_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(60)
        .collect();
    if cleaned.is_empty() {
        "chart".into()
    } else {
        cleaned
    }
}

/// Saves a chart image to a file the user picks (DESIGN §12.3). `null` when cancelled.
#[tauri::command]
pub async fn export_save_image(app: AppHandle, image: ImageInput) -> CommandResult<Option<Saved>> {
    tauri::async_runtime::spawn_blocking(move || {
        let (bytes, ext) = match (&image.png, &image.svg) {
            (Some(png), _) => (decode_png(png)?, "png"),
            (None, Some(svg)) => (svg.as_bytes().to_vec(), "svg"),
            (None, None) => return Err(CommandError::with_detail("export-failed", "empty")),
        };
        let Some(path) = ask_path(&app, &file_name(&clean_name(&image.name), ext), ext) else {
            return Ok(None);
        };
        std::fs::write(&path, &bytes).map_err(failed)?;
        Ok(Some(saved(&path, 1)))
    })
    .await
    .map_err(failed)?
}

fn copy_png<R: Runtime>(app: &AppHandle<R>, png: &[u8]) -> Result<(), CommandError> {
    let image = tauri::image::Image::from_bytes(png).map_err(failed)?;
    app.clipboard().write_image(&image).map_err(failed)
}

/// Copies a chart's PNG (base64) to the clipboard.
#[tauri::command]
pub async fn export_copy_image(app: AppHandle, png: String) -> CommandResult<()> {
    tauri::async_runtime::spawn_blocking(move || copy_png(&app, &decode_png(&png)?))
        .await
        .map_err(failed)?
}

/// The part of the window to capture, in CSS pixels from its top left corner.
#[derive(Debug, Clone, Copy, Deserialize)]
// Read by the macOS snapshot only, until stage 7.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub struct CaptureRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// A screenshot (`export_capture`), as base64 PNG for `export_save_image` or
/// `export_copy_image`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Captured {
    pub png: String,
    pub width: u32,
    pub height: u32,
}

/// A screenshot of part of the window, as the web view draws it (DESIGN §12.3: "a screenshot of
/// a whole tab"). The UI prepares the page first (the stamp with the date, network and
/// "Lagtrail", and addresses hidden if asked), puts it back as soon as this returns, and then
/// saves or copies the picture. macOS only for now (WKWebView's snapshot); other systems return
/// `not-supported` until stage 7.
#[tauri::command]
pub async fn export_capture(window: WebviewWindow, rect: CaptureRect) -> CommandResult<Captured> {
    let png = snapshot::take(&window, rect).await?;
    let (width, height) = png_size(&png).unwrap_or((0, 0));
    Ok(Captured {
        png: base64::engine::general_purpose::STANDARD.encode(&png),
        width,
        height,
    })
}

/// Width and height from a PNG's header.
fn png_size(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let w = u32::from_be_bytes(png[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(png[20..24].try_into().ok()?);
    Some((w, h))
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod snapshot {
    //! WKWebView's `takeSnapshotWithConfiguration:completionHandler:`, on the main thread. The
    //! only `unsafe` in the app (see `Cargo.toml`).

    use std::sync::Mutex;
    use std::time::Duration;

    use block2::RcBlock;
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSBitmapImageFileType, NSBitmapImageRep, NSImage};
    use objc2_foundation::{NSDictionary, NSError, NSPoint, NSRect, NSSize};
    use objc2_web_kit::{WKSnapshotConfiguration, WKWebView};
    use tauri::WebviewWindow;

    use super::{CaptureRect, failed};
    use crate::commands::CommandError;

    fn encode(image: &NSImage) -> Option<Vec<u8>> {
        let tiff = image.TIFFRepresentation()?;
        let rep = NSBitmapImageRep::imageRepWithData(&tiff)?;
        let png = unsafe {
            rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())
        }?;
        Some(png.to_vec())
    }

    pub async fn take(window: &WebviewWindow, rect: CaptureRect) -> Result<Vec<u8>, CommandError> {
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Vec<u8>, String>>();
        let tx = std::sync::Arc::new(Mutex::new(Some(tx)));
        window
            .with_webview(move |platform| {
                let send = {
                    let tx = tx.clone();
                    move |r: Result<Vec<u8>, String>| {
                        if let Some(tx) = tx.lock().ok().and_then(|mut t| t.take()) {
                            let _ = tx.send(r);
                        }
                    }
                };
                let Some(mtm) = MainThreadMarker::new() else {
                    send(Err("not on the main thread".into()));
                    return;
                };
                // SAFETY: on macOS the platform web view is a WKWebView, alive during this call.
                let webview: &WKWebView = unsafe { &*platform.inner().cast::<WKWebView>() };
                let config = unsafe { WKSnapshotConfiguration::new(mtm) };
                unsafe {
                    config.setRect(NSRect::new(
                        NSPoint::new(rect.x, rect.y),
                        NSSize::new(rect.width, rect.height),
                    ));
                }
                let handler = RcBlock::new(move |image: *mut NSImage, error: *mut NSError| {
                    // SAFETY: WebKit passes a valid image or error (or null) for this call.
                    let result = match unsafe { image.as_ref() } {
                        Some(image) => encode(image).ok_or_else(|| "encode".to_owned()),
                        None => Err(unsafe { error.as_ref() }
                            .map_or_else(|| "snapshot".to_owned(), |e| e.to_string())),
                    };
                    send(result);
                });
                unsafe {
                    webview
                        .takeSnapshotWithConfiguration_completionHandler(Some(&config), &handler);
                }
            })
            .map_err(failed)?;
        match tokio::time::timeout(Duration::from_secs(10), rx).await {
            Ok(Ok(Ok(png))) => Ok(png),
            Ok(Ok(Err(e))) => Err(CommandError::with_detail("export-failed", e)),
            Ok(Err(_)) | Err(_) => Err(CommandError::with_detail(
                "export-failed",
                "snapshot timed out",
            )),
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod snapshot {
    use tauri::WebviewWindow;

    use super::CaptureRect;
    use crate::commands::CommandError;

    pub async fn take(_: &WebviewWindow, _: CaptureRect) -> Result<Vec<u8>, CommandError> {
        Err(CommandError::new("not-supported"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_column_has_a_title_in_both_languages() {
        let columns = export::SAMPLE_COLUMNS
            .iter()
            .chain(export::AGGREGATE_COLUMNS)
            .chain(export::RUN_COLUMNS)
            .chain(export::TIMELINE_COLUMNS);
        for lang in ["en", "pl"] {
            let l10n = lagtrail_i18n::Localizer::new(crate::commands::i18n::builtin(), lang);
            for id in columns.clone() {
                let key = column_message(id).unwrap_or_else(|| panic!("{id}"));
                assert_ne!(l10n.format(key, None), key, "{lang} {key}");
            }
        }
    }

    #[test]
    fn file_names_carry_the_time_and_safe_characters() {
        let name = file_name("samples", "csv");
        assert!(name.starts_with("lagtrail-samples-20"), "{name}");
        assert!(name.ends_with(".csv"));
        assert_eq!(
            name.len(),
            "lagtrail-samples-20261215-1430.csv".len(),
            "{name}"
        );
        assert_eq!(clean_name("monitors/latency ../x"), "monitors-latency----x");
        assert_eq!(clean_name(""), "chart");
    }

    #[test]
    fn png_data_urls_decode_and_their_size_is_read() {
        // A 1×1 PNG.
        let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";
        let bytes = decode_png(&format!("data:image/png;base64,{png}")).unwrap();
        assert_eq!(png_size(&bytes), Some((1, 1)));
        assert!(decode_png("***").is_err());
        assert_eq!(png_size(b"not a png"), None);
    }
}
