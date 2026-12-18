//! SPIKE (S04, risk R6): window and commands for the ECharts benchmark page.
//!
//! Started with `--spike=charts-bench`. Opens `spikes/charts-bench.html` (a separate Vite
//! entry, built only with `LAGTRAIL_SPIKES=1`) in its own window labelled `spike-bench`.
//! The page runs the benchmark by itself, writes its results through `spike_bench_write`
//! and quits through `spike_bench_exit`. The two commands are granted at run time to that
//! window only. A watchdog quits with code 3 if the page never finishes.

use std::path::PathBuf;
use std::time::Duration;

use tauri::ipc::{InvokeBody, Request};
use tauri::{App, AppHandle, Manager, Runtime, State, WebviewUrl, WebviewWindowBuilder};

/// Settings of one benchmark run.
#[derive(Debug, Clone)]
pub struct BenchArgs {
    /// Output folder; defaults to `<app data dir>/spikes/charts-bench`.
    pub out_dir: Option<PathBuf>,
    pub timeout: Duration,
    /// Query-string style options for the page (`only=a,b&repeats=1&flush=0`).
    pub params: String,
}

/// Where the page's files go.
pub struct BenchOut(PathBuf);

pub const WINDOW: &str = "spike-bench";

const CAPABILITY: &str = r#"{
  "identifier": "spike-bench",
  "description": "S04 spike: chart benchmark window may write its results and quit.",
  "windows": ["spike-bench"],
  "permissions": ["allow-spike-bench-write", "allow-spike-bench-exit"]
}"#;

pub fn open<R: Runtime>(app: &mut App<R>, args: BenchArgs) -> Result<(), String> {
    let out_dir = match args.out_dir {
        Some(dir) => dir,
        None => app
            .path()
            .app_data_dir()
            .map_err(|e| e.to_string())?
            .join("spikes")
            .join("charts-bench"),
    };
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    eprintln!("chart benchmark: results go to {}", out_dir.display());
    app.manage(BenchOut(out_dir));
    app.add_capability(CAPABILITY).map_err(|e| e.to_string())?;

    if let Some(main) = app.get_webview_window("main") {
        let _ = main.hide();
    }
    WebviewWindowBuilder::new(
        app,
        WINDOW,
        WebviewUrl::App("spikes/charts-bench.html".into()),
    )
    .title("SPIKE: chart benchmark")
    .inner_size(1280.0, 800.0)
    .focused(true)
    // WKWebView throttles animation frames in occluded windows; keep it in front.
    .always_on_top(true)
    .initialization_script(format!(
        "window.__BENCH_PARAMS__ = {};",
        serde_json::to_string(&args.params).map_err(|e| e.to_string())?
    ))
    // The page puts its status into the document title, so progress and JS errors reach
    // stderr even when IPC does not work.
    .on_document_title_changed(|_, title| eprintln!("chart benchmark: {title}"))
    .on_page_load(|_, payload| {
        eprintln!(
            "chart benchmark: page {:?} {}",
            payload.event(),
            payload.url()
        );
    })
    .build()
    .map_err(|e| e.to_string())?;

    let handle = app.handle().clone();
    std::thread::spawn(move || {
        std::thread::sleep(args.timeout);
        eprintln!("chart benchmark: timed out after {:?}", args.timeout);
        handle.exit(3);
    });
    Ok(())
}

/// A plain file name: letters, digits, `.`, `-`, `_`; no path separators, not hidden.
fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Writes the request body (raw bytes) to the output folder under the name in the
/// `x-file-name` header.
#[tauri::command]
pub fn spike_bench_write(request: Request<'_>, out: State<'_, BenchOut>) -> Result<(), String> {
    let name = request
        .headers()
        .get("x-file-name")
        .and_then(|v| v.to_str().ok())
        .filter(|name| valid_file_name(name))
        .ok_or("missing or invalid x-file-name header")?;
    let InvokeBody::Raw(bytes) = request.body() else {
        return Err("expected a raw (Uint8Array) body".into());
    };
    let path = out.0.join(name);
    std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    if name != "progress.log" {
        eprintln!("chart benchmark: wrote {}", path.display());
    }
    Ok(())
}

/// Quits the app with the given exit code once the page is done.
#[tauri::command]
pub fn spike_bench_exit(app: AppHandle, code: i32) {
    app.exit(code);
}

#[cfg(test)]
mod tests {
    use super::valid_file_name;

    #[test]
    fn file_names() {
        assert!(valid_file_name("results.json"));
        assert!(valid_file_name("line-1m_lttb.png"));
        assert!(!valid_file_name("../x.json"));
        assert!(!valid_file_name("a/b.json"));
        assert!(!valid_file_name(".hidden"));
        assert!(!valid_file_name(""));
    }
}
