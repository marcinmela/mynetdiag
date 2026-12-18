//! S03 spike (ADR 005), compiled only with `--features wifi-spike`.
//!
//! At startup, on a background thread: reads Wi-Fi and checks Local Network access, asks macOS for
//! Location authorization (main thread), waits for the user's answers, reads everything again and
//! writes a **redacted** JSON report (no SSID, BSSID or addresses) to
//! `<app log dir>/wifi-spike-<unix time>.json`, e.g. `~/Library/Logs/org.lagtrail.desktop/`.
//! Nothing is shown in the UI.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lagtrail_platform::permissions::PermissionState;
use lagtrail_platform::permissions::local_network;
use lagtrail_platform::report::{SpikeReport, WifiReading, in_app_bundle, os_version};
use tauri::{AppHandle, Manager, Runtime};

/// How long to wait for the user to answer the system prompts.
const PROMPT_WAIT: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_millis(500);
/// How long to watch the Local Network state after the Location step.
const LAN_WATCH: Duration = Duration::from_secs(45);

pub fn start<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    std::thread::spawn(move || {
        let report = run(&app);
        let json = serde_json::to_string_pretty(&report).expect("report serializes");
        eprintln!("{json}");
        if let Ok(dir) = app.path().app_log_dir() {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default();
            let path = dir.join(format!("wifi-spike-{stamp}.json"));
            let written = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, json));
            match written {
                Ok(()) => eprintln!("wifi-spike: report written to {}", path.display()),
                Err(e) => eprintln!("wifi-spike: cannot write {}: {e}", path.display()),
            }
        }
    });
}

fn run<R: Runtime>(app: &AppHandle<R>) -> SpikeReport {
    let wifi_before = WifiReading::read();
    // The first LAN operation makes macOS show the Local Network prompt (once per app identity).
    let local_network_before = local_network::check();

    let (location_before, location_after, location_wait_s) = request_location(app);

    // Watch the Local Network state while the user answers its prompt: stop at the first change
    // from the initial verdict, otherwise keep the last result.
    let started = Instant::now();
    let local_network_after = loop {
        let check = local_network::check();
        if check.verdict != local_network_before.verdict || started.elapsed() > LAN_WATCH {
            break check;
        }
        std::thread::sleep(POLL * 4);
    };

    SpikeReport {
        runner: "app",
        os: std::env::consts::OS,
        os_version: os_version(),
        in_app_bundle: in_app_bundle(),
        location_before,
        location_after,
        location_wait_s,
        wifi_before,
        wifi_after: Some(WifiReading::read()),
        local_network_before,
        local_network_after: Some(local_network_after),
        notices: Vec::new(),
    }
    .finish()
}

/// `(state before asking, state after, seconds waited)`.
type LocationResult = (PermissionState, Option<PermissionState>, Option<f64>);

/// Asks for Location on the main thread and waits for an answer (or [`PROMPT_WAIT`]). The
/// "before" state comes from the same manager: the deprecated class method
/// `+[CLLocationManager authorizationStatus]` answered "not determined" for an authorized app.
#[cfg(target_os = "macos")]
fn request_location<R: Runtime>(app: &AppHandle<R>) -> LocationResult {
    use std::cell::RefCell;
    use std::sync::mpsc;

    use lagtrail_platform::permissions::location::{
        LocationAuthorizer, map_status, services_enabled,
    };

    thread_local! {
        // Lives on the main thread for the rest of the run: the manager must stay alive for the
        // prompt and its answer.
        static AUTHORIZER: RefCell<Option<LocationAuthorizer>> = const { RefCell::new(None) };
    }

    let services = services_enabled();
    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let asked = app.run_on_main_thread(move || {
        AUTHORIZER.with(|a| {
            let authorizer = LocationAuthorizer::on_main_thread().expect("on the main thread");
            let _ = tx.send(authorizer.status());
            authorizer.request_when_in_use();
            *a.borrow_mut() = Some(authorizer);
        });
    });
    let Some(before) = asked
        .ok()
        .and_then(|()| rx.recv_timeout(Duration::from_secs(2)).ok())
    else {
        return (PermissionState::Unknown, None, None);
    };
    let before = map_status(before, services);

    let mut state = PermissionState::NotDetermined;
    while started.elapsed() < PROMPT_WAIT {
        std::thread::sleep(POLL);
        let (tx, rx) = mpsc::channel();
        let sent = app.run_on_main_thread(move || {
            let status = AUTHORIZER.with(|a| a.borrow().as_ref().map(LocationAuthorizer::status));
            let _ = tx.send(status);
        });
        let Some(status) = sent
            .ok()
            .and_then(|()| rx.recv_timeout(Duration::from_secs(2)).ok())
            .flatten()
        else {
            continue;
        };
        state = map_status(status, services_enabled());
        if state != PermissionState::NotDetermined {
            break;
        }
    }
    (before, Some(state), Some(started.elapsed().as_secs_f64()))
}

#[cfg(not(target_os = "macos"))]
fn request_location<R: Runtime>(_app: &AppHandle<R>) -> LocationResult {
    // Windows: the consent state is in the Wi-Fi reading (`AppCapability.CheckAccess`); the
    // spike does not trigger the Windows prompt. Linux: nothing to ask for.
    (lagtrail_platform::permissions::location_state(), None, None)
}
