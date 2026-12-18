//! The system tray icon (DESIGN §5.4, §11.1; ADR 015): a minimal menu (open the window, run a
//! Quick scan, quit) and a tooltip that says when a scan is running. Closing the window hides it
//! here; the app keeps running until "Quit".
//!
//! The texts come from `locales/<lang>/shell.ftl` through Rust's localizer, in the language the
//! UI reports with `shell_set_language` (the system language until then).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use lagtrail_i18n::Localizer;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

use crate::events::AppEvent;
use crate::state::AppState;

const TRAY_ID: &str = "main";

static AVAILABLE: AtomicBool = AtomicBool::new(false);

/// Whether the tray icon exists; closing the window hides it only then.
pub fn available() -> bool {
    AVAILABLE.load(Ordering::Relaxed)
}
const OPEN: &str = "open";
const SCAN: &str = "scan";
const QUIT: &str = "quit";

/// Shows, unminimizes and focuses the main window.
pub fn show_main<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn menu<R: Runtime>(app: &AppHandle<R>, l10n: &Localizer) -> tauri::Result<Menu<R>> {
    Menu::with_items(
        app,
        &[
            &MenuItem::with_id(
                app,
                OPEN,
                l10n.format("shell-tray-open", None),
                true,
                None::<&str>,
            )?,
            &MenuItem::with_id(
                app,
                SCAN,
                l10n.format("shell-tray-scan", None),
                true,
                None::<&str>,
            )?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(
                app,
                QUIT,
                l10n.format("shell-tray-quit", None),
                true,
                None::<&str>,
            )?,
        ],
    )
}

fn tooltip(l10n: &Localizer, scanning: bool) -> String {
    if scanning {
        l10n.format("shell-tray-tooltip-scanning", None)
    } else {
        l10n.format("shell-tray-tooltip", None)
    }
}

/// Creates the tray icon and keeps its tooltip in step with scans.
pub fn create<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    let state = app.state::<AppState>();
    let l10n = state.localizer();
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu(app, &l10n)?)
        .tooltip(tooltip(&l10n, false))
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| match event.id().as_ref() {
            OPEN => show_main(app),
            SCAN => {
                let state = app.state::<AppState>();
                let _ = state.start_scan();
                show_main(app);
                state.bus.emit(AppEvent::Navigate { tab: "diagnostics" });
            }
            QUIT => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            // Windows and Linux: a left click opens the window (the menu is on the right button).
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    AVAILABLE.store(true, Ordering::Relaxed);

    let handle = app.clone();
    state.bus.subscribe(
        "tray",
        Arc::new(move |event| {
            let scanning = match event {
                AppEvent::ScanProgress { .. } => true,
                AppEvent::ScanFinished { .. } => false,
                _ => return true,
            };
            if let Some(tray) = handle.tray_by_id(TRAY_ID) {
                let l10n = handle.state::<AppState>().localizer();
                let _ = tray.set_tooltip(Some(tooltip(&l10n, scanning)));
            }
            true
        }),
    );
    Ok(())
}

/// Rebuilds the menu and tooltip after a language change.
pub fn relabel<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return Ok(());
    };
    let state = app.state::<AppState>();
    let l10n = state.localizer();
    tray.set_menu(Some(menu(app, &l10n)?))?;
    tray.set_tooltip(Some(tooltip(&l10n, state.scans.status().is_some())))
}
