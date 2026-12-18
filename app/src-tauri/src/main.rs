//! Lagtrail desktop app: Tauri 2 shell around the Rust core and the React UI (app/ui).
//!
//! ADR 015: commands (`commands/`, one module per tab), the live event stream (`events`), the
//! measurement engine (`engine`), scans (`scan`), the database (`db`), the Permission status
//! screen (`permissions`) and the tray (`tray`). S15 (ADR 019): monitors (`monitors`) and the
//! one-app-per-database lock (`instance`). Closing the main window hides it; the app runs
//! until "Quit" in the tray or the app menu (DESIGN §5.4).

// No console window next to the app on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod db;
mod engine;
mod events;
mod instance;
mod legacy;
mod monitors;
mod permissions;
mod scan;
mod speed;
#[cfg(feature = "wifi-spike")]
mod spike;
#[cfg(feature = "spikes")]
mod spikes;
mod state;
mod tray;
mod updates;

use tauri::Manager;

/// The S04 spikes start several instances at once on purpose (ADR 006); they run no monitors.
fn instance_exempt() -> bool {
    std::env::args().any(|a| a.starts_with("--spike"))
}

fn main() {
    #[cfg(feature = "spikes")]
    let spike = {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match spikes::parse_args(&args) {
            Ok(spikes::Mode::Report(files)) => std::process::exit(spikes::report(&files)),
            Ok(mode) => mode,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
    };

    let builder = tauri::Builder::default()
        // S17 (ADR 022), S19 (ADR 023): Rust only; the UI has no plugin permissions (ADR 003).
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_notification::init())
        // S25 (ADR 028): Rust only as well; `updates` decides when it may contact a server.
        .plugin(updates::plugin())
        .setup(move |app| {
            let mut data_dir = db::data_dir(app.handle());
            // Data of the app's former name (ADR 029), before the database is created: once it
            // exists, the old data would never move.
            if let Some(dir) = data_dir.clone() {
                match legacy::migrate(&dir, legacy::folder(app.handle()).as_deref()) {
                    Ok(legacy::Outcome::Moved) => eprintln!("Moved the data of MyNetDiag."),
                    Ok(legacy::Outcome::OldAppRunning) => {
                        eprintln!(
                            "MyNetDiag is running with this data; quit it, then start Lagtrail again."
                        );
                        std::process::exit(0);
                    }
                    Ok(legacy::Outcome::Nothing) => {}
                    Err(e) => {
                        // Results stay in memory for this session (the UI says they are not
                        // saved), so no new database is created and the next start tries again.
                        eprintln!("moving the data of MyNetDiag: {e}");
                        data_dir = None;
                    }
                }
            }
            commands::i18n::prepare_translations_dir(app.handle());
            // One app per database (ADR 019): taken before the database is opened.
            if let Some(dir) = data_dir.as_deref().filter(|_| !instance_exempt()) {
                match instance::acquire(dir) {
                    Ok(lock) => {
                        app.manage(lock);
                    }
                    Err(instance::LockError::Held) => {
                        eprintln!("Lagtrail is already running with this database; exiting.");
                        std::process::exit(0);
                    }
                    Err(instance::LockError::Io(e)) => eprintln!("instance lock: {e}"),
                }
            }
            app.manage(state::AppState::new(data_dir.as_deref())?);
            commands::setup(app)?;
            updates::setup(app.handle());
            // Without a tray (some Linux desktops), closing the window quits instead.
            if let Err(e) = tray::create(app.handle()) {
                eprintln!("tray: {e}");
            }
            #[cfg(feature = "wifi-spike")]
            spike::start(app.handle());
            #[cfg(feature = "spikes")]
            spikes::setup(app, spike)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // The main window hides to the tray; monitoring continues (DESIGN §5.4).
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && window.label() == "main"
                && tray::available()
            {
                api.prevent_close();
                let _ = window.hide();
            }
        });
    #[cfg(feature = "spikes")]
    let builder = {
        let _ = commands::handler; // replaced by spikes::handler(), which includes it
        builder.invoke_handler(spikes::handler())
    };
    #[cfg(not(feature = "spikes"))]
    let builder = builder.invoke_handler(commands::handler());

    // `freezePrototype` is off in tauri.conf.json: ECharts 6 throws with a frozen
    // Object.prototype (ADR 006; ADR 003 amended in S11).
    let context = tauri::generate_context!();

    let app = builder
        .build(context)
        .expect("error while building Lagtrail");
    app.run(|_app, _event| {
        // macOS: a click on the Dock icon shows the hidden window again.
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _event {
            tray::show_main(_app);
        }
    });
}
