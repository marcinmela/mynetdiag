//! What the commands share (`tauri::State<AppState>`), built once at startup.
//!
//! State of one tab only belongs in that tab's module; it is managed from
//! `commands::setup` (docs/CONTRIBUTING-TABS.md).

use std::path::Path;
use std::sync::{Arc, Mutex};

use lagtrail_core::scan::ScanOptions;
use lagtrail_i18n::{Localizer, negotiate};
use lagtrail_store::RunId;

use crate::commands::i18n::builtin;
use crate::db::Db;
use crate::engine::Engine;
use crate::events::EventBus;
use crate::permissions::Permissions;
use crate::scan::{Scans, StartError};

pub struct AppState {
    pub db: Arc<Db>,
    pub bus: EventBus,
    pub engine: Engine,
    pub scans: Scans,
    pub permissions: Arc<Permissions>,
    /// The UI's language, for texts made in Rust (the tray).
    language: Mutex<String>,
}

impl AppState {
    /// Opens the database in `data_dir` and starts the engine thread.
    pub fn new(data_dir: Option<&Path>) -> std::io::Result<AppState> {
        let db = Arc::new(Db::open(data_dir));
        let bus = EventBus::default();
        let permissions = Arc::new(Permissions::default());
        let scans = Scans::new(db.clone(), bus.clone(), permissions.clone());
        let catalog = builtin();
        let system: Vec<String> = sys_locale::get_locales().collect();
        let language = negotiate(&system, &catalog.codes(), &catalog.default_language);
        Ok(AppState {
            db,
            bus,
            engine: Engine::start()?,
            scans,
            permissions,
            language: Mutex::new(language),
        })
    }

    pub fn localizer(&self) -> Localizer {
        let language = self.language.lock().expect("language lock").clone();
        Localizer::new(builtin(), &language)
    }

    /// Records the UI's language. Returns whether it changed.
    pub fn set_language(&self, code: &str) -> bool {
        let known = builtin().language(code).is_some();
        let mut language = self.language.lock().expect("language lock");
        if !known || *language == code {
            return false;
        }
        *language = code.to_owned();
        true
    }

    /// Starts a Quick scan with the default options (Settings switches arrive in S15).
    pub fn start_scan(&self) -> Result<RunId, StartError> {
        self.scans.start(&self.engine, ScanOptions::default())
    }

    /// Starts the suite `id` (the Quick scan or the Full diagnostics, S21).
    pub fn start_suite(&self, id: lagtrail_core::suite::SuiteId) -> Result<RunId, StartError> {
        self.scans
            .start_suite(&self.engine, ScanOptions::default(), id)
    }
}
