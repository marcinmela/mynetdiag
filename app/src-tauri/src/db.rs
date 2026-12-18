//! The app's database: `<app data>/lagtrail.sqlite3` (ADR 015). It holds measurements of the
//! user's own network, so it never leaves the computer except through a deliberate export.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use lagtrail_store::{Store, migrations};
use serde::Serialize;

pub const FILE_NAME: &str = "lagtrail.sqlite3";

/// Overrides the folder of the database. For development: each session's build gets its own
/// database, so a newer schema in one does not lock out the others (docs/CONTRIBUTING-TABS.md).
pub const DATA_DIR_ENV: &str = "LAGTRAIL_DATA_DIR";

/// The folder of the database: [`DATA_DIR_ENV`] if set, else the override of the app's former
/// name ([`crate::legacy::DATA_DIR_ENV`]), else the app's data folder.
pub fn data_dir<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Option<std::path::PathBuf> {
    use tauri::Manager;
    [DATA_DIR_ENV, crate::legacy::DATA_DIR_ENV]
        .iter()
        .filter_map(std::env::var_os)
        .find(|dir| !dir.is_empty())
        .map(Into::into)
        .or_else(|| app.path().app_data_dir().ok())
}

/// Why results are not saved, for the banner in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageProblem {
    /// The database was written by a newer version of the app.
    NewerSchema,
    /// It could not be opened or created.
    OpenFailed,
}

/// The store behind a lock. SQLite calls are short, so commands take the lock directly.
pub struct Db {
    store: Mutex<Store>,
    problem: Option<StorageProblem>,
}

impl Db {
    /// Opens the database in `dir`. If that fails, keeps results in memory for this session and
    /// reports why ([`Db::problem`]), instead of refusing to start.
    pub fn open(dir: Option<&Path>) -> Db {
        let opened = dir.ok_or(StorageProblem::OpenFailed).and_then(|dir| {
            std::fs::create_dir_all(dir).map_err(|_| StorageProblem::OpenFailed)?;
            Store::open(&dir.join(FILE_NAME)).map_err(|e| {
                eprintln!("database: {e}");
                if migrations::is_newer_schema(&e) {
                    StorageProblem::NewerSchema
                } else {
                    StorageProblem::OpenFailed
                }
            })
        });
        match opened {
            Ok(mut store) => {
                // Runs cut short when the app last quit.
                let _ = store.interrupt_unfinished_runs();
                Db {
                    store: Mutex::new(store),
                    problem: None,
                }
            }
            Err(problem) => Db {
                store: Mutex::new(Store::open_in_memory().expect("in-memory SQLite")),
                problem: Some(problem),
            },
        }
    }

    #[cfg(test)]
    pub fn in_memory() -> Db {
        Db {
            store: Mutex::new(Store::open_in_memory().unwrap()),
            problem: None,
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, Store> {
        // A panic while holding the lock leaves SQLite consistent (transactions roll back).
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn problem(&self) -> Option<StorageProblem> {
        self.problem
    }
}
