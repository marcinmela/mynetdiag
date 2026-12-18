//! Data left by the app under its former name, MyNetDiag (renamed in S25, ADR 029).
//!
//! The package identifier changed from `org.mynetdiag.desktop` to `org.lagtrail.desktop`, so the
//! app data folder moved, and the database file was renamed. At the first start under the new
//! name, before the instance lock is taken, [`migrate`] moves the old data across: the folder's
//! other files (translation packs) first, the database last, so a start cut short tries again.
//! It does nothing while the old app still holds its lock on that data; the app then exits, so no
//! new database is created and the next start moves it.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use crate::db;

/// The package identifier before the rename.
pub const IDENTIFIER: &str = "org.mynetdiag.desktop";
/// The database file before the rename.
pub const FILE_NAME: &str = "mynetdiag.sqlite3";
/// The instance lock before the rename (ADR 019).
pub const LOCK_FILE: &str = "mynetdiag.lock";
/// The development override before the rename; [`db::DATA_DIR_ENV`] wins when both are set.
pub const DATA_DIR_ENV: &str = "MYNETDIAG_DATA_DIR";

/// SQLite's companion files of a database in WAL mode, then the database itself.
const SUFFIXES: [&str; 3] = ["-wal", "-shm", ""];

/// The old app data folder, next to the new one. `None` when a development override picks the
/// folder: there the old database sits in the same folder and [`migrate`] renames it in place.
pub fn folder<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Option<PathBuf> {
    use tauri::Manager;
    let overridden = [db::DATA_DIR_ENV, DATA_DIR_ENV]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()));
    if overridden {
        return None;
    }
    let current = app.path().app_data_dir().ok()?;
    Some(current.parent()?.join(IDENTIFIER))
}

/// What [`migrate`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// No old data, or the new database already exists.
    Nothing,
    /// The old app is running with that data. The caller must not create the new database, or the
    /// old data never moves.
    OldAppRunning,
    Moved,
}

/// Moves the old database (and, from `old_folder`, the folder's other files) to `dir` under the
/// new names. Never overwrites: a file already in `dir` stays, and so does the old one.
pub fn migrate(dir: &Path, old_folder: Option<&Path>) -> io::Result<Outcome> {
    if dir.join(db::FILE_NAME).exists() {
        return Ok(Outcome::Nothing);
    }
    let from = match old_folder.filter(|f| f.join(FILE_NAME).is_file()) {
        Some(folder) => folder,
        None if dir.join(FILE_NAME).is_file() => dir,
        None => return Ok(Outcome::Nothing),
    };
    if crate::instance::is_held(&from.join(LOCK_FILE)) {
        return Ok(Outcome::OldAppRunning);
    }
    std::fs::create_dir_all(dir)?;
    if from != dir {
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == OsStr::new(LOCK_FILE) || is_database(&name) {
                continue;
            }
            let target = dir.join(&name);
            if !target.exists() {
                std::fs::rename(entry.path(), target)?;
            }
        }
    }
    for suffix in SUFFIXES {
        let source = from.join(format!("{FILE_NAME}{suffix}"));
        let target = dir.join(format!("{}{suffix}", db::FILE_NAME));
        if source.exists() && !target.exists() {
            std::fs::rename(source, target)?;
        }
    }
    Ok(Outcome::Moved)
}

fn is_database(name: &OsStr) -> bool {
    SUFFIXES
        .iter()
        .any(|suffix| name == OsStr::new(&format!("{FILE_NAME}{suffix}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("lagtrail-legacy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn the_old_folder_moves_to_the_new_one_under_the_new_names() {
        let root = scratch("folder");
        let old = root.join(IDENTIFIER);
        let new = root.join("org.lagtrail.desktop");
        write(&old.join(FILE_NAME), "db");
        write(&old.join(format!("{FILE_NAME}-wal")), "wal");
        write(&old.join("translations/de.ftl"), "pack");
        write(&old.join(LOCK_FILE), "");
        // An existing new folder without a database does not block the move.
        std::fs::create_dir_all(&new).unwrap();

        assert_eq!(migrate(&new, Some(&old)).unwrap(), Outcome::Moved);
        assert_eq!(read(&new.join(db::FILE_NAME)), "db");
        assert_eq!(read(&new.join(format!("{}-wal", db::FILE_NAME))), "wal");
        assert_eq!(read(&new.join("translations/de.ftl")), "pack");
        assert!(!old.join(FILE_NAME).exists());
        assert!(!new.join(LOCK_FILE).exists());

        // The next start finds the new database and leaves everything alone.
        write(&old.join(FILE_NAME), "another");
        assert_eq!(migrate(&new, Some(&old)).unwrap(), Outcome::Nothing);
        assert_eq!(read(&new.join(db::FILE_NAME)), "db");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_overridden_folder_renames_the_database_in_place() {
        let dir = scratch("override");
        write(&dir.join(FILE_NAME), "db");
        assert_eq!(migrate(&dir, None).unwrap(), Outcome::Moved);
        assert_eq!(read(&dir.join(db::FILE_NAME)), "db");
        assert!(!dir.join(FILE_NAME).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_moves_while_the_old_app_holds_its_lock() {
        let root = scratch("held");
        let old = root.join(IDENTIFIER);
        let new = root.join("org.lagtrail.desktop");
        write(&old.join(FILE_NAME), "db");
        let file = std::fs::File::create(old.join(LOCK_FILE)).unwrap();
        file.try_lock().unwrap();

        assert_eq!(migrate(&new, Some(&old)).unwrap(), Outcome::OldAppRunning);
        assert!(old.join(FILE_NAME).exists());
        assert!(!new.join(db::FILE_NAME).exists());

        drop(file);
        assert_eq!(migrate(&new, Some(&old)).unwrap(), Outcome::Moved);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn without_old_data_nothing_happens() {
        let root = scratch("none");
        let new = root.join("org.lagtrail.desktop");
        assert_eq!(
            migrate(&new, Some(&root.join(IDENTIFIER))).unwrap(),
            Outcome::Nothing
        );
        assert!(!new.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
