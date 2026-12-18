//! One app per database (S15, ADR 019, decision 10; deferred by ADR 015 §8).
//!
//! Monitors run in the background, so a second process on the same database would send every
//! probe twice and write every sample twice. At startup the app takes an exclusive lock on
//! `lagtrail.lock` next to the database ([`crate::db::data_dir`], so `LAGTRAIL_DATA_DIR`
//! builds of different sessions do not block each other). A second process that finds it held
//! exits before it opens the database. The OS releases the lock when the process ends, even
//! after a crash, so a stale lock file never blocks a start.
//!
//! A double-click or `open` on macOS already reaches the running app (`RunEvent::Reopen`); the
//! guard matters for `open -n`, a second copy of the bundle, and Windows and Linux, where
//! launching twice starts two processes. Bringing the first window forward from the second
//! process is left to S25 (`tauri-plugin-single-instance` keyed by the data folder).

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

pub const LOCK_FILE: &str = "lagtrail.lock";

/// Held for the life of the process.
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

#[derive(Debug)]
pub enum LockError {
    /// Another process holds the database.
    Held,
    Io(io::Error),
}

/// Takes the lock in `dir`, creating the folder and the file if needed.
pub fn acquire(dir: &Path) -> Result<InstanceLock, LockError> {
    std::fs::create_dir_all(dir).map_err(LockError::Io)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK_FILE))
        .map_err(LockError::Io)?;
    match file.try_lock() {
        Ok(()) => Ok(InstanceLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(LockError::Held),
        Err(TryLockError::Error(e)) => Err(LockError::Io(e)),
    }
}

/// Whether another process holds the lock file at `path`. A missing or unreadable file is not
/// held. Used for the lock of the app's former name ([`crate::legacy`]).
pub fn is_held(path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().write(true).open(path) else {
        return false;
    };
    matches!(file.try_lock(), Err(TryLockError::WouldBlock))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_lock_on_the_same_folder_is_refused_until_the_first_is_dropped() {
        let dir = std::env::temp_dir().join(format!("lagtrail-lock-{}", std::process::id()));
        let first = acquire(&dir).unwrap();
        assert!(matches!(acquire(&dir), Err(LockError::Held)));
        let other = dir.join("other");
        let _elsewhere = acquire(&other).unwrap();
        drop(first);
        let _again = acquire(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
