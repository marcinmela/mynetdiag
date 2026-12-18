//! The schema, as numbered SQL files in `crates/lagtrail-store/migrations/` (ADR 015).
//!
//! The database records the last applied number in `PRAGMA user_version`. At open, every
//! migration with a higher number runs in its own transaction, in order. Migrations are never
//! edited after they are merged: a change is a new file.
//!
//! **Adding a migration** (docs/CONTRIBUTING-TABS.md): write `NNNN_<session>_<what>.sql` with
//! the next free number and add one line to [`MIGRATIONS`]. If two sessions picked the same
//! number, the one merged last renumbers its file; the `numbers_are_consecutive` test catches it.

use rusqlite::{Connection, Error, ErrorCode, ffi};

use crate::Result;

/// One schema change.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// 1, 2, 3, … without gaps.
    pub number: u32,
    /// The file name without the number and extension, for messages.
    pub name: &'static str,
    pub sql: &'static str,
}

/// Every migration, in order. One line per migration.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        number: 1,
        name: "initial",
        sql: include_str!("../migrations/0001_initial.sql"),
    },
    Migration {
        number: 2,
        name: "s15_monitors",
        sql: include_str!("../migrations/0002_s15_monitors.sql"),
    },
    Migration {
        number: 3,
        name: "s17_alerts_annotations",
        sql: include_str!("../migrations/0003_s17_alerts_annotations.sql"),
    },
    Migration {
        number: 4,
        name: "s22_speed",
        sql: include_str!("../migrations/0004_s22_speed.sql"),
    },
    // Next: number 5.
];

/// The schema version the code expects.
pub fn latest() -> u32 {
    MIGRATIONS.last().map_or(0, |m| m.number)
}

pub(crate) fn version(conn: &Connection) -> Result<u32> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
}

/// Applies the migrations the database does not have yet. A database written by a newer
/// version of the app (a higher `user_version`) is refused rather than touched.
pub(crate) fn apply(conn: &mut Connection) -> Result<()> {
    let current = version(conn)?;
    if current > latest() {
        return Err(Error::SqliteFailure(
            ffi::Error::new(ffi::SQLITE_CANTOPEN),
            Some(format!(
                "{NEWER_SCHEMA} {current}, this app knows {}",
                latest()
            )),
        ));
    }
    for migration in MIGRATIONS.iter().filter(|m| m.number > current) {
        let tx = conn.transaction()?;
        tx.execute_batch(migration.sql)
            .map_err(|e| annotate(e, migration))?;
        tx.pragma_update(None, "user_version", migration.number)?;
        tx.commit()?;
    }
    Ok(())
}

fn annotate(error: Error, migration: &Migration) -> Error {
    match error {
        Error::SqliteFailure(code, message) => Error::SqliteFailure(
            code,
            Some(format!(
                "migration {:04}_{}: {}",
                migration.number,
                migration.name,
                message.unwrap_or_default()
            )),
        ),
        other => other,
    }
}

const NEWER_SCHEMA: &str = "the database schema is newer than this app:";

/// Whether `error` means "the schema is newer than this app" (see [`apply`]).
pub fn is_newer_schema(error: &Error) -> bool {
    matches!(
        error,
        Error::SqliteFailure(e, Some(message))
            if e.code == ErrorCode::CannotOpen && message.starts_with(NEWER_SCHEMA)
    )
}
