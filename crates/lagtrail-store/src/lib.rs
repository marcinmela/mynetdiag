//! SQLite storage (DESIGN §5.5, ADR 015).
//!
//! - [`migrations`]: the schema as numbered SQL files, applied in order at [`Store::open`].
//! - [`runs`]: diagnostic runs, their results and findings.
//! - [`monitors`] (S15): monitors, samples, gaps, networks and bookkeeping values.
//! - [`aggregate`] (S15): 1-minute, 5-minute and hourly aggregates, retention, and range queries
//!   that pick raw samples or aggregates for a chart (ADR 006, ADR 019).
//! - [`networks`]: networks the user has named (S12).
//! - [`experiments`]: experiments and their runs (S18).
//! - [`alerts`], [`events`], [`annotations`], [`availability`] (S17): alert rules and their
//!   state, timeline events (alerts), the user's notes, hourly availability.
//! - [`speed`] (S22): speed tests and the data they used (ADR 027).
//!
//! The store knows rows, not the core's types: JSON columns arrive as text, already serialized
//! by the caller. That keeps the dependency pointing from `lagtrail-core` (the scheduler, S15)
//! to the store and not back.

use std::path::Path;
use std::time::Duration;

use rusqlite::Connection;

pub mod aggregate;
pub mod alerts;
pub mod annotations;
pub mod availability;
pub mod events;
pub mod experiments;
pub mod migrations;
pub mod monitors;
pub mod networks;
pub mod runs;
pub mod speed;

#[cfg(test)]
mod history_tests;
#[cfg(test)]
mod monitor_tests;
#[cfg(test)]
mod tests;

pub use aggregate::{
    AggRow, AggregateReport, Level, Resolution, Retention, RetentionReport, Series, SeriesLimits,
    choose_resolution,
};
pub use alerts::{AlertRuleId, AlertRuleRow, AlertStateRow, NewAlertRule};
pub use annotations::{AnnotationId, AnnotationRow, NewAnnotation};
pub use availability::HourAvailability;
pub use events::{ALERT_EVENT, EventId, EventRow};
pub use experiments::{ExperimentId, ExperimentRow, ExperimentRunRow};
pub use monitors::{
    GapId, GapReason, GapRow, MonitorId, MonitorRow, NewMonitor, STALLED_MS, SampleRow,
    SampleStatus, StoreCounts,
};
pub use networks::{NetworkId, NetworkRow, RunFingerprint};
pub use runs::{
    FindingRow, FinishedRun, NewRun, ResultRow, RunId, RunState, RunSummary, StoredRun,
};
pub use rusqlite::Error;
pub use speed::{NewSpeedTest, SpeedTestId, SpeedTestRow};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// How long a statement waits for another connection's lock before failing.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// One connection to the database.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens (or creates) the database at `path` and brings its schema up to date. The parent
    /// folder must exist.
    pub fn open(path: &Path) -> Result<Store> {
        let conn = Connection::open(path)?;
        // WAL: readers do not block the writer (the UI reads while a scan or monitor writes).
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::init(conn)
    }

    /// A private database in memory (tests).
    pub fn open_in_memory() -> Result<Store> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Store> {
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        migrations::apply(&mut conn)?;
        Ok(Store { conn })
    }

    /// The schema version: the number of the last migration applied.
    pub fn schema_version(&self) -> Result<u32> {
        migrations::version(&self.conn)
    }

    /// The connection, for modules of later sessions that add their own queries.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}
