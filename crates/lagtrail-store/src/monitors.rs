//! Monitors, their samples, gaps and networks (DESIGN §5.5, §10; ADR 019).
//!
//! - A monitor is a row with its kind and its configuration as JSON (the core's
//!   `MonitorConfig`); the store does not read the JSON.
//! - A sample is one measurement: a status, a value for `ok`, and how late the scheduler's tick
//!   ran (ADR 006). Samples are written in batches, in one transaction each.
//! - A gap is time without measurements for every monitor at once (sleep, network change,
//!   metered connection, pause, app not running). Gaps are stored, so a chart can tell "no data"
//!   from "loss" (DESIGN §5.3).
//! - A network is recognized by comparing fingerprints (the core's rule, ADR 016 §1); samples
//!   carry its id.

use rusqlite::{OptionalExtension, Row, params};

pub use crate::networks::NetworkId;
use crate::{Result, Store};

/// Row id of a monitor.
pub type MonitorId = i64;
/// Row id of a gap.
pub type GapId = i64;

/// A stored monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorRow {
    pub id: MonitorId,
    pub name: String,
    /// `icmp`, `tcp`, `dns`, `http`, `mtr`, `flow_test`, `public_ip`, `ntp`.
    pub kind: String,
    /// JSON.
    pub config: String,
    pub interval_ms: i64,
    pub enabled: bool,
    /// Unix milliseconds.
    pub created: i64,
    pub updated: i64,
}

/// What [`Store::create_monitor`] and [`Store::update_monitor`] write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMonitor<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub config: &'a str,
    pub interval_ms: i64,
    pub enabled: bool,
}

/// DESIGN §5.3: "no measurement ≠ loss".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SampleStatus {
    Ok,
    Timeout,
    Error,
    Skipped,
    Blocked,
}

impl SampleStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SampleStatus::Ok => "ok",
            SampleStatus::Timeout => "timeout",
            SampleStatus::Error => "error",
            SampleStatus::Skipped => "skipped",
            SampleStatus::Blocked => "blocked",
        }
    }

    pub fn parse(text: &str) -> SampleStatus {
        match text {
            "ok" => SampleStatus::Ok,
            "timeout" => SampleStatus::Timeout,
            "error" => SampleStatus::Error,
            "blocked" => SampleStatus::Blocked,
            _ => SampleStatus::Skipped,
        }
    }

    /// A small number for binary series (ADR 019): 0 ok, 1 timeout, 2 error, 3 skipped,
    /// 4 blocked.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Counted in an aggregate's `n`: the network was measured. Skipped and blocked probes
    /// measured nothing.
    pub fn is_measured(self) -> bool {
        matches!(
            self,
            SampleStatus::Ok | SampleStatus::Timeout | SampleStatus::Error
        )
    }
}

/// Ticks later than this ran in a stalled or throttled process (ADR 006, timer rule 3): their
/// values are kept but are not evidence of latency, so aggregates leave them out of the
/// percentiles.
pub const STALLED_MS: u32 = 100;

/// One measurement.
#[derive(Debug, Clone, PartialEq)]
pub struct SampleRow {
    pub monitor_id: MonitorId,
    /// Unix milliseconds: when the probe started.
    pub t: i64,
    /// Order within one run (0 for most monitors).
    pub seq: u32,
    pub value_ms: Option<f64>,
    pub status: SampleStatus,
    /// How late the scheduler's tick ran, in milliseconds.
    pub late_ms: u32,
    /// JSON with what else the monitor measured, if anything.
    pub meta: Option<String>,
    pub network_id: Option<NetworkId>,
}

impl SampleRow {
    /// The tick ran too late for the value to count as latency evidence.
    pub fn stalled(&self) -> bool {
        self.late_ms > STALLED_MS
    }
}

/// Why there are no measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GapReason {
    /// The computer slept (detected from the wall clock jumping ahead of the monotonic clock).
    Sleep,
    /// The network path changed; monitors wait for it to settle.
    NetworkChange,
    /// The connection is metered (DESIGN §10.2).
    Metered,
    /// The user paused monitoring.
    Paused,
    /// The app was not running.
    NotRunning,
    /// No network (no default route).
    Offline,
    /// A speed test loaded the connection; other monitors wait (DESIGN §8.4, S22).
    Load,
}

impl GapReason {
    pub fn as_str(self) -> &'static str {
        match self {
            GapReason::Sleep => "sleep",
            GapReason::NetworkChange => "network-change",
            GapReason::Metered => "metered",
            GapReason::Paused => "paused",
            GapReason::NotRunning => "not-running",
            GapReason::Offline => "offline",
            GapReason::Load => "load",
        }
    }

    pub fn parse(text: &str) -> Option<GapReason> {
        Some(match text {
            "sleep" => GapReason::Sleep,
            "network-change" => GapReason::NetworkChange,
            "metered" => GapReason::Metered,
            "paused" => GapReason::Paused,
            "not-running" => GapReason::NotRunning,
            "offline" => GapReason::Offline,
            "load" => GapReason::Load,
            _ => return None,
        })
    }
}

/// A stored gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapRow {
    pub id: GapId,
    pub start: i64,
    /// `None` while the gap is open.
    pub end: Option<i64>,
    pub reason: GapReason,
}

/// Counts for a size check (counts only: nothing measured is read).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreCounts {
    pub monitors: u64,
    pub samples: u64,
    pub agg_1m: u64,
    pub agg_5m: u64,
    pub agg_1h: u64,
    pub gaps: u64,
    pub networks: u64,
    /// The main database file, from `page_count × page_size` (the WAL file is not included).
    pub bytes: u64,
}

const MONITOR_COLUMNS: &str = "id, name, kind, config, interval_ms, enabled, created, updated";

fn monitor_row(row: &Row<'_>) -> rusqlite::Result<MonitorRow> {
    Ok(MonitorRow {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: row.get(2)?,
        config: row.get(3)?,
        interval_ms: row.get(4)?,
        enabled: row.get(5)?,
        created: row.get(6)?,
        updated: row.get(7)?,
    })
}

pub(crate) fn sample_row(row: &Row<'_>) -> rusqlite::Result<SampleRow> {
    let status: String = row.get(4)?;
    Ok(SampleRow {
        monitor_id: row.get(0)?,
        t: row.get(1)?,
        seq: row.get(2)?,
        value_ms: row.get(3)?,
        status: SampleStatus::parse(&status),
        late_ms: row.get(5)?,
        meta: row.get(6)?,
        network_id: row.get(7)?,
    })
}

pub(crate) const SAMPLE_COLUMNS: &str =
    "monitor_id, t, seq, value_ms, status, late_ms, meta, network_id";

fn gap_row(row: &Row<'_>) -> rusqlite::Result<GapRow> {
    let reason: String = row.get(3)?;
    Ok(GapRow {
        id: row.get(0)?,
        start: row.get(1)?,
        end: row.get(2)?,
        reason: GapReason::parse(&reason).unwrap_or(GapReason::Paused),
    })
}

impl Store {
    /// Stores a new monitor.
    pub fn create_monitor(&self, monitor: &NewMonitor<'_>, now: i64) -> Result<MonitorRow> {
        self.conn.execute(
            "INSERT INTO monitor (name, kind, config, interval_ms, enabled, created, updated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![
                monitor.name,
                monitor.kind,
                monitor.config,
                monitor.interval_ms,
                monitor.enabled,
                now
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        Ok(self.monitor(id)?.expect("the monitor just inserted"))
    }

    /// Replaces a monitor's settings. `None` if there is no such monitor.
    pub fn update_monitor(
        &self,
        id: MonitorId,
        monitor: &NewMonitor<'_>,
        now: i64,
    ) -> Result<Option<MonitorRow>> {
        let changed = self.conn.execute(
            "UPDATE monitor SET name = ?2, kind = ?3, config = ?4, interval_ms = ?5, enabled = ?6,
             updated = ?7 WHERE id = ?1",
            params![
                id,
                monitor.name,
                monitor.kind,
                monitor.config,
                monitor.interval_ms,
                monitor.enabled,
                now
            ],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        self.monitor(id)
    }

    /// Turns a monitor on or off. `false` if there is no such monitor.
    pub fn set_monitor_enabled(&self, id: MonitorId, enabled: bool, now: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE monitor SET enabled = ?2, updated = ?3 WHERE id = ?1",
            params![id, enabled, now],
        )? > 0)
    }

    /// Deletes a monitor with its samples and aggregates. `false` if there was none.
    pub fn delete_monitor(&self, id: MonitorId) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM monitor WHERE id = ?1", params![id])?
            > 0)
    }

    pub fn monitor(&self, id: MonitorId) -> Result<Option<MonitorRow>> {
        self.conn
            .query_row(
                &format!("SELECT {MONITOR_COLUMNS} FROM monitor WHERE id = ?1"),
                params![id],
                monitor_row,
            )
            .optional()
    }

    /// Every monitor, oldest first.
    pub fn monitors(&self) -> Result<Vec<MonitorRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {MONITOR_COLUMNS} FROM monitor ORDER BY id"
        ))?;
        stmt.query_map([], monitor_row)?.collect()
    }

    /// Writes samples in one transaction. A sample with the same monitor, time and `seq` as a
    /// stored one replaces it.
    pub fn insert_samples(&mut self, samples: &[SampleRow]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO sample
                 (monitor_id, t, seq, value_ms, status, late_ms, meta, network_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for s in samples {
                stmt.execute(params![
                    s.monitor_id,
                    s.t,
                    s.seq,
                    s.value_ms,
                    s.status.as_str(),
                    s.late_ms,
                    s.meta,
                    s.network_id
                ])?;
            }
        }
        tx.commit()?;
        Ok(samples.len())
    }

    /// Samples of one monitor with `from <= t < to`, in time order.
    pub fn samples(&self, monitor_id: MonitorId, from: i64, to: i64) -> Result<Vec<SampleRow>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {SAMPLE_COLUMNS} FROM sample
             WHERE monitor_id = ?1 AND t >= ?2 AND t < ?3 ORDER BY t, seq"
        ))?;
        stmt.query_map(params![monitor_id, from, to], sample_row)?
            .collect()
    }

    /// The newest sample of each monitor (for the monitor list).
    pub fn latest_samples(&self) -> Result<Vec<SampleRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {SAMPLE_COLUMNS} FROM sample s
             WHERE t = (SELECT max(t) FROM sample WHERE monitor_id = s.monitor_id)
             ORDER BY monitor_id, seq DESC"
        ))?;
        let mut rows: Vec<SampleRow> = stmt.query_map([], sample_row)?.collect::<Result<_>>()?;
        rows.dedup_by_key(|s| s.monitor_id);
        Ok(rows)
    }

    /// Opens a gap at `start`.
    pub fn open_gap(&self, start: i64, reason: GapReason) -> Result<GapId> {
        self.conn.execute(
            "INSERT INTO gap (t_start, reason) VALUES (?1, ?2)",
            params![start, reason.as_str()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Closes a gap at `end` (never before its start).
    pub fn close_gap(&self, id: GapId, end: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE gap SET t_end = max(t_start, ?2) WHERE id = ?1 AND t_end IS NULL",
            params![id, end],
        )? > 0)
    }

    /// Stores a gap that already ended.
    pub fn insert_gap(&self, start: i64, end: i64, reason: GapReason) -> Result<GapId> {
        self.conn.execute(
            "INSERT INTO gap (t_start, t_end, reason) VALUES (?1, max(?1, ?2), ?3)",
            params![start, end, reason.as_str()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Closes every open gap at `end`: at startup, for gaps left open when the app quit.
    pub fn close_open_gaps(&self, end: i64) -> Result<usize> {
        self.conn.execute(
            "UPDATE gap SET t_end = max(t_start, ?1) WHERE t_end IS NULL",
            params![end],
        )
    }

    /// Gaps that overlap `[from, to)`, open ones included, in time order.
    pub fn gaps(&self, from: i64, to: i64) -> Result<Vec<GapRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, t_start, t_end, reason FROM gap
             WHERE t_start < ?2 AND (t_end IS NULL OR t_end > ?1) ORDER BY t_start",
        )?;
        stmt.query_map(params![from, to], gap_row)?.collect()
    }

    /// Every stored network's fingerprint (JSON), oldest first: the candidates a fingerprint is
    /// matched against (the matching rule is the core's, ADR 016 §1).
    pub fn network_fingerprints(&self) -> Result<Vec<(NetworkId, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, fingerprint FROM network ORDER BY first_seen, id")?;
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    }

    /// Stores a network seen for the first time.
    pub fn insert_seen_network(&self, fingerprint: &str, now: i64) -> Result<NetworkId> {
        self.conn.execute(
            "INSERT INTO network (fingerprint, first_seen, last_seen) VALUES (?1, ?2, ?2)",
            params![fingerprint, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Records that monitors measured on network `id` now, with its merged fingerprint.
    pub fn network_seen(&self, id: NetworkId, fingerprint: &str, now: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE network SET fingerprint = ?2, last_seen = ?3 WHERE id = ?1",
            params![id, fingerprint, now],
        )? > 0)
    }

    /// A bookkeeping value.
    pub fn kv_get(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT value FROM kv WHERE key = ?1", params![key], |row| {
                row.get(0)
            })
            .optional()
    }

    pub fn kv_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub(crate) fn kv_get_i64(&self, key: &str) -> Result<Option<i64>> {
        Ok(self.kv_get(key)?.and_then(|v| v.parse().ok()))
    }

    /// Row counts and the file size, for the size checks of ADR 019.
    pub fn counts(&self) -> Result<StoreCounts> {
        let count = |table: &str| -> Result<u64> {
            self.conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .map(|n| n as u64)
        };
        Ok(StoreCounts {
            monitors: count("monitor")?,
            samples: count("sample")?,
            agg_1m: count("agg_1m")?,
            agg_5m: count("agg_5m")?,
            agg_1h: count("agg_1h")?,
            gaps: count("gap")?,
            networks: count("network")?,
            bytes: self.size_bytes()?,
        })
    }

    /// The database file's size in bytes: `page_count × page_size`.
    pub fn size_bytes(&self) -> Result<u64> {
        let pages: i64 = self
            .conn
            .pragma_query_value(None, "page_count", |row| row.get(0))?;
        let size: i64 = self
            .conn
            .pragma_query_value(None, "page_size", |row| row.get(0))?;
        Ok((pages * size) as u64)
    }
}
