//! Speed tests (S22, ADR 027): one row per test, with the report as JSON text, and the data the
//! tests used for the daily limit.

use rusqlite::{OptionalExtension, Row, params};

use crate::{MonitorId, NetworkId, Result, Store};

/// Row id of a speed test.
pub type SpeedTestId = i64;

/// What [`Store::add_speed_test`] writes. The figures repeat parts of `report` for lists.
#[derive(Debug, Clone, PartialEq)]
pub struct NewSpeedTest<'a> {
    pub started: i64,
    /// `manual` or `monitor`.
    pub origin: &'a str,
    pub monitor_id: Option<MonitorId>,
    pub network_id: Option<NetworkId>,
    pub server_kind: &'a str,
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
    pub idle_ms: Option<f64>,
    pub increase_ms: Option<f64>,
    pub grade: Option<&'a str>,
    pub bytes: u64,
    pub outcome: &'a str,
    pub report: &'a str,
}

/// A stored speed test.
#[derive(Debug, Clone, PartialEq)]
pub struct SpeedTestRow {
    pub id: SpeedTestId,
    pub started: i64,
    pub origin: String,
    pub monitor_id: Option<MonitorId>,
    pub network_id: Option<NetworkId>,
    pub server_kind: String,
    pub download_bps: Option<f64>,
    pub upload_bps: Option<f64>,
    pub idle_ms: Option<f64>,
    pub increase_ms: Option<f64>,
    pub grade: Option<String>,
    pub bytes: u64,
    pub outcome: String,
    pub report: String,
}

const COLUMNS: &str = "id, started, origin, monitor_id, network_id, server_kind, download_bps, \
                       upload_bps, idle_ms, increase_ms, grade, bytes, outcome, report";

fn speed_row(row: &Row<'_>) -> rusqlite::Result<SpeedTestRow> {
    Ok(SpeedTestRow {
        id: row.get(0)?,
        started: row.get(1)?,
        origin: row.get(2)?,
        monitor_id: row.get(3)?,
        network_id: row.get(4)?,
        server_kind: row.get(5)?,
        download_bps: row.get(6)?,
        upload_bps: row.get(7)?,
        idle_ms: row.get(8)?,
        increase_ms: row.get(9)?,
        grade: row.get(10)?,
        bytes: row.get::<_, i64>(11)?.max(0) as u64,
        outcome: row.get(12)?,
        report: row.get(13)?,
    })
}

impl Store {
    pub fn add_speed_test(&self, t: &NewSpeedTest<'_>) -> Result<SpeedTestId> {
        self.conn.execute(
            "INSERT INTO speed_test (started, origin, monitor_id, network_id, server_kind,
               download_bps, upload_bps, idle_ms, increase_ms, grade, bytes, outcome, report)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                t.started,
                t.origin,
                t.monitor_id,
                t.network_id,
                t.server_kind,
                t.download_bps,
                t.upload_bps,
                t.idle_ms,
                t.increase_ms,
                t.grade,
                i64::try_from(t.bytes).unwrap_or(i64::MAX),
                t.outcome,
                t.report,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn speed_test(&self, id: SpeedTestId) -> Result<Option<SpeedTestRow>> {
        self.conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM speed_test WHERE id = ?1"),
                params![id],
                speed_row,
            )
            .optional()
    }

    /// The latest tests, newest first.
    pub fn speed_tests(&self, limit: u32) -> Result<Vec<SpeedTestRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM speed_test ORDER BY started DESC, id DESC LIMIT ?1"
        ))?;
        stmt.query_map(params![limit], speed_row)?.collect()
    }

    /// Bytes used by tests that started at or after `since`.
    pub fn speed_bytes_since(&self, since: i64) -> Result<u64> {
        let total: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM speed_test WHERE started >= ?1",
            params![since],
            |row| row.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    /// Tests of `server_kind` that started at or after `since`: (by monitors, in all).
    pub fn speed_test_counts_since(&self, since: i64, server_kind: &str) -> Result<(u32, u32)> {
        self.conn.query_row(
            "SELECT COALESCE(SUM(origin = 'monitor'), 0), COUNT(*) FROM speed_test
             WHERE started >= ?1 AND server_kind = ?2",
            params![since, server_kind],
            |row| Ok((row.get::<_, i64>(0)? as u32, row.get::<_, i64>(1)? as u32)),
        )
    }

    /// Deletes one test. `false` if there was none.
    pub fn delete_speed_test(&self, id: SpeedTestId) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM speed_test WHERE id = ?1", params![id])?
            > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test(started: i64, bytes: u64) -> NewSpeedTest<'static> {
        NewSpeedTest {
            started,
            origin: "manual",
            monitor_id: None,
            network_id: None,
            server_kind: "http",
            download_bps: Some(50e6),
            upload_bps: None,
            idle_ms: Some(12.0),
            increase_ms: Some(80.0),
            grade: Some("C"),
            bytes,
            outcome: "completed",
            report: "{}",
        }
    }

    #[test]
    fn tests_are_stored_listed_and_summed_per_day() {
        let store = Store::open_in_memory().unwrap();
        let a = store.add_speed_test(&test(1_000, 10)).unwrap();
        let b = store.add_speed_test(&test(5_000, 20)).unwrap();
        store.add_speed_test(&test(9_000, 40)).unwrap();
        let list = store.speed_tests(2).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].started, 9_000);
        assert_eq!(list[1].id, b);
        assert_eq!(store.speed_bytes_since(5_000).unwrap(), 60);
        assert_eq!(store.speed_bytes_since(0).unwrap(), 70);
        store
            .add_speed_test(&NewSpeedTest {
                origin: "monitor",
                server_kind: "mlab",
                ..test(9_500, 1)
            })
            .unwrap();
        assert_eq!(store.speed_test_counts_since(0, "mlab").unwrap(), (1, 1));
        assert_eq!(store.speed_test_counts_since(0, "http").unwrap(), (0, 3));
        assert_eq!(
            store.speed_test_counts_since(9_600, "mlab").unwrap(),
            (0, 0)
        );
        let row = store.speed_test(a).unwrap().unwrap();
        assert_eq!(row.grade.as_deref(), Some("C"));
        assert_eq!(row.download_bps, Some(50e6));
        assert!(store.delete_speed_test(a).unwrap());
        assert!(!store.delete_speed_test(a).unwrap());
        assert_eq!(store.speed_bytes_since(0).unwrap(), 61);
    }

    #[test]
    fn a_deleted_monitor_leaves_its_tests() {
        let store = Store::open_in_memory().unwrap();
        let m = store
            .create_monitor(
                &crate::NewMonitor {
                    name: "Speed",
                    kind: "speed",
                    config: r#"{"kind":"speed"}"#,
                    interval_ms: 86_400_000,
                    enabled: false,
                },
                0,
            )
            .unwrap()
            .id;
        let id = store
            .add_speed_test(&NewSpeedTest {
                origin: "monitor",
                monitor_id: Some(m),
                ..test(1, 1)
            })
            .unwrap();
        store.delete_monitor(m).unwrap();
        assert_eq!(store.speed_test(id).unwrap().unwrap().monitor_id, None);
    }
}
