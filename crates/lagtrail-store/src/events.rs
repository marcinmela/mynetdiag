//! Events on the timeline (§5.5 `event`; S17, ADR 022).
//!
//! An event is a time, a kind and JSON data. S17 writes one kind, `alert`: a row per alert, at
//! the time its problem began, whose data gets the alert's end when it clears. The store does not
//! read the JSON, except to find alerts that overlap a range (`end` in the data).

use rusqlite::{OptionalExtension, Row, params};

use crate::{NetworkId, Result, Store};

/// Row id of an event.
pub type EventId = i64;

/// The kind of an alert's row.
pub const ALERT_EVENT: &str = "alert";

/// A stored event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRow {
    pub id: EventId,
    /// Unix milliseconds.
    pub t: i64,
    pub kind: String,
    /// JSON.
    pub data: Option<String>,
    pub network_id: Option<NetworkId>,
}

fn event_row(row: &Row<'_>) -> rusqlite::Result<EventRow> {
    Ok(EventRow {
        id: row.get(0)?,
        t: row.get(1)?,
        kind: row.get(2)?,
        data: row.get(3)?,
        network_id: row.get(4)?,
    })
}

impl Store {
    /// Stores an event.
    pub fn insert_event(
        &self,
        t: i64,
        kind: &str,
        data: Option<&str>,
        network_id: Option<NetworkId>,
    ) -> Result<EventId> {
        self.conn.execute(
            "INSERT INTO event (t, kind, data, network_id) VALUES (?1, ?2, ?3, ?4)",
            params![t, kind, data, network_id],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Replaces an event's data. `false` if there is no such event.
    pub fn set_event_data(&self, id: EventId, data: &str) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE event SET data = ?2 WHERE id = ?1",
            params![id, data],
        )? == 1)
    }

    pub fn event(&self, id: EventId) -> Result<Option<EventRow>> {
        self.conn
            .query_row(
                "SELECT id, t, kind, data, network_id FROM event WHERE id = ?1",
                params![id],
                event_row,
            )
            .optional()
    }

    /// Events of `kind` with `from <= t < to`, in time order.
    pub fn events(&self, kind: &str, from: i64, to: i64) -> Result<Vec<EventRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, t, kind, data, network_id FROM event
             WHERE kind = ?1 AND t >= ?2 AND t < ?3 ORDER BY t, id",
        )?;
        stmt.query_map(params![kind, from, to], event_row)?
            .collect()
    }

    /// Alerts that overlap `[from, to)`: those that began before `to` and have not ended before
    /// `from` (an open alert has no `end`). In time order.
    pub fn alerts_overlapping(&self, from: i64, to: i64) -> Result<Vec<EventRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, t, kind, data, network_id FROM event
             WHERE kind = ?1 AND t < ?3
               AND (json_extract(data, '$.end') IS NULL OR json_extract(data, '$.end') >= ?2)
             ORDER BY t, id",
        )?;
        stmt.query_map(params![ALERT_EVENT, from, to], event_row)?
            .collect()
    }
}
