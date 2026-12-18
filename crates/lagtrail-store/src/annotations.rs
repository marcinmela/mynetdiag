//! The user's annotations on the timeline (DESIGN §10.3; S17, ADR 022).

use rusqlite::{OptionalExtension, Row, params};

use crate::{NetworkId, Result, Store};

/// Row id of an annotation.
pub type AnnotationId = i64;

/// A stored annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationRow {
    pub id: AnnotationId,
    /// Unix milliseconds.
    pub t: i64,
    /// Set for a span ("technician on site 10:00–12:00").
    pub end: Option<i64>,
    pub text: String,
    pub network_id: Option<NetworkId>,
    pub created: i64,
    pub updated: i64,
}

/// What [`Store::add_annotation`] and [`Store::update_annotation`] write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAnnotation<'a> {
    pub t: i64,
    pub end: Option<i64>,
    pub text: &'a str,
    pub network_id: Option<NetworkId>,
}

const COLUMNS: &str = "id, t, t_end, text, network_id, created, updated";

fn annotation_row(row: &Row<'_>) -> rusqlite::Result<AnnotationRow> {
    Ok(AnnotationRow {
        id: row.get(0)?,
        t: row.get(1)?,
        end: row.get(2)?,
        text: row.get(3)?,
        network_id: row.get(4)?,
        created: row.get(5)?,
        updated: row.get(6)?,
    })
}

impl Store {
    /// Stores an annotation. An end before the start is dropped.
    pub fn add_annotation(&self, a: &NewAnnotation<'_>, now: i64) -> Result<AnnotationRow> {
        self.conn.execute(
            "INSERT INTO annotation (t, t_end, text, network_id, created, updated)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![a.t, a.end.filter(|&e| e >= a.t), a.text, a.network_id, now],
        )?;
        let id = self.conn.last_insert_rowid();
        Ok(self.annotation(id)?.expect("just inserted"))
    }

    /// Replaces an annotation's time and text (its network stays). `None` if there is none.
    pub fn update_annotation(
        &self,
        id: AnnotationId,
        a: &NewAnnotation<'_>,
        now: i64,
    ) -> Result<Option<AnnotationRow>> {
        let changed = self.conn.execute(
            "UPDATE annotation SET t = ?2, t_end = ?3, text = ?4, updated = ?5 WHERE id = ?1",
            params![id, a.t, a.end.filter(|&e| e >= a.t), a.text, now],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        self.annotation(id)
    }

    pub fn delete_annotation(&self, id: AnnotationId) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM annotation WHERE id = ?1", params![id])?
            == 1)
    }

    pub fn annotation(&self, id: AnnotationId) -> Result<Option<AnnotationRow>> {
        self.conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM annotation WHERE id = ?1"),
                params![id],
                annotation_row,
            )
            .optional()
    }

    /// Annotations that overlap `[from, to)`, in time order.
    pub fn annotations(&self, from: i64, to: i64) -> Result<Vec<AnnotationRow>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM annotation
             WHERE t < ?2 AND COALESCE(t_end, t) >= ?1 ORDER BY t, id"
        ))?;
        stmt.query_map(params![from, to], annotation_row)?.collect()
    }
}
