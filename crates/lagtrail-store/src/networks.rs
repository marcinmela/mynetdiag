//! Networks the user has named (§5.5 `network`; ADR 016).
//!
//! A row holds the user's label, the network's fingerprint as JSON (the last one seen, with
//! values that were known earlier kept) and when it was first seen. Which row a fingerprint
//! belongs to is decided by the caller (`lagtrail_core::network`), not here: the store does not
//! know the fingerprint's shape.
//!
//! Also here: the fingerprints of stored runs, read without loading the whole runs, so the
//! Connection tab can find the last public address measured on the current network.

use rusqlite::{OptionalExtension, params};

use crate::{Result, RunId, Store};

/// Row id of a network.
pub type NetworkId = i64;

/// One stored network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRow {
    pub id: NetworkId,
    /// The name the user gave it; `None` when it has none.
    pub label: Option<String>,
    /// JSON.
    pub fingerprint: String,
    /// Unix milliseconds.
    pub first_seen: i64,
}

/// The fingerprint a finished run was made on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFingerprint {
    pub run_id: RunId,
    /// Unix milliseconds.
    pub started: i64,
    /// JSON; `null` when the run could not read it.
    pub fingerprint: String,
}

/// A label as stored: trimmed, and `None` when empty.
fn clean(label: Option<&str>) -> Option<&str> {
    label.map(str::trim).filter(|l| !l.is_empty())
}

impl Store {
    /// Every stored network, oldest first.
    pub fn networks(&self) -> Result<Vec<NetworkRow>> {
        let mut statement = self
            .conn
            .prepare("SELECT id, label, fingerprint, first_seen FROM network ORDER BY id")?;
        statement
            .query_map([], |row| {
                Ok(NetworkRow {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    fingerprint: row.get(2)?,
                    first_seen: row.get(3)?,
                })
            })?
            .collect()
    }

    /// One network.
    pub fn network(&self, id: NetworkId) -> Result<Option<NetworkRow>> {
        self.conn
            .query_row(
                "SELECT id, label, fingerprint, first_seen FROM network WHERE id = ?1",
                [id],
                |row| {
                    Ok(NetworkRow {
                        id: row.get(0)?,
                        label: row.get(1)?,
                        fingerprint: row.get(2)?,
                        first_seen: row.get(3)?,
                    })
                },
            )
            .optional()
    }

    /// Records a network. An empty label is stored as none. It counts as seen at `first_seen`
    /// (`last_seen`, migration 0002).
    pub fn add_network(
        &mut self,
        label: Option<&str>,
        fingerprint: &str,
        first_seen: i64,
    ) -> Result<NetworkId> {
        self.conn.execute(
            "INSERT INTO network (label, fingerprint, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)",
            params![clean(label), fingerprint, first_seen],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Replaces a network's label; an empty one removes it. `false` if there is no such network.
    pub fn set_network_label(&mut self, id: NetworkId, label: Option<&str>) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE network SET label = ?2 WHERE id = ?1",
            params![id, clean(label)],
        )?;
        Ok(changed > 0)
    }

    /// Replaces a network's fingerprint. `false` if there is no such network.
    pub fn set_network_fingerprint(&mut self, id: NetworkId, fingerprint: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE network SET fingerprint = ?2 WHERE id = ?1",
            params![id, fingerprint],
        )?;
        Ok(changed > 0)
    }

    /// The fingerprints of the newest finished runs, newest first.
    pub fn run_fingerprints(&self, limit: u32) -> Result<Vec<RunFingerprint>> {
        let mut statement = self.conn.prepare(
            "SELECT r.id, r.started, x.data FROM run r \
             JOIN result x ON x.run_id = r.id AND x.test_id = 'fingerprint' \
             WHERE r.state = 'finished' ORDER BY r.started DESC, r.id DESC LIMIT ?1",
        )?;
        statement
            .query_map([limit], |row| {
                Ok(RunFingerprint {
                    run_id: row.get(0)?,
                    started: row.get(1)?,
                    fingerprint: row.get(2)?,
                })
            })?
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::{FinishedRun, NewRun, ResultRow, Store};

    #[test]
    fn networks_are_added_named_and_updated() {
        let mut store = Store::open_in_memory().unwrap();
        assert!(store.networks().unwrap().is_empty());
        let home = store.add_network(Some("  Home "), "{\"a\":1}", 10).unwrap();
        let other = store.add_network(Some(""), "{\"b\":2}", 20).unwrap();

        let all = store.networks().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, home);
        assert_eq!(all[0].label.as_deref(), Some("Home"));
        assert_eq!(all[0].first_seen, 10);
        assert_eq!(all[1].label, None, "an empty label is no label");

        assert!(store.set_network_label(other, Some("Office")).unwrap());
        assert!(store.set_network_fingerprint(other, "{\"b\":3}").unwrap());
        let office = store.network(other).unwrap().unwrap();
        assert_eq!(office.label.as_deref(), Some("Office"));
        assert_eq!(office.fingerprint, "{\"b\":3}");

        assert!(store.set_network_label(home, Some(" ")).unwrap());
        assert_eq!(store.network(home).unwrap().unwrap().label, None);

        assert!(!store.set_network_label(999, Some("x")).unwrap());
        assert!(!store.set_network_fingerprint(999, "{}").unwrap());
        assert_eq!(store.network(999).unwrap(), None);
    }

    fn finished(store: &mut Store, started: i64, fingerprint: &str) -> i64 {
        let id = store
            .start_run(&NewRun {
                suite: "quick_scan",
                started,
                label: None,
            })
            .unwrap();
        store
            .finish_run(
                id,
                &FinishedRun {
                    started,
                    outcome: "{\"outcome\":\"completed\"}".into(),
                    finished: started + 1,
                    duration_ms: 1,
                    watchdog_overruns: None,
                    results: vec![
                        ResultRow {
                            test_id: "fingerprint".into(),
                            data: fingerprint.into(),
                        },
                        ResultRow {
                            test_id: "multipath".into(),
                            data: "[]".into(),
                        },
                    ],
                    findings: Vec::new(),
                },
            )
            .unwrap();
        id
    }

    #[test]
    fn run_fingerprints_are_newest_first_and_skip_unfinished_runs() {
        let mut store = Store::open_in_memory().unwrap();
        let old = finished(&mut store, 100, "{\"n\":1}");
        let new = finished(&mut store, 300, "null");
        store
            .start_run(&NewRun {
                suite: "quick_scan",
                started: 400,
                label: None,
            })
            .unwrap();

        let rows = store.run_fingerprints(10).unwrap();
        let ids: Vec<i64> = rows.iter().map(|r| r.run_id).collect();
        assert_eq!(ids, vec![new, old]);
        assert_eq!(rows[0].fingerprint, "null");
        assert_eq!(rows[1].started, 100);
        assert_eq!(store.run_fingerprints(1).unwrap().len(), 1);
    }
}
