//! Experiments (§5.5 `experiment`; S18, ADR 021): a named series of runs of the same test
//! suite, each made after one change (cable, Wi-Fi, a router restart, …).
//!
//! No migration: the `experiment` table and `run.experiment_id` exist since 0001. A run joins
//! an experiment after it started; `run.label` holds the change made before it, as the caller's
//! token (`lagtrail_diagnosis::experiments::Change`, snake_case). The store does not interpret
//! it.

use rusqlite::{OptionalExtension, params};

use crate::{Result, RunId, Store};

/// Row id of an experiment.
pub type ExperimentId = i64;

/// One experiment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentRow {
    pub id: ExperimentId,
    pub name: String,
    /// Unix milliseconds.
    pub created: i64,
    /// Runs in it.
    pub runs: u32,
}

/// A run of an experiment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentRunRow {
    pub run_id: RunId,
    /// The change made before the run (the caller's token).
    pub label: Option<String>,
}

const COLUMNS: &str = "e.id, e.name, e.created, \
     (SELECT COUNT(*) FROM run r WHERE r.experiment_id = e.id)";

fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExperimentRow> {
    Ok(ExperimentRow {
        id: row.get(0)?,
        name: row.get(1)?,
        created: row.get(2)?,
        runs: row.get(3)?,
    })
}

impl Store {
    /// Records a new experiment.
    pub fn add_experiment(&mut self, name: &str, created: i64) -> Result<ExperimentId> {
        self.conn.execute(
            "INSERT INTO experiment (name, created) VALUES (?1, ?2)",
            params![name, created],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Every experiment, newest first.
    pub fn experiments(&self) -> Result<Vec<ExperimentRow>> {
        let mut statement = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM experiment e ORDER BY e.created DESC, e.id DESC"
        ))?;
        statement.query_map([], row)?.collect()
    }

    /// One experiment.
    pub fn experiment(&self, id: ExperimentId) -> Result<Option<ExperimentRow>> {
        self.conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM experiment e WHERE e.id = ?1"),
                [id],
                row,
            )
            .optional()
    }

    /// Renames an experiment. Returns whether it exists.
    pub fn rename_experiment(&mut self, id: ExperimentId, name: &str) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE experiment SET name = ?2 WHERE id = ?1",
            params![id, name],
        )? == 1)
    }

    /// Deletes an experiment. Its runs stay, as ordinary scans without a change label.
    pub fn delete_experiment(&mut self, id: ExperimentId) -> Result<bool> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE run SET experiment_id = NULL, label = NULL WHERE experiment_id = ?1",
            [id],
        )?;
        let deleted = tx.execute("DELETE FROM experiment WHERE id = ?1", [id])? == 1;
        tx.commit()?;
        Ok(deleted)
    }

    /// Adds `run` to experiment `id` with the change made before it. A run belongs to one
    /// experiment: returns `false` if the run or the experiment does not exist, or the run is
    /// already in another experiment.
    pub fn add_experiment_run(
        &mut self,
        id: ExperimentId,
        run: RunId,
        label: &str,
    ) -> Result<bool> {
        if self.experiment(id)?.is_none() {
            return Ok(false);
        }
        Ok(self.conn.execute(
            "UPDATE run SET experiment_id = ?1, label = ?3 \
             WHERE id = ?2 AND (experiment_id IS NULL OR experiment_id = ?1)",
            params![id, run, label],
        )? == 1)
    }

    /// Takes `run` out of experiment `id`; the run stays as an ordinary scan.
    pub fn remove_experiment_run(&mut self, id: ExperimentId, run: RunId) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE run SET experiment_id = NULL, label = NULL \
             WHERE id = ?2 AND experiment_id = ?1",
            params![id, run],
        )? == 1)
    }

    /// The runs of experiment `id`, in the order they were made.
    pub fn experiment_runs(&self, id: ExperimentId) -> Result<Vec<ExperimentRunRow>> {
        let mut statement = self
            .conn
            .prepare("SELECT id, label FROM run WHERE experiment_id = ?1 ORDER BY started, id")?;
        statement
            .query_map([id], |row| {
                Ok(ExperimentRunRow {
                    run_id: row.get(0)?,
                    label: row.get(1)?,
                })
            })?
            .collect()
    }

    /// The experiment `run` belongs to.
    pub fn run_experiment(&self, run: RunId) -> Result<Option<ExperimentId>> {
        Ok(self
            .conn
            .query_row(
                "SELECT experiment_id FROM run WHERE id = ?1",
                [run],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }
}

#[cfg(test)]
mod tests {
    use crate::{NewRun, Store};

    fn run(store: &mut Store, started: i64) -> i64 {
        store
            .start_run(&NewRun {
                suite: "quick_scan",
                started,
                label: None,
            })
            .unwrap()
    }

    #[test]
    fn experiments_hold_runs_in_order() {
        let mut store = Store::open_in_memory().unwrap();
        let a = run(&mut store, 2_000);
        let b = run(&mut store, 1_000);
        let e = store.add_experiment("Lost DNS", 500).unwrap();
        assert!(store.add_experiment_run(e, a, "baseline").unwrap());
        assert!(store.add_experiment_run(e, b, "to_wifi").unwrap());
        let runs = store.experiment_runs(e).unwrap();
        assert_eq!(
            runs.iter()
                .map(|r| (r.run_id, r.label.as_deref()))
                .collect::<Vec<_>>(),
            [(b, Some("to_wifi")), (a, Some("baseline"))]
        );
        assert_eq!(store.run_experiment(a).unwrap(), Some(e));
        let row = store.experiment(e).unwrap().unwrap();
        assert_eq!(
            (row.name.as_str(), row.created, row.runs),
            ("Lost DNS", 500, 2)
        );
        // Another experiment cannot take a run that has one.
        let other = store.add_experiment("Other", 600).unwrap();
        assert!(!store.add_experiment_run(other, a, "baseline").unwrap());
        assert!(!store.add_experiment_run(99, b, "baseline").unwrap());
        assert_eq!(
            store
                .experiments()
                .unwrap()
                .iter()
                .map(|e| e.id)
                .collect::<Vec<_>>(),
            [other, e]
        );
    }

    #[test]
    fn renaming_removing_and_deleting() {
        let mut store = Store::open_in_memory().unwrap();
        let a = run(&mut store, 1_000);
        let e = store.add_experiment("x", 1).unwrap();
        assert!(store.rename_experiment(e, "Lost DNS").unwrap());
        assert!(!store.rename_experiment(42, "y").unwrap());
        store.add_experiment_run(e, a, "baseline").unwrap();
        assert!(store.remove_experiment_run(e, a).unwrap());
        assert!(store.experiment_runs(e).unwrap().is_empty());
        store.add_experiment_run(e, a, "baseline").unwrap();
        assert!(store.delete_experiment(e).unwrap());
        assert_eq!(store.experiment(e).unwrap(), None);
        // The run stays, without its experiment and label.
        assert_eq!(store.run_experiment(a).unwrap(), None);
        assert_eq!(store.run(a).unwrap().unwrap().summary.label, None);
    }
}
