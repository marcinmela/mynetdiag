//! Diagnostic runs (§5.5 `run`, `result`, `finding`).
//!
//! A run is written in two steps: [`Store::start_run`] when it starts (state `running`) and
//! [`Store::finish_run`] with everything it measured. A run still `running` when the app opens
//! again was cut short by quitting; [`Store::interrupt_unfinished_runs`] marks it.

use rusqlite::{OptionalExtension, Row, params};

use crate::{Result, Store};

/// Row id of a run.
pub type RunId = i64;

/// Where a run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Running,
    Finished,
    /// The app quit (or crashed) before the run ended.
    Interrupted,
}

impl RunState {
    pub fn as_str(self) -> &'static str {
        match self {
            RunState::Running => "running",
            RunState::Finished => "finished",
            RunState::Interrupted => "interrupted",
        }
    }

    fn parse(text: &str) -> RunState {
        match text {
            "running" => RunState::Running,
            "finished" => RunState::Finished,
            _ => RunState::Interrupted,
        }
    }
}

/// A run that starts now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRun<'a> {
    /// The suite id (`quick_scan`).
    pub suite: &'a str,
    /// Unix milliseconds.
    pub started: i64,
    pub label: Option<&'a str>,
}

/// One part of a run's results (§5.5 `result`): the fingerprint, a step, the multipath list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultRow {
    pub test_id: String,
    /// JSON.
    pub data: String,
}

/// One finding of the diagnosis (§5.5 `finding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRow {
    /// The finding id (`flow_dependent_loss`).
    pub code: String,
    /// The evidence level (`certain`).
    pub level: String,
    /// Shown first.
    pub main: bool,
    /// The whole finding as JSON: suspects, cleared segments, next steps, evidence.
    pub evidence: String,
}

/// Everything a finished run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinishedRun {
    /// When the run really started (Unix milliseconds); replaces the time given to
    /// [`Store::start_run`].
    pub started: i64,
    /// JSON of how the run ended.
    pub outcome: String,
    /// Unix milliseconds.
    pub finished: i64,
    pub duration_ms: i64,
    pub watchdog_overruns: Option<i64>,
    pub results: Vec<ResultRow>,
    pub findings: Vec<FindingRow>,
}

/// A row of the run list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub id: RunId,
    pub suite: String,
    pub started: i64,
    pub state: RunState,
    pub outcome: Option<String>,
    pub duration_ms: Option<i64>,
    pub label: Option<String>,
    /// The main finding's code and level.
    pub main_finding: Option<(String, String)>,
}

/// A run with everything stored for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRun {
    pub summary: RunSummary,
    pub watchdog_overruns: Option<i64>,
    /// In `seq` order.
    pub results: Vec<ResultRow>,
    /// In `seq` order (the diagnosis order).
    pub findings: Vec<FindingRow>,
}

const SUMMARY_COLUMNS: &str = "r.id, r.suite, r.started, r.state, r.outcome, r.duration_ms, \
     r.label, f.code, f.level";

fn summary(row: &Row<'_>) -> rusqlite::Result<RunSummary> {
    let code: Option<String> = row.get(7)?;
    let level: Option<String> = row.get(8)?;
    Ok(RunSummary {
        id: row.get(0)?,
        suite: row.get(1)?,
        started: row.get(2)?,
        state: RunState::parse(&row.get::<_, String>(3)?),
        outcome: row.get(4)?,
        duration_ms: row.get(5)?,
        label: row.get(6)?,
        main_finding: code.zip(level),
    })
}

impl Store {
    /// Records a run that starts now (state `running`).
    pub fn start_run(&mut self, run: &NewRun<'_>) -> Result<RunId> {
        self.conn.execute(
            "INSERT INTO run (suite, started, label, state) VALUES (?1, ?2, ?3, 'running')",
            params![run.suite, run.started, run.label],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Stores what a run produced and marks it finished, in one transaction. Fails with
    /// `QueryReturnedNoRows` if `id` is not a running run.
    pub fn finish_run(&mut self, id: RunId, run: &FinishedRun) -> Result<()> {
        let tx = self.conn.transaction()?;
        let updated = tx.execute(
            "UPDATE run SET state = 'finished', started = ?2, outcome = ?3, finished = ?4, \
             duration_ms = ?5, watchdog_overruns = ?6 WHERE id = ?1 AND state = 'running'",
            params![
                id,
                run.started,
                run.outcome,
                run.finished,
                run.duration_ms,
                run.watchdog_overruns
            ],
        )?;
        if updated == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        {
            let mut insert = tx.prepare(
                "INSERT INTO result (run_id, seq, test_id, data) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (seq, r) in run.results.iter().enumerate() {
                insert.execute(params![id, seq as i64, r.test_id, r.data])?;
            }
            let mut insert = tx.prepare(
                "INSERT INTO finding (run_id, seq, code, level, main, evidence) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for (seq, f) in run.findings.iter().enumerate() {
                insert.execute(params![id, seq as i64, f.code, f.level, f.main, f.evidence])?;
            }
        }
        tx.commit()
    }

    /// Marks runs still `running` as interrupted; call once at startup, before any run starts.
    /// Returns how many there were.
    pub fn interrupt_unfinished_runs(&mut self) -> Result<usize> {
        self.conn.execute(
            "UPDATE run SET state = 'interrupted' WHERE state = 'running'",
            [],
        )
    }

    /// Marks one run as interrupted if it is still running (its task ended without a result).
    pub fn interrupt_run(&mut self, id: RunId) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE run SET state = 'interrupted' WHERE id = ?1 AND state = 'running'",
            [id],
        )? == 1)
    }

    /// The newest runs first.
    pub fn runs(&self, limit: u32) -> Result<Vec<RunSummary>> {
        let sql = format!(
            "SELECT {SUMMARY_COLUMNS} FROM run r \
             LEFT JOIN finding f ON f.run_id = r.id AND f.main = 1 \
             ORDER BY r.started DESC, r.id DESC LIMIT ?1"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        stmt.query_map([limit], summary)?.collect()
    }

    /// Runs that started in `[from, to)`, oldest first (S17: the History tab's timeline).
    pub fn runs_between(&self, from: i64, to: i64) -> Result<Vec<RunSummary>> {
        let sql = format!(
            "SELECT {SUMMARY_COLUMNS} FROM run r \
             LEFT JOIN finding f ON f.run_id = r.id AND f.main = 1 \
             WHERE r.started >= ?1 AND r.started < ?2 ORDER BY r.started, r.id"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        stmt.query_map([from, to], summary)?.collect()
    }

    /// One run with its results and findings.
    pub fn run(&self, id: RunId) -> Result<Option<StoredRun>> {
        let sql = format!(
            "SELECT {SUMMARY_COLUMNS}, r.watchdog_overruns FROM run r \
             LEFT JOIN finding f ON f.run_id = r.id AND f.main = 1 WHERE r.id = ?1"
        );
        let Some((summary, watchdog_overruns)) = self
            .conn
            .query_row(&sql, [id], |row| Ok((summary(row)?, row.get(9)?)))
            .optional()?
        else {
            return Ok(None);
        };
        let results = self
            .conn
            .prepare("SELECT test_id, data FROM result WHERE run_id = ?1 ORDER BY seq")?
            .query_map([id], |row| {
                Ok(ResultRow {
                    test_id: row.get(0)?,
                    data: row.get(1)?,
                })
            })?
            .collect::<Result<_>>()?;
        let findings = self
            .conn
            .prepare(
                "SELECT code, level, main, evidence FROM finding WHERE run_id = ?1 ORDER BY seq",
            )?
            .query_map([id], |row| {
                Ok(FindingRow {
                    code: row.get(0)?,
                    level: row.get(1)?,
                    main: row.get(2)?,
                    evidence: row.get(3)?,
                })
            })?
            .collect::<Result<_>>()?;
        Ok(Some(StoredRun {
            summary,
            watchdog_overruns,
            results,
            findings,
        }))
    }
}
