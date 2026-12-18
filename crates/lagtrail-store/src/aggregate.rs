//! Aggregates, retention and range queries for charts (DESIGN §5.5, ADR 006, ADR 019).
//!
//! - **Levels:** 1-minute, 5-minute and hourly buckets. Percentiles cannot be merged, so every
//!   level is computed from raw samples (ADR 006, decision 2).
//! - **When:** [`Store::aggregate`] recomputes the buckets from a little before the level's
//!   watermark ([`RECOMPUTE`]) up to the last complete bucket, so samples written a few minutes
//!   late (a flow test is stored when it ends) still land in their bucket. The app calls it once
//!   a minute.
//! - **Retention** ([`Retention`]): raw samples 14 days, 1-minute buckets 180 days, 5-minute
//!   buckets a year, hourly buckets forever (DESIGN §5.5; the 5-minute level is ADR 006's
//!   addition). Raw samples are only deleted once every level has been computed past them.
//! - **Range queries** ([`Store::series`]) pick the resolution with [`choose_resolution`]: raw
//!   samples while the range holds at most 10 000 of them, else the finest level with at most
//!   3 000 buckets, preferring one with at least ~30 samples per bucket (ADR 006, decisions 1–3).
//!   The part of the range past the watermark is computed on the fly from raw samples, so a live
//!   chart has no hole at its end.

use rusqlite::params;

use crate::monitors::{MonitorId, SAMPLE_COLUMNS, SampleRow, SampleStatus, sample_row};
use crate::{Result, Store};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// How far behind the watermark each pass recomputes (late samples).
pub const RECOMPUTE: i64 = 15 * MINUTE;

/// An aggregate level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    Minute,
    FiveMinutes,
    Hour,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Minute, Level::FiveMinutes, Level::Hour];

    /// Bucket length in milliseconds.
    pub fn bucket_ms(self) -> i64 {
        match self {
            Level::Minute => MINUTE,
            Level::FiveMinutes => 5 * MINUTE,
            Level::Hour => HOUR,
        }
    }

    fn table(self) -> &'static str {
        match self {
            Level::Minute => "agg_1m",
            Level::FiveMinutes => "agg_5m",
            Level::Hour => "agg_1h",
        }
    }

    fn watermark_key(self) -> &'static str {
        match self {
            Level::Minute => "agg.1m.done_until",
            Level::FiveMinutes => "agg.5m.done_until",
            Level::Hour => "agg.1h.done_until",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Minute => "1m",
            Level::FiveMinutes => "5m",
            Level::Hour => "1h",
        }
    }
}

/// One bucket.
#[derive(Debug, Clone, PartialEq)]
pub struct AggRow {
    pub monitor_id: MonitorId,
    /// Start of the bucket (Unix milliseconds, a multiple of the bucket length).
    pub t: i64,
    /// Measured samples: ok, timeout, error.
    pub n: u32,
    /// Timeouts.
    pub lost: u32,
    pub errors: u32,
    /// Over ok values from ticks that were not stalled; `None` without such values.
    pub p10: Option<f64>,
    pub p50: Option<f64>,
    pub p90: Option<f64>,
    pub max: Option<f64>,
}

/// The value at quantile `q` of sorted `values`, interpolated linearly between ranks.
pub fn quantile(sorted: &[f64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let pos = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    Some(sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo as f64))
}

/// Builds one bucket from its samples. `None` if nothing was measured (only skipped or blocked
/// samples): such a bucket is not stored, so it reads as a gap.
pub fn bucket(monitor_id: MonitorId, t: i64, samples: &[SampleRow]) -> Option<AggRow> {
    let mut row = AggRow {
        monitor_id,
        t,
        n: 0,
        lost: 0,
        errors: 0,
        p10: None,
        p50: None,
        p90: None,
        max: None,
    };
    let mut values = Vec::with_capacity(samples.len());
    for s in samples {
        match s.status {
            SampleStatus::Ok => {
                row.n += 1;
                if let Some(v) = s.value_ms.filter(|_| !s.stalled()) {
                    values.push(v);
                }
            }
            SampleStatus::Timeout => {
                row.n += 1;
                row.lost += 1;
            }
            SampleStatus::Error => {
                row.n += 1;
                row.errors += 1;
            }
            SampleStatus::Skipped | SampleStatus::Blocked => {}
        }
    }
    if row.n == 0 {
        return None;
    }
    values.sort_by(f64::total_cmp);
    row.p10 = quantile(&values, 0.1);
    row.p50 = quantile(&values, 0.5);
    row.p90 = quantile(&values, 0.9);
    row.max = values.last().copied();
    Some(row)
}

/// Splits time-ordered samples of several monitors into buckets of `level`.
fn buckets(level: Level, samples: &[SampleRow]) -> Vec<AggRow> {
    let len = level.bucket_ms();
    let mut out = Vec::new();
    let mut start = 0;
    while start < samples.len() {
        let monitor = samples[start].monitor_id;
        let t = samples[start].t.div_euclid(len) * len;
        let mut end = start;
        while end < samples.len()
            && samples[end].monitor_id == monitor
            && samples[end].t.div_euclid(len) * len == t
        {
            end += 1;
        }
        out.extend(bucket(monitor, t, &samples[start..end]));
        start = end;
    }
    out
}

/// What one [`Store::aggregate`] pass wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AggregateReport {
    pub buckets: usize,
}

/// How long each kind of data is kept. `None` keeps it forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub raw_ms: i64,
    pub minute_ms: Option<i64>,
    pub five_minutes_ms: Option<i64>,
    pub hour_ms: Option<i64>,
}

impl Default for Retention {
    /// DESIGN §5.5: raw 14 days, per-minute 180 days, hourly forever; 5-minute (ADR 006) a year.
    fn default() -> Self {
        Retention {
            raw_ms: 14 * DAY,
            minute_ms: Some(180 * DAY),
            five_minutes_ms: Some(366 * DAY),
            hour_ms: None,
        }
    }
}

/// What [`Store::apply_retention`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionReport {
    pub samples: usize,
    pub buckets: usize,
}

/// The resolution of a series.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resolution {
    Raw,
    Agg(Level),
}

/// ADR 006, decisions 1–3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeriesLimits {
    /// Most raw points per line series.
    pub max_raw_points: u64,
    /// Most buckets per band series.
    pub max_buckets: u64,
    /// Preferred least number of samples in a bucket (fewer make a jumpy p90).
    pub min_per_bucket: u64,
}

impl Default for SeriesLimits {
    fn default() -> Self {
        SeriesLimits {
            max_raw_points: 10_000,
            max_buckets: 3_000,
            min_per_bucket: 30,
        }
    }
}

/// Picks the resolution for a monitor that writes `samples_per_run` samples every
/// `interval_ms`, over `[from, to)`.
pub fn choose_resolution(
    interval_ms: i64,
    samples_per_run: u32,
    from: i64,
    to: i64,
    limits: &SeriesLimits,
) -> Resolution {
    let span = (to - from).max(1) as f64;
    let per_ms = f64::from(samples_per_run.max(1)) / interval_ms.max(1) as f64;
    if span * per_ms <= limits.max_raw_points as f64 {
        return Resolution::Raw;
    }
    let fits = |l: &Level| span / l.bucket_ms() as f64 <= limits.max_buckets as f64;
    let dense = |l: &Level| l.bucket_ms() as f64 * per_ms >= limits.min_per_bucket as f64;
    Level::ALL
        .iter()
        .find(|l| fits(l) && dense(l))
        .or_else(|| Level::ALL.iter().find(|l| fits(l)))
        .map_or(Resolution::Agg(Level::Hour), |l| Resolution::Agg(*l))
}

/// A series for a chart.
#[derive(Debug, Clone, PartialEq)]
pub enum Series {
    Raw(Vec<SampleRow>),
    Agg { level: Level, rows: Vec<AggRow> },
}

impl Store {
    fn watermark(&self, level: Level) -> Result<Option<i64>> {
        self.kv_get_i64(level.watermark_key())
    }

    /// Computes the buckets of every level up to the last complete one before `now`.
    pub fn aggregate(&mut self, now: i64) -> Result<AggregateReport> {
        let mut report = AggregateReport::default();
        for level in Level::ALL {
            let len = level.bucket_ms();
            let end = now.div_euclid(len) * len;
            let start = match self.watermark(level)? {
                Some(done) => (done - RECOMPUTE).div_euclid(len) * len,
                None => match self
                    .conn
                    .query_row("SELECT min(t) FROM sample", [], |row| {
                        row.get::<_, Option<i64>>(0)
                    })? {
                    Some(first) => first.div_euclid(len) * len,
                    None => end,
                },
            };
            if start < end {
                report.buckets += self.aggregate_range(level, start, end)?;
            }
            self.kv_set(level.watermark_key(), &end.to_string())?;
        }
        Ok(report)
    }

    fn aggregate_range(&mut self, level: Level, start: i64, end: i64) -> Result<usize> {
        let samples: Vec<SampleRow> = {
            let mut stmt = self.conn.prepare_cached(&format!(
                "SELECT {SAMPLE_COLUMNS} FROM sample WHERE t >= ?1 AND t < ?2
                 ORDER BY monitor_id, t, seq"
            ))?;
            stmt.query_map(params![start, end], sample_row)?
                .collect::<Result<_>>()?
        };
        let rows = buckets(level, &samples);
        let tx = self.conn.transaction()?;
        // Buckets of the range that no longer have measured samples go away.
        tx.execute(
            &format!("DELETE FROM {} WHERE t >= ?1 AND t < ?2", level.table()),
            params![start, end],
        )?;
        {
            let mut stmt = tx.prepare_cached(&format!(
                "INSERT OR REPLACE INTO {} (monitor_id, t, n, lost, errors, p10, p50, p90, max)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                level.table()
            ))?;
            for r in &rows {
                stmt.execute(params![
                    r.monitor_id,
                    r.t,
                    r.n,
                    r.lost,
                    r.errors,
                    r.p10,
                    r.p50,
                    r.p90,
                    r.max
                ])?;
            }
        }
        tx.commit()?;
        Ok(rows.len())
    }

    /// Stored buckets of one monitor with `from <= t < to`.
    pub fn aggregates(
        &self,
        level: Level,
        monitor_id: MonitorId,
        from: i64,
        to: i64,
    ) -> Result<Vec<AggRow>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT monitor_id, t, n, lost, errors, p10, p50, p90, max FROM {}
             WHERE monitor_id = ?1 AND t >= ?2 AND t < ?3 ORDER BY t",
            level.table()
        ))?;
        stmt.query_map(params![monitor_id, from, to], |row| {
            Ok(AggRow {
                monitor_id: row.get(0)?,
                t: row.get(1)?,
                n: row.get(2)?,
                lost: row.get(3)?,
                errors: row.get(4)?,
                p10: row.get(5)?,
                p50: row.get(6)?,
                p90: row.get(7)?,
                max: row.get(8)?,
            })
        })?
        .collect()
    }

    /// Deletes what is older than `retention` allows. Raw samples are kept until every level
    /// has been computed past them.
    pub fn apply_retention(&mut self, now: i64, retention: &Retention) -> Result<RetentionReport> {
        let mut report = RetentionReport::default();
        // The earliest time the next `aggregate` pass may recompute from, over all levels.
        let mut aggregated = i64::MAX;
        for level in Level::ALL {
            let len = level.bucket_ms();
            let next = match self.watermark(level)? {
                Some(done) => (done - RECOMPUTE).div_euclid(len) * len,
                None => i64::MIN,
            };
            aggregated = aggregated.min(next);
        }
        let raw_cutoff = (now - retention.raw_ms).min(aggregated);
        let monitors: Vec<MonitorId> = {
            let mut stmt = self.conn.prepare("SELECT id FROM monitor")?;
            stmt.query_map([], |row| row.get(0))?
                .collect::<Result<_>>()?
        };
        let tx = self.conn.transaction()?;
        for id in &monitors {
            // Per monitor, so the delete walks the (monitor_id, t) key.
            report.samples += tx.execute(
                "DELETE FROM sample WHERE monitor_id = ?1 AND t < ?2",
                params![id, raw_cutoff],
            )?;
            for (level, keep) in [
                (Level::Minute, retention.minute_ms),
                (Level::FiveMinutes, retention.five_minutes_ms),
                (Level::Hour, retention.hour_ms),
            ] {
                if let Some(keep) = keep {
                    report.buckets += tx.execute(
                        &format!(
                            "DELETE FROM {} WHERE monitor_id = ?1 AND t < ?2",
                            level.table()
                        ),
                        params![id, now - keep],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(report)
    }

    /// A series of one monitor over `[from, to)` at `resolution`. Aggregates past the level's
    /// watermark are computed from raw samples on the fly.
    pub fn series(
        &self,
        monitor_id: MonitorId,
        from: i64,
        to: i64,
        resolution: Resolution,
    ) -> Result<Series> {
        let level = match resolution {
            Resolution::Raw => return Ok(Series::Raw(self.samples(monitor_id, from, to)?)),
            Resolution::Agg(level) => level,
        };
        let len = level.bucket_ms();
        let from = from.div_euclid(len) * len;
        let done = self
            .watermark(level)?
            .unwrap_or(i64::MIN)
            .clamp(from, to.max(from));
        let mut rows = self.aggregates(level, monitor_id, from, done)?;
        if done < to {
            rows.extend(buckets(level, &self.samples(monitor_id, done, to)?));
        }
        Ok(Series::Agg { level, rows })
    }
}
