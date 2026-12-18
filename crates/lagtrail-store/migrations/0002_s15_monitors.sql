-- 0002 (S15): monitors, samples with tick lateness, 1-minute/5-minute/hourly aggregates, gaps and
-- when a network was last seen (ADR 019). Times are Unix milliseconds (wall clock).

-- A monitor's name and when it was created and last changed.
ALTER TABLE monitor ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE monitor ADD COLUMN created INTEGER NOT NULL DEFAULT 0;
ALTER TABLE monitor ADD COLUMN updated INTEGER NOT NULL DEFAULT 0;

-- When monitors last measured on a network. A network is recognized by comparing fingerprints
-- (ADR 016 §1, ADR 019 decision 7), not by a key; `label` is the user's name for it (S12).
ALTER TABLE network ADD COLUMN last_seen INTEGER;

-- `sample` was created empty in 0001 and never written. It is recreated clustered on its key
-- (WITHOUT ROWID), which saves the separate (monitor_id, t) index: about half the size per row.
-- `seq` numbers the samples of one run (an ICMP monitor with several packets per cycle).
-- `status`: ok, timeout, error, skipped, blocked. `value_ms` is set for ok (and for errors that
-- came back from the network). `late_ms` is how late the scheduler's tick ran (ADR 006, timer
-- rule 3): above 100 ms the value is not evidence of latency.
DROP INDEX sample_monitor_t;
DROP TABLE sample;
CREATE TABLE sample (
  monitor_id INTEGER NOT NULL REFERENCES monitor (id) ON DELETE CASCADE,
  t INTEGER NOT NULL,
  seq INTEGER NOT NULL DEFAULT 0,
  value_ms REAL,
  status TEXT NOT NULL,
  late_ms INTEGER NOT NULL DEFAULT 0,
  meta TEXT,
  network_id INTEGER REFERENCES network (id),
  PRIMARY KEY (monitor_id, t, seq)
) WITHOUT ROWID;

-- Aggregates (ADR 006: percentiles cannot be merged, so every level is computed from raw
-- samples). `n` counts measured samples (ok, timeout, error), `lost` the timeouts, `errors` the
-- errors; percentiles and `max` are over ok values from ticks that were not stalled.
ALTER TABLE agg_1m ADD COLUMN errors INTEGER NOT NULL DEFAULT 0;

CREATE TABLE agg_5m (
  monitor_id INTEGER NOT NULL REFERENCES monitor (id) ON DELETE CASCADE,
  t INTEGER NOT NULL,
  n INTEGER NOT NULL,
  lost INTEGER NOT NULL,
  p10 REAL,
  p50 REAL,
  p90 REAL,
  max REAL,
  errors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (monitor_id, t)
) WITHOUT ROWID;

CREATE TABLE agg_1h (
  monitor_id INTEGER NOT NULL REFERENCES monitor (id) ON DELETE CASCADE,
  t INTEGER NOT NULL,
  n INTEGER NOT NULL,
  lost INTEGER NOT NULL,
  p10 REAL,
  p50 REAL,
  p90 REAL,
  max REAL,
  errors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (monitor_id, t)
) WITHOUT ROWID;

-- Time without measurements, for every monitor at once: the computer slept, the network changed,
-- the connection is metered, monitoring was paused or the app was not running. A gap is not
-- loss (DESIGN §5.3). `t_end` is empty while the gap is open.
CREATE TABLE gap (
  id INTEGER PRIMARY KEY,
  t_start INTEGER NOT NULL,
  t_end INTEGER,
  reason TEXT NOT NULL
);
CREATE INDEX gap_start ON gap (t_start);

-- Small bookkeeping values: how far each aggregate level is computed, when monitoring was last
-- alive.
CREATE TABLE kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;
