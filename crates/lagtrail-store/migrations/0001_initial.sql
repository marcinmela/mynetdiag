-- 0001 (S11): the tables of DESIGN §5.5, plus what a stored scan needs (ADR 015).
-- Times are Unix milliseconds (wall clock). JSON columns hold serde_json text.

CREATE TABLE network (
  id INTEGER PRIMARY KEY,
  label TEXT,
  fingerprint TEXT NOT NULL,
  first_seen INTEGER NOT NULL
);

CREATE TABLE monitor (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,
  config TEXT NOT NULL,
  interval_ms INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE sample (
  monitor_id INTEGER NOT NULL REFERENCES monitor (id) ON DELETE CASCADE,
  t INTEGER NOT NULL,
  value_ms REAL,
  status TEXT NOT NULL,
  meta TEXT,
  network_id INTEGER REFERENCES network (id)
);
CREATE INDEX sample_monitor_t ON sample (monitor_id, t);

CREATE TABLE agg_1m (
  monitor_id INTEGER NOT NULL REFERENCES monitor (id) ON DELETE CASCADE,
  t INTEGER NOT NULL,
  n INTEGER NOT NULL,
  lost INTEGER NOT NULL,
  p10 REAL,
  p50 REAL,
  p90 REAL,
  max REAL,
  PRIMARY KEY (monitor_id, t)
) WITHOUT ROWID;

CREATE TABLE experiment (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  created INTEGER NOT NULL
);

-- §5.5 RUN, plus: `state` (running, finished, interrupted), the outcome as JSON, when it ended,
-- how long it took and the watchdog's overrun count. A row is written when the run starts, so a
-- run cut short by quitting the app is still listed (as interrupted).
CREATE TABLE run (
  id INTEGER PRIMARY KEY,
  suite TEXT NOT NULL,
  started INTEGER NOT NULL,
  network_id INTEGER REFERENCES network (id),
  experiment_id INTEGER REFERENCES experiment (id),
  label TEXT,
  state TEXT NOT NULL DEFAULT 'running',
  outcome TEXT,
  finished INTEGER,
  duration_ms INTEGER,
  watchdog_overruns INTEGER
);
CREATE INDEX run_started ON run (started);

-- §5.5 RESULT, plus `seq`: the order of the parts of a run (fingerprint, steps, multipath).
CREATE TABLE result (
  run_id INTEGER NOT NULL REFERENCES run (id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  test_id TEXT NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (run_id, seq)
) WITHOUT ROWID;

-- §5.5 FINDING, plus `seq` (the diagnosis order) and `main` (the finding shown first).
CREATE TABLE finding (
  run_id INTEGER NOT NULL REFERENCES run (id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  code TEXT NOT NULL,
  level TEXT NOT NULL,
  main INTEGER NOT NULL DEFAULT 0,
  evidence TEXT NOT NULL,
  PRIMARY KEY (run_id, seq)
) WITHOUT ROWID;

CREATE TABLE event (
  id INTEGER PRIMARY KEY,
  t INTEGER NOT NULL,
  kind TEXT NOT NULL,
  data TEXT,
  network_id INTEGER REFERENCES network (id)
);
CREATE INDEX event_t ON event (t);
