-- 0004 (S22): speed tests (ADR 027). One row per test, manual or from a speed or bufferbloat
-- monitor: the figures a list needs, and the whole report as JSON. `bytes` is the data the test
-- used, summed per day against the daily data limit. Times are Unix milliseconds (wall clock).
CREATE TABLE speed_test (
  id INTEGER PRIMARY KEY,
  started INTEGER NOT NULL,
  -- `manual` or `monitor`.
  origin TEXT NOT NULL,
  monitor_id INTEGER REFERENCES monitor (id) ON DELETE SET NULL,
  network_id INTEGER REFERENCES network (id) ON DELETE SET NULL,
  -- `mlab`, `ndt7` or `http`.
  server_kind TEXT NOT NULL,
  download_bps REAL,
  upload_bps REAL,
  idle_ms REAL,
  increase_ms REAL,
  grade TEXT,
  bytes INTEGER NOT NULL,
  -- `completed`, `cancelled` or `failed`.
  outcome TEXT NOT NULL,
  report TEXT NOT NULL
);
CREATE INDEX speed_test_started ON speed_test (started);
