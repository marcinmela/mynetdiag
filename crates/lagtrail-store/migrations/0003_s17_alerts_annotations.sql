-- 0003 (S17): alert rules with the state of their hysteresis, and the user's annotations
-- (ADR 022). An alert itself is a row of `event` (kind `alert`): it starts when the problem began
-- and gets its end when it clears. Times are Unix milliseconds (wall clock).

-- A rule of one monitor: "metric above threshold for `trigger_min` measured minutes raises;
-- `clear_min` measured minutes below it clear" (DESIGN §10.3).
-- `metric`: failures (timeouts and errors, % of probes), latency-p50, latency-p95 (ms).
-- The state columns belong to the evaluator (`lagtrail_core::monitor::alerts`) and survive a
-- restart: `phase` (ok, pending, raised, clearing), when the current streak or alert began
-- (`since`), the streak's length in minutes, the worst value, the open alert's `event` row and the
-- end of the last minute evaluated.
CREATE TABLE alert_rule (
  id INTEGER PRIMARY KEY,
  monitor_id INTEGER NOT NULL REFERENCES monitor (id) ON DELETE CASCADE,
  metric TEXT NOT NULL,
  threshold REAL NOT NULL,
  trigger_min INTEGER NOT NULL,
  clear_min INTEGER NOT NULL,
  notify INTEGER NOT NULL DEFAULT 1,
  diagnose INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  phase TEXT NOT NULL DEFAULT 'ok',
  since INTEGER,
  streak INTEGER NOT NULL DEFAULT 0,
  peak REAL,
  clean_since INTEGER,
  event_id INTEGER REFERENCES event (id) ON DELETE SET NULL,
  evaluated_to INTEGER
);
CREATE INDEX alert_rule_monitor ON alert_rule (monitor_id);

-- A note on the timeline ("router restart", "technician visited"; DESIGN §10.3). `t_end` is set
-- for a span. `network_id` is the network the app was on when the note was written, if known.
CREATE TABLE annotation (
  id INTEGER PRIMARY KEY,
  t INTEGER NOT NULL,
  t_end INTEGER,
  text TEXT NOT NULL,
  network_id INTEGER REFERENCES network (id) ON DELETE SET NULL,
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL
);
CREATE INDEX annotation_t ON annotation (t);

-- Timeline queries read events by kind and time.
CREATE INDEX event_kind_t ON event (kind, t);
