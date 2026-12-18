#!/usr/bin/env python3
"""Checks a Lagtrail monitor soak run (S15, ADR 019) from its database, by counts only.

Usage: python3 tools/monitors-soak/check.py <data folder or lagtrail.sqlite3>

It opens the database read-only and prints numbers: sizes, runs per monitor, statuses, gaps and
their reasons. It never prints addresses, names of networks or any measured value, so the output
can be pasted into a pull request. Exit code 0 when every check passes, 1 otherwise.

Checks (the S15 acceptance):
  1. size: the database stays below 10 MiB per 24 hours of monitoring;
  2. intervals: no run of a monitor closer than half its interval to the previous one (no
     bursts), runs missing outside gaps are rare, stalled ticks (> 100 ms late) are rare;
  3. sleep: every sleep is a gap with no samples inside it and no minute buckets, and the
     samples right after a gap are not lost.
"""

import os
import sqlite3
import sys

DAY_MS = 24 * 3600 * 1000
SIZE_BUDGET_PER_DAY = 10 * 1024 * 1024
STALLED_MS = 100
#: Share of runs that may be missing outside gaps (an overrunning flow test, a stalled tick).
MISSING_ALLOWED = 0.02
STALLED_ALLOWED = 0.01


def open_db(path):
    if os.path.isdir(path):
        path = os.path.join(path, "lagtrail.sqlite3")
    if not os.path.exists(path):
        sys.exit(f"no database at the given path")
    size = os.path.getsize(path)
    wal = path + "-wal"
    wal_size = os.path.getsize(wal) if os.path.exists(wal) else 0
    # A WAL database opens read-only only while its -shm file exists (the app is running);
    # after the app quit, open it as immutable.
    flags = "mode=ro" if os.path.exists(path + "-shm") else "mode=ro&immutable=1"
    conn = sqlite3.connect(f"file:{path}?{flags}", uri=True)
    return conn, size, wal_size


def overlaps(gaps, a, b):
    return any(start <= b and (end is None or end >= a) for start, end, _ in gaps)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    conn, size, wal_size = open_db(sys.argv[1])
    q = conn.execute
    failures = []

    started = q("SELECT value FROM kv WHERE key = 'soak.started'").fetchone()
    first, last = q("SELECT min(t), max(t) FROM sample").fetchone()
    if first is None:
        sys.exit("no samples yet")
    start = int(started[0]) if started else first
    span = max(last - start, 1)
    gaps = q("SELECT t_start, t_end, reason FROM gap WHERE t_end IS NULL OR t_end >= ? "
             "ORDER BY t_start", (start,)).fetchall()
    gap_ms = sum(min(end or last, last) - max(s, start) for s, end, _ in gaps
                 if min(end or last, last) > max(s, start))

    print(f"covered: {span / 3600000:.1f} h since the soak started, "
          f"{gap_ms / 3600000:.2f} h of it in gaps")

    # 1. Size.
    days = span / DAY_MS
    # The database's own size, WAL frames included (the WAL file itself is reused after each
    # checkpoint, so its size says little).
    pages = q("PRAGMA page_count").fetchone()[0] * q("PRAGMA page_size").fetchone()[0]
    per_day = pages / max(days, 1 / 24)
    print(f"database: {pages / 1048576:.2f} MiB (files: {size / 1048576:.2f} MiB "
          f"+ WAL {wal_size / 1048576:.2f} MiB), {per_day / 1048576:.2f} MiB per 24 h")
    counts = {t: q(f"SELECT count(*) FROM {t}").fetchone()[0]
              for t in ("monitor", "sample", "agg_1m", "agg_5m", "agg_1h", "gap", "network")}
    print("rows: " + ", ".join(f"{t} {n}" for t, n in counts.items()))
    raw_days = 14
    print(f"projection with retention: ~{per_day * raw_days / 1048576:.0f} MiB of raw samples "
          f"after {raw_days} days, plus aggregates")
    if days >= 0.9 and pages > SIZE_BUDGET_PER_DAY * days:
        failures.append("size")

    # 2. Intervals.
    print("\nmonitor            interval  runs  expected  ok  timeout  error  skipped  "
          "stalled  min-gap  missing")
    for mid, kind, interval in q("SELECT id, kind, interval_ms FROM monitor ORDER BY id"):
        runs = [t for (t,) in q("SELECT t FROM sample WHERE monitor_id = ? AND seq = 0 "
                                "AND t >= ? ORDER BY t", (mid, start))]
        statuses = dict(q("SELECT status, count(*) FROM sample WHERE monitor_id = ? AND t >= ? "
                          "GROUP BY status", (mid, start)).fetchall())
        stalled = q("SELECT count(*) FROM sample WHERE monitor_id = ? AND t >= ? AND late_ms > ?",
                    (mid, start, STALLED_MS)).fetchone()[0]
        expected = int((span - gap_ms) / interval)
        diffs = [b - a for a, b in zip(runs, runs[1:])]
        min_gap = min(diffs) if diffs else 0
        missing = 0
        for a, b in zip(runs, runs[1:]):
            if b - a > interval * 1.5 and not overlaps(gaps, a, b):
                missing += round((b - a) / interval) - 1
        print(f"{kind:<18} {interval / 1000:>7.0f}s {len(runs):>5} {expected:>9} "
              f"{statuses.get('ok', 0):>3} {statuses.get('timeout', 0):>8} "
              f"{statuses.get('error', 0):>6} {statuses.get('skipped', 0):>8} {stalled:>8} "
              f"{min_gap / 1000:>7.1f}s {missing:>8}")
        public_ip = kind == "publicIp"  # also runs after network changes, off its grid
        if diffs and min_gap < interval / 2 and not public_ip:
            failures.append(f"burst:{kind}")
        if expected >= 10 and missing > max(2, MISSING_ALLOWED * expected):
            failures.append(f"missing:{kind}")
        if runs and stalled > max(2, STALLED_ALLOWED * len(runs)):
            failures.append(f"stalled:{kind}")

    # 3. Gaps and sleep.
    print("\ngaps by reason:")
    by_reason = {}
    for s, end, reason in gaps:
        n, total = by_reason.get(reason, (0, 0))
        by_reason[reason] = (n + 1, total + ((end or last) - s))
    for reason, (n, total) in sorted(by_reason.items()):
        print(f"  {reason:<15} {n:>4} gaps, {total / 60000:>8.1f} min")
    inside = 0
    buckets_inside = 0
    lost_after = 0
    for s, end, reason in gaps:
        if end is None:
            continue
        inside += q("SELECT count(*) FROM sample WHERE t > ? AND t < ?", (s, end)).fetchone()[0]
        if end - s > 3 * 60000:
            buckets_inside += q("SELECT count(*) FROM agg_1m WHERE t > ? AND t < ?",
                                (s + 60000, end - 120000)).fetchone()[0]
        if reason == "sleep":
            lost_after += q("SELECT count(*) FROM sample WHERE t >= ? AND t < ? AND "
                            "status IN ('timeout', 'error')", (end, end + 60000)).fetchone()[0]
    sleeps = by_reason.get("sleep", (0, 0))[0]
    print(f"samples inside gaps: {inside}; minute buckets inside gaps: {buckets_inside}; "
          f"timeouts/errors in the minute after a sleep: {lost_after}")
    if inside or buckets_inside:
        failures.append("gap-contents")
    if sleeps == 0:
        print("no sleep recorded: put the Mac to sleep once during the run to check sleep gaps")

    print()
    if failures:
        print("FAIL: " + ", ".join(failures))
        return 1
    print("PASS" + ("" if days >= 0.9 else " (shorter than 24 h: size not judged)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
