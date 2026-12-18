# ADR 006: Charts and timer limits

- **Status:** accepted (S04, 2026-12-12). Two longer timer runs (R5) are still pending; see
  [Pending: the battery run and the overnight run](#pending-the-battery-run-and-the-overnight-run).
- **Relates to:** DESIGN §5.3, §5.5, §12.1, §18 (R5, R6); ADR 003 (CSP and `freezePrototype`)

## Context

The app will monitor a connection for weeks in the background. Two risks from DESIGN §18 could
break that:

- **R6:** charts with about a week of data (up to ~1 million points) may be too slow in the
  WebViews Tauri uses, especially WebKitGTK on Linux.
- **R5:** background timers may drift (App Nap on macOS, power throttling on Windows). A timer that
  fires late, or a process that is throttled while it waits for a reply, produces fake latency
  spikes.

The spike code is feature-gated and is not part of the product: `cargo` feature `spikes` plus
`LAGTRAIL_SPIKES=1` for the extra Vite page. It lives in `app/src-tauri/src/spikes/`,
`app/ui/src/spikes/chartsBench/` and `app/ui/spikes/`, and CI runs it in
`.github/workflows/spikes.yml`. All data is synthetic (seeded generator, no network data).

## Charts (R6)

### Method

`--spike=charts-bench` opens `spikes/charts-bench.html` in its own window of the real app (Tauri
WebView, production CSP). The page generates the data, runs every scenario and writes
`results.json`, `results.md` and the exported images; then the app quits.

- **Work** is the time from `setOption` (or `dispatchAction({type: 'dataZoom'})`) to ECharts'
  `finished` event, with the canvas painted synchronously (`zr.flush()`), so it is the cost of the
  update itself and not the wait for the next frame. **→ frame** adds the wait for the next
  animation frame (what the user sees).
- Each scenario renders 2–3 times on a fresh chart; the tables show the median of the repeats
  after the first (cold) one. Zoom steps: 20 %, 2 %, 0.2 % of the range, then back to 100 %. Pan: a 10 %
  window moved by 1 % 30 times.
- Data is passed as one interleaved `Float64Array` `[t0, v0, t1, v1, …]`; lost probes are `NaN`.
  Generator: ~12 ms base, a daily wave, 1 % spikes of 50–300 ms, 0.5 % loss, one 10-minute outage
  a day.
- WebKit rounds `performance.now()` to 1 ms, so small values are ±1 ms.
- As a precaution the window is kept on top (WebViews throttle animation frames in hidden or
  occluded windows; seen in a hidden browser pane at 2.5 fps, not tested in WKWebView), and the
  page records the idle frame rate first and marks the run invalid below 30 fps.

### Results

Four runs of the same build (commit of this PR), work in ms (lower is better):

- **WKWebView, M4 Pro:** this Mac, MacBook Pro M4 Pro, macOS 27.0.1, on AC power, 1280×768
  window at DPR 2 (earlier runs at DPR 1 gave the same numbers within ±2 ms).
- **WKWebView / WebView2 / WebKitGTK, CI:** GitHub-hosted `macos-latest`, `windows-latest` and
  `ubuntu-24.04` runners, 4 vCPUs. Shared VMs without a GPU: WebKitGTK under Xvfb with software
  rendering, WebView2 with WARP. **Not representative of desktop hardware**; they show the
  relative cost of the scenarios on each engine and where an engine is weak, and they are 1–5×
  slower than the M4 Pro.

The first render of the first scenario includes JIT warm-up (32 ms on the M4 Pro, 110–610 ms on
CI) and is left out. The M4 Pro run and the three CI runs used the same commit. The idle frame rate was 60–65 fps in all four runs (window visible). The full
per-run Markdown, with the first-run times and every zoom step, is in the job summaries and the
`spike-results-*` artifacts of the Spikes workflow.

**Render** (median work, ms):

| Scenario                       |    Points | WKWebView, M4 Pro | WKWebView, CI | WebView2, CI | WebKitGTK, CI |
| ------------------------------ | --------: | ----------------: | ------------: | -----------: | ------------: |
| `line-10k-raw`                 |    10,000 |               6.0 |            26 |           11 |            26 |
| `line-60k-raw`                 |    60,480 |                10 |            22 |           15 |            32 |
| `line-60k-lttb`                |    60,480 |               6.5 |            16 |          8.1 |            18 |
| `line-100k-raw`                |   100,000 |                14 |            30 |           14 |            33 |
| `line-100k-lttb`               |   100,000 |               6.0 |           8.5 |           11 |            17 |
| `line-1m-raw`                  | 1,000,000 |                96 |           203 |          113 |           232 |
| `line-1m-lttb`                 | 1,000,000 |                20 |            44 |           33 |            47 |
| `line-1m-minmax`               | 1,000,000 |                19 |            51 |           26 |            47 |
| `line-1m-lttb-connect`         | 1,000,000 |                20 |            52 |           31 |            36 |
| `line-1m-lttb-rows`            | 1,000,000 |               140 |           661 |          389 |           384 |
| `band-week-agg`                |    30,240 |               9.5 |            32 |           18 |            95 |
| `band-week-agg5m`              |     6,048 |               4.0 |            16 |          6.6 |            14 |
| `band-1m-agg`                  |    50,001 |                13 |            39 |           23 |           221 |
| `heatmap-calendar`             |     8,760 |                18 |            48 |           45 |            74 |
| `heatmap-calendar-progressive` |     8,760 |               262 |           346 |          315 |           341 |
| `heatmap-flows`                |    12,800 |                22 |            62 |           54 |            69 |
| `heatmap-flows-progressive`    |    12,800 |               418 |           537 |          473 |           503 |
| `heatmap-flows-256k`           |   256,000 |               279 |          1268 |          820 |          1094 |

**Zoom out to 100 %** (work, ms; the worst zoom step):

| Scenario               |    Points | WKWebView, M4 Pro | WKWebView, CI | WebView2, CI | WebKitGTK, CI |
| ---------------------- | --------: | ----------------: | ------------: | -----------: | ------------: |
| `line-10k-raw`         |    10,000 |               4.0 |           8.0 |          7.1 |            16 |
| `line-60k-raw`         |    60,480 |               7.0 |            11 |           11 |            15 |
| `line-60k-lttb`        |    60,480 |               4.0 |           9.0 |          4.8 |           9.0 |
| `line-100k-raw`        |   100,000 |                11 |            18 |           15 |            23 |
| `line-100k-lttb`       |   100,000 |               3.0 |           6.0 |          4.7 |            10 |
| `line-1m-raw`          | 1,000,000 |                78 |           196 |          129 |           183 |
| `line-1m-lttb`         | 1,000,000 |               7.0 |            18 |           14 |            13 |
| `line-1m-minmax`       | 1,000,000 |               9.0 |            30 |           12 |            21 |
| `line-1m-lttb-connect` | 1,000,000 |               6.0 |            27 |           15 |            14 |
| `band-week-agg`        |    30,240 |               9.0 |            18 |           14 |            88 |
| `band-week-agg5m`      |     6,048 |               4.0 |           8.0 |          5.4 |            11 |
| `band-1m-agg`          |    50,001 |                12 |            36 |           23 |           220 |

**Pan step** (mean work, ms):

| Scenario               |    Points | WKWebView, M4 Pro | WKWebView, CI | WebView2, CI | WebKitGTK, CI |
| ---------------------- | --------: | ----------------: | ------------: | -----------: | ------------: |
| `line-10k-raw`         |    10,000 |               3.4 |           9.3 |          3.6 |           9.7 |
| `line-60k-raw`         |    60,480 |               3.1 |           8.8 |          3.6 |           9.0 |
| `line-60k-lttb`        |    60,480 |               3.4 |           6.8 |          3.9 |           8.7 |
| `line-100k-raw`        |   100,000 |               3.7 |           5.9 |          4.3 |           8.4 |
| `line-100k-lttb`       |   100,000 |               3.3 |           5.3 |          3.1 |           9.3 |
| `line-1m-raw`          | 1,000,000 |                10 |            18 |           17 |            27 |
| `line-1m-lttb`         | 1,000,000 |               4.8 |            16 |          6.5 |            18 |
| `line-1m-minmax`       | 1,000,000 |               4.5 |            15 |          6.9 |            13 |
| `line-1m-lttb-connect` | 1,000,000 |               4.8 |            13 |          6.8 |            21 |
| `band-week-agg`        |    30,240 |               5.8 |            21 |          9.0 |            20 |
| `band-week-agg5m`      |     6,048 |               3.4 |           8.0 |          3.8 |           9.2 |
| `band-1m-agg`          |    50,001 |               7.2 |            24 |           13 |            30 |

**Export** (ms, size):

| Export                     | WKWebView, M4 Pro | WKWebView, CI |  WebView2, CI | WebKitGTK, CI |
| -------------------------- | ----------------: | ------------: | ------------: | ------------: |
| `line-100k-raw` SVG        |      32 (1197 kB) |  89 (1197 kB) |  42 (1197 kB) |  92 (1197 kB) |
| `line-1m-raw` PNG          |       31 (121 kB) | 1176 (121 kB) | 1783 (164 kB) | 2860 (111 kB) |
| `line-1m-lttb` PNG         |       24 (393 kB) |  117 (106 kB) |  9.0 (119 kB) |   103 (59 kB) |
| `line-1m-lttb` SVG         |       24 (108 kB) |    56 (89 kB) |    36 (89 kB) |    49 (89 kB) |
| `line-1m-minmax` PNG       |       20 (254 kB) |  179 (611 kB) |  167 (692 kB) |  411 (452 kB) |
| `line-1m-lttb-connect` PNG |       28 (522 kB) |   49 (201 kB) |   13 (220 kB) |  109 (143 kB) |
| `band-week-agg` PNG        |       22 (340 kB) |   64 (322 kB) |   91 (445 kB) |  254 (303 kB) |
| `band-week-agg` SVG        |       17 (510 kB) |   56 (510 kB) |   26 (510 kB) |   82 (510 kB) |
| `band-week-agg5m` PNG      |       23 (197 kB) |   35 (188 kB) |   14 (208 kB) |  115 (150 kB) |
| `heatmap-calendar` PNG     |       18 (135 kB) |   64 (134 kB) |   38 (194 kB) |  135 (153 kB) |
| `heatmap-calendar` SVG     |       46 (956 kB) |  167 (956 kB) |   96 (956 kB) |  279 (960 kB) |

### Visual findings

The exported PNGs (`line-1m-*.png` in the CI artifacts) matter as much as the timings:

- **Raw 1M points and `sampling: 'minmax'`** draw the same picture: with 1 % spikes over 11 days
  every pixel column has a spike, so the chart is a solid block between the baseline and ~300 ms.
  Honest, but unreadable.
- **`sampling: 'lttb'` with gaps (`NaN`) is wrong**: LTTB keeps spikes and drops the neighbours of
  the gaps, so most of the line is broken into single points that are not drawn. The baseline
  disappears and only isolated spikes remain; how many survive depends on the canvas width (the
  WebKitGTK run, in a wider window, kept a dozen).
- **`lttb` with `connectNulls: true`** draws a readable baseline with spikes, but hides outages.
- **A percentile band from aggregates** (p10–p90 area + p50 line) is the most readable view of a
  week. With 5-minute buckets (`band-week-agg5m.png`) it is clearer than with per-minute ones: a
  minute of a 10 s monitor holds only 6 samples, so its p90 jumps to every spike. Outages stay
  visible as gaps. Single spikes disappear below p90, so the chart needs a max or loss series on
  top. It is also fast everywhere: 4 ms on the M4 Pro, 14 ms on WebKitGTK (95 ms with per-minute
  buckets).

### `freezePrototype` breaks ECharts

With `app.security.freezePrototype: true` (ADR 003), importing ECharts 6.1 throws
`TypeError: Attempted to assign to readonly property`. `Scheduler.js` (`mockMethods`) assigns every
enumerable name of a class prototype to a plain object, including `constructor` (made enumerable
by TypeScript's `__extends`). Assigning a property whose inherited version is frozen is the
JavaScript "override mistake", which throws in strict mode. Confirmed in Node:
`Object.freeze(Object.prototype)` followed by `import('echarts')` fails with
`Cannot assign to read only property 'constructor'` at `mockMethods` (`Scheduler.js:468`). The spike turns
`freezePrototype` off only in benchmark mode.

## Timers (R5)

### Method

`--spike=timers` hides the main window (so macOS may nap the app) and runs one `tokio` interval
per period (1 s and 10 s) on Tauri's async runtime. For each tick it logs the **lateness** (actual
`Instant` minus the instant tokio scheduled), the wall clock, a **loopback UDP round trip**
(127.0.0.1 echo) and the **overshoot of a 20 ms sleep**, one CSV row per tick, flushed at once.
`--spike-timer-report FILE…` prints the statistics. The interval uses `MissedTickBehavior::Skip`.

`--app-nap` selects the variant:

- `allow`: nothing; the control.
- `prevent`: `NSProcessInfo beginActivityWithOptions:reason:` with
  `NSActivityUserInitiatedAllowingIdleSystemSleep` (App Nap off, idle system sleep still allowed).
- `prevent-latency`: the same plus `NSActivityLatencyCritical`.

The variants run as separate processes at the same time, so they see the same machine load.
Activity Monitor (Energy tab, "App Nap" column) confirmed that the `allow` process was napped and
the other two were not.

### Results: macOS, 60 minutes, three variants at once

MacBook Pro M4 Pro, macOS 27.0.1, **on AC power** (not the battery case of R5), 17:08–18:08 on
2026-12-12, three processes at once. The first 26 minutes the Mac was busy (Rust and app builds,
chart benchmarks: "busy"), the last 34 minutes it was lightly used ("calm"). Other sessions on the
same Mac may have run builds too. All values in ms; 1 s timer, 3601 ticks per variant (the 10 s
timer, 361 ticks, shows the same pattern). No ticks were skipped and there was no sleep. The
busy/calm split (at 17:34) was computed from the per-tick logs with a small script outside the
repository; `--spike-timer-report` on the same logs gives the whole-hour numbers.

| Variant           | Period | Lateness p50 | p99 | p99.9 |     max | Ticks > 10 ms | Loopback RTT p99 | RTT max | 20 ms sleep overshoot max |
| ----------------- | ------ | -----------: | --: | ----: | ------: | ------------: | ---------------: | ------: | ------------------------: |
| `allow` (napped)  | busy   |          2.2 | 8.5 |   226 | **425** |            15 |              1.0 | **139** |                       236 |
| `allow` (napped)  | calm   |          2.0 | 3.6 |   9.8 |      20 |             2 |              0.5 |     2.8 |                        52 |
| `prevent`         | busy   |          2.2 | 7.1 |    61 |      96 |            14 |              0.7 |      78 |                        74 |
| `prevent`         | calm   |          2.0 | 3.6 |   3.9 |      13 |             1 |              0.5 |     2.6 |                        17 |
| `prevent-latency` | busy   |          2.1 | 3.6 |   4.5 | **4.6** |             0 |              0.6 | **1.8** |                       8.4 |
| `prevent-latency` | calm   |          2.1 | 3.6 |   4.5 |     7.6 |             0 |              0.5 |     2.3 |                        12 |

- **App Nap engages** on a hidden window even on AC power: Activity Monitor showed "App Nap: Yes"
  for `allow` only.
- The median does not move (~2 ms in every variant: tokio's 1 ms timer granularity plus the
  system's timer leeway). The **tail** does: a napped process under load ran ticks up to 425 ms
  late, and a loopback probe measured **139 ms for a ~0.2 ms round trip**, which is exactly the
  fake latency spike R5 is about. `prevent` cuts the tail by 2–4×; `prevent-latency` removes it
  (max 4.6 ms late, RTT max 1.8 ms).
- **Energy cost** (`top`, idle wake-ups and CPU time over one minute while calm): 75, 78 and
  74 wake-ups/min and 0.04, 0.06 and 0.06 s of CPU for `allow`, `prevent` and
  `prevent-latency`. With a 1 s timer the process wakes up every second anyway, so the activity
  options add nothing measurable.

### Results: CI runners (3 minutes, not representative)

Shared VMs, the app started from the binary (not a bundle), window hidden; only `allow` on
Windows and Linux (App Nap does not exist there). 1 s timer, ~180 ticks, ms:

| Runner         | Variant   | Lateness p50 | p99 | max | Ticks > 10 ms | RTT max | Sleep overshoot max |
| -------------- | --------- | -----------: | --: | --: | ------------: | ------: | ------------------: |
| macos-latest   | `allow`   |          3.5 |  24 |  34 |            10 |     9.3 |                  30 |
| macos-latest   | `prevent` |          2.8 |  25 |  25 |            14 |      27 |                  32 |
| windows-latest | `allow`   |          4.0 |  16 |  17 |            43 |     0.7 |                  17 |
| ubuntu-24.04   | `allow`   |          1.1 | 1.7 | 1.7 |             0 |     0.3 |                 1.6 |

On Windows the 10 s timer was late by 10.6 ms at p50 and sleeps overshoot by up to 17 ms: the
default ~15.6 ms system timer resolution. The macOS runner is too short and too noisy to show an
App Nap effect.

## Decision

### Charts

Budget: an interactive update (zoom, pan) within one frame (16 ms) and a first render under
~100 ms on a mid-range laptop. The CI VMs, 2–5× slower than the M4 Pro, stand in for slow
hardware.

1. **Points per chart.** Target **≤ 10 000 points per line series in the visible range**; up to
   **100 000 loaded into one chart** is acceptable (CI: render ≤ 33 ms, zoom out ≤ 23 ms, pan steps
   ≤ 9 ms). **Area and band series ≤ ~3 000 points each**: WebKitGTK fills areas slowly (a week of
   per-minute band, 3 × 10 080 points: 95 ms render and 88 ms zoom out on CI; the same week in
   5-minute buckets, 3 × 2016: 14 and 11 ms). **1 million raw points is never loaded**: 96 ms
   per render on the M4 Pro, 113–232 ms on CI, a 2× PNG export of it takes 1.2–2.9 s on CI, and
   the picture is unreadable anyway.
2. **When to switch to aggregates.** The query layer picks the finest resolution that stays within
   the limits above for the visible range: raw samples, then per-minute (`AGG_1M`), 5-minute and
   hourly aggregates. For one 10 s monitor: raw samples up to ~1 day (8 640 points), then the band
   from 5-minute buckets up to ~1 week (2 016 buckets, 30 samples each), hourly beyond that. For a
   1 s monitor: raw up to ~3 hours, per-minute buckets up to ~2 days, then 5-minute and hourly.
   The chart re-queries when a zoom ends (debounced) instead of keeping a week of raw data in
   memory. S15 therefore needs 5-minute aggregates next to the per-minute and hourly ones of
   DESIGN §5.5 (percentiles cannot be merged from per-minute buckets).
3. **Default view of a long range: the percentile band** (p10–p90 area + p50 line, DESIGN §12.1)
   from aggregates with at least ~30 samples per bucket, plus the bucket maximum (spikes) and loss
   and outages as their own series (bars or marked areas). Not a sampled raw line.
4. **Sampling.** If raw samples are drawn with sampling, use `sampling: 'minmax'` (keeps spikes,
   matches the raw picture). **Never `'lttb'` on a series with gaps**: it drops the baseline, and
   the result depends on the canvas width. Lost probes stay gaps (`NaN`/`null`), not zeros.
5. **Data format.** Series go to ECharts as interleaved typed arrays (`Float64Array`), not arrays
   of `[t, v]` arrays (7–15× slower for 1M points, and much more memory). The Rust side should send
   them as raw binary IPC (`tauri::ipc::Response` / `InvokeBody::Raw`), not JSON.
6. **Heatmaps with `progressive: 0`** and up to ~15 000 cells (18–22 ms on the M4 Pro, ≤ 74 ms on
   CI). The ECharts default (progressive rendering, 400 cells per frame above 3 000 cells) spreads
   the same heatmaps over many frames: 262–537 ms until they are complete. 256 000 cells take
   0.3 s on the M4 Pro and 0.8–1.3 s on CI even without progressive rendering: aggregate first.
7. **Export** only from what the chart shows (aggregated or sampled data). PNG with
   `getDataURL({ type: 'png', pixelRatio: 2 })`: 9–254 ms (411 ms for a 1M-point `minmax` line on
   WebKitGTK). SVG with a second, off-screen chart
   using the `svg` renderer and the same option, then `renderToSVGString()`: 17–279 ms, 0.1–1 MB.
   Never from raw samples (100k points → 1.2 MB SVG; 1M points → seconds for a PNG on CI).
   File saving goes through Rust (a WebView cannot download files).
8. **Animations off** for data series (`animation: false`), import ECharts modularly
   (`echarts/core` + the charts and components in use).
9. **`freezePrototype`.** ECharts cannot load with `freezePrototype: true`. When charts enter the
   main window (S11/S12), set it to `false` in `tauri.conf.json` and amend ADR 003; the CSP stays
   unchanged and still blocks inline and remote scripts. Patching ECharts is the alternative, but
   would have to be repeated on every upgrade.

### Timers

1. **Scheduler (S15):** `tokio::time::interval` with `MissedTickBehavior::Skip` (never the default
   `Burst`, which fires all missed ticks at once after a stall or sleep).
2. **Measure, do not infer.** RTT and similar values are measured with `Instant` around the I/O
   of the probe itself, never derived from timer periods. On Windows the timer resolution is
   ~15.6 ms (CI: 10 s timer late by 10.6 ms at p50, sleeps overshoot by up to 17 ms).
3. **Lateness as a quality flag.** Each sample stores how late its tick ran. Samples from ticks
   more than **100 ms** late are marked (the process was stalled or throttled) and the diagnostic
   engine does not treat their RTT as evidence of a latency problem.
4. **macOS: hold an activity while monitoring.** While at least one monitor is enabled, hold
   `NSProcessInfo beginActivity` with `NSActivityUserInitiatedAllowingIdleSystemSleep`; end it
   when monitoring stops. Whether to add `NSActivityLatencyCritical` is decided after the battery run;
   in the 60-minute run it removed the remaining tail at no measurable energy cost.
   `endActivity` is `unsafe` in `objc2-foundation`; the call belongs in `lagtrail-platform`,
   which already uses `unsafe_code = "deny"` with per-module opt-ins (ADR 005).
5. **Sleep is a gap.** Detect it from the difference between wall-clock and monotonic time between
   ticks (> 2 s), not from timeouts (DESIGN §5.3).
6. **Windows power throttling (EcoQoS)** was not measured (CI runners do not throttle). S23 should
   opt the process out with `SetProcessInformation(ProcessPowerThrottling)` while monitoring and
   verify it with this harness on a laptop. Linux showed no throttling (CI, p99.9 1.7 ms).

## Consequences

- **R6 is resolved:** ECharts is fast enough in all three WebViews, WebKitGTK included, as long as
  charts get aggregates instead of a week of raw samples. No need for a different chart library or
  for WebGL (`echarts-gl`).
- **S15 (storage)** must provide per-minute, 5-minute and hourly aggregates, with a query API that
  picks the resolution for a time range and a point budget, and returns typed arrays.
- **S11/S12** turn `freezePrototype` off (ADR 003 amendment) and reuse the benchmark's chart
  options as a starting point; **S17** implements export as described above.
- **S15** adopts the timer rules; **S06/S15** add the macOS activity to `lagtrail-platform`;
  **S23** handles Windows power throttling.
- **R5 is partly resolved:** App Nap does engage on a hidden window and the fix works on AC power;
  the battery run may still change the `NSActivityLatencyCritical` decision, and the overnight run
  checks sleep and wake.
- The spike code stays in the repository behind the `spikes` feature (it is the tool for the
  pending runs and for re-checking after ECharts or Tauri upgrades). It can be removed after S26.

## Pending: the battery run and the overnight run

The short run above was on AC power with the Mac in use and never asleep. PLAN.md (S04) and
DESIGN §18 (R5) ask for 24 hours on a laptop running on battery, but no laptop lasts 24 hours on
battery in normal use, so that test cannot be done as written. It mixes two questions, which are
answered by two separate runs instead:

1. **Battery run, 3–4 hours on battery in normal use:** does App Nap or timer coalescing get more
   aggressive on battery, and is `prevent` enough or is `prevent-latency` needed? App Nap engaged
   within minutes in the AC run, so a few hours are enough to see it.
2. **Overnight run, up to 24 hours on AC power with the lid closed or the Mac asleep:** does sleep
   show up as a gap (not as lateness or skipped ticks), and does anything drift over many hours or
   after waking? The power source does not matter for this.

Both runs need the user; the PR does not wait for them.

**Build once** (from the repository root, macOS; until this PR is merged, on its branch):

```bash
git fetch origin && git checkout s04-charts-timers-spike   # not needed after the merge
npm ci
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
LAGTRAIL_SPIKES=1 npm run tauri -- build --debug --bundles app --features spikes
# A copy, so that later builds do not replace the app while it runs.
rm -rf ~/Lagtrail-timers.app && cp -R target/debug/bundle/macos/Lagtrail.app ~/Lagtrail-timers.app
```

**Battery run.** Unplug the charger first, then start the three variants and use the laptop as
usual:

```bash
for v in allow prevent prevent-latency; do
  open -n -g ~/Lagtrail-timers.app --args --spike=timers --app-nap=$v --duration=4h \
    --out="$HOME/Lagtrail-timers/battery"
done
```

**Overnight run.** Plug the charger in, start the three variants, then close the lid (or let the
Mac go to sleep) for the night:

```bash
for v in allow prevent prevent-latency; do
  open -n -g ~/Lagtrail-timers.app --args --spike=timers --app-nap=$v --duration=24h \
    --out="$HOME/Lagtrail-timers/overnight"
done
```

The instances run without a window and quit by themselves after the given wall-clock time (time
asleep included). To stop earlier, for example when the battery gets low, quit them in Activity
Monitor; the rows written so far are kept. Once during each run, check in Activity Monitor →
Energy that the "App Nap" column says "Yes" for one Lagtrail process and "No" for the other two.

**Results:** one pair of files per instance in `~/Lagtrail-timers/battery/` and
`~/Lagtrail-timers/overnight/`: `timers-<variant>-<start>-<pid>.csv` (one row per tick) and
`….meta.json` (variant, macOS version, power source at the start and at the end, which shows
whether the battery run really stayed on battery).

**Analysis:**

```bash
target/debug/lagtrail-app --spike-timer-report ~/Lagtrail-timers/battery/timers-*.csv
target/debug/lagtrail-app --spike-timer-report ~/Lagtrail-timers/overnight/timers-*.csv
```

It prints, per file and timer, the lateness percentiles, the count of ticks later than 10 ms,
100 ms and 1 s, skipped ticks, wall-clock gaps (sleep), the loopback RTT and the sleep overshoot.
What to look for:

- **Battery run:** `prevent` should keep lateness p99.9 and the loopback RTT p99.9 in single
  milliseconds; `allow` is expected to show the long tail seen in the 60-minute run, possibly
  worse. If `prevent` also shows ticks later than 100 ms or RTT spikes, add
  `NSActivityLatencyCritical` (decision 4 above), as `prevent-latency` does.
- **Overnight run:** wall-clock gaps should match the times the Mac slept, and skipped ticks
  should stay close to zero if Rust's `Instant` does not advance during sleep on macOS (it is based
  on `CLOCK_UPTIME_RAW`). Outside the gaps, lateness and RTT should look like the AC run, also
  right after waking.
- Add the results to this ADR.
