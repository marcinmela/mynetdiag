# ADR 020: Monitors tab

- **Status:** accepted (S16, 2026-12-13; the open choices settled with the maintainer on 2026-12-14)
- **Relates to:** DESIGN §10.1 (monitor types and templates), §11.1, §12.1 (percentile band);
  mockup 03; ADR 006 (charts and timer limits), ADR 015 (bridge, one tab = one folder), ADR 018
  (Tools tab, "turn into a monitor"), ADR 019 (scheduler, monitors and storage); PLAN.md S16

## Context

S15 measures in the background and stores samples, gaps and per-minute, 5-minute and hourly
aggregates. It exposes range queries as raw binary and the `monitors_*` commands, but has no UI.
S16 builds the Monitors tab of mockup 03 on top of that:

- the list of monitors with sparklines;
- the SmokePing chart (median and p10–p90) with loss and timeout bars;
- synchronized time axes;
- the monitor editor;
- the templates of DESIGN §10.1.

Acceptance: the tab matches mockup 03, and a week of data scrolls smoothly within ADR 006's limits
(an interactive update within one 16 ms frame).

## Decisions

### 1. Layout and what each part shows

Mockup 03's layout:

- **Header:** the time range (1 h, 6 h, 24 h, 7 days) and "Pause all" (`monitors_pause`).
- **Left: the list.** It shows the name, type, interval, state and the last hour, with the packet
  budget in use and the database size below.
- **Right: two charts and the editor.**
  - **The latency chart** shows the selected monitor together with the enabled monitors of the
    same type, up to four in all. This is the mockup's three DNS servers in one chart. The selected
    monitor gets the band; the others are median lines. The legend hides a monitor.
  - **The failures chart** below it shows timeouts and errors as a share of each bucket's probes,
    per monitor.
  - **The editor** of the selected monitor.

**The list's state is not an alert.** Alerts with hysteresis belong to S17. The state is:

- **Off** when the monitor is disabled;
- **Waiting** until it has a sample;
- **Down** when the newest probe failed and so did half of the last 5 minutes;
- **Warn** when at least two probes and more than 2 % of the last 15 minutes failed (one lost
  probe of a 30 s or 1-minute monitor is not a warning);
- **OK** otherwise.

It is computed from the 1-minute buckets the sparkline already reads, so the list makes one series
query per monitor.

**Not built, and why:**

| In mockup 03                                | Why not here                                                                                               |
| ------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Rows for the Wi-Fi, Load and Speed monitors | S20 and S22 add these types; the editor offers S15's eight types only.                                     |
| DNS over TCP, DoT and DoH                   | S15's DNS monitor uses UDP; S21 adds the others.                                                           |
| PNG, SVG, CSV and JSON buttons              | Export is S17 (ADR 006, decision 7).                                                                       |
| The alert rule in the editor                | Alerts are S17; the editor says they are not available yet.                                                |
| "Compared with: yesterday"                  | Comparing two periods belongs to the Comparisons tab (S18). The tab compares monitors of one type instead. |

### 2. Synchronized axes: two charts, one zoom

The two charts are separate ECharts instances in separate cards, as in the mockup. `echarts.connect`
links them:

- Both get the same time axis (`min`/`max` of the range) and the same margins.
- Both get the same dataZoom components with the same ids: `inside` everywhere, and the slider
  shown only under the failures chart.
- A zoom, a pan, a hovered time or a legend toggle in one chart reaches the other.

_Rejected:_ one instance with two grids. It would sync for free, but it cannot sit in two cards, and
the editor sits between them on narrow windows.

### 3. Resolution: a band for long ranges, re-read on zoom

ADR 006 decision 3 makes the percentile band the default view of a long range. S15's
`choose_resolution` returns raw samples while a range holds at most 10 000 of them. For 6 hours of a
10 s monitor that means 2 160 raw points, so mockup 03's band would never appear. The tab therefore
chooses the resolution itself (`series.ts`, `chooseResolution`) and asks for it explicitly:

- **Band:** from the finest level whose buckets hold at least **10 samples**. ADR 006 showed that
  the 6 samples of a 10 s monitor's minute make the p90 jump to every spike. The window must have
  **48 to 2 100 buckets** (a week of 5-minute buckets).
- **Raw line:** otherwise, when the window is short (fewer than 48 buckets) or the monitor runs too
  rarely for any band (an hourly public-IP check, a 15-minute flow test).
- **Examples:**
  - a 10 s DNS monitor: 1 h raw, then a 5-minute band at 6 h, 24 h and 7 days;
  - a 5 s ping: a 1-minute band from 1 h to 24 h, a 5-minute band for a week;
  - a 1-minute HTTP check: raw up to a day, an hourly band for a week.

**Zoom.** When a zoom has rested for 250 ms, the visible window is read again at the resolution its
span calls for, if that is finer:

- The read covers the window plus a quarter on each side, aligned to buckets, so small pans hit the
  query cache.
- The finer rows are spliced into the coarse ones, with a break at each seam (`spliceRows`). A
  week is never loaded as raw samples, as ADR 006 decision 2 requires.
- Every result carries the window it was read for, so a slow response for an older window is
  drawn in its own place, never someone else's.

While zoomed, the range stops following "now"; "Zoomed · show all" resets it.

### 4. What the charts draw (ADR 006)

- **Band and median.** For the selected monitor: p10 and the p10–p90 width as a stacked area, plus
  the median line. Compared monitors are median lines only: a band for each doubled the cost of a
  pan step on slow machines (see Verification), and three overlapping bands are hard to read anyway.
  The tooltip still gives every monitor's p10–p90. All series are interleaved `Float64Array`s, with
  no animation and never `lttb`.
- **Breaks.** A missing bucket, or a silence longer than 1.5 intervals in raw samples, is a NaN row,
  so a sleep never reads as a straight line. A lost raw probe is NaN, never zero.
- **Gaps** (`monitors_gaps`: sleep, network change, metered, offline, paused, not running) are a
  grey band behind both charts, never loss (DESIGN §5.3).
- **Stalled ticks.** A raw sample whose tick ran more than 100 ms late (ADR 006, timer rule 3) is
  taken out of the line and drawn as an orange ring, "late tick (not evidence)". Aggregates already
  leave stalled ticks out of their percentiles.
- **Failures** are bars only where a bucket lost or failed something. A quiet week is then a few
  bars, not 2 000 zeros. Raw windows are counted per minute.
- **Bucket maximum.** The selected monitor's maximum is a switch, off by default, and it adds the
  series only when it is on. A series hidden through the legend was not free. In WKWebView, on the
  week below, it made each pan step 26 ms instead of 4.7 ms (see Verification). The maximum also
  widens the axis to every spike, while the band is the view. The switch is remembered between
  runs (`localStorage`, key `lagtrail.monitors`), so someone hunting short spikes turns it on
  once. _Rejected:_ on by default. It flattens the band, and on the CI runners it makes rendering a
  week 2.5–3.6× slower (30–77 ms, see Verification).

### 5. Names: empty means automatic

S15 named an unnamed monitor after its kind (`icmp`), and so did S14's "turn into a monitor". A
name written in Rust cannot follow the UI language. The change:

- **Stored name:** empty when the user gives none. `validate` and `tools/monitor.rs` no longer fill
  in the kind.
- **Displayed name:** the tab builds it from the configuration, in the user's language. It names
  what the monitor measures; the type column says how:
  - "Gateway", "1.1.1.1", "example.com:443";
  - "DNS 192.0.2.53", "DNS router", "DNS (system)";
  - "example.com/status", "Public address".
- **Rows stored before S16:** `MonitorView.name` is empty for any row whose name equals its kind,
  so they read as automatic too. No migration is needed.

### 6. Templates live in Rust and apply all or nothing

DESIGN §10.1's four templates are lists of S15 configurations with intervals
(`monitors/templates.rs`):

| Template       | Monitors                                                                                                                      | Packets/s |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------- | --------: |
| Basic          | ICMP to the gateway, 1.1.1.1 and 9.9.9.9 every 5 s; DNS through the system resolver, random subdomain, every 10 s             |       0.7 |
| Gaming / video | Five ICMP requests per cycle to the gateway and to 1.1.1.1 every 5 s (jitter); TCP 1.1.1.1:443; the flow test                 |       2.1 |
| Remote work    | Asks for the company's host name: HTTPS, TCP 443 and DNS to it, ICMP to the gateway                                           |       0.7 |
| ISP complaint  | Denser sampling: ICMP every 1 s and 2 s; DNS with a random subdomain every 5 s; HTTPS; MTR; the flow test; the public address |       4.1 |

- **Not measurable yet:** bufferbloat (S22) and the weekly report (S19). The template lists them
  as `missing`, and the dialog names them.
- **`monitors_template_plan(id, param)`** lists the template's monitors with the host filled in,
  each with the monitor you already have for the same configuration (same target and settings;
  its interval and on/off state aside).
- **The dialog asks about monitors that differ.** Where yours runs at another interval or is off,
  the row shows your settings and a checkbox "change it to every … (and turn it on)", unticked by
  default. Nothing you have changes unless you tick it. A monitor with the template's settings
  already is marked "already there".
- **`monitors_apply_template(id, param, update)`:**
  - fills in the host;
  - leaves out monitors whose configuration already exists. Applying "ISP complaint" after
    "Basic" keeps the existing 5 s pings unless they are ticked;
  - gives the monitors listed in `update` the template's interval and turns them on, keeping their
    names. An id the template does not match is refused;
  - checks the whole result, new and changed monitors, against the 20 packets/s budget before it
    stores anything. A template is never half-applied.
- _Rejected:_
  - skipping existing monitors without asking (the first version). The template's denser
    sampling, the point of "ISP complaint", was then silently missing;
  - always changing them. A template would quietly rewrite settings you chose, and the denser
    interval could push the whole template over the budget.
- **Tests:** every configuration validates, every template fits the budget alone, and all four
  together still fit.
- _Rejected:_ templates in TypeScript. Created one by one, they could stop halfway at the budget,
  and only Rust's `MonitorConfig` can check them in a test.

### 7. The editor

- **Fields:** each kind gets its own fields, and only those are sent, because `MonitorConfig`
  refuses unknown fields. A number left empty is left out, so the core's default applies.
- **`enabled` is always sent.** `MonitorInput.enabled` defaults to true, so an update without it
  would turn a paused monitor on.
- **Refusals:** a `monitor-invalid` refusal is shown at the field its detail names (`port`,
  `interval`, …). The over-budget refusal is shown as a general error.
- **Turning on and off** uses `monitors_set_enabled` at once. That is where the budget is checked
  for monitors S14 saved paused.

### 8. A synthetic week (`--monitors-seed-week`)

Acceptance needs a week of data, and real monitoring data must never be used. Running
`LAGTRAIL_DATA_DIR=<empty folder> lagtrail-app --monitors-seed-week` does this:

- **Ten monitors** on documentation addresses, `example.com` and the gateway.
- **Seven days of samples**, ending now, from a seeded generator:
  - a daily wave, spikes and scattered timeouts;
  - 0.1 % stalled ticks;
  - a 12-minute loss burst on the internet path;
  - mockup 03's DNS incident (the router's resolver slows down and times out for 70 minutes);
  - a night's sleep and a network change, both as gaps with no samples inside.
- **Aggregation day by day**, as the writer would do it. The tool then prints the counts and the
  time of the tab's series queries, and exits.

Safety:

- It refuses without `LAGTRAIL_DATA_DIR`, or on a database that has monitors or samples.
- It marks the database synthetic (`kv`). On such a database the app runs no scheduler, so a
  seeded database never sends a probe and never mixes real samples with generated ones.
- `monitors_status.synthetic` makes the tab show a banner, and the range ends at the newest sample.

## Consequences

- **S17 (alerts, export, history):**
  - replaces the list's state with alert states;
  - adds the export buttons to the two charts (ADR 006 decision 7);
  - adds the alert row to the editor.
- **S20, S21, S22** add their monitor types to `MonitorKind`, the editor's fields, `autoName` and
  the templates (Wi-Fi, DNS over TCP/DoT/DoH, bufferbloat in "Gaming / video").
- **S18** may reuse `chartOption.ts` and `series.ts` for its period comparison.
- **The S04 chart benchmark** now also measures the tab's own options (`monitors-week*`). Re-run it
  after ECharts or chart changes.

## Verification

- **Rust:**
  - templates (validity, budget, the host parameter, all-or-nothing, existing monitors skipped
    unless asked, then changed with their name kept, and the change checked against the budget);
  - automatic names (new and older rows);
  - the synthetic flag;
  - the seed: a day has samples and aggregates, nothing inside gaps, the DNS incident's timeouts,
    and refusal on a non-empty database;
  - the binary series pinned byte for byte by hex fixtures, which the UI's decoder test reads too.
- **Vitest:**
  - decoding;
  - the resolution rules within ADR 006's limits;
  - breaks, failure shares and stalled ticks;
  - splicing;
  - names and states;
  - the editor's form (only the kind's fields, `enabled` always sent, refusals at their field);
  - the chart options (no animation, typed arrays, no `lttb`, gaps, same zoom ids, the maximum
    only on request);
  - the page on a fake backend (list, selection, save, create over budget, both templates, an
    existing monitor kept unless ticked, the remembered maximum switch, pause, synthetic banner,
    Polish).

**The synthetic week** (debug build, M4 Pro): 494 985 samples, 21 MiB, seeded in 3.4 s. Times of
`Monitors::series` (query and binary encoding), over the eight monitors with a value:

| Window                          | Median ms | Max ms | Bytes (max) |
| ------------------------------- | --------: | -----: | ----------: |
| 7 d, 5-minute buckets           |       2.2 |    2.4 |     124 104 |
| 7 d, hourly buckets             |       0.6 |    1.0 |      10 440 |
| 24 h, 5-minute buckets          |       0.4 |    0.4 |      18 504 |
| 6 h, 1-minute buckets           |       0.4 |    0.5 |      23 112 |
| 1 h, raw                        |       0.4 |    0.8 |      28 808 |
| 1 h sparkline, 1-minute buckets |       0.1 |    0.2 |       3 912 |

A re-read after a zoom therefore costs a few milliseconds plus the IPC of at most ~130 kB, once
per settled zoom, never per frame.

**Scrolling** was measured with ADR 006's method: the S04 benchmark in the app's own WKWebView,
1280×768 at DPR 2, production CSP, window visible, idle 61 fps. It renders the tab's own
`latencyOption` and `failuresOption` on three 10 s monitors over one week in 5-minute buckets
(2016 each) with two gaps: the selected monitor's band and median, two compared medians. Work in ms
on an M4 Pro, two runs; `band-week-agg5m` is ADR 006's single band for comparison:

| Scenario                                    | Render median | Zoom out | Pan mean | Pan p95 |
| ------------------------------------------- | ------------: | -------: | -------: | ------: |
| `band-week-agg5m` (ADR 006)                 |       7.0–7.5 |  4.0–5.0 |      3.9 | 4.0–5.0 |
| `monitors-week`                             |           6.0 |  4.0–5.0 |  3.4–3.5 |     4.0 |
| `monitors-week-max` (maximum on)            |            19 |       18 |  4.4–4.5 |     5.0 |
| `monitors-week-zoomed` (6 h raw spliced in) |           6.0 |      5.0 |  3.5–3.8 | 4.0–5.0 |
| `monitors-week-failures`                    |       7.0–7.5 |  6.0–7.0 |      2.9 |     4.0 |

**On slower machines.** The Spikes workflow runs the same benchmark on GitHub's shared runners
(4 vCPUs, no GPU, DPR 1; WebKitGTK under Xvfb with software rendering). ADR 006 takes these as
stand-ins for slow hardware: they are 2–5× slower than the M4 Pro. The first version drew a band for
every compared monitor (three bands, 3 × 3 series). There the default week sat at the frame
budget: run 49175371744, work in ms:

| Engine (CI) | Baseline pan mean / p95 | `monitors-week` pan mean / p95 | `monitors-week` render | `monitors-week-max` pan p95 / render |
| ----------- | ----------------------: | -----------------------------: | ---------------------: | -----------------------------------: |
| WebView2    |               5.5 / 6.1 |                      8.5 / 9.3 |                     18 |                              12 / 33 |
| WebKitGTK   |                9.6 / 12 |                        16 / 20 |                     30 |                              29 / 89 |
| WKWebView   |                 11 / 17 |                        18 / 23 |                     36 |                             32 / 110 |

Hence decision 4's "band for the selected monitor only". It halves the area series and brings the
week below the single band's cost on the M4 Pro (3.4 ms against 3.9 ms; 4.7 ms with three bands).
After the change, on the same runners (Spikes run 49412612150, commit 11c1346), work in ms:

| Engine (CI) | Baseline pan mean / p95 | `monitors-week` pan mean / p95 | `monitors-week` render | `monitors-week-max` pan p95 / render |
| ----------- | ----------------------: | -----------------------------: | ---------------------: | -----------------------------------: |
| WebView2    |               5.0 / 5.7 |                      5.2 / 6.1 |                     12 |                             7.9 / 30 |
| WebKitGTK   |                9.4 / 10 |                        12 / 14 |                     22 |                              25 / 77 |
| WKWebView   |               4.8 / 6.0 |                      4.4 / 5.0 |                    8.5 |                             8.0 / 31 |

- **The default week now fits the 16 ms frame on every engine**, with the slowest p95 at 14 ms
  on WebKitGTK.
- **Compare each row with its own baseline.** Shared runners differ from run to run: the macOS
  runner's baseline went from 11 to 4.8 ms. Against its baseline, the week's pan went from 1.5–1.7×
  to 0.9–1.3×.
- **With the maximum on**, panning on WebKitGTK reaches 25 ms at p95, and a render (median)
  takes 30–77 ms against 8.5–22 ms without it. This is a further reason to keep the maximum off by
  default.

Every pan step on the M4 Pro stays well within the 16 ms frame. An earlier version kept the maximum
as a series hidden through the legend; then `monitors-week` took 26 ms per pan step (p95 35 ms).
`filterMode: 'filter'` instead of `'none'` changed nothing measurable; it stays, so the value axis
follows the zoomed window.

**Live** (macOS 27, ad-hoc signed debug bundle, its own data folder with the seeded week, about two
minutes):

- the tab renders mockup 03's parts in Polish;
- the comparison works (the gateway's ICMP against 198.51.100.1);
- a wheel zoom shows the zoom button and the synchronized tooltip with the band;
- the editor shows the selected monitor.

A second live look (2026-12-14, the same way, after the choices above):

- the 7-day range in 5-minute buckets shows the sleep as a grey band and the seeded DNS incident at
  the end: the router's DNS median jumps to about 43 ms, and timeouts reach about 55 % of a bucket;
- with the maximum on, the axis grows to about 400 ms and the band flattens, which is why it is
  off by default;
- "ISP complaint" over the seeded monitors: the gateway ping (5 s against the template's 1 s) is
  offered with its checkbox unticked, the others are new or "already there"; ticked and applied,
  the dialog reports five monitors added and one changed, and the list shows the gateway at 1 s;
- after quitting and starting the app again, the maximum switch is still on.

That look also found the legend wrapping onto a second line over the time axis's labels with four
monitors and the maximum. The legend is now one line that scrolls; this is checked by a unit test,
not live.

A 1200 px window (the default size) cut the list's state column at first. The columns are now 6/6
below the `xl` breakpoint, with a narrower sparkline and name column; a narrower window (the minimum
is 900 px) scrolls the table sideways instead of cutting it.
