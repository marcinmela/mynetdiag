# ADR 022: Export, screenshots, history and alerts

- **Status:** accepted (S17, 2026-12-15)
- **Relates to:** DESIGN §5.5, §10.3, §11.1, §12.1–§12.3, G1–G6; mockup 03; ADR 003 (CSP and
  permissions), ADR 006 (charts, decision 7: export), ADR 015 (bridge), ADR 019 (storage), ADR 020
  (Monitors tab, its deferred export buttons and alert row); ADR 023 (S19, report and evidence
  bundle, developed in parallel); PLAN.md S17

## Context

S17 completes milestone M3 ("Lagtrail can run in the background for weeks and shows the connection
quality history"). Its scope:

- CSV and JSON/NDJSON export (§12.2);
- PNG, SVG and clipboard images of charts, and a screenshot of a whole tab with addresses hidden on
  request (§12.3);
- the History and events tab with an availability calendar;
- alerts with hysteresis and system notifications, and automatic diagnostics on an alert (§10.3);
- user annotations (§10.3);
- what S16 deferred from mockup 03: the export buttons and the alert row of the editor (ADR 020).

Acceptance:

- an exported CSV opens in Excel with correct Polish characters;
- an alert does not "flap" on a single spike.

## Decisions

### 1. Storage: migration 0003, alerts are events

Migration `0003_s17_alerts_annotations.sql`:

- **`alert_rule`**: a rule of one monitor (metric, threshold, trigger and clear minutes, notify,
  diagnose, enabled) with the state of its hysteresis in the same row (phase, when the streak or
  alert began, the streak's length, the worst value, the open alert's event, the end of the last
  minute evaluated). The state is in the database, so it survives a restart. Deleting a monitor
  deletes its rules.
- **An alert is a row of `event`** (DESIGN §5.5, never written before S17), kind `alert`, at the
  time the problem began. Its JSON data gets `end`, `clearedAt` and the final `peak` when it clears;
  `closedBy` says when it ended because its rule changed or its monitor was turned off; `runId` names
  the automatic diagnostics run. One row per alert, so the timeline reads a span without pairing
  "raised" and "cleared" rows. `alerts_overlapping` finds the alerts of a range through
  `json_extract(data, '$.end')`. An index `event (kind, t)` was added.
- **`annotation`**: time, optional end, text (at most 500 characters), the network the monitors were
  on when it was written. A separate table, not an `event` kind, because the text is edited.

_Rejected:_ an `alert` table of episodes next to `event` (two places for the timeline), and
annotations as events (editing JSON text in place).

### 2. Alerts: per-minute hysteresis on measured minutes

`lagtrail_core::monitor::alerts` is a pure state machine plus `evaluate(store, now)`.

- **Metrics**, per minute of raw samples:
  - `failures`: timeouts and errors, % of the minute's measured probes (skipped and blocked probes
    measured nothing);
  - `latency-p50`, `latency-p95`: of the answered probes, without stalled ticks (ADR 006).
    The aggregates hold p10/p50/p90 only, so p95 comes from raw samples. A minute is bad when its value
    is **above** the threshold.
- **Hysteresis** (DESIGN §10.3): raise after `trigger` bad minutes in a row, clear after `clear`
  good minutes in a row. A bad minute while clearing keeps the alert, and a good minute while pending
  ends the streak. Defaults are mockup 03's rule: timeouts and errors above 5 % for 3 minutes,
  cleared after 5, a system notification. Limits: 1–120 minutes; a threshold of 0 to below 100 %
  or 60 000 ms.
- **Minutes without measurements freeze the state.** Sleep, network changes, pauses and the app not
  running neither raise nor clear (DESIGN §5.3). For a monitor slower than one run a minute,
  "3 minutes" therefore means three measurements in a row; the editor's hint says so.
- **Where it runs:** in the writer thread's once-a-minute maintenance, after aggregation, on the
  minutes that ended at least 30 s ago (so a run that started in a minute has been stored). A sample
  stored later than that is not evaluated again. After a long downtime the evaluator looks back at
  most 24 hours. A new or changed rule starts at the current minute and never looks back.
- **A rule changed or deleted, or its monitor turned off or deleted,** closes the open alert at once
  (`closedBy`), without a notification.
- **Side effects** run on the writer thread after the database is unlocked
  (`monitors::notify`): an `AlertChanged` event to the UI, a system notification if the rule asks
  for it (on a thread of its own, see below), and on a raise with `diagnose` a Quick scan through the shared `Scans` (never next to a
  running scan, at most once per 30 minutes). The scan's id goes into the alert's data.
- **A synthetic database** (`--monitors-seed-week`) runs no writer, so it never notifies or scans.

**System notifications on macOS use `UNUserNotificationCenter`**
(`lagtrail_platform::notify`), not `tauri-plugin-notification`. On macOS the plugin goes through
the deprecated `NSUserNotification` (`mac-notification-sys`) and drops its result: on macOS 27 no
banner appeared and nothing reported an error. `UNUserNotificationCenter` asks for permission on
the first alert (the system's prompt), and a delegate asks for banners also while the app is in
front. The prompt can wait for the user, so a notification is posted on its own thread and never
holds the database writer. A refusal is logged. Windows and Linux still use the plugin. Like
the snapshot, this is Objective-C behind `unsafe`, kept in the platform crate's own allowed module.

The list's state of ADR 020 now starts with **Alert** when one of the monitor's rules is raised or
clearing; otherwise it is S16's quick look at the last minutes.

### 3. Export: a module of the core, streamed from the database

`lagtrail_core::export` writes to any `impl Write`; the store has no serde and `lagtrail-report`
is S19's, so the core is the shared place S19's evidence bundle can call. The app writes the file
from the database (`commands/export.rs`); data never passes through the UI (a week of raw samples
is about half a million rows, 32 MB of CSV).

**CSV** (for spreadsheets):

- UTF-8 with a **byte order mark**, so Excel decodes Polish letters as UTF-8 instead of the system
  code page. No `sep=` line: it is reported to make Excel ignore the byte order mark (not tested
  here); the delimiter is chosen by language instead (below).
- **CRLF** line ends; a field is quoted when it holds the delimiter, a quote, a line break or
  leading or trailing spaces; quotes are doubled.
- **The dialect follows the UI's language:** English uses `,` between fields and `.` in numbers; a
  language that writes numbers with a decimal comma (Polish and others, list in `DECIMAL_COMMA`)
  uses `;` and `,`, which is what Excel expects in those locales. Numbers have up to three
  decimals.
- **Times** are local, `YYYY-MM-DD HH:MM:SS` (Excel reads it as a date), with a Unix-millisecond
  column next to them for exact work across time-zone changes.
- **Column titles** are in the UI's language (`shell-export-column-*`); status codes and kinds
  stay as stable ids (`timeout`, `alert`).
- **Formula injection:** text that starts with `=`, `+`, `-`, `@`, tab or CR (a monitor's name, a
  note) is written with a leading `'`.

**NDJSON** (`.ndjson`) and **JSON** (`.json`): the format for import and for S19's bundle.

- NDJSON is one object per line. The first line is the header:
  `{"type":"header","format":"lagtrail-export","version":1,"contents":…,"from":…,"to":…,"created":…,"app":"0.1.0"}`.
- JSON is one document with the same objects: `{"header":{…},"records":[…]}`.
- Every record has a `type`. Field names are camelCase, times Unix milliseconds, JSON columns
  embedded as JSON (not as strings):

| `type`      | Fields                                                                                                                       |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `sample`    | `monitorId`, `monitor` (name), `t`, `seq`, `valueMs`, `status`, `lateMs`, `stalled`, `networkId`, `meta`                     |
| `aggregate` | `monitorId`, `monitor`, `bucket` (`1m`, `5m`, `1h`), `t`, `probes`, `timeouts`, `errors`, `p10Ms`, `p50Ms`, `p90Ms`, `maxMs` |
| `run`       | `id`, `suite`, `started`, `state`, `durationMs`, `label`, `watchdogOverruns`, `outcome`                                      |
| `result`    | `runId`, `seq`, `testId`, `data`                                                                                             |
| `finding`   | `runId`, `seq`, `code`, `level`, `main`, `evidence`                                                                          |
| `timeline`  | `kind` (`alert`, `annotation`, `gap`, `run`, `public-ip`), `start`, `end`, `monitorId`, `monitor`, `text`, `data`            |

- `version` goes up when a field changes meaning or disappears; new fields do not change it.
- What can be exported: the samples or aggregates a chart shows (its monitors, visible window and
  resolution, from both Monitors charts), and from the History tab the events, the diagnostic runs
  (a list in CSV, with results and findings in JSON), and the hourly aggregates or raw samples of all
  monitors over the range. Parquet (§12.2, optional) is not done.

### 4. Files and the clipboard go through Rust; three official plugins, Rust side only

A web view cannot save files (ADR 006, decision 7). The app uses `tauri-plugin-dialog` (the save
dialog), `tauri-plugin-clipboard-manager` (images) and `tauri-plugin-notification` (Windows and
Linux only, see decision 2), **from Rust only**: the UI gets no plugin permission (ADR 003 unchanged). Their commands are in a shared module
`commands/export.rs` (`export_data`, `export_save_image`, `export_copy_image`, `export_capture`),
granted by `capabilities/export.json`. A cancelled dialog returns `null`.

### 5. Chart images

As ADR 006 decision 7 measured: **PNG** with `getDataURL({ pixelRatio: 2 })`, without the zoom
slider, on the page's background; **SVG** by drawing the chart's current option again on an
off-screen chart with the SVG renderer (`renderToSVGString`); **copy** is the PNG through Rust.
Both Monitors charts and the availability calendar have the menu (PNG, SVG, copy, and the data
exports).

### 6. Screenshot of a tab: WKWebView's own snapshot, addresses replaced

"Screenshot of this tab" at the bottom of the sidebar, for every tab:

- **The picture is the web view's own snapshot** (`WKWebView takeSnapshotWithConfiguration`) of the
  visible part of the tab's area (`[data-capture-root]`, without the sidebar), at the screen's
  resolution. It needs no Screen Recording permission and has exactly the pixels of the page.
  _Rejected:_ redrawing the page through SVG `foreignObject` on a canvas (canvases such as charts do
  not serialise, fonts and styles must be inlined, and WebKit may taint the canvas). This is the
  app's only `unsafe` code, so the app crate's lint is `unsafe_code = "deny"` (not the workspace's
  `forbid`) with one module allowed, as in `lagtrail-platform`. Windows and Linux return
  `not-supported` until stage 7 (WebView2 has `CapturePreview`, WebKitGTK `get_snapshot`).
- **The stamp:** the tab's name, "Lagtrail", the date and the network's name (when the user named
  it) in the bottom right corner, fixed over the content, so it is in the picture wherever the tab
  is scrolled.
- **Hide IP and MAC addresses** (on by default): IPv4, IPv6 and MAC addresses are **replaced with
  dots**, not blurred: a blur of a few digits can sometimes be reversed. Text and inputs are masked
  in the page; ECharts draws on a canvas, so charts read a flag (`useCaptureStore`) and redraw with
  masked names. Host names stay (they are targets the user chose). The page is put back before the
  save dialog opens.
- **Only the visible part** is captured, not a whole scrolled page.

**Shared with S19:** the list of what counts as an identifier is the UI's own
(`components/export/mask.ts`). S19 owns per-field anonymisation of reports in `lagtrail-report`;
the two lists should be unified later (a follow-up noted in the PR).

### 7. History and events tab

- **Ranges** of 24 hours, 7 days and 30 days; on the synthetic week they end at its newest sample.
- **The availability calendar** (§12.1, G6): days down, local hours across. An hour's availability
  is the share of probes answered (`1 − (timeouts + errors) / measured`) over all monitors or a
  chosen one, from the hourly aggregates (kept without limit, ADR 019) and raw samples for the hour
  not aggregated yet. Colour bands: below 80 %, 80–95, 95–99, 99–99.9 and from 99.9 %. **Hours
  without measurements are grey, never down** (§5.3). Above it: the range's availability and its
  worst day.
- **The timeline**, newest first, filtered by kind: alerts (with the monitor, the metric, the worst
  minute, the span or "ongoing", how it ended, and the run it started), notes (edited and deleted
  there), gaps (sleep, network change, metered, paused, offline, not running), diagnostic runs with
  their main finding, and **public address changes** from the public-IP monitors' answers. It is
  built when asked from what is stored anyway; nothing is written for it. Up to 300 entries are
  drawn; the export holds them all.
- **Notes:** "Add note" at the top (now, editable), with an optional end for something that lasted.

Not done: markers of alerts and notes on the Monitors charts (§12.1 "vertical markers"), RSSI rules
(S20), a rule on the public address changing (the timeline shows the changes; a notification for it
is left for later).

## Consequences

- **S19** can write its bundle's data with `lagtrail_core::export` (NDJSON format above) and reuse
  `export_save_image`/the dialog pattern. If it needs a migration, it takes 0004.
- **S20, S21, S22** add their metrics to `alerts::Metric` (RSSI, DNS protocols, bufferbloat) and
  their texts.
- **Stage 7** implements `export_capture` for WebView2 and WebKitGTK.
- **Seed:** `--monitors-seed-week` also creates three alert rules, evaluates them over the week as
  the writer would, adds two notes and public addresses that change with the network, and prints the
  acceptance table below.

## Verification

**Acceptance: an alert does not flap on a single spike.** The synthetic week (`--monitors-seed-week`,
debug build, 2026-12-15): each rule's minutes counted, and the alerts the same rule raises without
hysteresis (trigger 1, clear 1) next to those it raises with it:

| Rule                                    | Minutes | Above threshold | Alerts without hysteresis | Alerts |
| --------------------------------------- | ------: | --------------: | ------------------------: | -----: |
| router DNS, failures > 5 % for 3 min    |   9 690 |             233 |                       166 |      1 |
| internet ICMP, failures > 5 % for 3 min |   9 690 |             389 |                       366 |      1 |
| public DNS, p95 > 60 ms for 5 min       |   9 690 |             138 |                       138 |      0 |

- The router's DNS incident (70 minutes at 45 % loss) is one alert, 04:08–05:18, worst minute
  83 %; the 12-minute loss burst on the internet path is one alert. Every other minute above the
  threshold is a single spike (one lost probe among 6 or 12), and none raises an alert.
- Unit tests: a spike every 7 minutes for a day (206 alerts without hysteresis, none with it);
  values alternating around the threshold for an hour (31 alerts without, one with); the threshold
  is exclusive; a sleep freezes both a pending streak and a raised alert; a pending streak and a
  raised alert survive a restart; a single lost probe during the clear minutes keeps the alert
  instead of clearing and raising it again; a monitor turned off closes its alert.

**Acceptance: CSV with Polish characters for Excel.** Excel is not installed on the development Mac,
so opening in Excel itself is **not verified**. What is verified:

- byte level (unit tests and a real export of the synthetic week in Polish): the file starts with
  `EF BB BF`, uses `;` and decimal commas (`2,146`), CRLF on all 494 922 lines, column titles and
  names in UTF-8 (`Czas;Czas uniksowy (ms);Monitor;…`, `DNS routera`, `Zmieniła się sieć`,
  `zażółć gęślą jaźń` in the tests), formula-like text guarded, JSON fields quoted;
- the export of all samples of the synthetic week (494 921 rows, 32 MB) wrote in a few seconds.

**Live** (macOS 27, ad-hoc signed debug bundle, own data folders, the UI in Polish):

- History tab on the synthetic week: calendar with the sleep and the evening before the seed grey,
  the DNS incident and the loss burst orange; the timeline with both alerts, both notes, the sleep,
  the network change and the public address change;
- the Monitors list and editor show the rule as in mockup 03;
- "Screenshot of this tab" with addresses hidden: the PNG has only the tab's area, the stamp in the
  corner and every address replaced; the page is back before the save dialog; CSV exports of the
  timeline and of all samples saved through the dialog;
- a live alert with the real scheduler: an ICMP monitor of `192.0.2.1` (documentation address,
  every probe times out) and the rule "failures > 5 % for 2 min, clear after 2, notify, diagnose".
  Probes began at 07:41:56; the alert was written at 07:43:56 with the problem starting at 07:41:00
  (two bad minutes, evaluated 30 s after the second ended, at the next maintenance pass), and the
  Quick scan it started (`runId` in the alert) finished in 41 s. A second run without diagnostics
  raised again two minutes after its start. Those two notifications went through the plugin and
  never appeared (see the third pass).

**Second live pass** (same build, dark theme):

- **Copy a chart** puts a 2× PNG on the clipboard (820 × 520 for the 410 × 260 latency chart), dark
  background, readable legend, no zoom slider.
- **Save PNG and SVG** wrote their files through the dialog. They went to the dialog's last folder,
  which the development shell could not read, so the SVG file itself was not looked at. A unit test
  draws a chart to SVG in both themes instead and checks the series, the legend and the dark
  background.
- **A masked screenshot of the Monitors tab** (copied): every address in the list, the editor's
  title and the **canvas legend** is replaced. Two DNS monitors that differ only by their address
  then had the same name, and ECharts merged their legend entries; masked names are now numbered
  (`DNS •••.•••.•••.••• (1)`, `(2)`).
- **The notification banner** did not appear through the plugin: a live alert at 08:09 showed
  nothing, and the plugin had reported no error.

**Third live pass** (`UNUserNotificationCenter`): with the same monitor and rule, the alert was
written at 08:16:22, and the user saw the banner "Alert: Dead end (192.0.2.1)" on the screen.

**Limits to know:**

- The CSV dialect follows the UI's language, not the system's region: Polish Excel with an English
  UI gets `,` files.
- A full outage with no default route is an "offline" gap, so it freezes alerts instead of raising
  them; the timeline shows the gap.
- Masking covers IP and MAC addresses only; the stamp shows the network's name if the user gave it
  one.

Noticed, not caused by S17: while the window is covered by other windows, WKWebView stops animation
frames and the Monitors charts do not draw data that arrives meanwhile (ECharts' lazy update); they
draw on the next interaction.
