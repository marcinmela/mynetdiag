# ADR 017: Diagnostics tab

- **Status:** accepted (S13, 2026-12-13)
- **Relates to:** DESIGN §8 (diagnostic engine), §9.2 (experiments); mockup 02; ADR 001
  (translations), ADR 006 (charts), ADR 011 (flow test), ADR 014 (diagnosis), ADR 015 (bridge);
  PLAN.md S13

## Context

S13 turns the S11 page of the Diagnostics tab (start a scan, progress, saved scans) into the screen
of mockup 02. That screen has a step-by-step wizard, path segments with evidence levels, a flow test
heat map, a main finding card with "Why?", and measurement warnings. Acceptance: the S10 fixture
(`fixtures/original-session.json`), loaded in demo mode, gives a screen that matches the mockup.

ADR 015 expected S13 to read `scan_run` (report, findings, main) and to own TypeScript types of
the report and the diagnosis. Two things make that a poor fit:

- The finding texts in `findings.ftl` take the diagnosis' facts as arguments (`{ $flow_dead }`,
  `{ $flow_p_value }`). `RunDetail` has no facts, and the CLI formats them in Rust
  (`Value::display`: `47%`, `3·10⁻⁴⁴`).
- `ScanReport` is a large, nested type that changes with every new test. Mirroring it in
  TypeScript would put a second reader of its layout in the UI. ADR 014 kept that knowledge in one
  place (`facts::extract`).

## Decisions

### 1. A view model built in Rust

`commands/diagnostics/view.rs` holds one pure function from a report and its findings to a
`DiagnosticsView`: everything the tab shows, already shaped for the screen.

- **Findings** carry their Fluent message ids (title, detail, level, segments, next steps, evidence
  lines), all from `lagtrail_diagnosis::messages`, where they are literals (ADR 001).
- **`args`** holds every fact of the report, formatted as the CLI formats it. Counts and hop
  numbers stay numbers, for plural forms; everything else is formatted text.
- **Segments** come from `Diagnosis::segments()`, plus the finding behind each state (see 3).
- **The flow test** sends groups, flows and attempts as measured (see 4).
- **The wizard** gives each step a state taken from the report's step statuses (see 2).
- **Next steps** are those of the problems and locations, each once, ordered (see 5).

Two commands return it:

| Command               | What                                                                            |
| --------------------- | ------------------------------------------------------------------------------- |
| `diagnostics_run(id)` | A stored run: its saved findings, and the facts of its stored report for texts. |
| `diagnostics_demo()`  | The S10 fixture, compiled in (`include_str!`) and diagnosed.                    |

The UI types (`tabs/diagnostics/types.ts`) mirror only this view. Labels that belong to the tab
(segment names, wizard steps, step states, protocols) are chosen in TypeScript, in exhaustive
`switch`es with literal ids.

**The contract is tested from both sides.** A Rust test writes the demo view to
`app/ui/src/tabs/diagnostics/demo-view.json` (`UPDATE_DEMO_VIEW=1`) and fails when the file differs
from what Rust produces (compared as JSON values, so Prettier may format it). The Vitest tests
render the page from that file. A change to the view in Rust without the UI therefore fails one
suite or the other.

_Rejected:_

- Typing `ScanReport` and `Finding` in TypeScript and formatting facts there, which reads the
  report's layout twice.
- Adding facts to `RunDetail` in `scan.rs`, a shared file, for one tab.

### 2. The wizard is a status of the run, not a separate flow

The six steps of the mockup (Quick scan, path segments, flow test, loss direction, experiments,
report for the provider) each get a state:

- done, partly done, skipped, not usable, not needed, next step or not yet;
- taken from the report's steps: series and traceroutes for "path segments", the flow test, the
  dead-flow path and the loss direction (both `no_dead_flows` means "not needed");
- "Experiments" is the next step when the findings suggest any next step, otherwise not needed;
- "Report for the provider" stays "not yet" until S19.

A step skipped next to others that ran (the gateway, for the Local Network permission) does not
mark the part as skipped: the measurement warning says what is missing.

Clicking a step scrolls to its card. The guided experiments (S18), the evidence export and the
report (S19) are not built here. Their buttons are shown, disabled, with "Arrives in a later
version", so the screen keeps the shape of the mockup without promising anything that works.

### 3. Segments: no invented levels

The engine gives a level only to a suspect segment, so the tab gives the other states none.

- **Suspect:** shows the title of the strongest finding blaming the segment, and its level.
- **Cleared:** shows "Not the cause (…)" with the level of the strongest finding that clears it.
  In the demo, DNS is cleared by the certain flow-dependent loss.
- **Not implicated:** shows "Nothing points here", grey, without a level. It is not "no issues":
  the segment may not have been tested (the gateway, for the permission).

All seven segments of DESIGN §8.1 are listed. The mockup merges the router's WAN side, the ISP
and the internet into one row, "ISP / further path". Merging them would hide the distinction the
engine makes, and which experiments resolve (§8.5).

### 4. The heat map is plain markup

The heat map has one row per flow (labelled by source port, plus the address when a group spreads
over several targets, as ICMP does) and one cell per attempt. A selector switches between the
protocol groups and opens on the first flow-dependent one. Below the map:

- dead and consistent flows, as in the mockup;
- the p-value under random loss;
- a line over all protocols.

It is a CSS grid, not ECharts:

- **Size:** at most a few hundred cells, far under ADR 006's heatmap limits.
- **Testing:** each row has an accessible label ("Flow 49152: 0 of 6 answered") and each cell a
  title, so the tests read it and colour is not the only cue.
- **Not measured:** shown dashed, never red: no measurement is not loss (DESIGN §5.3).

### 5. Next steps: the most information for the least effort

The tab merges the next steps of the main finding, the other problems and the locations, once
each. It orders them by a fixed rank following DESIGN §9.2:

1. fixing the measurement;
2. repeating the scan;
3. checking the connection;
4. cable or Wi-Fi;
5. this computer;
6. DNS;
7. another network;
8. a router restart, which changes two things at once;
9. bypassing the router;
10. bufferbloat;
11. the ISP;
12. monitoring.

Experiments are marked as such. Warnings keep their own action: "Grant Local Network" opens the
system settings through the existing `permissions_open_settings`, except in demo mode.

### 6. Demo mode is read-only and visible

- `diagnostics_demo` reads the fixture compiled into the app. It writes nothing, starts nothing and
  does not appear in the run list or in other tabs. A run id is `null` in the view.
- A blue banner ("Demo: example data") says the data is made up and not saved. The header chip
  reads "Demo · …", the run list and the scan panel are hidden, and "Close demo" returns to the
  stored runs.
- The demo state lives in a Zustand store of the tab.

## Mockup 02 and the fixture

The fixture is the S10 description of the original session. Its numbers differ from the mockup's,
and the screen shows the fixture's:

| Mockup 02                             | Demo (fixture)                                                  |
| ------------------------------------- | --------------------------------------------------------------- |
| Run #12, "Home", cable en5            | Demo, Wi-Fi en0 (no network names before S15)                   |
| One flow test, 16 flows × 2 × 6 tries | Three groups (UDP/53, TCP/443, ICMP), 10 flows × 6 tries each   |
| Dead flows 10/16, p < 10⁻⁹            | 5/10 (DNS), 4/10 (TCP), 5/10 (ICMP); 14/30 overall, p = 3·10⁻⁴⁴ |
| Five segment rows, each with a level  | Seven rows; levels only where the engine gives one (decision 3) |
| Dead flows reach hops 6–7             | The dead flow gets no further than hop 1 (circumstantial)       |
| Scan time 2 min 14 s, 1,412 packets   | 1 min 37 s, 490 probes                                          |
| Five experiments with working buttons | Three next steps; experiment buttons disabled until S18         |

The layout follows the mockup:

- the wizard and the run in numbers on the left;
- path segments with the measurement warning, next to the flow test;
- the main finding with "Why?" and the "cannot be determined from here" line in red;
- the suggested steps below.

Notes that are not faults (rate-limited hop, silent hop, ICMP split into flows) get their own card
under them. Path segments and the flow test sit side by side from Mantine's `md` breakpoint (a
window about 1000 px wide), so the default 1200 px window shows them as the mockup does. In a
narrower window they stack.

## Consequences

- **S18** (experiments) enables the "Start" buttons and the experiment step, and adds comparison
  facts to the view. **S19** enables the evidence export and the provider report step.
- A new field in the view needs the Rust struct, `types.ts`, a regenerated `demo-view.json`
  and, if it shows text, EN and PL messages in `diagnostics.ftl`.
- A new `FindingId`, `Next` or `Segment` needs no change here beyond the rank in `EFFORT` (a new
  `Next`) and a label in `labels.ts` (a new `Segment`, which TypeScript enforces).
- `scan_run` stays for other users; the tab does not call it.

## Verification

- `cargo test -p lagtrail-app diagnostics`: the demo view (main finding, levels, cleared DNS,
  three flow groups, wizard states, warnings, ordering), stored runs, a run without a report, an
  invalidated run and a cut-short run.
- `npm test` (`tabs/diagnostics/DiagnosticsPage.test.tsx`): every panel of mockup 02 rendered from
  `demo-view.json`, demo mode writing nothing, stored runs, the run list, the settings action and
  Polish.
- The demo opened in the ad-hoc signed debug bundle on macOS.
