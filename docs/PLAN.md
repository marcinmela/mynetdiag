# Lagtrail: implementation plan

> Plan for [DESIGN.md](DESIGN.md), as of 2026-12-12.
> Section numbers in parentheses, e.g. (§7), refer to DESIGN.md.

---

## 1. Decisions

Decisions made on 2026-12-12; the full table is in §20 of DESIGN.md.

| Topic | Decision | Impact on the plan |
|---|---|---|
| Technology | Tauri 2 + Rust + React/TS + ECharts + SQLite | Libraries as in §4.3; Go + Wails only as a fallback plan after the spikes |
| Platforms | **macOS first**; Windows and Linux compile in CI from S01 (unimplemented functions return `Unsupported`) | Full Windows and Linux in stage 7 (S23, S24) |
| License | Open source, **MIT OR Apache-2.0**, public repo and releases on GitHub | S01 sets up the repo with both licenses; code signing in S25 |
| Speed test | M-Lab ndt7 with consent + a self-hosted HTTP server as an option | S22 |
| 24/7 agent and peer mode | After version 1.0 | Stage 8 (S28, S29) |
| Languages | **English (default) + Polish as a UI translation**, easy addition of more languages | The mechanism from §4.5 of DESIGN.md is built in S01 |
| Name | **Lagtrail** (was MyNetDiag until S25; the owner's choice on 2026-12-18, [ADR 029](adr/029-application-name.md)) | Renamed in S25: application, crates, package identifier, repository, documentation |

---

## 2. Rules for working in sessions

- **Separate project.** The application is built in a new git repository (e.g. `~/dev/lagtrail`), not in this folder. This design and the plan go there into `docs/`.
- **One session is one slice of work.** A session ends with its own branch and PR (or commit) with a defined result. A session does not start the next stage "while it's at it".
- **Parallelism.** Sessions marked as parallel touch different files and can run at the same time, each in a separate worktree.
- **Decisions in ADRs.** Every spike and every non-trivial decision ends with a short record in `docs/adr/NNN-title.md`: context, options, decision, consequences.
- **Test data without real addresses.** Fixtures, snapshots and examples use addresses from documentation ranges (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; AS numbers 64496–64511), not data from real networks.

### Definition of done (every session)

- [ ] The code compiles on macOS, Windows and Linux (CI green).
- [ ] Unit tests for new logic; `cargo clippy`, `rustfmt`, ESLint and Prettier report no issues.
- [ ] No probes without a timeout (code review with this in mind).
- [ ] User-visible text only in `.ftl` files (EN and PL); `cargo xtask i18n check` passes.
- [ ] A short note in `docs/CHANGELOG.md` and an ADR if needed.
- [ ] The session's acceptance criteria verified and described in the PR.

### Session start prompt template

```text
We are working on Lagtrail (repo: ~/dev/mynetdiag, the local folder keeps its old name). Read docs/DESIGN.md (sections: …)
and docs/PLAN.md, session SNN. Implement the scope of this session and nothing beyond it.
The acceptance criteria are in the plan. At the end: a PR describing how each criterion was verified.
```

---

## 3. Repository structure (target)

```text
lagtrail/
├─ Cargo.toml                 # workspace
├─ crates/
│  ├─ lagtrail-probe/          # probes: ICMP, UDP, TCP, DNS, HTTP, TTL (§5.2)
│  ├─ lagtrail-platform/       # macOS / Windows / Linux adapters (§6)
│  ├─ lagtrail-store/          # SQLite: schema, aggregation, retention (§5.5)
│  ├─ lagtrail-diagnosis/      # rules, evidence levels (§8)
│  ├─ lagtrail-core/           # network fingerprint, test suites, scheduler, API for the UI and CLI (§9.1; ADR 013)
│  ├─ lagtrail-report/         # reports, anonymization, evidence bundles (§13)
│  └─ lagtrail-cli/            # command-line version
├─ app/
│  ├─ src-tauri/              # Tauri application (commands, system tray, permissions)
│  └─ ui/                     # React + TS + Vite + Mantine + ECharts
├─ lab/                       # fault lab: netns, tc netem, nftables (§16)
├─ fixtures/                  # recorded results for rule tests (anonymized)
└─ docs/                      # DESIGN.md, PLAN.md, adr/, mockups/
```

---

## 4. Stages and milestones

| Stage | Goal | Sessions | Milestone |
|---|---|---|---|
| 0 | Project skeleton | S01 | An empty application builds on 3 operating systems |
| 1 | Risk spikes | S02–S04 | Decisions (ADRs) for R1–R3, R5, R6, R9 (R4 is checked in S10 in the fault lab, R7 in S19, R8 in S22) |
| 2 | Core + CLI | S05–S10 | **M1:** `lagtrail scan` diagnoses the connection from the terminal |
| 3 | Application, minimal version | S11–S14 | **M2:** diagnostics in the GUI |
| 4 | Monitoring | S15–S17 | **M3:** monitors, charts, export, alerts |
| 5 | Experiments and report | S18–S19 | **M4:** the full "diagnosis → experiments → ISP report" flow |
| 6 | Quality extensions | S20–S22 | Wi-Fi, extended DNS, MTU, IPv6, speed, bufferbloat |
| 7 | Full Windows/Linux + release | S23–S26 | **M5:** version 1.0 |
| 8 | After 1.0 | S27–S30 | Privileged helper, peer mode, 24/7 agent |

### Dependencies between sessions

```mermaid
flowchart LR
  S01[S01 Skeleton] --> S02[S02 Spike: probes]
  S01 --> S03[S03 Spike: Wi-Fi and permissions]
  S01 --> S04[S04 Spike: charts and timers]
  S02 --> S05[S05 Basic probes]
  S01 --> S06[S06 Platform adapters]
  S03 --> S06
  S05 --> S07[S07 Traceroute and flow test]
  S05 --> S09[S09 Fault lab]
  S06 --> S08[S08 Network fingerprint + Quick scan + CLI]
  S07 --> S08
  S08 --> S10[S10 Diagnostic engine]
  S09 --> S10
  S10 --> S11[S11 UI bridge + app shell]
  S04 --> S11
  S11 --> S12[S12 Overview + Connection]
  S11 --> S13[S13 Diagnostics]
  S11 --> S14[S14 Tools]
  S11 --> S15[S15 Scheduler and database]
  S15 --> S16[S16 Monitors tab]
  S16 --> S17[S17 Export, events, alerts]
  S13 --> S18[S18 Experiments and comparisons]
  S15 --> S18
  S18 --> S19[S19 Report and evidence bundle]
  S17 --> S20[S20 Wi-Fi]
  S17 --> S21[S21 Extended DNS and network tests]
  S17 --> S22[S22 Speed and bufferbloat]
  S19 --> S23[S23 Full Windows]
  S19 --> S24[S24 Full Linux]
  S19 --> S25[S25 Releases and updates]
  S20 --> S26[S26 Long-running tests and 1.0]
  S21 --> S26
  S22 --> S26
  S23 --> S26
  S24 --> S26
  S25 --> S26
```

**Can run in parallel:** S02 ∥ S03 ∥ S04; S06 ∥ S05; S09 ∥ S07; S12 ∥ S13 ∥ S14 ∥ S15; S20 ∥ S21 ∥ S22; S23 ∥ S24 ∥ S25.

**How to avoid conflicts during parallel UI work (S12–S15, S20–S22):**
- S11 sets up a "one tab = one folder" structure (`ui/src/tabs/<tab>/`) with its own translation namespace (`locales/<language>/<tab>.ftl`) and its own Rust command module (`commands/<tab>.rs`);
- tabs and commands are registered through a list to which each session adds one line;
- conflicts are limited to these lists and are resolved by the last session to be merged.

Session size: **S** (small, a few hours of agent work), **M** (medium), **L** (large; split into two if needed).

---

## 5. Sessions

### Stage 0: skeleton

#### S01: Repository and application skeleton (M)

- **Goal:** an empty but complete application and CI pipeline.
- **Scope:**
  - Cargo workspace with the empty crates from §3;
  - Tauri 2 application with React + TS + Vite + Mantine and a sidebar with 10 tabs (empty pages);
  - translations according to §4.5 of DESIGN.md: Fluent (`.ftl`) in the UI and in Rust, `locales/en` (default) and `locales/pl`, `locales/languages.toml`, system language selection with fallback to English, switching without a restart, a `translations/` folder for external language packs;
  - `cargo xtask i18n new <code>` and `cargo xtask i18n check` (in CI), `en-XA` pseudo-locale;
  - light and dark theme;
  - CI (GitHub Actions): build + tests on macOS, Windows and Ubuntu; clippy, rustfmt, ESLint, Prettier;
  - `docs/` with DESIGN.md, PLAN.md, mockups and an `adr/` folder; `LICENSE-MIT` and `LICENSE-APACHE` files, README, `docs/TRANSLATING.md` (how to add a language).
- **Acceptance:**
  - `cargo test` and `npm test` pass locally and in CI;
  - the application launches on macOS and shows 10 tabs in English and in Polish;
  - `cargo xtask i18n new de` + an entry in `languages.toml` adds a "Deutsch" language visible in Settings (with English fallback texts), with no code changes;
  - a `de/` folder dropped into `translations/` in the app data directory works without a rebuild;
  - removing a key from `pl/*.ftl` makes `i18n check` fail in CI.
- **Dependencies:** none.

### Stage 1: risk spikes (in parallel)

A spike is a small prototype that answers the question "can it be done, and how". Code from a spike may end up in the core, but does not have to. The most important result is the ADR.

#### S02: Spike: unprivileged probes (M) — risks R1, R2, R9

- **Questions:**
  - Can ICMP echo be done on every operating system without admin rights?
  - Can UDP and TCP be done with a fixed source port and TTL, and can ICMP Time Exceeded be received?
- **Scope:**
  - macOS: ICMP DGRAM socket;
  - Linux: `ping_group_range`, `IP_RECVERR`;
  - Windows: `IcmpSendEcho2` with TTL and an attempt to receive ICMP errors for UDP;
  - TCP traceroute via `connect()` with TTL;
  - a small test program that prints a "works / does not work / requires privileges" matrix.
- **Result:** ADR "Probes and permissions" with the matrix from §4.1 filled in (instead of "to be verified") and a decision on what goes into the privileged helper 🔴.
- **Requires:** access to a machine or VM with Windows 11 and Linux (Ubuntu + one distribution that blocks ICMP, e.g. Arch).

#### S03: Spike: Wi-Fi and system permissions (M) — risk R3

- **Scope:**
  - signed development build of the application on macOS: CoreLocation + CoreWLAN (SSID, BSSID, RSSI, noise, channel);
  - detecting a block caused by the macOS "Local Network" permission (ARP entry + immediate `EHOSTUNREACH`), entries in `Info.plist`;
  - Windows: `WlanConnectionProfileDetails.GetConnectedSsid` and the WLAN API with location services disabled and enabled;
  - Linux: nl80211.
- **Result:** ADR "Wi-Fi and permissions" + a list of user-facing messages.

#### S04: Spike: charts and timers (S) — risks R5, R6

- **Scope:**
  - an ECharts test page: 1 million points with sampling, `dataZoom`, PNG/SVG export, measured in WebKit (macOS), WebView2 and WebKitGTK;
  - a `tokio` timer drift test with the application in the background for 24 h on a laptop on battery, with and without App Nap handling.
- **Result:** ADR with limits (how many points at once on a chart, when to switch to aggregates) and a way to keep intervals regular.

### Stage 2: core + CLI (milestone M1)

#### S05: Result model and basic probes (L)

- **Scope (§5.2, §5.3):**
  - `ProbeSpec` and `ProbeResult` types with `ok/timeout/error/skipped/blocked` statuses;
  - ICMP, UDP, TCP connect and DNS (`hickory-proto`) probes with a fixed source port and detection of "late" replies;
  - a hard timeout and cancellation in every probe;
  - a watchdog and a global packets-per-second limiter;
  - time measured with a monotonic clock.
- **Acceptance:**
  - unit tests;
  - a test "a probe to an address that does not respond finishes within the timeout";
  - with 1000 parallel probes the limiter does not exceed the budget.
- **Dependencies:** S02.

#### S06: Platform adapters: local connection (M), in parallel with S05

- **Scope (§7 A1–A5, A7, A10; §6):**
  - interfaces, addresses, gateway, routes, DNS configuration, VPN and proxy, interface counters, UDP/TCP statistics, network change events, permission checks;
  - full implementation on macOS; on Windows and Linux whatever `netdev` provides, and the rest as `Unsupported`.
- **Acceptance:** `lagtrail-cli local --json` prints the connection state; switching Wi-Fi ↔ cable generates an event.
- **Dependencies:** S01, S03.

#### S07: Traceroute, flow test, loss direction (L)

- **Scope (§7 D1–D6):**
  - UDP/ICMP traceroute and MTR;
  - flow test (N ports × M repetitions × protocols) with statistics (share of dead flows, consistency, p-value against random loss);
  - path of a dead flow (fixed port);
  - loss direction using the differential method on RX counters;
  - detection of ICMP rate limits and silent hops (§8.4).
- **Acceptance (in this session):** unit tests of the statistics on synthetic data: "50% dead flows" yields 40–60% dead flows, consistency ≥ 90% and p < 10⁻⁶; "50% random loss" shows no dependence on the flow. Works on a real connection without a false alarm.
- **Acceptance in the lab:** the same criteria on the `nftables` scenario from S09 are verified in S10, once both sessions have been merged. That is also where we validate the loss direction method (risk R4).
- **Dependencies:** S05.

#### S08: Network fingerprint, "Quick scan" suite, CLI (M)

- **Scope (§9.1, §7 D8):**
  - network fingerprint (gateway + MAC, DHCP, DNS, first public hop, public IP and AS via Team Cymru DNS);
  - declarative test suites;
  - "Quick scan" suite (≤ 3 min);
  - `lagtrail scan [--json]` with readable output in the terminal;
  - aborting a run when the fingerprint changes.
- **Acceptance:** `lagtrail scan` works on macOS; a network change during a scan invalidates the run with a message.
- **Dependencies:** S06, S07.

#### S09: Fault lab in CI (M), in parallel with S07

- **Scope (§16):**
  - `lab/` scripts on Linux: network namespaces as "computer – router – ISP – internet";
  - scenarios: `tc netem` (latency, jitter, random loss); `nftables` with a 5-tuple hash (dead flows); ICMP blocking and rate limiting; reduced MTU with "fragmentation needed" blocked; DNS interception; captive portal;
  - running in CI as integration tests.
- **Acceptance:** every scenario has an integration test that passes in CI.
- **Dependencies:** S05.

#### S10: Diagnostic engine v1 (L)

- **Scope (§8):**
  - rule format (YAML or a DSL in Rust) with tests;
  - evidence levels;
  - safeguards against false alarms from §8.4;
  - the decision tree from §8.2 in a version without experiments;
  - user-facing messages in `.ftl` files (English, plus the Polish UI translation);
  - "Why do we think so?" (list of evidence);
  - a **fixture** reproducing the run from the session where it all started, with addresses from documentation ranges.
- **Acceptance:**
  - the fixture yields "flow-dependent loss, certain, router or ISP";
  - the scenarios from S09 yield the expected findings, including the flow test criteria from S07 on the `nftables` scenario;
  - loss direction (S07) correctly points to "replies are lost" in the scenario that drops return traffic (risk R4);
  - no false alarm in the "ICMP rate limit on a hop" scenario.
- **Dependencies:** S08, S09.

**Milestone M1:** `lagtrail scan` diagnoses the connection and prints findings with a confidence level.

### Stage 3: application, minimal version (milestone M2)

#### S11: Core ↔ UI bridge and application shell (M)

- **Scope:**
  - Tauri commands and a live event stream;
  - SQLite with migrations (tables from §5.5);
  - UI state (TanStack Query + Zustand);
  - a "Permission status" screen with buttons that open system settings;
  - a minimal system tray;
  - strict CSP and an allowlist of commands (§15).
- **Acceptance:** the UI starts a scan and shows live progress; after an application restart the results are in the database.
- **Dependencies:** S10, S04.

#### S12: Overview and Connection tabs (M), in parallel with S13 and S14

- **Scope:**
  - Overview according to mockup 01: connection path, KPI tiles, chart (for now from the last scan), events;
  - Connection: everything from S06 + network fingerprint + naming networks.
- **Acceptance:** matches mockup 01; all fields have translations.

#### S13: Diagnostics tab (M)

- **Scope (mockup 02):**
  - step-by-step wizard;
  - segments with evidence levels;
  - flow test heat map;
  - main finding card with "Why?";
  - measurement warnings (e.g. a block caused by the macOS "Local Network" permission).
- **Acceptance:** the fixture from S10 loaded in demo mode yields a screen that matches mockup 02.

#### S14: Tools tab (M)

- **Scope (§7 H):** ping, live traceroute/MTR, DNS query (server and protocol), TCP port, HTTP with a timing breakdown, "who is answering me", a "turn into a monitor" button (for now it saves the configuration).
- **Acceptance:** every tool can be stopped and has a timeout; results can be copied.

**Milestone M2:** full diagnostics from the graphical interface on macOS.

### Stage 4: monitoring (milestone M3)

#### S15: Scheduler, monitors and storage (L)

- **Scope (§10.1, §10.2, §5.5):**
  - scheduler with staggered start times and a global budget;
  - pauses during sleep, network changes and on a metered connection;
  - monitor types: ICMP, TCP, DNS, HTTP, MTR, flow test, public IP, NTP;
  - per-minute and per-hour aggregates, retention;
  - range queries for charts (automatic choice: raw data or aggregates).
- **Acceptance:**
  - 10 monitors for 24 h: the database stays below the assumed size;
  - intervals within the limits set in S04;
  - sleep shows up as a gap, not as loss.

#### S16: Monitors tab (M)

- **Scope (mockup 03):**
  - monitor list with sparklines;
  - SmokePing chart (median + p10–p90), loss and timeout bars;
  - synchronized time axes;
  - monitor editor;
  - templates from §10.1.
- **Acceptance:** matches mockup 03; a week of data scrolls smoothly (limits from S04).

#### S17: Export, screenshots, history, alerts (M)

- **Scope:**
  - CSV/JSON(NDJSON) export (§12.2);
  - PNG/SVG/clipboard screenshots and a screenshot of the whole tab with an option to blur addresses (§12.3);
  - History and events tab with an availability calendar;
  - alerts with hysteresis, system notifications;
  - automatic diagnostics on alert;
  - user annotations (§10.3).
- **Acceptance:** an exported CSV opens in Excel with correct Polish characters; an alert does not "flap" on a single spike.

**Milestone M3:** Lagtrail can run in the background for weeks and shows the connection quality history.

### Stage 5: experiments and report (milestone M4)

#### S18: Experiments and comparison matrix (L)

- **Scope (§9.2, mockup 04):**
  - experiment definitions with instructions;
  - waiting for a network change;
  - fingerprint check ("same network" / "different network");
  - the same test suite;
  - comparison matrix with runs from a different network marked;
  - automatic conclusions;
  - a recommendation to save evidence before a restart.
- **Acceptance:** replaying the scenario from the session (cable → Wi-Fi → an unintended different network → restart → Wi-Fi → cable) on fixtures yields a matrix and conclusions as in mockup 04.

#### S19: ISP report and evidence bundle (M) — risk R7

- **Scope (§13, §12.2):**
  - report templates (HTML, Markdown, PDF via Typst) localized through `.ftl` files: English by default, Polish as a translation;
  - per-field anonymization;
  - "copy report text";
  - `.zip` evidence bundle with a manifest;
  - read-only bundle import.
- **Acceptance:**
  - a PDF with Polish characters;
  - with anonymization enabled the report contains no local addresses or MAC addresses (an automated test searching the output);
  - an imported bundle is displayed correctly.

**Milestone M4:** the full "problem → diagnosis → experiments → report to the ISP" flow.

### Stage 6: quality extensions (in parallel)

#### S20: Wi-Fi (M)

- **Scope:** §7 B1–B6, Wi-Fi tab (signal over time, channel chart, roaming), Wi-Fi monitor, diagnostic rules for the radio segment.
- **Dependencies:** S17, S03.

#### S21: Extended DNS and additional network tests (L)

- **Scope:**
  - DNS: E2–E8 (DoT, DoH, DoQ, interception, NXDOMAIN, DNSSEC, large responses);
  - router and addressing: C5–C7 (UPnP/NAT-PMP, double NAT and CGNAT, router DNS);
  - route: D7 (Path MTU), D9 (IPv6);
  - services: F5–F7 (HTTP, QUIC, ports), G4 (captive portal);
  - new diagnostic rules.
- **Acceptance:** every test has a scenario in the S09 lab.

#### S22: Speed and bufferbloat (M) — risk R8

- **Scope:**
  - F2–F4: ndt7 client with a consent screen (§15) and an alternative HTTP server;
  - latency under load with an A–F grade;
  - data limits and metered connections.
- **Acceptance:** the test does not start without consent; on a metered connection it is disabled by default.

### Stage 7: full Windows and Linux + release 1.0 (milestone M5)

#### S23: Full Windows support (L), in parallel with S24 and S25

- **Scope:**
  - Windows adapters (IP Helper, WLAN, events, counters);
  - a firewall rule for ICMP in the installer;
  - MSI/NSIS installer, code signing;
  - tests on Windows 10 and 11 (including 24H2+) with location services enabled and disabled.

#### S24: Full Linux support (M)

- **Scope:**
  - Linux adapters (netlink, nl80211);
  - a wizard for enabling ICMP without root;
  - AppImage, `.deb`, `.rpm`;
  - tests on Ubuntu, Fedora, Arch;
  - a decision on Flatpak.

#### S25: Releases, signing, updates (M)

- **Scope:**
  - notarization on macOS (universal `.dmg`);
  - signed auto-update, stable and beta channels;
  - release pipeline in CI with artifacts for 3 operating systems;
  - project website and installation guide;
  - **final application name** (checking for conflicts with trademarks and names in stores/repositories), renaming in the application, crates, package identifier and documentation.

#### S26: Long-running tests, fixes, version 1.0 (M)

- **Scope:**
  - 72 h of monitoring on 3 operating systems with sleeps and network changes (memory, database size, drift);
  - fixes;
  - user documentation in English; in-app help texts localized through `.ftl` files.

**Milestone M5:** release 1.0.

### Stage 8: after version 1.0 (order to be decided)

- **S27: Privileged helper (L).** pcap and raw sockets, per-OS installation (§5.4), reliable loss direction, TCP traceroute on Windows.
- **S28: Peer mode (M).** A second Lagtrail instance on the LAN: LAN throughput (C9), "video call" stream (F8).
- **S29: 24/7 agent (L).** A system service and a UI connecting to it over a local socket.
- **S30: Parquet export and period comparisons (S).**

---

## 6. Decision points

| After session | What we decide | Possible consequences |
|---|---|---|
| S02 | What works without privileges on Windows | Per-flow traceroute on Windows moves to S27 (privileged helper) and only ICMP remains |
| S03 | Reading the SSID | Network fingerprint without SSID (gateway + MAC + ISP is enough); limited Wi-Fi mode |
| S04 | Chart performance in WebKitGTK | Fewer points on Linux or always aggregates |
| M1 | Whether the CLI is enough as the first public version | Earlier CLI release (e.g. Homebrew) before the GUI |
| M4 | Whether to speed up Windows or Linux | Swapping the order of stages 6 and 7 |

---

## 7. What I need from you

The agent cannot complete some sessions on its own on this Mac.

| What | When | Why |
|---|---|---|
| A machine or VM with **Windows 11** (preferably 24H2+) | S02, S03, S04, S23, S26 | Tests of probes, Wi-Fi, WebView2, the installer |
| A machine or VM with **Linux** (Ubuntu + e.g. Arch or Fedora) | S02, S04, S24, S26 | Tests of ICMP without root, WebKitGTK, packages |
| A laptop on battery for **24 h** (S04) and **72 h** (S26) | S04, S26 | Timer drift tests and long-running tests |
| **Apple Developer ID** (paid developer account) | from S03 (recommended), required in S25 | Location and local network permissions in a signed application, notarization |
| **Windows code signing certificate** | S23, S25 | Installer without SmartScreen warnings |
| Your clicks for permissions and experiments (network change, router restart) | S03, S08, S18 | These steps cannot be automated |
| A GitHub account and repository (if open source) | S01 | CI and releases |

## 8. First steps

1. ~~Make the decisions from §20 of DESIGN.md~~ (done 2026-12-12, section 1).
2. Create an empty project directory (e.g. `~/dev/lagtrail`) and a public repository on GitHub (open source license).
3. Start session **S01**. Once it is finished, S02, S03 and S04 can start at the same time.
