# Changelog

Session notes (docs/PLAN.md, definition of done). Newest first.

## [Unreleased]

### Dependency updates (2026-12-26)

- **Four Dependabot pull requests in one** (#38, #40, #42, #43): `tauri` 2.13.1 with
  `tauri-runtime-wry` 2.14, `tokio` 1.55, `zip` 9.10, `libc`, `base64` 0.23 in the probe crate (the
  app already used it), `rustls-platform-verifier` 0.7 (fixes for Windows; the incompatible change
  is for Android only) and eight npm packages, among them `vite` 8.4.4. No code changes.

### One command menu: build, install, uninstall, release (2026-12-24)

- **`mise.toml`** (ADR 030): `mise run setup`, `dev`, `build`, `check`, `install`, `uninstall`,
  `release` and `release:tag`, with Node pinned to CI's version. mise is optional: the tasks only
  call npm, cargo, git and python3. CI does not use it. Tests keep `check` and the Node version
  equal to the workflows.
- **`cargo xtask install` / `uninstall`:** build the app and copy it to `~/Applications` (macOS;
  Windows and Linux say "not supported yet" until S23 and S24). `uninstall --purge` also deletes the
  app's data: it lists every path and needs the app's name typed at a terminal, with no option to
  skip the question. The name and the identifier come from `tauri.conf.json`.
- **`cargo xtask release prepare` / `tag`:** the local half of a release. `prepare` commits the
  version (three manifests, two lock files) and the CHANGELOG entry on a branch for a pull request;
  `tag` tags the merged commit. Both have `--dry-run`, and neither pushes. docs/RELEASING.md follows
  them.
- **Rust 1.101:** four closures its clippy rejects (`then` → `then_some`) in the probe, core and
  diagnosis crates; no change in behaviour.

### Privacy guard: annotated tags are checked before a push (2026-12-24)

- **Gap closed** (`tools/privacy-guard/privacy_guard.py`, ADR 007): the pre-push hook read only
  commits, so the tagger name, tagger e-mail address and message of a tag made with `git tag -a`
  were published unchecked. A tagger address that is not a GitHub noreply address now blocks a push
  to GitHub, and the names and the message are scanned like a commit's. A tag that points to a tag
  is followed. Lightweight tags and branches behave as before.

### Assistant setup: reviews inside a stage, no polling (2026-12-22)

- **No advisor, no polling** (`.claude/settings.json`): the advisor tool is switched off for this
  repository, and `.claude/hooks/block-polling.mjs` refuses `sleep` of 5 s or more, loops around
  `sleep` and `gh … --watch`; long work runs in the background and CI is watched by the PR monitor.
- **Reviews inside a stage** (CLAUDE.md): after its checks are green, a stage launches the
  `reviewer` agent with facts only, fixes the findings with a test each, then launches the
  `rechecker` agent (single tests, `npm run typecheck`, `npm run lint`, `cargo clippy -p`).
  New agent `step-packer` collects a step's context into `.claude/step-context.md` (ignored).
- **After a compaction** `.claude/hooks/after-compact.mjs` (replacing `after-compact.sh`) gives the
  notes back within the 10 000-character limit of a hook's output: their head and newest part.
  CLAUDE.md gains compact instructions. `eslint.config.js` lints the hooks with Node globals.
- **Step agent:** `.claude/agents/step-builder.md` builds one step of a stage with a fresh context,
  from the step pack, and reports in a few lines; a stage run in steps uses one such agent per step.
- **Prompt audit fixes:** a lookup a few searches settle is made directly; only wide questions go to
  the Explore subagent (CLAUDE.md, reviewer, step-builder). Agent reports say what to keep short and
  why instead of a fixed number of lines.

### S25: The app is now called Lagtrail (2026-12-18)

- **Renamed** from MyNetDiag (ADR 029): the product name, the package identifier
  (`org.lagtrail.desktop`), the crates (`lagtrail-*`), the binaries, the npm package, the
  `LAGTRAIL_*` environment overrides, the formats the app writes, the docs, the website and the
  repository links (`marcinmela/lagtrail`; the repository itself is renamed just before merge).
  Entries below keep the old name as written.
- **Nothing is lost:** at the first start, data of the old name moves to the new folder and
  database names, never overwriting. While MyNetDiag is still running, Lagtrail exits without
  creating a database and moves the data at the next start. `MYNETDIAG_DATA_DIR` still works;
  evidence bundles of the old format still open. Language and colour-scheme choices, kept by the
  web view per identifier, fall back to the defaults once, and macOS asks for its permissions
  again.
- `docs/RELEASING.md`: how to turn on the website (Pages URL `https://marcinmela.github.io/lagtrail/`).
- Owner's steps, not done here: register the domain, crates.io and npm names and store names if
  wanted, and a trademark clearance before 1.0 (the name research is a screen, not a clearance).

### S25: Releases and updates, without code signing (2026-12-18)

- **Release pipeline** (`.github/workflows/release.yml`, ADR 028): a tag `v1.2.3` or
  `v1.2.3-beta.1` builds macOS (universal `.dmg`, ad-hoc signed), Windows (NSIS, plus MSI for
  stable versions) and Linux (AppImage on ubuntu-22.04, `.deb`, `.rpm`), writes `SHA256SUMS` and
  the updater manifest, and creates a **draft** release; publishing stays the owner's. Pull
  requests that change the pipeline and `workflow_dispatch` are dry runs. Code signing and
  notarization switch on when their secrets exist (names in docs/RELEASING.md).
- `cargo xtask release`: the tag-version check, `latest.json`, `SHA256SUMS`, and the beta channel's
  "newer manifest" rule; `fixtures/updater/latest.json` is shared with the app's tests.
- **Updates in the app** (Settings → Updates): stable and beta channels, "Check now", an automatic
  daily check that is **off by default**, download, verify and install, restart. The Tauri updater
  runs from Rust only (no plugin permission for the UI). Updates must be signed with the
  updater's own key and carry the signed version; a build without the key (the committed
  placeholder) never contacts the update server. `.deb`/`.rpm` installs leave installing to the
  package manager. EN and PL texts.
- **Docs:** docs/INSTALL.md (per OS, opening unsigned builds, checking downloads, what an update
  check sends), docs/RELEASING.md (the owner's keypair, secrets, tagging and publishing steps).
- **Website:** `website/` (one static page, no scripts or third-party requests) and
  `.github/workflows/pages.yml`, which deploys only once Pages is enabled and the repository
  variable `PAGES_ENABLED` is `true`.
- The final name was researched (conflicts for "MyNetDiag" and alternatives); the owner chose
  **Lagtrail**. The rename follows in its own pull request; here the name-dependent values sit in
  `tauri.conf.json` and the `repository!` macro in `updates.rs`.

### README refresh after stage 6 (2026-12-17)

- README: the status says every feature works on macOS when built from source (no release yet;
  Windows and Linux in stage 7). New sections on Full diagnostics (DNS and network tests), Wi-Fi,
  the speed test and bufferbloat, and the Tools tab; updated monitors, history, report and platform
  table; how to try the demos and the synthetic week without measuring a real network.
- The design mockups in the README are replaced by screenshots in `docs/screenshots/`, taken in
  English from the built-in demos and a throwaway synthetic database (the seeded week plus
  hand-written speed tests), never from a real network. Overview and Connection are not pictured
  because they always show the live connection. The mockups stay in `docs/mockups/`.

### S21, part 2: router, route and service tests (2026-12-17)

- `mynetdiag_probe::net_checks` (ADR 026 §8), a step of the Full diagnostics next to the DNS
  tests:
  - **C5 the router:** NAT-PMP and PCP (UDP 5351) and UPnP IGD (SSDP, description, SOAP), using
    only the gateway's answers, read-only: model, WAN address, uptime;
  - **C6** carrier-grade NAT or a double NAT, from the router's WAN address and the traceroute;
  - **C7** the router's own resolver as a third DNS role, against the fastest public resolver;
  - **D7** a path MTU black hole (a large download stalls after a small one arrived);
  - **D9** IPv4 against IPv6 TCP connects, when there is an IPv6 route;
  - **F5** HTTPS timings and certificates the system refuses (TLS interception);
  - **F6** a QUIC (HTTP/3) handshake next to TCP; **F7** blocked outgoing ports;
  - **G4** a captive portal, from Google's connectivity check
    (`http://connectivitycheck.gstatic.com/generate_204`).
- Every address the network tests contact is named in `mynetdiag scan --help` (a test keeps it
  in step with the code), and the operators in the Full diagnostics' hint.
- `http_timing` sends POST bodies and can keep the response body (SOAP, the UPnP description).
- Diagnosis: 17 facts and 11 findings (problems `captive_portal`, `ipv6_broken`,
  `router_dns_failing`, `router_dns_slow`, `tls_intercepted`, `pmtu_black_hole`; notes
  `ipv6_slower`, `cgnat`, `double_nat`, `quic_blocked`, `ports_blocked`), a new stage
  `Services`, EN and PL texts.
- Diagnostics tab: a **Network tests** card; the DNS tests card names the router's own resolver.
- Fix: S20's next steps "move closer" and "check the Wi-Fi channel" were missing from the effort
  order and sorted first in "Suggested next steps"; a test now requires every next step there.
- Fix (part 1): an E4 query that got an error was counted as an answer.
- Fault lab: a fake router "ExampleNet EX-1000" (UPnP, NAT-PMP, PCP), HTTP/3 in `lab-doq`,
  `/generate_204`, the `lab-net` binary; scenarios `router-igd`, `router-dns`, `tls-intercept`,
  `port-block` and `ipv6-broken`; `tests/network.rs` and new Full-diagnostics cases in
  `tests/diagnosis.rs`.
- Merged with S20 and S22: stage order Run, Permissions, Local, Gateway, Internet, Loss, Load,
  DNS, Services, Radio, Verdict.

### S22: Speed test and bufferbloat (2026-12-17)

- **Speed test in the Tools tab** (DESIGN §7 F2–F4, ADR 027). It measures:
  - download and upload, against Cloudflare's speed test endpoints (speed.cloudflare.com,
    nothing published; the default), M-Lab's nearest ndt7 server (Locate API v2), an own ndt7
    server or an own HTTP server (parallel connections, set in Settings);
  - latency idle and under load (ICMP, or TCP 443 when ICMP is filtered), with an **A–F
    bufferbloat grade** (A < 30 ms … F ≥ 400 ms added).

  No RPM is shown: the probes' round trips per minute are not the IETF figure macOS's
  `networkQuality` reports (ADR 027 §6).

  Findings: bufferbloat, loss only under load, low latency under load, latency not measured;
  with "Why do we think so?" and next steps (turn on SQM, repeat the test). It also shows the
  last 10 tests and "Turn into a monitor".

- **Consent** (DESIGN §15): before the first test on M-Lab, a consent screen says that M-Lab
  publishes every result with the public IP address and links to its privacy and acceptable use
  policies. Cloudflare's consent says that Cloudflare sees the IP address like any website and
  that no results are sent to it, and links to its privacy policy. An own server has its own
  consent. Consents are versioned and can be withdrawn in Settings. Without consent nothing is
  sent, not even the server lookup.
- **Metered connections:** the test is off by default. The Tools tab offers "Run this one test
  anyway", and the core checks again at start. Monitors never run on a metered connection.
- **Data limits:** 500 MB per test and 2 000 MB a day for manual and scheduled tests together,
  both set in the new "Speed test" section of Settings.
- **M-Lab's limits:** at most 4 automated tests (by monitors) and 40 tests in all a day, refused
  with `speed-mlab-limit` past them.
- **Monitors:** new kinds `speed` (24 h) and `bufferbloat` (6 h), at least 6 h apart unless they
  use an own server. Their value is the latency added under load, with the rates in `meta`. They
  are created off, also from the "Gaming / video" template, which now includes bufferbloat.
- While any speed test runs, other monitors pause with the new gap reason **`load`** ("A speed
  test was running"), so the test's own load never reaches charts or alerts (DESIGN §8.4).
- **Code:**
  - `mynetdiag-probe`: new module `speed`, with the ndt7 client and its own small WebSocket
    client (no new crate: SHA-1 and randomness come from `ring`, already the TLS provider) and
    the HTTP option. Upload counts only data the server confirmed. `http_timing::fetch` returns
    the body.
  - `mynetdiag-core`: new module `speed` (policy, grading, the test itself). The scheduler gets
    `Control::Load`.
  - `mynetdiag-store`: migration **0004** with the `speed_test` table.
  - `mynetdiag-diagnosis`: a `Load` stage with four findings, `Load*` facts and the fixture
    `fixtures/speed-tests.json`.
- **App commands:** `tools_speed_start`, `tools_speed_tests`, `tools_speed_test`,
  `settings_speed`, `settings_speed_save`, `settings_speed_consent`, `settings_open_link` (only
  M-Lab's two policy pages and Cloudflare's privacy policy).
- **Lab:** `lab/servers/speedsrv.py`, a local ndt7 and HTTP server that reports the kernel's
  `TCP_INFO`, and the example `speed_lab`. Against a shaped link:
  - download was within 4–5 % below the limit (TCP/IP overhead);
  - ndt7 client and server counts agreed within 1 %;
  - upload was within 5 % below the limit.

  On the real line, against macOS's `networkQuality` as the reference, download and upload agreed
  within about 11 % and 8 %, inside that tool's own run-to-run spread. The end-to-end grade
  check in the lab is a follow-up. A live M-Lab validation is an optional open item (it needs
  the user's consent, since M-Lab publishes the IP address) (ADR 027).

- Merged `main` with S20 (Wi-Fi) and S21 (extended DNS). The `Load` stage stays after `Loss`,
  before `Dns` and `Radio`. Neither the Quick scan nor the Full diagnostics runs a speed test,
  because a speed test needs consent. Load facts use S21's whole-millisecond `Millis`, rounded
  down so the rules agree with the A–F grade (ADR 027 §13).

### S20: Wi-Fi (2026-12-17)

- Wi-Fi tab (DESIGN §7 B1–B4, ADR 025): the connection (network, access point, RSSI, noise, SNR,
  transmit rate, channel, band, width, standard, security) with a good/fair/weak badge; the signal
  over 1 h – 7 days with the −67 and −75 dBm thresholds; roaming, disconnects with their reconnect
  time and channel changes; nearby networks by channel per band with a suggested quieter channel.
  The scan runs only on a click and is stored nowhere.
- Location (macOS): when the network name is hidden, the tab shows the fitting `permissions.ftl`
  notice with its fix (the system prompt, or System Settings) and keeps measuring signal, noise and
  channel. Windows and Linux show "not supported yet".
- Wi-Fi monitor (`{"kind":"wifi"}`, every 10 s, 0 packets): the RSSI as the value, the rest in
  `meta`; nothing to measure (Wi-Fi off, no Wi-Fi, not connected, not supported) is `skipped`, never
  a failure. The Monitors tab offers it (dBm axis), "Gaming / video" and "ISP complaint" include it
  on macOS. New alert metric `signal-p50`, bad **below** its threshold (default −75 dBm).
- Diagnosis: a Radio stage after DNS with `weak_wifi_signal` (problem), `loss_on_wifi_link` (location)
  and the notes `slow_wifi_link`, `wifi_power_save` and `wifi_roamed_during_run`; a run over Wi-Fi records the radio at its start
  and end (no identifiers). New fixture `fixtures/weak-wifi-session.json`; the original session is
  still certain flow-dependent loss.
- Network fingerprint: SSIDs and the BSSID of the default route's Wi-Fi. Different names are
  different networks unless the gateway MAC agrees (one router, several names); a new BSSID is
  roaming, not a new network; a stored network keeps every name seen on it.
- Report anonymisation (ADR 023): every run's Wi-Fi names are registered, `ssid`/`ssids`/`bssid`
  fields are replaced whole, unpadded MACs match padded ones; the environment names the Wi-Fi
  network. The "no identifiers" test covers SSIDs and BSSIDs. Screenshots mask Wi-Fi names.
- The synthetic week (`--monitors-seed-week`) gets a Wi-Fi monitor (evening roaming, a weak hour
  with a signal alert rule, a daily disconnect), and a seeded database shows a synthetic connection and
  scan. No store migration.
- Monitors tab fixes found on the seeded week: the list's sparkline draws negative values (it drew
  nothing), and the p10–p90 band stacks on a negative p10 (ECharts stacked it at zero).
- Live on the development Mac: with Wi-Fi off the tab says so and the monitor stores
  `skipped`/`wifi-off`; over Wi-Fi the radio fields match `system_profiler`, the monitor, a scan
  without and with Location, a Quick scan (`weak_wifi_signal` as the main finding) and the
  Location prompt (allowed) all worked. Two bugs found there are fixed: WPA/WPA2 mixed mode shown as
  WPA, and the channel chart cutting off a 160 MHz network. Roaming and the "Don't allow" answer
  were not observed live.

### Leaner AI assistant setup (2026-12-17)

- The assistant's project settings (`.claude/settings.json`) compact its context near 350k tokens,
  and a start hook gives the stage notes back after a compaction (`.claude/hooks/after-compact.sh`).
- `CLAUDE.md`: a Working economy section (stage notes in the untracked `.claude/stage-notes.md`,
  fewer tool rounds, large docs read by section, Edit over Write, quiet checks, screenshots checked
  separately).
- A read-only Explore helper on a smaller model for questions about the code
  (`.claude/agents/Explore.md`).

### S21, part 1: extended DNS tests (2026-12-17)

- DNS over TLS, HTTPS and QUIC in `mynetdiag_probe::dig` (ADR 026), on the one TLS stack of the
  probe crate (rustls, the system's certificate verifier), encrypted queries off the engine's
  thread. EDNS in queries, `DNSKEY` records, error codes `certificate`, `tls` and `http_status`.
  New dependency `quinn` (DoQ; MIT OR Apache-2.0, five crates, about 0.6 MB).
- `mynetdiag_probe::dns_checks`: the tests E2–E8 per resolver (protocols, cached and uncached
  lookups, late answers, interception proven by comparing a plain and an encrypted answer,
  NXDOMAIN rewriting, DNSSEC validation, large answers and the TCP fallback).
- A "Full diagnostics" suite (DESIGN §5.2): the Quick scan, unchanged, then the DNS tests against
  the system's resolvers, 1.1.1.1 and 8.8.8.8. Started from the Diagnostics tab ("Run full
  diagnostics") or `mynetdiag scan --full`. E5's `whoami.cloudflare` question follows the public
  lookup opt-out.
- Diagnosis: 15 facts and 9 findings (`dns_plain_blocked`, `dns_redirected`, `nxdomain_rewritten`,
  `dns_answers_late`, `dns_uncached_slow`, `dns_large_answers_lost`, `dns_tcp_fallback_broken`,
  and the notes `dns_encrypted_blocked` and `dnssec_not_validated`), a next step "use encrypted
  DNS", EN and PL texts.
- Diagnostics tab: a "DNS tests" card per server. Tools tab: DoT, DoH and DoQ with a TLS name and a
  DoH path in the DNS tool. Monitors: a DNS monitor's protocol (TCP, DoT, DoH, DoQ; no migration,
  old rows stay UDP), the editor's fields and a "DNS protocols" template.
- Fault lab: a throwaway CA per lab, DNS over TCP, TLS and HTTPS in `labsrv.py`, a Rust DoQ server
  (`lab-doq`), `lab-dig`, five scenarios (`dns-block`, `dns-slow`, `nxdomain-hijack`,
  `dnssec-off`, `dns-fragments`) with tests of their own (`tests/dns.rs`) and of the diagnosis.
- Part 2 (C5–C7, D7, D9, F5–F7, G4) follows in a second pull request.

### Test coverage report (2026-12-15)

- New CI job `Coverage (macos-latest, report only)` (ADR 024): `npm run test:coverage` (Vitest with
  `@vitest/coverage-v8`) and `cargo llvm-cov --workspace`, totals and per-file tables in the job
  summary, LCOV and HTML in the `coverage` artifact. No threshold, not a required check, no hosted
  service.
- Baseline on `main` (8137c76, macOS): Rust 84.5 % of lines, UI 82.3 % of lines (every file in
  `app/ui/src` except the S04 benchmark page).
- README: how to measure coverage locally.

### S19: ISP report and evidence bundle (2026-12-15)

- The Reports tab makes the report for the internet provider (DESIGN §13, ADR 023, milestone M4
  complete) from a stored scan, an experiment or the demo:
  - a plain summary and a technical one, the environment, the evidence with its levels, the
    experiment matrix with the automatic conclusions, the timeline of runs and changes, and
    requests that state observations, never accusations;
  - English or Polish, independent of the app's language;
  - anonymisation of local addresses, MAC addresses, Wi-Fi names and the public address, each
    separately. Every value gets the same placeholder (`[local-1]`, `[mac-1]`) throughout one
    report. By default the public address stays, because the provider needs it;
  - an optional appendix with every measured value.
- Saved as PDF (Typst as a library, fonts compiled in, offline), HTML or Markdown through the
  system's save dialog. "Copy report text" copies the short version for a support chat.
- The evidence bundle (`.zip`): a manifest with sizes and SHA-256, the report in every format, the
  ticket text, the matrix as CSV and, if chosen, the runs in S17's NDJSON export format, anonymised
  the same way. "Open a bundle…" shows a bundle from someone else read-only, from its
  `report.json`. It checks the manifest and the size limits, and writes nothing to the database.
- The Diagnostics "Export evidence (.zip)" button now opens the tab on that run. The Comparisons
  tab gets "Report for the provider".
- New crate code in `mynetdiag-report`. `anonymize` is reusable, for S17's screenshot blurring.
  The message ids of experiment changes and conclusions moved to
  `mynetdiag_diagnosis::experiments::messages`.
- New dependencies: `typst`, `typst-layout` and `typst-pdf` 0.15.1, `zip` (deflate only). The
  dialogs use S17's `tauri-plugin-dialog`. The release binary grows by about 30 MB (ADR 023 §3).
- Acceptance, checked by tests on the synthetic fixture:
  - the Polish PDF's own text has every Polish letter;
  - with anonymisation on, no local address or MAC address is in the HTML, the Markdown, the
    ticket, the PDF's text and bytes, or any file of the bundle. The same search finds them with
    anonymisation off;
  - a bundle reads back to the same document and is shown in the tab.

### S17: Export, screenshots, history and alerts (2026-12-15)

- Alerts with hysteresis (ADR 022): a rule per monitor (timeouts and errors in %, or median or
  95th-percentile latency in ms) raises after N measured minutes above its threshold and clears
  after M below it; minutes without measurements (sleep, pause, the app not running) change
  nothing. Mockup 03's rule ("timeouts > 5 % for 3 min → system notification") is the default.
  A raise can show a system notification and start a full diagnostics run (at most once per
  30 minutes, never next to a running scan). Alerts are stored as timeline events; the rules'
  state survives a restart. The Monitors list shows "Alert", the editor has the alert row.
- History and events tab: an availability calendar (day × hour, share of probes answered, grey
  hours without measurements), the range's availability and worst day, and a timeline of alerts,
  notes, gaps, diagnostic runs and public address changes, filtered by kind.
- Annotations: notes on the timeline, with an optional end, added, edited and deleted in the tab.
- Export through the system's save dialog: CSV for spreadsheets (UTF-8 with a byte order mark,
  `;` and decimal commas in Polish, CRLF, guarded against formulas), NDJSON and JSON with a
  versioned header (`mynetdiag_core::export`, reusable by the evidence bundle). From the Monitors
  charts (what they show) and from the History tab (events, runs, hourly aggregates, samples).
- Chart images: PNG (2×), SVG and copy to the clipboard on both Monitors charts and the calendar.
- "Screenshot of this tab" in the sidebar: the web view's snapshot of the tab with a stamp (tab,
  date, network) and IP and MAC addresses replaced by dots on request (macOS; other systems in
  stage 7).
- Store migration 0003 (`alert_rule`, `annotation`, an index on `event`); new commands
  `monitors_alert_rules`, `monitors_save_alert_rule`, `monitors_delete_alert_rule`,
  `history_timeline`, `history_availability`, `history_add_annotation`,
  `history_update_annotation`, `history_delete_annotation`, `export_data`, `export_save_image`,
  `export_copy_image`, `export_capture`; event `alertChanged`. Plugins dialog, clipboard manager and
  notification (Windows and Linux), used from Rust only. On macOS, notifications go through
  `UNUserNotificationCenter` (`mynetdiag_platform::notify`): the plugin's older macOS API showed
  nothing on macOS 27.
- `--monitors-seed-week` also seeds alert rules, notes and public addresses, and prints the alert
  acceptance table: 166 and 366 alerts without hysteresis against 1 and 1 with it.
- `CLAUDE.md`: screenshots that are committed or used in docs show the UI in English.
- EN and PL texts in `history.ftl`, `monitors.ftl` and `shell.ftl`.

### S16: Monitors tab (2026-12-13)

- The Monitors tab follows mockup 03 (ADR 020):
  - the list of monitors with type, interval, a state (OK, Warn, Down, Off, Waiting; not an alert)
    and a sparkline of the last hour, the packet budget in use and the database size;
  - the SmokePing chart of the selected monitor, compared with the enabled monitors of its type:
    its p10–p90 band and median from aggregates (the compared monitors as median lines), the
    bucket maximum (off by default, the switch remembered between runs), stalled
    ticks marked, gaps (sleep, network change, …) as a grey band, never as loss;
  - the timeouts-and-errors chart below it on the same time axis, zoomed and hovered together
    (`echarts.connect`);
  - ranges of 1 h, 6 h, 24 h and 7 days; a zoom reads its window again at a finer resolution once it
    settles, so a week never loads raw samples;
  - the monitor editor (every S15 type with its fields, interval, on/off, run now, delete), with a
    refusal shown at the field it concerns;
  - the four templates of DESIGN §10.1 (Basic, Gaming / video, Remote work, ISP complaint), applied
    all or nothing against the 20 packets/s budget; what S15 cannot measure yet is named. Where you
    already have a monitor with another interval or turned off, the dialog keeps it unless you tick
    it to take the template's settings.
- Monitor names: an empty name means "automatic", and the tab names the monitor after what it
  measures, in the user's language. S15's service and S14's "turn into a monitor" no longer store
  the kind as the name; rows saved that way read as automatic.
- New commands `monitors_templates`, `monitors_template_plan` and `monitors_apply_template`;
  `monitors_status` says whether the data is synthetic.
- `--monitors-seed-week` (with `MYNETDIAG_DATA_DIR`): fills an empty database with a generated week
  of ten monitors (documentation addresses, a sleep, a network change, a DNS incident), aggregates
  it, prints query times and exits. A seeded database never runs its monitors.
- The S04 chart benchmark measures the tab's own chart options (`monitors-week*`).
- EN and PL texts in `monitors.ftl`.

### S15: 24-hour soak run (2026-12-14)

- The ten soak monitors ran for 24.5 hours on a Mac (ADR 019, "The 24-hour soak run"):
  `check.py` gives `PASS`. 3.31 MiB per 24 hours against the 10 MiB limit. 69,052 samples, one
  error and no stalled, skipped or missing runs.
- 15 sleeps (119 minutes) and 5 network changes, each a gap with no samples or buckets inside.
  The Mac moved briefly to a second network and back, and was recognized again.
- Not verified live: a metered connection.

### S18: experiments and comparison matrix (2026-12-13)

- Guided experiments (DESIGN §9.2, ADR 021, milestone M4 starts): an experiment is a named series
  of Quick scans, each made after one change. The catalog has eleven changes, each with
  instructions, what it rules out, and the network it expects: the current state, again without
  a change, cable ↔ Wi-Fi, another Wi-Fi band, without VPN or antivirus, another DNS server, router
  restart, without the router, another router, another network.
- A step shows the instructions and waits for the system to report a network change. It waits
  for the network to settle, then checks the fingerprint against the home network with S12's
  rule. As expected, it runs the same suite at once. Otherwise it says "expected the same network,
  but you are on a different one" and asks. "Done" checks at any time.
- The Comparisons tab follows mockup 04:
  - the matrix, with one column per run, the run from a different network shaded and marked, and
    "before / after restart";
  - automatic conclusions (cable and Wi-Fi alike, the computer works elsewhere, another network
    says nothing about the router, the restart cleared it, "router or ISP session: cannot be told
    apart", "if it returns: save evidence first, then bypass the router", and the other cases);
  - the next experiments, suggested ones first;
  - "Save the evidence first" before a router restart;
  - a read-only demo of the original session.
- Diagnostics: the "Start" buttons of experiments work (S13 showed them disabled). The run shown
  becomes the experiment's first run.
- `mynetdiag-diagnosis::experiments` (changes, matrix rows read from the report, network
  relation, conclusions, the pre-run check). `fixture::original_experiment()` and
  `fixtures/original-experiment.json` hold the five runs of the original session: cable, Wi-Fi,
  an unintended different network, the router restart, cable. `original_session()` is unchanged.
- `mynetdiag-store::experiments`. No migration: the `experiment` table and `run.experiment_id`
  exist, and `run.label` holds the change.
- Twelve `comparisons_*` commands and the `experimentUpdated` event. EN and PL texts in
  `comparisons.ftl`.
- Verified by Rust and Vitest tests on the fixtures. A real network change and a real restart
  were not exercised live, and the tab was not viewed in the built app (the soak app shares its
  bundle id).

### S13: Diagnostics tab (2026-12-13)

- The Diagnostics tab follows mockup 02 (ADR 017):
  - a wizard of six steps (Quick scan, path segments, flow test, loss direction, experiments,
    report for the provider), each with a state read from the run, plus scan time, probes sent and
    the network fingerprint check;
  - the seven path segments with the evidence level of the finding that blames or clears each one;
    a segment nothing points at gets no level;
  - measurement warnings (the macOS Local Network block, with a button to its settings);
  - the flow test as a heat map: one row per flow, one cell per attempt, per protocol group, with
    dead and consistent flows and the p-value under random loss;
  - the main finding card with where it may sit, what it clears, the locations (including "router
    or ISP: cannot be determined from here") and "Why do we think so?";
  - the suggested next steps, the most information for the least effort first, and the notes that
    are not faults.
- Demo mode loads the S10 fixture (`fixtures/original-session.json`, compiled in). It is read-only,
  marked by a banner, and never reaches the database or the run list.
- New commands `diagnostics_demo` and `diagnostics_run` return a view model built in Rust: message
  ids and the finding texts' arguments formatted as in the CLI. The UI mirrors only that view. A
  Rust test writes `demo-view.json` and the Vitest tests render the page from it.
- The saved scans list picks the run shown above. The scan start and live progress of S11 stay.
- Guided experiments (S18), evidence export and the provider report (S19) are shown disabled.
- EN and PL texts in `diagnostics.ftl`.
- Verified on macOS in the ad-hoc signed debug bundle: the demo renders every panel of mockup 02.

### S15: scheduler, monitors and storage (2026-12-13)

- Continuous monitoring in the core (ADR 019, milestone M3 starts): `mynetdiag_core::monitor`.
  - One scheduler loop on the engine thread, on the app's one prober: a staggered grid per
    monitor, missed runs skipped (never a burst; a late run is followed by the first grid point at
    least half an interval later), each run's lateness stored and runs > 100 ms late flagged
    (ADR 006).
  - The monitors' budget of 20 packets/s: checked when a monitor is saved, and a token bucket
    with 10 s of burst at run time.
  - Eight monitor types: ICMP, TCP, DNS, HTTP(S), MTR, flow test, public IP and NTP, with
    DESIGN §10.1's default intervals and a shortest interval per type.
  - Pauses recorded as gaps, never as loss: sleep (wall clock against monotonic clock; runs in
    flight across it are discarded), network path changes (with a new `network_id` and an
    immediate public-IP run), metered connections, offline, the user's pause, and the app not
    running.
- A new probe in `mynetdiag-probe`: `ntp` (SNTP offset and round trip). The HTTP monitor uses
  S14's `http_timing` (system trust store), on a blocking thread so the engine never stalls.
- `tools_save_monitor` (S14) writes through `Store::create_monitor`, with the kind as the name.
- `mynetdiag-platform`: `local::metered` (macOS Network.framework path monitor, Windows connection
  cost, Linux NetworkManager).
- `mynetdiag-store`, migration 0002: `sample` recreated `WITHOUT ROWID` with `seq` and `late_ms`;
  5-minute and hourly aggregates next to the 1-minute ones, all from raw samples; gaps;
  `network.last_seen`; retention (raw 14 days, 1 minute 180 days, 5 minutes a year, hourly
  forever); range queries that pick raw samples or a level by ADR 006's limits, with the live tail
  computed on the fly.
- Network identity: samples carry the id of the network they were measured on, recognized by
  comparing fingerprints with S12's rule (ADR 016 §1: same gateway; MAC, DHCP server and AS must
  agree when both sides know them; cable and Wi-Fi to one router are one network).
- App: the monitors service (scheduler job, a writer thread that batches writes and aggregates
  once a minute, network changes, the App Nap activity while monitors are enabled) and ten
  commands in `commands/monitors.rs`, including a binary series for charts (ADR 006). New error
  codes `monitor-invalid`, `monitor-over-budget`, `monitor-not-found` (EN and PL).
- One app per database: a lock file next to the database; a second process on it exits (ADR 015
  had deferred this).
- `--monitors-soak` creates ten monitors for the 24-hour run, and `tools/monitors-soak/check.py`
  checks it from the database by counts only.
- Verified by a simulated day on a real database file (10 monitors, a two-hour sleep, a network
  change): 3.95 MiB, every interval on the grid, the sleep a gap with no timeout stored. The real
  24-hour run with a sleep of the Mac is pending (ADR 019).

### S12: Overview and Connection tabs (2026-12-13)

- **Overview** after mockup 01 (ADR 016), fed from the newest stored scan until monitors exist:
  - the connection path (computer, connection, router, ISP, internet, DNS), coloured by the
    scan's stored findings and their evidence levels; a click opens Connection or Diagnostics;
  - key figures: internet latency (median, p95), packet loss, jitter, DNS (median, timeouts);
    availability shows "—" until monitoring exists;
  - a latency and loss chart of the scan (ECharts, ADR 006 limits: gaps for lost rounds, no
    sampling, no animation, typed arrays); the longer ranges are shown disabled;
  - events: the recent scans with their main finding; "Run diagnostics" starts a Quick scan;
  - a header with the network's name, connection and provider, and the main finding as status;
    a scan from another network is marked.
- **Connection**: everything of S06 (interfaces, default route, DNS, VPN, proxy, routes,
  counters, UDP/TCP statistics, permissions) and the network fingerprint, read without sending
  anything (no Local Network check; the public part comes from the newest scan of the same
  network).
- **Network names:** `mynetdiag_core::network` recognizes a network by its gateway, with the
  gateway MAC, DHCP server and AS agreeing where both sides know them, so cable and Wi-Fi to one
  router are one network. Names live in the existing `network` table (`mynetdiag-store::networks`,
  no migration). `run.network_id` is still S15's.
- Commands `overview_summary`, `connection_read`, `connection_networks`,
  `connection_name_network`, `connection_rename_network`, with their capability files.
- EN and PL texts in `overview.ftl` and `connection.ftl`.
- Where the tabs differ from the mockup (no monitor data, export or CPU load yet) is listed in
  ADR 016 §5.

### S14: Tools tab (2026-12-13)

- The Tools tab has six tools (ADR 018): ping, traceroute/MTR, DNS query, TCP port, HTTP timing
  and "who is answering me".
  - Each one is a run on the shared probe engine, with Stop, a time limit (3 h at most) and
    **Copy results**.
  - Ping, the TCP port check and the DNS server accept host names.
- `tools_start`, `tools_stop`, `tools_run`, `tools_runs`, `tools_dns_servers` and
  `tools_save_monitor`, plus the `toolUpdated` event.
  - At most 4 runs measure at once.
  - Runs are kept in memory only (the last 20).
- New in `mynetdiag-probe`, without changing its existing types:
  - `dig`: a DNS query over UDP or TCP that keeps every record;
  - `http_timing`: one HTTP(S) request timed phase by phase (DNS → TCP → TLS → first byte →
    body) with `hyper`, `rustls` (ring) and the system's certificate verifier.
  - The app runs HTTP on a thread of its own, so a blocking certificate check cannot delay other
    probes.
- MTR reuses S07's sweep and hop verdicts: a silent or rate-limited router is not shown as loss.
  "Who is answering me" reuses the Quick scan's lookups (Cloudflare `whoami`, Team Cymru).
- **Turn into a monitor** saves a paused row in the `monitor` table, in S15's monitor format. The
  default interval follows DESIGN §10.1. A request a monitor cannot repeat is refused with the
  reason (DNS over TCP, MTR over UDP or TCP, HEAD).
- Found while testing: a `toolUpdated` event that arrives while a run's first read is still in
  flight was folded into that read. The tab now cancels the read first, so a quick DNS or HTTP run
  cannot stay "running".
- Checked live in the app after the merge: ping at a 200 ms interval, Stop on ping, MTR and HTTP,
  Copy, and a real HTTPS request. Two display faults found and fixed: MTR verdicts are plain text
  that wraps (badges cut them off), and an HTTP request stopped by the user shows as stopped, not
  as a failure (also in the copied text).
- EN and PL texts in `tools.ftl`. DoT, DoH, DoQ, a speed test, a Wi-Fi scan and a subnet
  calculator are left to later stages (S20–S22).

### S11: core ↔ UI bridge and application shell (2026-12-13)

- The desktop app runs scans (ADR 015, milestone M2 starts):
  - one measurement engine: a thread with its own runtime and the app's only prober, so scans,
    tools and monitors share one packet budget (ADR 009);
  - a live event stream over one Tauri channel per window (`shell_subscribe`), with no
    `core:event` permission; events only announce, and `scan_status` resyncs a reloaded window;
  - `scan_start`, `scan_cancel`, `scan_status`, `scan_runs`, `scan_run`: one Quick scan at a time,
    diagnosed and stored when it ends.
- `mynetdiag-store` gets its first code: bundled SQLite, numbered SQL migrations in
  `PRAGMA user_version`, and every table of DESIGN §5.5 plus what a stored scan needs. A report
  read back equals the one stored (checked on the S10 fixture). Runs cut short by quitting are
  marked interrupted at the next start. A database from a newer app is refused, and a banner says
  results are not saved.
- Commands are found by `build.rs` in `src/commands/<module>.rs`. Each module has its own
  `capabilities/<module>.json`, and the build fails when a name or grant is missing. A tab session
  edits only its own files (docs/CONTRIBUTING-TABS.md).
- UI: TanStack Query for data read from the core, Zustand for the running scan and the active tab
  (kept in the URL hash), a `Backend` abstraction with a fake for tests and the browser, and
  `useAppEvent` for tabs. Diagnostics has a minimal page: start, live progress, stop, saved
  scans with their main finding. The sidebar shows a running scan.
- Settings has a "Permission status" screen with Local Network (on-demand check), Location (main
  thread `CLLocationManager`, prompt only after "Continue") and ping. Its buttons open the system
  settings through a fixed list of panes.
- A minimal tray (open, run a quick scan, quit; tooltip while scanning), with texts in the UI's
  language. Closing the window hides it; the Dock icon shows it again.
- `freezePrototype` is off for ECharts (ADR 006; ADR 003 amended); the CSP is unchanged.
- The network change bridge moved from the CLI to `mynetdiag_core::changes`.
- `mynetdiag-probe` now supplies the `critical-section` implementation (`std`) that hickory-proto
  needs; without it the Windows app did not link once it depended on the probes.
- `MYNETDIAG_DATA_DIR` gives a development build its own database, so parallel sessions' schemas
  do not collide.
- EN and PL texts in `shell.ftl`, `diagnostics.ftl`, `settings.ftl` and `permissions.ftl`.
- Verified on macOS with the ad-hoc signed bundle: a scan from the window with live progress, and
  its results listed again after quitting and relaunching (ADR 015, "Verification").

### S10: diagnostic engine v1 (2026-12-13)

- `mynetdiag-diagnosis` gets its first code (ADR 014): `diagnose(&ScanReport)` turns a scan
  into findings with an evidence level (certain, strong, circumstantial, cannot be determined),
  the path segments they blame or clear, next steps, and the evidence behind each one ("Why do
  we think so?", each fact with the report step it came from).
  - Two pure layers: facts read from the report (51 typed facts; what was not measured is
    absent, never zero), and rules over them.
  - Rules are a Rust DSL: a static, serializable table of conditions and conclusions, tried in
    order, with ladders from the strongest level down. No YAML parser.
  - The §8.2 decision tree as eight stages (run, permissions, local, gateway, internet, loss,
    DNS, verdict). Branches the Quick scan cannot feed (F3, B2/B6, D7, F5/F6, G4, most of E)
    are listed as not evaluated.
  - The §8.4 safeguards: rate-limited and silent hops are notes, ICMP filtered by a reachable
    target is not loss, a blocked permission is a warning, an invalidated run says nothing
    else, a watchdog overrun or a cut-short run caps levels at strong, small samples fall
    down the ladder, and DNS failing with dead flows is a symptom.
  - "Router or ISP" is a finding of its own at "cannot be determined from here" (§8.5), and the
    suspects move to this computer when the replies reach the interface.
- `locales/{en,pl}/findings.ftl`: every finding, level, segment, next step and evidence line, in
  English and Polish.
- `mynetdiag scan` prints a "Diagnosis" section with the main finding first (milestone M1), and
  `--json` adds `diagnosis` to the report.
- `fixtures/original-session.json`: the Quick scan of the session the project grew out of,
  generated from `fixture.rs` with S07's analysis functions and documentation addresses only. It
  gives "flow-dependent loss, certain, router or ISP".
- `mynetdiag-core`: the Quick scan takes its targets (`QuickScanTargets`), so the lab can run it.
- Fault lab:
  - The `lab-scan` binary runs the Quick scan on the lab's computer (`Lab::scan`). A new
    `tests/diagnosis.rs` checks the findings for every scenario, and `run-tests.sh` counts both
    test files.
  - `dead-flows` lists the flows it kills in nftables sets, the reference for the flow test.
  - `icmp-ratelimit` takes `--per minute`, and `labsrv.py` also serves TCP 443 on the resolver
    and DNS on the web server.

### S08: network fingerprint, Quick scan, `mynetdiag scan` (2026-12-13)

- `mynetdiag-core` gets its first code (ADR 013):
  - `fingerprint`: the network fingerprint (DESIGN §9.1). It holds the interface, the gateway
    and its MAC, the DHCP server, the DNS servers, VPN, proxy and the Local Network permission
    from `local::snapshot()`. The public address comes from `whoami.cloudflare` at 1.1.1.1, its
    origin AS and name from Team Cymru's DNS service, and the first public hop from the
    traceroute. `compare` counts only values known on both sides.
  - `suite`: declarative suites (stages of steps with symbolic targets and per-step time
    limits; serde). `quick_scan()` has a worst case of 175 s, and its flow test sends 180 packets.
  - `scan`: runs a suite. A path change from S06's watcher stops the run at once. A different
    local fingerprint at the end invalidates it too. An invalidated run keeps no measurements.
    The dead-flow path and the loss direction run only when the flow test found dead flows. D6
    comes from the sweeps already run.
- `mynetdiag scan [--json] [--no-lan-check] [--no-public-lookup]` replaces the "unknown command"
  placeholder. `--no-public-lookup` sends nothing to Cloudflare's `whoami` or to Team Cymru.
  - Readable text in English and Polish: every probe status, verdict and reason has a message
    in `cli.ftl`.
  - Exit status 0, 1 (time limit), 3 (network changed) or 130 (Ctrl+C).
- `mynetdiag-probe`: DNS probes take a query class (`DnsClass`, for `whoami.cloudflare` in CH),
  and `DnsAnswer` keeps TXT strings.
- `mynetdiag-platform`: `local::dhcp::server` (macOS `ipconfig getoption`) and
  `process::output`. `Change`, `InterfaceRef`, `InterfaceKind` and `PermissionState` now
  deserialize, so scan reports can be read back.
- Found in the real run: a gateway that is also the DNS server answers even when macOS blocks
  the Local Network permission (the DNS exemption of ADR 005 covers ICMP), so it is probed.
- Acceptance on the maintainer's Mac: unplugging the cable during a scan stopped it with the
  "network changed" message and exit status 3.
- Unit tests run whole Quick scans on a fake network on paused time. They cover invalidation by
  a change and by the final check, time limits, Ctrl+C, a blocked LAN and dead flows.

### S07: traceroute, flow test, loss direction (2026-12-13)

- `mynetdiag-probe` gets three modules on top of the S05 engine (ADR 011). They are generic over
  the new `ProbeRunner` trait, which `Prober` implements:
  - `flow`: the flow test (D3). N source ports × M attempts per probe template, at least 1 s
    between attempts on one flow (this settles ADR 009's macOS TCP reuse question by spacing).
    A group may spread its flows over several targets (ICMP to several addresses).
    Statistics: per-flow verdicts, the share of dead flows, consistency, and an exact
    conditional p-value against random loss, stratified by group. Groups where every flow is
    dead (a protocol blocked at the target) are counted apart and do not make the run "lossy".
  - `trace`: traceroute and MTR over one fixed flow (D1, D2), paced per TTL across sweeps.
    Hops are classified as responding, silent, rate limited, lossy, destination or beyond
    reach (§8.4). Also the dead-flow path against a live control flow (D4) and multipath hops
    across flows (D6).
  - `direction`: loss direction from interface receive counters with idle, dead and good
    windows and a noise check (D5), combined with the dead-flow path into `on_this_computer`,
    `replies_lost`, `path_ends_after`, `before_this_computer` or `undetermined`.
- One engine change on macOS: a TTL-limited UDP or TCP probe whose socket reports
  `EHOSTUNREACH` waits up to 100 ms for the ICMP listener's report, so a Time Exceeded keeps
  its type and router. Found in the first real run; ADR 004 note 7.
- Unit tests on synthetic data and on a simulated network on paused time: "50 % dead flows"
  gives 50 % dead flows, consistency 100 % and p < 10⁻⁶ in 500 of 500 runs; "50 % random loss"
  is judged flow-dependent in 1 of 1000 runs, as expected at α = 10⁻³.
- `examples/paths.rs` runs everything against 1.1.1.1 and 9.9.9.9 and prints only verdicts and
  counts.
- `mynetdiag-platform` is a dev-dependency (for the example's counters only).

### S09: fault lab in CI (2026-12-13)

- `lab/lab.sh`: four network namespaces (computer, home router with NAT, ISP, internet) on
  documentation addresses, with `up`, `down`, `apply`, `reset`, `run-host`, `counter`, `status`
  and `preflight`. `lab/servers/labsrv.py` provides echo, HTTP and DNS servers, the router's
  intercepting resolver and the captive portal (Python standard library).
- Scenarios in `lab/scenarios/`: `netem` (delay, jitter, random loss), `dead-flows` (nftables
  hash of the 5-tuple; up, down or both directions), `icmp-block`, `icmp-ratelimit`,
  `mtu-blackhole` (with an `--allow-icmp` control), `dns-intercept` and `captive-portal`.
- New crate `mynetdiag-lab`: `Lab::start(scenario)` builds a fresh lab and removes it on drop;
  `Lab::probe` runs S05 probes on the lab's computer as an unprivileged user (`lab-probe`
  binary); `Lab::run_in_host` runs any program there. Every command has a time limit.
- 11 integration tests, at least one per scenario plus the baseline, each against a control.
  They are `#[ignore]`d in `cargo test --workspace`, and `lab/run-tests.sh` runs them and
  checks that every one ran.
- New workflow `lab.yml` (job `Fault lab (ubuntu-24.04)`) with pinned actions and a read-only
  token; it also runs `shellcheck`.
- ADR 012 records the topology, the scenario designs, the per-test lab and what is left for S10.

### S06: platform adapters for the local connection (2026-12-12)

- `mynetdiag-platform::local`: interfaces and addresses, the default route and other active
  connections, wired link speed and duplex, the routing table, DNS resolvers (default, per-domain,
  scoped), proxy, VPN tunnels and services, 64-bit interface counters, UDP/TCP statistics and the
  A10 permission checks. Each part is `ok`, `unsupported` or `failed`.
  - Complete on macOS.
  - Windows and Linux: what `netdev` provides; the rest is `unsupported` until S23 and S24.
- Network change events: a pure diff of two states, triggered by the `PF_ROUTE` socket on macOS
  and by polling elsewhere. A Wi-Fi ↔ cable switch is reported as a primary interface change.
- `local_network::CheckPolicy`: the Local Network check runs at startup, after a path change, on a
  contradicting LAN result and on request, never on a timer.
- `activity::Activity`: the App Nap guard from ADR 006, ended on drop.
- `mynetdiag local [--json] [--watch] [--no-lan-check]` in the CLI, with English and Polish text.
  `Localizer::format_attribute` formats a message's `.body`.
- DESIGN §6: the Local Network row follows ADR 005 instead of the ARP-based check.
- ADR 010 records the sources, the macOS findings (TCP statistics hidden from unprivileged
  processes, idle ports that look "running", the system's own `utun` interfaces) and the check
  cadence.
- Verified by the maintainer: unplugging and plugging back the cable while Wi-Fi stays connected
  is reported as a primary interface change both ways.

### Flaky TCP source-port test (2026-12-13)

- Fixed `tcp_connects_repeatedly_from_the_same_port`, which timed out once on the macOS runner.
  It reconnected the same flow right after an RST close, which macOS does not do reliably. The
  closing RST is likely rate-limited, so the server keeps the old connection. Each connection
  now goes to its own server from the same source port. The test still checks that the port is
  bound again at once.
- `free_port` in the probe tests picks the port on the unspecified address, which is what a probe
  binds. A port picked on loopback could be in use on another local address (`AddrInUse`).
- ADR 009 records the macOS behaviour and its consequence for the S07 flow test. ADR 004
  note 6 now points to it.

### S05: result model and basic probes (2026-12-12)

- `mynetdiag-probe` now has the probes the core will use (ADR 009):
  - `ProbeSpec` / `ProbeResult` with the statuses `ok`, `timeout`, `error(code)`,
    `skipped(reason)` and `blocked(permission)`, as serializable enums (no user-visible text);
  - ICMP echo, UDP, TCP connect (closed with RST) and DNS (`hickory-proto` 0.26) from a fixed
    source port with an optional TTL, using the per-OS mechanisms of ADR 004;
  - late answers (`late_window`) and answers to earlier probes on the same flow
    (`stale_replies`) are told apart from this probe's answer;
  - `Prober`: a global packets-per-second budget (pacing plus a hard one-second cap), a hard
    timeout and cancellation for every probe, and a watchdog.
- The S02 spike's packet parser moved into the library (`mynetdiag_probe::packet`); the
  `capabilities` example imports it.
- Tests against loopback servers and TEST-NET-1, including the S05 acceptance criteria.

### Dependency updates (2026-12-12)

- Merged Dependabot updates:
  - `serde_with` 3.25.0, which fixes the panic advisory;
  - `actions/checkout`, `actions/setup-node` and `actions/upload-artifact` v7, pinned to SHAs;
  - `windows-sys` 0.101 (a dev-dependency of the S02 example).
- Fixed `Cargo.lock` after two of those pull requests were merged one after the other: each had
  passed CI on its own, but the combined lockfile was ambiguous.
- Deferred:
  - `windows` stays on 0.62, the version Tauri uses, so a single copy of the crate is built;
  - TypeScript 7 waits until `typescript-eslint` supports it.

### CodeQL triage (2026-12-12)

- `wifi/windows.rs`:
  - each `WlanQueryInterface` buffer is checked against the size of the type it is read as;
  - the BSS list is checked against `dwTotalSize`;
  - the variable-length arrays are read through `ptr::addr_of!`, so the slice's provenance covers
    every entry and not only the first.
- `on_link_target` takes an `offset` instead of a `salt`, since the value is not cryptographic.
- Privacy guard: noreply e-mail checks compare the domain exactly (`is_noreply`), so a lookalike
  domain no longer passes.

### Repository security (2026-12-12)

- `SECURITY.md`: report vulnerabilities through GitHub private vulnerability reporting; never attach
  real network data.
- `.github/dependabot.yml`: weekly grouped updates for Cargo, npm and GitHub Actions.
- Every action in the workflows is pinned to a full commit SHA.
- The privacy guard allows GitHub's support address, which is in the `Signed-off-by` trailer of
  Dependabot commits.
- ADR 008 records the repository settings that live outside the code:
  - the `main` ruleset;
  - CodeQL, Dependabot and secret scanning;
  - the Actions allow-list and fork approval.

### Documentation cleanup (2026-12-12)

- Process notes removed from `docs/DESIGN.md`, `docs/PLAN.md`, `docs/TRANSLATING.md`, ADR 001
  and `CLAUDE.md`. The name decision now reads "MyNetDiag, to be confirmed before release".

### S04: spike: charts and timers (2026-12-12)

- Risks R5 and R6 checked; decisions and measured numbers in ADR 006.
- Spike code behind the `spikes` cargo feature (not in normal builds): an ECharts benchmark page
  (separate Vite entry, `MYNETDIAG_SPIKES=1`) run in the real WebView with `--spike=charts-bench`,
  and a `tokio` timer drift harness with App Nap allowed or prevented (`--spike=timers`,
  `--spike-timer-report`).
- `.github/workflows/spikes.yml`: the benchmark and a short timer run in WKWebView, WebView2 and
  WebKitGTK on CI, results in the job summary and artifacts.
- `echarts` 6.1.0 added as a dependency (used only by the benchmark so far).

### README as a project landing page (2026-12-12)

- `README.md` rewritten as a landing page: a status notice at the top, the problem the app solves,
  its main features with the design mockups, how it works, platforms and status, tech stack,
  building from source, contributing and license.
- `docs/mockups/*.svg`: the subtitle under the app name in the sidebar is removed.

### Privacy guard (2026-12-12)

- `tools/privacy-guard/privacy_guard.py`: a checker for private data in outgoing commits. It looks
  for real network identifiers, home paths, personal e-mail addresses, secrets, sensitive files,
  Claude attribution trailers and images nobody has looked at. It has unit tests and uses only the
  Python standard library.
- `.githooks/pre-push`, the `privacy.yml` workflow, `.privacy-allowlist` (synthetic LAN
  placeholders), a project `CLAUDE.md`, and ADR 007.

### S03: spike, Wi-Fi and OS permissions (2026-12-12)

- `mynetdiag-platform`: Wi-Fi read paths for macOS (CoreWLAN), Windows (WinRT
  `GetConnectedSsid` + WLAN API, runtime unverified) and Linux (nl80211 over generic netlink,
  runtime unverified); macOS Location authorization (Core Location); macOS Local Network block
  detection (immediate `EHOSTUNREACH` on UDP and TCP to a random on-link host other than the
  gateway, which may be exempt as the DNS server); a redacted JSON report (no SSID, BSSID or
  addresses). The crate uses `unsafe_code = "deny"` instead of the
  workspace's `forbid`, with opt-ins in the FFI modules.
- `examples/wifi_spike.rs` (CLI view) and the app's `wifi-spike` cargo feature (bundle view; off by
  default, not wired into the UI).
- `app/src-tauri/Info.plist`: `NSLocalNetworkUsageDescription`, `NSLocationUsageDescription`,
  `NSLocationWhenInUseUsageDescription`. `app/src-tauri/Entitlements.plist` (referenced from
  `tauri.conf.json`): `com.apple.security.personal-information.location`, without which the
  hardened runtime suppresses the Location prompt.
- `locales/{en,pl}/permissions.ftl`: drafts of the messages for missing permissions.
- ADR 005 with the results on macOS 27.0.1.

### S02: spike: unprivileged probes (2026-12-12)

- `crates/mynetdiag-probe/examples/capabilities`: prints a works / no answer / needs privileges
  matrix for ICMP echo, ICMP/UDP/TCP with a set TTL and per-flow attribution of ICMP Time Exceeded,
  and UDP/TCP from a fixed source port. Its ICMP parser is unit-tested.
- ADR 004 "Probes and privileges": macOS and Linux need no privileges for any probe the flow test
  uses (TCP traceroute included, R2 closed); Linux ICMP echo depends on `ping_group_range` (R9
  partly closed); Windows per-flow traceroute is permitted for a standard user but its delivery is
  unverified (R1 open until a Windows 11 run).
- DESIGN §4.1, §4.3, §6 and §18 updated with the results.
- `mynetdiag-probe` uses `unsafe_code = "deny"` instead of the workspace `forbid` (Windows FFI).

### S01: repository and application skeleton (2026-12-12)

- Cargo workspace with empty crates `mynetdiag-{probe,platform,store,diagnosis,core,report,cli}`
  plus `mynetdiag-i18n` (translations, ADR 001) and `xtask`.
- Tauri 2.13 + React 19 + TypeScript + Vite 8 + Mantine 9 application: sidebar with the 10 tabs
  from DESIGN §11.1 (empty pages), Settings with theme (light / dark / system) and language.
- Fluent translations (`locales/en`, `locales/pl`, `locales/languages.toml`) in the UI and in Rust;
  system language with fallback to English; switching without a restart; language packs
  in `translations/` in the app data directory; `en-XA` pseudo-locale.
- `cargo xtask i18n new <code>` and `cargo xtask i18n check`.
- CI (GitHub Actions): tests and build on macOS, Windows, Ubuntu; rustfmt, clippy, ESLint, Prettier,
  `i18n check`.
- Strict CSP and a single permission (`allow-i18n-catalog`) in capabilities (ADR 003).
- MIT and Apache-2.0 licenses, README, `docs/TRANSLATING.md`, ADR 001–003.
