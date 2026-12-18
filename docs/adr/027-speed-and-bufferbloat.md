# ADR 027: Speed test, latency under load and the speed monitors

- **Status:** accepted (S22, 2026-12-17)
- **Relates to:** DESIGN §7 F2–F4, §8.2, §8.4, §10.1, §10.2, §15, §18 R8; ADR 003 (no plugin
  permissions in the UI), ADR 009 (probe engine and packet budget), ADR 014 (diagnostic engine),
  ADR 018 (Tools tab, `http_timing`), ADR 019 (scheduler, metered connections, gaps), ADR 020
  (monitor types left to S22), ADR 022 (exports, alerts); PLAN.md S22

## Context

PLAN S22 asks for an ndt7 client with a consent screen and an alternative HTTP server (F2–F4),
latency under load with an A–F grade, data limits and metered connections. Acceptance: **the test
does not start without consent; on a metered connection it is disabled by default.** DESIGN §10.1
lists a bufferbloat monitor (6 h) and a speed monitor (24 h, disabled by default). R8 asks whether
the servers for speed and responsiveness tests are available and on what terms.

## Decisions

### 1. Four kinds of server

| Server               | How it is found                                                 | Published?                         | Consent                       |
| -------------------- | --------------------------------------------------------------- | ---------------------------------- | ----------------------------- |
| M-Lab                | Locate API v2, `/v2/nearest/ndt/ndt7`; first result             | Yes, with the client's address     | M-Lab's (text version 1)      |
| Cloudflare (default) | Fixed: `speed.cloudflare.com/__down?bytes=25000000` and `/__up` | No: the app sends no results (§1a) | Cloudflare's (text version 1) |
| Own ndt7 server      | Its base URL (`ws://` or `wss://`), e.g. an ndt-server          | No                                 | "Own server" (text version 1) |
| Own HTTP(S) server   | A download URL and an optional upload URL                       | No                                 | "Own server" (text version 1) |

- **The default server is Cloudflare** (the user's decision, 2026-12-17): it publishes nothing
  and needs no setup. M-Lab publishes the client's address with every result, so it is a choice
  the user makes in Settings, behind its own consent.
- The settings (`kv` key `speed.settings`) hold the server, the data limits and the latency
  target; the Settings tab edits them.
- M-Lab URLs carry access tokens. `Ndt7Server`'s `Debug` leaves them out, and they are never
  logged or stored. The client names itself with `client_name=lagtrail&client_version=…`.
- Locate answers `204` when M-Lab has no capacity or the client is over its daily limit. The test
  then fails with "no server", and the UI suggests trying later or using an own server.
- _Rejected:_ the `ndt7-client` crate. It brings its own HTTP and WebSocket stack and its own TLS
  configuration; the app already has rustls with the system's verifier (ADR 018).

### 1a. Cloudflare's speed test endpoints (checked 2026-12-17)

Cloudflare runs the HTTP option (§3) on its own speed test endpoints, the "alternative HTTP
server" of PLAN F2–F4 without a server of one's own. What was checked, and where:

- **Results and the client's address.** speed.cloudflare.com says the IP address is shared with
  Cloudflare under its privacy policy. Cloudflare truncates it (/24, /48) for geolocation and AS
  lookup, and shares anonymised measurement data, without the IP, with measurement partners
  (<https://speed.cloudflare.com/>, <https://speed.cloudflare.com/about>). Its AIM data is
  published through M-Lab (<https://blog.cloudflare.com/aim-database-for-internet-quality/>).
  Cloudflare's library sends the results to Cloudflare after the test, in a separate request
  (<https://github.com/cloudflare/speedtest>). **Lagtrail sends no results**: only the
  transfers. Nothing from this client reaches that pipeline or M-Lab. The endpoints' own server
  logs are not documented; they are under Cloudflare's privacy policy, like any website visit.
- **Terms.** No terms are written for third-party clients of `__down`/`__up`, either way.
  Cloudflare's website terms forbid overburdening its services or circumventing limits
  (<https://www.cloudflare.com/website-terms/>, §7). Its MIT-licensed library uses these
  endpoints, and its blog post says applications may use it to test network quality. The page
  says a test can use up to 200 MB; the library's default plan is about 300 MB. So the option
  keeps to the same scale: 25 MB bodies (`__down` refuses 100 MB with `403`), four connections,
  and the app's per-test cap. It is behind its own consent, which says that Cloudflare sees the
  IP address like any website and that nothing is published; the consent card links Cloudflare's
  privacy policy.
- **Loaded latency.** Cloudflare's library measures it as HTTP time to first byte of small
  requests during the transfers. The app keeps its own ICMP/TCP probes (§5), to the latency
  target (default `1.1.1.1`, Cloudflare's resolver).

### 2. The ndt7 client (`lagtrail_probe::speed::ndt7`)

Written from the spec (v0.11):

- subprotocol `net.measurementlab.ndt.v7`, checked in the 101 answer;
- 8 s for TCP, TLS and the WebSocket handshake;
- the test time counts from the end of the handshake, 10 s by default and at most 15;
- upload messages start at 8 KiB and double while one is smaller than 1/16 of what was sent, up
  to 1 MiB (the spec allows 16 MiB; 1 MiB fills a gigabit link and keeps memory small);
- pings are answered; the client closes with code 1000 and reads the last measurements for 2 s;
- an abrupt end after data is a finished test, as the spec asks.

**Rates.** The download rate is the client's (application bytes over time, as M-Lab's reference
client reports). The upload rate is the server's, from the last `TCPInfo`: bytes received over
elapsed time. The client's own count also includes data still in its socket buffer: in the lab
it read 2.4 times the real upload rate (§9). Both rates are kept in the report.

**Privacy.** Every server measurement carries the client's address in `ConnectionInfo`. That part
is not parsed at all. Only `TCPInfo` is kept (RTT, minimum RTT, bytes acknowledged, received,
sent and retransmitted).

**WebSocket.** Only the client side ndt7 needs: the handshake, masked frames out, and a push
parser that counts binary payload as it arrives (messages of up to 16 MiB are never buffered).
SHA-1 and random masks come from `ring`, already the TLS provider. With base64 (also in the tree)
this adds **no crate**.

- _Rejected:_ `tokio-tungstenite`. It adds about 12 crates (its own `sha1`, `rand` 0.9 and
  `digest`), all MIT or Apache-2.0, for a small part of the protocol.

### 3. The HTTP option (`lagtrail_probe::speed::http`)

- Four parallel HTTP/1.1 connections by default, one to eight. A download body that ends early is
  asked for again on the same connection. When a server closes a connection after a request,
  the stream opens a new one (at most 64 per stream). A server that fails at once is an error.
- **Upload rate.** Only bodies the server has answered count, up to the time of its last answer.
  Requests start at 256 KiB and double while one takes under a second, up to 64 MiB, so at most
  one request per connection is in flight. Without this the rate counts data sitting in socket
  buffers or a proxy. In the lab, behind Colima's port forwarder, the first version read
  45 Mbit/s on a 10 Mbit/s uplink.
- Nothing is published and the server needs nothing special. `lab/servers/speedsrv.py` is an
  example: `GET /download?bytes=N`, and `POST /upload` answered once read.

### 4. Threads

Transfers saturate their runtime, so `ThreadTransfers` runs each one on a blocking thread with its
own runtime, as the HTTP monitor does (ADR 018). The latency probes go through the app's one
prober on the engine thread (ADR 009). A busy engine thread would otherwise add its own delay to
every round trip it times. The handshakes take one packet each from the packet budget; bulk data
is counted in bytes against the data limits.

### 5. Latency under load and the A–F grade (F3)

A test runs in four steps:

1. Locate (M-Lab only).
2. Idle: 20 probes, one every 100 ms.
3. Download with probes, then upload with probes, one every 100 ms during each.
4. The report, with its findings.

- **Probes:** ICMP echo to the latency target, `1.1.1.1` by default (Settings). If fewer than
  5 idle probes are answered, the test switches to TCP connects to port 443 of the target.
  Timeout 3 s: a deep queue shows as late answers, and only past 3 s as loss.
- **Increase:** the median loaded round trip minus the median idle one, per direction. The
  medians need at least 5 answers each (DESIGN §8.4, "sample too small"). The test's increase and
  grade come from the worse direction.
- **Grade:** the thresholds of the bufferbloat grades in common use (Waveform's test; DSLReports
  used similar ones):

  | A       | B       | C        | D        | F        |
  | ------- | ------- | -------- | -------- | -------- |
  | < 30 ms | < 60 ms | < 200 ms | < 400 ms | ≥ 400 ms |

  Losing more than a quarter of the probes under load is F whatever the increase: the lost
  probes are the slowest.

### 6. Responsiveness (F4): not shown; macOS's `networkQuality` is the reference

The draft "Responsiveness under Working Conditions" measures with new and loaded connections
(TCP, TLS and HTTP round trips) to a server that offers its endpoints. The report keeps a figure
`rpm` = `60 000 / median loaded round trip of the latency probes`, **but the UI no longer shows
it, and monitor samples no longer carry it**. On the same line, macOS's `networkQuality` (the
draft's method, against Apple's servers) reported an RPM more than ten times lower. The probes
measure network round trips; the draft's RPM counts application-level ones. Showing both under
one name would mislead.

**`networkQuality` as a backend (macOS only): not now.** It is built into macOS 12+. It
publishes nothing, measures RPM properly, gives JSON with `-c`, and can even serve the draft's
endpoints itself (`-S <port>`, pointed at with `-C`). Against it:

- the app cannot cap the data it uses: one run used more than the app's whole per-test
  cap;
- its JSON is not a documented interface;
- it exists only on macOS.

Follow-up: an optional "Responsiveness (macOS)" action that runs it on request, with the data
warning. A lab responsiveness server can be `networkQuality -S` on a Mac.

### 7. Consent (DESIGN §15)

- **Per server kind, versioned.** `kv` `speed.consent` holds `{ mlab, cloudflare, own }`, each
  with a text version and a time. A new version of the text asks again.
- **The M-Lab text says:**
  - what the test does and that it takes about 20 s;
  - that M-Lab publishes every test with the public IP address and keeps it indefinitely;
  - the data the test uses;
  - that an own server publishes nothing.

  It links to M-Lab's privacy policy and acceptable use policy. The UI cannot open URLs
  (ADR 003), so `settings_open_link` opens one of three fixed pages (these two and Cloudflare's
  privacy policy) with the system's `open`/`xdg-open`/`explorer`. The URL is also shown as text.

- **The Cloudflare text** says that the test sends data to speed.cloudflare.com, that Cloudflare
  sees the public IP address as any website does, under its privacy policy (linked), and that
  Lagtrail sends it no results, so nothing is published.
- No kind's consent covers another's. Each can be withdrawn in Settings.
- **Without consent nothing is sent:** no lookup, no connection, no latency probe. Every path goes
  through `lagtrail_core::speed::start`, which checks the policy before anything else: the
  Tools tab command, the monitor executor and any later caller.

### 8. Metered connections

- **A manual test is disabled by default.** Settings reports the metered state (macOS:
  `NWPath.isExpensive/isConstrained`, ADR 019). The Tools tab then shows a warning, keeps Start
  disabled and offers "Run this one test anyway". The confirmation covers one test and resets
  after it.
- The core checks again at start, from a fresh identification of the network, and refuses with
  `speed-metered` without that confirmation.
- **Monitors never run on a metered connection.** The policy refuses them even with the flag, and
  the scheduler pauses on metered connections anyway (ADR 019).
- An unknown state counts as not metered, as in ADR 019. Linux and Windows check it at run time
  in S23/S24.

### 9. Data limits

- Each test stops after **500 MB** (download and upload together), a setting of 10–5 000 MB. A
  transfer that reaches the limit ends with `byteLimit`; its rate still stands.
- All tests of a local day stop at **2 000 MB** (10–50 000 MB), manual and scheduled together.
  The sum is read from the stored tests since local midnight.
- When less than 1 MB (or 1 % of a test) is left, the test is refused with `speed-data-limit`.
- Per-test cap = `min(per test, left today)`. Each direction may use its share of what is left
  (the download half, the upload the rest), so on a fast line the download cannot use the whole
  cap and leave the upload unmeasured.

### 10. Self-inflicted load (DESIGN §8.4)

While a speed test runs, every other monitor pauses. The pause is a new gap reason, **`load`**
("A speed test was running"): the scheduler writes no samples, and runs in flight are cancelled
and discarded, as for any pause.

- A manual test sends `Control::Load(true)` and later `Load(false)`. A drop guard sends the second
  even when the run fails.
- A speed or bufferbloat monitor (`MonitorConfig::loads_the_connection`) opens the gap when its
  run starts and is exempt from it. A run due in the same tick is skipped.
- Charts, alerts and the availability calendar therefore never see latency the test itself
  caused.

### 11. Monitor types `speed` and `bufferbloat` (ADR 020's open rows)

| Kind          | Default | Shortest                      | Load each way | Value             | `meta`                                          |
| ------------- | ------- | ----------------------------- | ------------- | ----------------- | ----------------------------------------------- |
| `bufferbloat` | 6 h     | 6 h (M-Lab), 1 h (own server) | 5 s (3–15)    | latency added, ms | `down`, `up` (Mbit/s), `idle`, `grade`, `bytes` |
| `speed`       | 24 h    | 6 h (M-Lab), 1 h (own server) | 10 s (3–15)   | latency added, ms | as above                                        |

- **Both run the same test.** The value is the latency added under load, so the existing charts,
  aggregates and alerts work in milliseconds: "latency p50 > 100 ms" is a bufferbloat alert, and
  `alerts::Metric` needs nothing new.
- **Rates are in `meta`.** It holds no server name or address, so exports stay free of them.
- **Policy refusals** (consent, metered, data limit) are `skipped` samples with the refusal's
  code.
- **Created off.** From the editor, a template ("Gaming / video" now has bufferbloat every 6 h)
  and the Tools tab's "Turn into a monitor", a monitor of either kind starts disabled.
- **Packet cost** is the latency probes and handshakes (`40 + 20 × seconds + 10`); the bulk data
  counts against the data limits.
- **M-Lab's guidance** for automated clients is at most 4 tests a day, at randomized times, and
  at most 40 a day per client in all. A monitor without its own server may use M-Lab, so its
  interval is at least 6 h.
  - **The counts are enforced** by the policy, from the stored tests since local midnight:
    - an M-Lab test by a monitor is refused with `speed-mlab-limit` once 4 ran that day;
    - any M-Lab test is refused once 40 ran that day.

    Two monitors (bufferbloat every 6 h and speed every day) therefore cannot exceed 4.

  - The randomized timing is not done: the scheduler's grid is fixed, with a fixed stagger
    (follow-up below).

### 12. Storage (migration 0004)

`speed_test` holds one row per test, manual or from a monitor:

- the figures a list needs: rates, idle latency, increase, grade;
- `bytes`, summed for the daily limit;
- the outcome and the whole report as JSON;
- the monitor and the network.

A deleted monitor leaves its tests (`ON DELETE SET NULL`). The table is local: no export, report
or bundle reads it.

### 13. Diagnosis (ADR 014)

- **A new stage, `Load`**, after `Loss`, so DESIGN §8.2's question "Loss grows under load? F3"
  has an answer. It comes before `Dns` and S20's `Radio`: bufferbloat is a path problem, and
  `Radio` stays last so a weak signal is the main finding only when nothing else is wrong.
- **Facts** `Load*`: idle RTT, the increase overall and per direction, answered probes, loss
  under load and idle, and the rates. Times use S21's `Millis` (whole milliseconds, "380 ms"),
  rounded down: the thresholds are whole milliseconds, so `x < 30` holds exactly when the
  rounded value is below 30 and the findings agree with the grade. Rates use the new `Mbps`.

| Finding               | Kind    | Level and conditions                                                                      |
| --------------------- | ------- | ----------------------------------------------------------------------------------------- |
| `Bufferbloat`         | problem | strong: increase ≥ 200 ms (D, F) with ≥ 20 answers; circumstantial: ≥ 60 ms (C) with ≥ 10 |
| `LossUnderLoad`       | problem | strong: loss under load ≥ 5 %, idle ≤ 1 %, ≥ 20 answers; circumstantial: idle ≤ 5 %       |
| `LowLatencyUnderLoad` | healthy | strong: increase < 30 ms (A), loss < 5 %, ≥ 20 answers                                    |
| `LoadNotMeasured`     | warning | certain: at most 4 probes answered under load                                             |

- Suspects: the router's WAN side and the ISP. Next steps:
  - `EnableSqm`: smart queue management (fq_codel or CAKE) set a little below the line's speed;
  - `RepeatSpeedTest`;
  - `ContactIsp`.
- **The Quick scan never runs a speed test, and neither does S21's Full diagnostics**
  (ADR 026 §4). A speed test needs its server's consent, is refused on a metered connection and
  moves up to the per-test data limit, while a scan has to run without asking. `ScanReport` is
  unchanged, so stored runs and S19's bundles parse as before.
  - `diagnose_load(report)` diagnoses a speed test on its own (the Tools tab shows it).
  - `diagnose_with_load(scan, report)` adds one to a scan's facts.
- **Fixtures** in `fixtures/speed-tests.json` are generated from `fixture::speed_report`, with
  documentation addresses: clean (A), bloated uplink (D), loss under load (C), unanswered.

### 14. The UI

**Tools tab, new tool "Speed test":**

- the server and today's data use;
- the consent card until consent is given, then the metered warning;
- live phase and rates while it runs;
- when it ends:
  - the rates, idle latency and the grade;
  - a table of latency under load per direction;
  - data used, the probe and the server;
  - the findings with "Why do we think so?";
  - "Turn into a monitor";
- the last 10 tests.

**Settings, new section "Speed test":**

- the server: M-Lab, own ndt7 or own HTTP;
- the limits and the latency target;
- the consents, with "Withdraw".

**Monitors:**

- the two kinds in the editor, with a hint and the load time;
- names, the chart title "Latency added under load";
- the gap "A speed test was running" (also in History).

## R8: how it was resolved

- **Availability.** M-Lab's Locate API v2 returns up to four nearby servers with tokens. A `204`
  (no capacity, or over the client's daily limit) and any failure end the test with a clear
  reason. An own ndt7 or HTTP server is always possible and needs nothing from third parties.
  M-Lab says its platform is best-effort.
- **Terms.**
  - M-Lab's AUP and privacy policy ask for informed consent before the first test and a link to
    its privacy policy. Results, including the IP address, are published and kept indefinitely.
  - Interactive users: at most 40 tests a day.
  - Automated clients: at most 4 a day, at randomized times.

  Covered by §7 and §11 (consent, links, both daily counts enforced), except the randomized
  timing (follow-up).

- **Accuracy.** In the lab (below), with a known rate limit as the reference:
  - **download** was 4–5 % below a `tbf` limit with both protocols. That is TCP/IP and framing
    overhead: goodput, not line rate. Under `htb` with fq_codel it was 10.6 % below, with `htb`'s
    own overhead included;
  - **ndt7** client and server (the kernel's `TCP_INFO`) agreed within 1 %;
  - **upload** was within 5 % below the limit, by the server's count (ndt7) and by answered bodies
    (HTTP).
- **Data per test.** About `rate × 20 s`: 125 MB at 50 Mbit/s, 2.5 GB at 1 Gbit/s. Hence the
  500 MB cap (a fast line's test stops early on the cap), the daily limit and the consent text
  naming the data.
- **Accuracy on the real line**, against macOS's `networkQuality` (Apple's servers) as the
  reference, two runs of it bracketing one run of the Cloudflare option:
  - download was about 11 % above the mean of the two `networkQuality` runs;
  - upload was about 8 % above it.

  `networkQuality` itself differed by about 10 % between its two runs (download), and the
  servers differ (Apple's CDN against Cloudflare's), so this is agreement within the
  reference's own spread, not an error bound. The Cloudflare run's download ended on the data cap,
  which favours the fast middle of a transfer over its slow start.

- **Responsiveness server.** None public for third-party clients; `networkQuality` is the macOS
  reference (§6).
- **M-Lab, open (optional):** live validation of the M-Lab path. It needs the user's consent,
  because M-Lab publishes the client's IP address with the result as open data. The user chose
  not to run it during development (2026-12-17).

## Verification

Automated (all synthetic; documentation addresses and `example.com` only):

- **`lagtrail-probe`:**
  - WebSocket: RFC 6455's accept key, masking, a parser fed in pieces, fragmented text, pings,
    close, protocol errors;
  - ndt7 against a loopback ndt7 server written from the spec: download (bytes, rates, server
    `TCPInfo`, timeline, progress), the byte limit, a server that ends early, upload (masked
    messages, everything counted reached the server, the server's rate reported), message
    growth, a refused upgrade, cancel;
  - Locate answers, tokens kept out of `Debug`;
  - HTTP option against a loopback server: parallel streams, repeated requests, the upload
    limit, a 404, a refused connection, URL checks.
- **`lagtrail-core`:**
  - the policy: no consent (and the other kind's consent), an older consent text, metered with
    and without the per-test confirmation, monitors on metered, unknown metered, the data limits,
    M-Lab's 4 automated and 40 daily tests, settings fallbacks, local midnight;
  - **the monitors' path** (`monitor/speed_tests.rs`: the real executor and prober, a stand-in
    host, a loopback listener counting connections):
    - **without consent** a bufferbloat monitor writes one `skipped` sample
      (`speed-consent-required`), the listener sees no connection, and nothing is stored;
    - **on a metered connection** the same, with `speed-metered`;
    - with consent and unmetered, the same path reaches the server and stores the test;
  - grading thresholds, medians, jitter, too-small samples, RPM;
  - a whole test on a fake network in paused time: a bloated upload (F) with every phase, event
    and sample; the TCP fallback with an A; **no consent sends nothing** (no lookup, transfer or
    probe); **metered refused by default** (manual and monitor), allowed when confirmed; the data
    limit; stopping mid-test; a failed lookup; an own server without a lookup;
  - the scheduler: a bufferbloat monitor and a manual test each make a `load` gap, nothing else
    runs inside it, samples resume after;
  - monitor configurations, limits, intervals and packet costs.
- **`lagtrail-store`:** tests stored, listed, summed per day and deleted; a deleted monitor
  leaves its tests; the new gap reason.
- **`lagtrail-diagnosis`:**
  - the committed fixture is the builder's output, with documentation values only;
  - each scenario's findings and levels;
  - the thresholds' ladder, and a thin sample is never strong;
  - a scan plus a speed test answers the load branch;
  - value display.
- **App (`speed/tests.rs`), on the real path** (real prober, transfers on their threads, a
  loopback listener counting connections):
  - **without consent the listener sees no connection**; with it, it does; withdrawn, refused
    again;
  - **on a metered connection the listener sees nothing** unless the user confirms this test, and
    a monitor is refused even then;
  - consents, settings and tests stored; the daily limit refuses; the stored view's findings;
    the `load` pause sent and ended.
- **UI (`speed.test.tsx`):**
  - the consent card disables Start and opens M-Lab's policy;
  - accepting enables Start;
  - on a metered connection Start is disabled until "Run this one test anyway", which is sent
    as `allowMetered` and then cleared;
  - a refusal found at start shows the warning;
  - a finished test shows its grade, rates, findings and "Turn into a monitor".

**Lab** (Colima on macOS; container `s22-speedsrv` running `lab/servers/speedsrv.py`, shaped with
`tc`; the client ran on the Mac through the port forwarder; removed afterwards). Reference: the
shaped rate. One run of 10 s each way per line:

| Shaping (down / up)                        | Protocol | Download, client | Download, server `TCP_INFO` | Upload, reported               | Upload, client's own count |
| ------------------------------------------ | -------- | ---------------- | --------------------------- | ------------------------------ | -------------------------- |
| tbf 40 / 10 Mbit/s, deep FIFO (400/800 ms) | ndt7     | 38.3 (95.7 %)    | 38.3                        | 9.57 (95.7 %, server)          | 23.8 (buffered, not used)  |
| same                                       | HTTP ×4  | 38.4 (96.1 %)    | —                           | 9.52 (95.2 %, answered bodies) | —                          |
| htb + fq_codel 40 / 10 Mbit/s              | ndt7     | 35.8 (89.4 %)    | 35.8                        | 9.45 (94.5 %, server)          | 21.7 (buffered, not used)  |

- The server-side TCP round trip of the loaded connection showed the queue's effect: download
  20.7 ms with the FIFO against 8.2 ms with fq_codel, upload 76.9 ms against 16.6 ms.
- The A–F grade could not be checked end to end in this lab. Colima's port forwarder ends TCP on
  the Mac side and does not pass ICMP to the container, so the client's latency probes never
  cross the shaped queue. Running the Rust client inside Linux needs a Linux Rust toolchain in a
  container. That was not set up in this session (decision for the user, below). The grading
  itself is covered by the fake-network tests above.

**The app, once** (ad-hoc signed debug bundle, its own empty data folder, opened with `open -n`):

- Settings saved an own ndt7 server on loopback (the lab's `speedsrv.py` in a container).
- The Tools tab showed the consent card with Start disabled. After consent the test ran with its
  live phases and showed the rates, the grade, the latency table and the history entry.
- The database then held:
  - the consent and the settings in `kv`;
  - one `speed_test` row, with the 500 MB cap split between the directions;
  - one closed `load` gap.
- The app was quit by its PID and the container removed.

**Real internet:** see [Real-internet runs](#real-internet-runs).

## Real-internet runs

Kept to a minimum: the brief allowed a handful of short runs, and the figures stay on the
maintainer's machine. No figure of the real line appears here: rates are described relative to
references.

- **Cloudflare (HTTP option), 3 short runs**, each under its cap. Two came before §1a's check of
  the terms (the brief allowed a handful of runs; nothing is sent back to Cloudflare either
  way), one after it. Two behaviours were found and handled:
  - the endpoint refuses large bodies with a non-2xx status: the client reports that direction
    as failed with the status and still measures the other one;
  - on a fast line the download alone can reach the per-test cap: the cap is now split between
    the directions (§9).
- **macOS `networkQuality`, 2 runs**, as the reference for accuracy (R8) and RPM (§6).
- **M-Lab (ndt7): none.** The user decided against real M-Lab tests during development; it
  stays an optional open item (R8).
- **Local ndt7 reference server: not available.** Pulling M-Lab's `ndt-server` image was not
  allowed in this session. The image is also built for amd64 only, while the lab's Docker runs
  arm64. The lab's ndt7 server is `speedsrv.py`, written from the spec.

## Consequences

- Speed tests are local data. They are not part of S17's exports, S19's reports or bundles, or
  the anonymiser. Adding them later must extend the anonymiser: an M-Lab machine name encodes
  its site.
- **S20/S21**, whoever merges later, renumbers what overlaps:
  - migration 0004;
  - `FindingId::ALL`, `Fact::ALL`, `Next::ALL`;
  - the monitor kinds, locales and the registry lines.
- **S23/S24** read the metered state on Windows and Linux at run time. Until then it is unknown
  there, so a test is not blocked.

## Follow-ups and decisions for the user

1. **Randomized monitor times for M-Lab.** M-Lab asks automated clients for exponential intervals
   (mean 6 h, clamped to 36 min–15 h). The scheduler's grid is fixed; a random start offset per
   run would need a schedule change (ADR 019).
2. **RPM by the IETF method:** an optional macOS action running `networkQuality` (§6), or a
   responsiveness server the user trusts. Until then no RPM is shown.
3. **End-to-end lab test of the grade** needs a Linux Rust toolchain in a container (or a lab
   image with one), so the client runs behind the shaped queue. The lab's `speedsrv.py` and the
   shaping commands are ready.
4. **A latency chart** of the test's samples (the data is in the report) in the Tools tab.
5. **The default per-test cap (500 MB, split between the directions)** lets each direction run
   only about 2 s on a line above roughly 200 Mbit/s. A shorter test reads slow-start more, so
   it understates very fast lines a little. A higher default (or a cap that scales with the
   first second's rate) is the user's trade-off between data and accuracy.
6. **The speed monitor's value is the latency added**, so the Monitors charts show bufferbloat
   over time, not speed. The rates are in each sample's `meta` and in the speed test table. A
   speed-over-time chart would be a separate chart type.
7. **A monitor's own server** (`server` in its configuration, with the 1 h minimum interval) is
   accepted by the core but not offered in the editor: monitors use the Settings' server.
8. **The M-Lab path has not been checked against an independent ndt7 implementation.**
   Both servers it talked to here were written from the same reading of the spec (the loopback
   test server and `speedsrv.py`). Pulling M-Lab's reference `ndt-server` image was not allowed
   in this session, and it is amd64-only. **Open, optional:** one short real M-Lab run with the
   user's consent (M-Lab publishes the public address with the result), or a run against a
   reference ndt-server built for arm64.
