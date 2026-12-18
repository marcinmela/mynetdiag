# ADR 018: Tools tab

- **Status:** accepted (S14, 2026-12-13)
- **Relates to:** DESIGN §4.3 (libraries), §7 H (manual tools), §7 F5 (HTTP timings), §10.1
  (monitor types), §15 (external services); ADR 004 (probes), ADR 009 (probe engine), ADR 011
  (traceroute and MTR), ADR 013 (public address and AS), ADR 015 (bridge and shell); PLAN.md S14

## Context

The Tools tab gives the user the classic manual tools on top of the probe engine: ping,
traceroute and MTR, a DNS query with a choice of server and protocol, a TCP port check, an HTTP
request with a timing breakdown, and "who is answering me". Each tool must be stoppable, have a
time limit, and let its results be copied. A "turn into a monitor" button saves the tool's
settings as a monitor, which S15 schedules later.

Three of these had no engine support:

- the DNS probe (ADR 009) keeps only what a diagnosis needs (rcode, flags, addresses, TXT) and
  runs over UDP only;
- nothing could make an HTTP request;
- probe targets are addresses, but people type host names.

S14 ran in parallel with S12, S13 and S15, so shared types and files had to stay as they were.

## Decisions

### 1. One run model for every tool

- `tools_start(request) → id`, `tools_stop(id)`, `tools_run(id)`, `tools_runs()`. The
  `toolUpdated { runId, finished }` event announces a change, and the UI then reads the run. A
  window that reloads finds the runs still measuring with `tools_runs`.
- A request is one variant of `ToolRequest` (`{"tool": "ping", …}`), checked against fixed limits
  before it starts. For example, ping sends 1–3600 probes at least 200 ms apart, and a timeout is
  at most 10 s (HTTP: 60 s). A wrong field fails with `tools-invalid-request` and names the field.
- **Stop.** Every run has a `CancellationToken`. Probes end at once when it fires (ADR 009), and
  the run keeps what it measured: state `stopped`.
- **Time limit.** Every run also has a time limit computed from its settings. Examples: count ×
  interval + timeout + 10 s for ping, and hops × (timeout + late window) per round for MTR. Nothing
  runs longer than 3 h. When the limit passes, the run is cancelled and given 5 s to return what
  it has: state `timeLimit`. A run whose task dies is marked `failed` (`interrupted`) by a guard,
  as scans are.
- At most 4 runs measure at once (`tools-busy` otherwise). The last 20 runs are kept, **in memory
  only**: tool results are not written to the database.
- Every tool runs on the engine thread with the shared prober (ADR 015 §1). Tools, scans and later
  monitors therefore share one packet budget.

### 2. Reuse what exists

- **Ping:** ICMP echo through the prober. A probe leaves every interval and does not wait for the
  previous answer, as `ping` does. Late answers count as late, not lost, and blocked or skipped
  probes count as not measured (DESIGN §5.3).
- **Traceroute and MTR:** S07's `trace::mtr` over one fixed flow (ICMP, UDP or TCP), with its
  per-hop pacing and hop verdicts (ADR 011). The UI gets an update after every round. One round
  gives a traceroute; more rounds give MTR.
- **TCP port:** TCP connect probes, at least 1 s apart. Open, closed (refused) and filtered (no
  answer) are told apart.
- **Who is answering me:** `fingerprint::lookup_public` (ADR 013): `whoami.cloudflare` at 1.1.1.1,
  then Team Cymru. These are the external services DESIGN §15 already lists.

### 3. New engine code in new files of `lagtrail-probe`

The probe crate's public types (`ProbeKind`, `DnsAnswer`, …) are **unchanged**. A new
`ProbeKind` variant or `DnsAnswer` field would break every exhaustive `match` and struct literal
in the other sessions' code after the merge. So:

- **`dig`**: a DNS query over **UDP or TCP** (RFC 7766, length-prefixed) that keeps every record
  of the answer, authority and additional sections as zone-file text. It also returns the header
  flags. It takes its packet from the prober's budget, has a hard timeout, ignores datagrams with
  another id or question, and stops when cancelled. The server may carry a port (`192.0.2.53:5353`,
  `[2001:db8::53]:53`). A PTR query of an address asks its reverse name.
- **`http_timing`**: one HTTP/1.1 request with the phases of DESIGN §4.3 and §7 F5. The phases
  are DNS (the system resolver, as a browser does), TCP connect, TLS handshake, first byte and
  body.
  - It uses `hyper`'s HTTP/1.1 client over our own TCP and TLS streams. A thin wrapper marks the
    first write of the request and the first read of the answer, so "first byte" is exact.
  - It is one request, without redirects: a `3xx` is shown with its `Location`. It sends
    `Connection: close`, reads at most 1 MiB of body, and has one time limit for all phases. The
    connect takes one packet from the budget.
  - Errors keep the phase they happened in: invalid URL, timeout, name not resolved, refused,
    unreachable, reset, certificate, TLS, protocol, blocked.
  - **TLS:** `rustls` with the `ring` provider, plus `rustls-platform-verifier`, so the system's
    trust store decides, as in a browser. A corporate root the system trusts is trusted here too.
    `ring` needs no CMake or NASM on the CI runners. It has no post-quantum key exchange (rustls
    marks its provider deprecated for that reason), which does not matter for timing a handshake;
    `aws-lc-rs` can replace it later.
  - **Threads:** the system's certificate verifier may block (macOS can check revocation over
    the network). A blocked engine thread would distort every other probe's timing. So the app
    runs each HTTP request on a blocking thread with its own small runtime. The packet budget is
    still shared, because it is the prober's limiter.
- _Rejected:_
  - `reqwest`: it does not expose its phases (DESIGN §4.3).
  - A hand-written HTTP/1.1 parser: hyper is already in the dependency tree through Tauri.
  - `webpki-roots`: a bundled root list would reject a corporate TLS proxy that the system and
    the browser accept, and the tool would then disagree with what the user sees.

**Overlap with S15.** S15, in parallel, added `lagtrail_probe::http`: a hand-written HTTP/1.1
GET for the HTTP monitor, with Mozilla's roots (`webpki-roots`). S14's module is named
`http_timing` so the two branches do not collide. Two HTTP clients with different trust stores
should not both stay. Merging them, and choosing the trust store, is an open decision.

**DNS protocols:** UDP and TCP now. DoT, DoH and DoQ are in PLAN.md's extended DNS work (S21,
DESIGN §7 E2). The `protocol` field leaves room for them.

### 4. Host names

Ping, traceroute, TCP and the DNS server accept a host name. The system resolver turns it into an
address, with a 5 s limit, and the tool prefers IPv4. ICMP echo over IPv6 is not supported yet
(ADR 004), so ping, and traceroute over ICMP, fail on an IPv6-only target with a clear message
(`ipv6NotSupported`) instead of measuring nothing. The address used is shown and copied next to
the name.

### 5. "Turn into a monitor" writes one paused row in the monitors' format

- `tools_save_monitor(request, intervalMs?)` inserts into the existing `monitor` table (migration
  0001). The row is written as S15's `MonitorConfig` reads it, so the scheduler can run it:
  - `kind` and `config` use S15's tag and camelCase fields: `icmp`, `tcp`, `dns`, `http`, `mtr`,
    `publicIp`.
  - The tool's session settings become a monitor's cycle: one echo request per cycle, and one MTR
    round over ICMP per cycle. A timeout is capped at the monitors' 30 s.
  - `interval_ms` defaults to DESIGN §10.1 (5 s, 10 s, 10 s, 60 s, 30 s, 1 h).
- A request that a monitor cannot repeat as it is gets refused with `tools-monitor-unsupported`
  and the reason. These are DNS over TCP, a DNS server with a port or a host name, MTR over UDP or
  TCP, and HEAD. It is not saved as something else.
- The row is saved **paused** (`enabled = 0`). Turning a monitor on is where S15 checks the
  monitors' packet budget (DESIGN §10.2), and this insert must not go around that check. Until
  S16's Monitors tab exists, a paused monitor can be neither seen nor turned on.
- The query lives in `commands/tools/monitor.rs` through `Store::connection()`, not in a new store
  module. S15 owns the monitors' store API. Once both are merged, this should use S15's types and
  `create_monitor`.
- No migration.

### 6. UI

- Six sub-tabs under Tools. Each tool has the same frame (`ToolFrame`): a form, Start/Stop, the
  run's state and time limit, its result, **Copy results** and **Turn into a monitor**.
- A Zustand store keeps each tool's form and current run, so leaving the tab and coming back keeps
  both. TanStack Query reads runs. On `toolUpdated`, a read still in flight is cancelled before the
  refetch; otherwise TanStack folds the refetch into a first read that has not returned yet, and a
  quick DNS or HTTP run would stay "running". A 2 s poll while a run measures is a safety net.
- **Copy:** plain text in the UI's language (`format.ts`, `copyText`). It holds the target as
  typed, the address used, each sample or hop and the summary, and is copied with the Clipboard
  API from the button's click. It contains what the run measured, addresses included: the user
  decides where to paste it. Tests, fixtures and docs use documentation addresses only.
- HTTP phases are a stacked bar (`Progress` sections) and a table. MTR is a table with the hop
  verdicts of ADR 011, so a silent or rate-limited router is not shown as loss.
- Texts in `locales/{en,pl}/tools.ftl`. The tab's own error codes (`tools-invalid-request`,
  `tools-busy`) are translated in the tab, so `errors.ts` and `shell.ftl` are unchanged.

## Consequences

- The tools share the scans' packet budget and engine, so a tool running during a scan slows
  neither beyond that budget. HTTP and DNS over TCP use ordinary sockets, but still take their
  packet from the budget.
- New dependencies of `lagtrail-probe`: `hyper` (client, http1), `hyper-util`, `http`,
  `http-body-util`, `rustls` (ring), `tokio-rustls` and `rustls-platform-verifier`. The first four
  were already in the tree through Tauri.
- Saved monitors are paused. They cannot be seen, turned on or deleted until S16's Monitors tab
  exists, and repeated clicks save duplicate rows.
- Not in S14, though DESIGN §7 H lists them: speed test (S22), Wi-Fi scan (S20) and subnet
  calculator. Also left for later: a per-hop sparkline in MTR, a choice of IPv4 or IPv6 for a
  name, and DoT, DoH and DoQ.

## Verification

- `lagtrail-probe`: `dig` over UDP (stale datagram skipped, MX record text) and TCP against
  loopback servers, refused and silent servers, and cancellation. `http_timing` against loopback
  servers: every phase timed, 301 with `Location`, body cut at the limit, timeout in the request
  phase, cancel, refused connect, non-HTTP answer, and a server that does not speak TLS.
- App (`commands/tools/tests.rs`), on a fake network in paused time with documentation addresses:
  - ping counts losses and keeps one probe per interval, and a stopped ping keeps its samples;
  - TCP reports refused connects;
  - MTR reports after every round;
  - "who is answering me" finds AS64496;
  - the registry stops runs, enforces the time limit, records failures, survives a panicking
    task and limits concurrent runs;
  - on the real engine against loopback: the TCP, DNS-over-TCP and HTTP tools end `completed`, and
    ping of an IPv6 address fails as `ipv6NotSupported`;
  - monitor rows: the mapping to S15's format, refusals, a paused row with the default and a
    custom interval.
- UI (`tabs/tools/tools.test.tsx`), on the fake backend:
  - ping: start, live results, stop, copy text and save as a monitor;
  - refused requests and resolution failures;
  - resync after a reload;
  - MTR hop table, DNS records with the system server offered, HTTP phases and a TLS failure,
    "who is answering me";
  - Polish texts;
  - the in-flight refetch case above. The test fails without the fix.
- **Live check** of the ad-hoc signed bundle on macOS, after the merge:
  - ping at a 200 ms interval: 20 of 20 answered, so overlapping echo requests do not take each
    other's replies;
  - Stop ends ping, MTR (after round 3 of 60) and HTTP (in the connect phase, to an unroutable
    documentation address) at once;
  - Copy puts the run's text, in Polish, on the clipboard from the real web view;
  - the HTTP breakdown and TLS details of a real request are shown.
- The live check found two display faults, fixed afterwards: long hop verdicts were cut off in
  their badges, and an HTTP request stopped by the user was shown as a failure.
