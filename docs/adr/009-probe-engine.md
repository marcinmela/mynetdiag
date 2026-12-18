# ADR 009: Probe engine: results, packet budget, timeouts and late replies

- **Status:** accepted (S05, 2026-12-12)
- **Relates to:** DESIGN §4.3, §5.2, §5.3, §15; ADR 004 (per-OS probe mechanisms); PLAN.md S05

## Context

S05 turns the S02 spike into the probes the core will use: ICMP echo, UDP, TCP connect and DNS,
each from a fixed source port when asked and with an optional TTL. DESIGN §5.3 asks for a hard
timeout and a cancellation token in every probe, a watchdog, a global packets-per-second limit,
the statuses `ok / timeout / error(code) / skipped(reason) / blocked(permission)`, and the
monotonic clock for measurements. The flow test (S07) sends many probes from the same source
port, so an answer that arrives late must never be taken for the answer to the next probe.

## Decision

### Result model

- `ProbeSpec` (target, protocol, source port, TTL, `timeout`, `late_window`) and `ProbeResult`
  live in `lagtrail-probe`. The core will reuse them; nothing needed moving to
  `lagtrail-core`.
- Statuses, error codes, skip reasons, permissions and ICMP details are **enums, not text**, and
  serialize with stable `snake_case` names (`{"status":"error","detail":{"code":"port_unreachable"}}`).
  The UI and the CLI translate them, so the crate has no `.ftl` messages.
- `rtt`, `queued` and `elapsed` are measured with `tokio::time::Instant` (monotonic);
  `started_at` is the only wall-clock value.
- ICMP errors are reported in ICMPv4 numbering (`IcmpReport`), with how they were attributed
  (quoted header, error queue, IP Helper, Winsock). Linux translates ICMPv6 errors from the error
  queue into the same numbers.

### One engine object instead of globals

`Prober` owns the packet budget, the watchdog and (macOS) the ICMP listener. A process-wide
`static` listener would bind its reader task to whichever `tokio` runtime used it first and die
with it (each `#[tokio::test]` has its own runtime). The caller creates one prober per runtime and
shares it (`Prober` is a cheap `Clone`).

### Packet budget

- Every probe sends exactly one packet and takes it from the budget **before** opening its
  socket. Waiting for the budget is cancellable and not counted in the probe's timeout. Kernel
  retransmissions (a TCP SYN within a long timeout) are not counted.
- The limiter enforces two rules: GCRA pacing (bursts of up to `burst`, then one packet every
  `1 s / packets_per_second`) and a **hard cap**: no half-open one-second window ever holds more
  than `packets_per_second` packets. Pacing alone would allow `per_second + burst − 1` in a window
  that starts with a full burst; the cap makes "never exceeds the budget" exact.
- Waiters are served in order (a fair `tokio` mutex is held across the wait), and a cancelled
  waiter takes nothing.
- Default: 100 packets per second, bursts of 10 (a flow test of 100–200 packets takes one to two
  seconds, DESIGN §15).

### Timeouts, late answers, cancellation and the watchdog

- `timeout` runs from the moment the packet leaves. An answer up to then is `ok`. An answer
  between `timeout` and `timeout + late_window` is recorded in `late` (its round-trip time), with
  status `timeout`; the probe stops as soon as it arrives. `late_window` defaults to zero.
- Answers are matched strictly: DNS by id **and** question, ICMP echo by identifier and
  sequence number (unique per process), Linux error-queue entries by the quoted payload. Anything
  on the same flow that belongs to an earlier probe is counted in `stale_replies` and ignored.
- Cancellation returns `skipped(cancelled)` at once, whether the probe is queued or in flight.
- The watchdog registers every probe with its deadline (`timeout + late_window + grace`, grace
  500 ms). The engine stops a probe that overruns it, returns `timeout` with `watchdog_fired`,
  counts it and broadcasts `WatchdogEvent::Overrun`. `Watchdog::overdue()` lists registered work
  past its deadline, which also covers blocking calls that outlive their probe (Windows).

### Per-OS details beyond ADR 004

- **No new `unsafe` on macOS and Linux.** `tokio` 1.54 deprecates `AsyncFd::new`, and its
  replacement is `unsafe`. The ICMP datagram sockets are wrapped in `tokio::net::UdpSocket`
  instead: it only registers the descriptor and issues plain datagram calls, which is all an ICMP
  datagram socket needs.
- **macOS:** the shared listener socket also sends echo requests; the TTL is a property of that
  socket, so it is set and the packet sent under one lock. The spike's parser does not keep the
  Time Exceeded code, so it is reported as 0.
- **Linux:** one ping socket per probe; `source_port` binds it to that echo identifier; EACCES or
  EPERM on opening it is `blocked(icmp_socket)`.
- **Windows:** `IcmpSendEcho2` runs on a blocking thread with the probe's hard limit as the API
  timeout; it cannot be interrupted, so cancellation returns at once and the watchdog tracks the
  thread until it ends. `source_port` (the echo identifier) cannot be set through this API and is
  ignored. The Winsock ICMP error options are enabled only if this Windows accepts them (checked
  once); their delivery is still unverified (R1 stays open).
- ICMP echo over IPv6 is `skipped(unsupported)` for now. UDP, TCP and DNS work over IPv6.

### TCP: the source port is free at once, the flow is not (macOS, added 2026-12-13)

Found while fixing a flaky test. Closing with RST frees the source port: a new socket binds it
again at once, without `SO_REUSEADDR`. But on macOS, connecting the **same flow** again (same
source port, destination address and destination port) right after an RST close is not
reliable:

- On loopback, the second connection on a flow completes at once. From the third on, the first
  SYN usually goes unanswered, and the connect completes only after one or two SYN
  retransmissions (60–350 ms). On a loaded CI runner it timed out after 2 s. With a 50 ms
  timeout, the third connection timed out in 20 of 20 runs. With 700 ms or more between
  connections, or with a new destination port for each connection, every connect completed at
  once.
- The likely cause is macOS's RST rate limiting (`net.inet.tcp.rst_rlc_enable` is 1 by default).
  On a reused flow, the closing RST reached the server only for the first connection (7 of 7
  later RSTs were missing). With a new destination port each time, every RST arrived (8 of 8).
  The peer still holds the old connection, and the next SYN on that flow runs into it.
- Against a public host on port 443 (one run of 8 connections, 50 ms apart), the same flow timed
  out three times in a row after five fast connects. With 1.5 s between connections, or with a
  new source port each time, all 8 were fast. This is probably the cause of note 6 in ADR 004.
- Linux and Windows were not measured; their CI runs have not shown it.

The probe stays as it is. It cannot make the peer drop the old connection, and `SO_REUSEADDR`
would not help, because the local bind already succeeds. Consequences:

- Callers that repeat a TCP probe on the same flow (the S07 flow test) must space those probes
  by at least 1 s on macOS, or must not count a timeout that follows a recent probe on the same
  flow as a verdict. S07 decides which. The engine does not pace per flow. (S07 chose spacing:
  at least 1 s from the end of one attempt to the start of the next, on every OS; see ADR 011.)
- Tests that reuse a source port send each connection to a new destination port.

### The spike's parser

`examples/capabilities/packet.rs` moved to `src/packet.rs` (public module `packet`) with its
tests; the spike imports it from the library, so there is one copy.

## Consequences

- S07 (traceroute, flow test) builds sweeps and statistics on `Prober::run` with `ttl`,
  `source_port` and `late_window`; S08 maps the statuses to `.ftl` messages (done, ADR 013).
- The acceptance tests run without a network: probes against loopback servers and against
  TEST-NET-1 (`192.0.2.1`), which nobody answers. The 1000-probe budget test checks the limiter's
  grant times over every one-second window.
- Hosted CI runners drop ICMP and Ubuntu blocks ping sockets, so ICMP tests accept `blocked` on
  Linux; Windows ICMP and Winsock paths still need a run on a real Windows 11 machine (S23).
