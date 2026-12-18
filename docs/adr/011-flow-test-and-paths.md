# ADR 011: Flow test, path sweeps and loss direction

- **Status:** accepted (S07, 2026-12-13)
- **Relates to:** DESIGN §7 D1–D6, §8.1, §8.4, §15, §18 R4; ADR 004 (TTL sweeps, rate limits);
  ADR 009 (probe engine, macOS same-flow TCP reuse); PLAN.md S07, S08, S10

## Context

S07 builds the measurements that diagnose flow-dependent loss on top of the S05 engine
(`Prober::run` with `source_port`, `ttl` and `late_window`): the flow test (D3) with statistics,
traceroute and MTR (D1, D2), the path of a dead flow (D4) and the loss direction (D5). DESIGN
§8.4 asks that ICMP rate limits and silent hops never count as loss, ADR 004 that TTL sweeps be
paced, and ADR 009 left one question open: on macOS a TCP flow (same ports and addresses)
cannot be reconnected reliably right after its RST close, so the flow test must either space
repeats on one flow by at least 1 s or not count a timeout that follows a recent probe on the
same flow.

## Decision

### Structure

- Three public modules in `lagtrail-probe`: `flow`, `trace` and `direction`. Each has a thin
  async driver and a **pure analysis layer** over plain observations (`flow::stats`,
  `trace::analysis`, `direction::analyze_rx`), so every rule is tested on synthetic data.
- The drivers are generic over `ProbeRunner`, a one-method trait that `Prober` implements. The
  unit tests run them against a simulated network (`src/sim.rs`: routers, silent hops, ICMP rate
  limits, dead flows dropped on the way out, on the way back or on this computer, an interface
  counter with background traffic) on tokio's paused clock. No packet is sent by these tests.
- The engine has one change (macOS ICMP reports, below). Results are enums and numbers without
  user-visible text; S08 and S10 translate them.

### Flow test (D3)

- A **flow** is one probe template (protocol, target, destination port) sent from one fixed
  source port (for ICMP echo, one echo identifier). A **group** is one template with N source
  ports. A group may spread its flows over several targets in turn (`FlowGroup::targets`): ICMP
  echo to several addresses, where a whole address that never answers shows up as dead flows,
  which is the "ICMP split into flows" of DESIGN §2 and §8.4. Defaults: 16 flows × 6 attempts = 96 packets per group, so two groups (UDP/53 as a DNS
  query and TCP/443) fit DESIGN §15's 100–200 packets per run. Limits: 64 flows per group, 16
  attempts per flow.
- UDP flows send DNS queries, because a plain UDP answer cannot be told from a late answer to the
  previous attempt (ADR 009); a DNS answer carries the query id.
- **Attempts** are classified as `answered` (`ok`, TCP RST, ICMP port unreachable: the flow
  reaches the target), `late` (answered after the timeout, DESIGN E4: the flow works),
  `lost` (timeout), `rejected` (another ICMP error) or `not_measured` (skipped, blocked, a local
  error, a watchdog stop). Only `lost` and `rejected` count as failures; `not_measured` attempts
  are left out.
- **Scheduling.** Each flow runs its attempts one after another, and every flow has its own source
  port within a protocol family (UDP and DNS share one). Two probes on one port at once would
  fail with `AddrInUse`. Flows run concurrently; the prober's packet budget paces them.
- **ADR 009's question: spacing.** Consecutive attempts on one flow are at least 1 s apart,
  measured from the **end** of one attempt to the start of the next (`FlowTestConfig::spacing`,
  minimum 1 s on every OS). ADR 009 measured that 0.7–1.5 s between connections made every
  connect on a reused flow fast. Spacing is deterministic and keeps every measurement. The
  alternative, discarding a timeout that follows a recent probe on the same flow, would discard
  exactly the attempts that make a flow "dead" and weaken the statistics. The cost is time: a
  dead flow takes about M × (timeout + late window + 1 s), 24 s with the defaults.

### Statistics

- **Flow verdict:** `alive` (every measured attempt answered), `dead` (every one failed),
  `mixed`, or `insufficient` (fewer than 3 measured attempts; ADR 004: one failure decides
  nothing).
- **Share of dead flows** = dead / flows with a verdict. **Consistency** = (alive + dead) /
  flows with a verdict.
- **p-value against random loss: an exact conditional test.** Under random loss every attempt
  fails independently with the same probability, so, given the number of failures in a group,
  every placement of them among the attempts is equally likely. The statistic is the number of
  dead flows. Its exact distribution is computed by dynamic programming over the flows (each flow
  with `m` attempts takes `k` failures in `C(m, k)` ways), and p is the chance of at least the
  observed number. Conditioning removes the unknown loss rate, so the test is valid for any loss
  rate and any small number of attempts.
  - Rejected: a chi-square test of homogeneity (expected counts around 2 per cell make the
    approximation unreliable) and a binomial test with the loss rate plugged in (the estimate
    is not the true rate; with 50 % dead flows the plug-in rate is inflated by the dead flows
    themselves).
- **Groups are never pooled.** The overall test is stratified: the dead counts of the groups are
  added and their null distributions convolved. A target that drops every flow of one protocol
  (ICMP blocked, §8.4) is `all_flows_dead` for that group and adds the same number to the
  observation and to every outcome of the null distribution, so it is not evidence of flow
  dependence.
- **Group verdict:** `no_loss`, `random_loss`, `flow_dependent` (p < 10⁻³), `all_flows_dead` or
  `inconclusive` (fewer than 4 flows with a verdict). The overall verdict counts the all-dead
  groups (`all_dead_groups`) and judges the rest: an ICMP group that is all dead next to a clean
  TCP group gives `no_loss`, not `random_loss`, so the decision tree (§8.2) does not go looking
  for random loss. The diagnosis (S10) grades evidence on the
  p-value itself (DESIGN §8.1 uses p < 10⁻⁶) and on `flow_dependent_groups`
  (`protocols_affected`).
- With 8 of 16 flows dead and 6 attempts, p = C(16, 8) / C(96, 48) ≈ 2·10⁻²⁴.
- **The share of dead flows has two sources of error.** The measurement adds little: a live
  flow is called dead only if all its attempts fail at random. But which flows a 5-tuple hash
  kills is itself random. With 16 flows and a hash that drops half, the true number of dead
  flows is Binomial(16, ½) and lies within 7–9 (40–60 %) only about 55 % of the time. The S07
  acceptance test therefore makes exactly half of the flows dead and checks the measurement.
  The S10 lab check of "40–60 %" needs either the lab's own count of hashed-out flows as the
  reference, or many more flows.

### Traceroute and MTR (D1, D2)

- **One fixed flow per sweep** (Paris-traceroute style): the same protocol, ports and echo
  identifier for every TTL and round, so load balancers keep it on one path. A flow without a
  source port gets a free one.
- **One probe at a time per sweep**, because every TTL uses the same source port.
- **Paced per TTL** by a shared `HopPacer`: at most one probe per TTL per interval, across every
  sweep that shares the pacer. The default interval is 1 s and the minimum is 250 ms, so a hop
  gets at most a few probes per second (ADR 004 note 3: Linux allows a burst of 6 ICMP errors,
  then 1 per second). The key is the TTL, not the router address, because the address is not
  known before the probe is sent.
- **Rounds.** The first round discovers the path. It stops at the destination, at an ICMP
  unreachable, or after 5 TTLs in a row without an answer. Later rounds go up to the destination,
  or two TTLs past the last answer. A round stops at the first answer from the destination, so a
  TCP sweep connects at most once per round. The pacer keeps those connects at least 1 s apart
  (ADR 009).
- Timeout 1 s and late window 0.5 s per probe. A silent hop costs 1.5 s per round; a late
  answer is an answer.
- `traceroute` runs 3 rounds; `mtr` runs any number and reports the path after every round.

### Hop classification (§8.4)

Each hop is classified by `trace::analysis::analyze`:

| Verdict        | Rule                                                                                                                  |
| -------------- | --------------------------------------------------------------------------------------------------------------------- |
| `responding`   | every probe answered                                                                                                  |
| `silent`       | never answered, while a later hop did: **unknown, not loss**                                                          |
| `rate_limited` | some answers missing, but a later hop answers at least 20 points more often: the router limits its ICMP, **not loss** |
| `lossy`        | some answers missing, and no later hop answers clearly more often: the loss carries on                                |
| `destination`  | the destination; its missing answers are the path's **real loss**                                                     |
| `inconclusive` | the last answering hop of a path that does not reach the destination, with answers missing                            |
| `beyond_reach` | past the last answer of a path that does not reach the destination: unknown                                           |

- `loss_from_ttl` is the lowest hop of the unbroken run of lossy (or silent) hops that ends at a
  lossy destination.
- The alternating pattern (at least 75 % of consecutive samples differ, at least 4 samples) is
  reported per hop as supporting evidence. The verdict does not depend on it, because a token
  bucket refilled at 1/s gives runs rather than strict alternation.
- Several routers answering one TTL of one flow are listed in `multipath_ttls`.

### Dead-flow path (D4) and multipath (D6)

- `dead_flow_path` sweeps a dead flow and a **live control flow** of the same group side by side,
  sharing the pacer. Without the control, a dead flow that "ends at hop k" could not be told from
  hops that never answer anyone. The comparison reports:
  - `stops_after`: a hop past the dead flow's last answer answers on the live flow, but the dead
    flow never gets past it (silent hops of the live path are not counted);
  - `reaches_last_hop`: the dead flow gets answers from the last hop before the destination that
    answers on the live flow;
  - `dead_reaches_destination`;
  - `divergent_ttls`.
- D6 is a pure function, `trace::multipath`. It compares each flow's most frequent responder per
  TTL across sweeps of different flows to one destination. A TTL answered by different routers
  for different flows is ECMP or link aggregation. S07 does not run extra sweeps for it; the
  suite (S08) decides when it pays for them.

### Loss direction (D5)

- **What the counters can show.** If the dead flows' answers reach the network interface and
  are lost on this computer, the receive counter grows as it does for live flows. If they never
  arrive, it grows only by the background traffic. Beyond this computer the counters cannot
  tell a lost request from a lost reply, so the verdicts are named after what is observed:
  `replies_reach_interface` and `no_replies_reach_interface`.
- **Method.** Windows of equal length, `idle`, `dead` and `good`, in rotating order over 3
  cycles. Each window is 5 rounds of 400 ms, and each round sends one probe on up to 8 flows
  (18 s and 240 probes with the defaults). TCP flows stretch the round to 1 s + timeout
  (ADR 009). The counter is read at the start and end of each window.
- **Analysis.** The idle windows give the baseline (median) and the noise: the larger of
  1.4826 × MAD and half the range, at least 1. The answers the good probes actually saw
  calibrate the growth per reply. The expected growth of a dead window, if its answers
  arrived, is that per-reply growth × the probes sent.
  - Ratio of the observed dead growth to the expected growth: ≥ 0.6 means the replies reach
    the interface; ≤ 0.25 means nothing reaches it.
  - The verdict is `inconclusive` when the expected difference is smaller than 4 × noise, when
    the good flows got no answers, when the counter did not move for answers it should have
    seen, when more than 25 % of the dead probes were answered, or when the ratio falls in
    between.
- **Counters.** The library takes them through the `RxCounter` trait, so it does not depend on
  `lagtrail-platform`. The app and the CLI (S08) pass S06's interface counters, read-only.
  Packets are used where the OS gives them (macOS); Windows and Linux get only bytes from
  `netdev`, which works the same way with more noise. `lagtrail-platform` is a
  dev-dependency for the `paths` example only.
- **Direction** (`infer_direction`) combines the counters with the dead-flow path:

  | Counters                      | Path                                                      | Direction                    |
  | ----------------------------- | --------------------------------------------------------- | ---------------------------- |
  | replies reach the interface   | —                                                         | `on_this_computer`           |
  | nothing reaches the interface | the dead flow stops after hop k                           | `path_ends_after { ttl: k }` |
  | nothing reaches the interface | the dead flow reaches the last hop before the destination | `replies_lost`               |
  | nothing reaches the interface | neither, or no path                                       | `before_this_computer`       |
  | inconclusive                  | —                                                         | `undetermined`               |

  Everything past `on_this_computer` is circumstantial (DESIGN §8.3):
  - `replies_lost` also covers a destination that ignores the flow.
  - `path_ends_after` can also mean that the ICMP answers about the dead flow are lost on the way
    back. A NAT router translates ICMP errors by the quoted inner header, so a device that drops
    the flow's return traffic may drop those too.

### One engine change: the macOS ICMP report wins over the socket error

The first real run showed every hop of a UDP (DNS) sweep as `error(host_unreachable)` without a
sender, so the path "ended" at hop 1. On macOS 27 a TTL-limited connected UDP socket, and a
connecting TCP socket, get the Time Exceeded as a socket error (`EHOSTUNREACH`), and that error
usually arrives before the per-process ICMP listener (ADR 004) reports the same message with its
type, code and sender. The probes therefore wait for the listener's report after a socket error
that an ICMP error can cause. The wait is at most 100 ms, never past the probe's hard deadline,
and only when a listener is registered (macOS). If the report arrives, it is used. TCP RST and
other OSes are not delayed. The S02 spike (ADR 004) saw macOS TCP traceroute connects "only time
out"; S07 saw them fail with `EHOSTUNREACH` on the same macOS version. The cause of the
difference was not determined (ADR 004 note 7).

**Known limit.** If the listener's report misses the 100 ms grace, the probe keeps the socket
error. A sweep then takes it for an unreachable without a sender, ends the round at that TTL and
probes no further in later rounds. The second real run did not show this.

### Check on a real connection

`cargo run -p lagtrail-probe --example paths` runs the flow test (DNS/UDP 53 and TCP 443 to
1.1.1.1, ICMP echo spread over 1.1.1.1, 8.8.8.8 and 9.9.9.9; 12 flows × 6 attempts each), a
traceroute over a DNS flow and an
ICMP flow, a 10-round MTR, and either the dead-flow path and loss direction or, without dead
flows, a counter calibration on two sets of live flows. It prints only verdicts and counts.

Three runs on the maintainer's connection (2026-12-13, macOS 27, Wi-Fi). No addresses are
recorded anywhere.

- **Flow test:** every group was `no_loss` in all three runs: 36 of 36 flows alive, 216 of 216
  attempts answered, nothing late or unmeasured. In the third run the ICMP flows were spread
  over three addresses. No false alarm.
- **Paths:**
  - The ICMP traceroute reached its destination in 7 hops with every hop responding (all runs).
  - The DNS traceroute and MTR ended at hop 1 in the first run, which exposed the engine
    problem above. After the change they reached the destination in 8 hops.
  - In the second and third runs, the 10-round DNS MTR showed 0 % destination loss. It
    reported one silent hop and one rate-limited hop (alternating in the second run). Neither
    counted as loss.
  - The watchdog never fired.
- **Counters (calibration on two sets of six live DNS flows, 30 answers per window):**
  - In the first run the background noise was about 6 packets per 2-second window. One set
    moved the counter by 55 packets above the baseline and the other by 34: about 1.8 and 1.1
    packets per answer.
  - Two equivalent sets thus gave a ratio of about 0.62, barely above `REACH_RATIO`. The
    thresholds are unvalidated on real data until the lab (R4, S10).
  - In the second and third runs the noise was about 73 and 102 packets per window. A
    dead-flow measurement with that much noise would end `inconclusive(too_noisy)`, which is
    what the code returns instead of guessing; neither run measured dead flows.

## Consequences

- S08 (done, ADR 013) puts the flow test, traceroute and MTR into the "Quick scan" suite and maps the enums to
  `.ftl` messages. The flow test with defaults takes about 25 s when some flows are dead; the
  suite budget (≤ 3 min) allows it.
- S10 turns `FlowStats`, `PathAnalysis`, `PathComparison` and `LossDirection` into findings with
  evidence levels. Rate-limited and silent hops are already classified as "not loss".
- The lab check in S10 needs the reference count of hashed-out flows (see "Statistics"). The
  return-drop scenario is expected to give `no_replies_reach_interface` and, with the dead-flow
  path, `replies_lost`, as the simulated network does in the unit tests.
- **Windows:** ICMP echo cannot set the echo identifier through `IcmpSendEcho2` (ADR 009), so an
  ICMP group there is not a set of distinct flows. The suite should leave ICMP groups out of the
  flow test on Windows until S23.
- **Linux and Windows:** loss direction uses byte counters and will more often be inconclusive
  on a busy interface.
- R4 (DESIGN §18) is implemented with a passive baseline, repetition and a noise check. It is
  validated only on synthetic data here, and in the lab in S10.
