# ADR 014: Diagnostic engine v1

- **Status:** accepted (S10, 2026-12-13)
- **Relates to:** DESIGN §2, §8 (8.1–8.5), §16; ADR 001 (translations), ADR 008 (dependencies),
  ADR 011 (flow test, paths, loss direction), ADR 012 (fault lab), ADR 013 (Quick scan);
  PLAN.md S10, S11, S13

## Context

S05–S08 measure; nothing yet concludes. S10 turns a `ScanReport` (ADR 013) into findings with
an evidence level (DESIGN §8.3), the path segments they blame or clear (§8.1), the evidence behind
each one ("Why do we think so?") and what to do next. It applies the §8.4 safeguards against
false alarms and the §8.2 decision tree without experiments, and `lagtrail scan` prints the
findings (milestone M1).

PLAN.md leaves the rule format open ("YAML or a DSL in Rust") and asks for a hand-written
fixture of the original session and for the fault-lab scenarios of S09 to give the expected
findings.

## Decisions

### 1. Two pure layers in `lagtrail-diagnosis`

`diagnose(&ScanReport) -> Diagnosis`, with no I/O and no text:

1. **Facts** (`facts::extract`). They are a flat map from `Fact` (51 names) to a typed `Value`:
   flag, count, share, p-value, hop or ratio. Each value carries the index of the report step it
   came from. Extraction is the only code that knows the report's layout.
2. **Rules** (`rules::RULES`, evaluated by `engine::evaluate`) over the facts. A rule test needs
   only a handful of facts.

Rules for future suites need only new facts.

- **A fact that was not measured is absent, never zero.** Every numeric condition is false on a
  missing fact, so a skipped step (the Local Network permission, no dead flows, a time limit) is
  never evidence (DESIGN §5.3). A unit test checks that empty facts produce no finding.
- The crate depends on `lagtrail-core` (the report), `lagtrail-probe` and
  `lagtrail-platform` (the types in the report) and `serde`. Nothing new in `Cargo.lock` besides
  the workspace's own crates.

### 2. The rule format: a Rust DSL

A rule is a `static` value. It mirrors the YAML pseudocode of DESIGN §8.1:

```rust
Rule {
    finding: FlowDependentLoss,
    when: &[True(FlowDependent), AtLeast(FlowDead, 1.0), Between(FlowDeadShare, 0.15, 0.85),
            AtLeast(FlowConsistency, 0.9), AtLeast(FlowProtocols, 2.0),
            Below(FlowPValue, 1e-6), AtLeast(FlowFlows, 16.0),
            NotTrue(DirectionOnThisComputer)],
    level: Certain,
    suspects: &[RouterWanNat, Isp],
    cleared: &[Services],            // DNS is a symptom
    next: &[BypassRouter, RestartRouter, ContactIsp],
    show: &[FlowLoss, SystemDnsLoss], // extra lines for "Why do we think so?"
}
```

- **Conditions:**
  - `True`, `False`, `NotTrue` (missing or false);
  - `AtLeast`, `AtMost`, `Below`, `Between`;
  - `Found(finding)`: a later rule builds on an earlier finding, e.g. the loss direction on the
    flow-dependent loss;
  - `NoProblem`: for the healthy verdict.
- **Ladders.** Rules are tried in table order, and for each finding the first rule that holds
  wins. The rules of one finding therefore run from the strongest level down. A unit test checks
  that a later rule is never stronger, and that `Found` only points backwards.
- **Why not YAML:**
  - It would add a parser dependency (ADR 008), and `serde_yaml` is unmaintained.
  - Fact and finding names would be checked only when a file loads, not when the code compiles.
  - The Fluent ids must stay literal for `i18n check` (ADR 001), so a Rust `match` maps the
    enums to messages either way.
- **Why not plain `if`/`else`:** the rules would stop being data. The table serializes (a test
  checks it), so the app can show or export the rules. It could also load them from a file
  later without changing the engine.

### 3. Evidence levels (DESIGN §8.3)

- `certain`, `strong`, `circumstantial` and `cannot_determine`. Each finding also has a kind:
  - `problem` and `location` (where, or in which direction, the problem sits);
  - `warning` (about the measurement);
  - `note` (an observation that is **not** a fault, kept so nobody reads it as one);
  - `healthy`.
- **Flow-dependent loss.** The ladder is the §8.1 criteria:
  - **certain:** all of them, plus at least 16 flows with a verdict;
  - **strong:** p < 10⁻⁶ alone (one protocol, fewer flows, or a share of dead flows outside
    15–85 %);
  - **circumstantial:** only the flow test's own threshold, p < 10⁻³ (ADR 011).

  It is graded on the p-value itself, as ADR 011 left it.

- **Caps.** A probe the watchdog had to stop (`watchdog_fired`), or a run that hit its time limit
  or was cancelled (`run_incomplete`), caps later problems and locations at `strong`.
  `cannot_determine` stays what it is.
- **Sample too small (§8.4).** Thresholds sit in the rules themselves:
  - 16 flows for "certain";
  - for gateway loss, 10 pings, of which at least 3 lost for circumstantial and 5 for strong;
  - 3 measured queries for a DNS server.

  The level is never raised on thin evidence.

### 4. The decision tree (§8.2) without experiments

The engine walks eight stages in order. Every finding belongs to one stage. A finding that
`stops` ends the walk after its stage, because later tests could only repeat it:

| Stage       | Findings                                                                                                                                                                                                                                                                      | Stops                           |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| Run         | `run_invalidated`, `no_measurements`, `run_incomplete`, `watchdog_fired`                                                                                                                                                                                                      | invalidated, nothing measured   |
| Permissions | `local_network_blocked`, `probes_blocked`                                                                                                                                                                                                                                     | —                               |
| Local       | `no_connection`, `through_vpn`                                                                                                                                                                                                                                                | no connection                   |
| Gateway     | `gateway_unreachable`, `gateway_loss`, `gateway_ignores_ping`                                                                                                                                                                                                                 | router and internet both silent |
| Internet    | `internet_unreachable` (inside the ISP when a hop beyond the router answers, else router WAN or ISP), `traffic_restricted`, `icmp_filtered`                                                                                                                                   | internet unreachable            |
| Loss        | `flow_dependent_loss`, its location (`loss_on_this_computer`, `replies_lost`, `path_ends_after_hop`, `loss_before_this_computer`, `direction_undetermined`, `router_or_isp`), `icmp_split_into_flows`, `random_loss`, `loss_starts_at_hop`, `hop_rate_limited`, `silent_hops` | —                               |
| DNS         | `system_dns_failing`, `one_dns_server_failing`, `dns_blocked`, `dns_intercepted`                                                                                                                                                                                              | —                               |
| Verdict     | `no_problem_found`                                                                                                                                                                                                                                                            | —                               |

The main finding is the first problem in this order. If there is none, it is the healthy
verdict.

**Not evaluated, because the Quick scan does not measure them:**

| Branch                          | Test         | Where it comes from                              |
| ------------------------------- | ------------ | ------------------------------------------------ |
| Wi-Fi signal and power save     | B2, B6       | S20 (the CLI cannot hold Location)               |
| Loss under load (bufferbloat)   | F3           | S22: from a speed test, not a scan (ADR 027 §13) |
| Path MTU black hole             | D7           | S21                                              |
| Blocked QUIC, HTTP timings      | F5, F6       | S21                                              |
| Captive portal proper           | G4           | S21                                              |
| DNS protocols, NXDOMAIN, DNSSEC | E2–E4, E6–E8 | S21                                              |

_Update (S21):_ the Full diagnostics suite measures E2–E8 and the engine evaluates them; facts,
findings and their lab scenarios are in [ADR 026](026-extended-dns-and-network-tests.md). The
Quick scan and the expectations below are unchanged.

E5 (interception) is found without new probes: the DNS sweep to a public resolver reaches "its
destination" sooner than the ICMP sweep to the same address.

- At the first hop, it is the router: one hop shorter is enough.
- Further on, it is the ISP: it must be at least two hops shorter, because two routes to an
  anycast address may differ by one hop.
- A sweep that ran over a dead flow is ignored.

### 5. Safeguards against false alarms (§8.4)

| Pitfall                             | What the engine does                                                                                                                                                                       |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| ICMP rate limit on a hop            | Loss comes only from the destination's answers. A `rate_limited` hop (ADR 011) is the note `hop_rate_limited`.                                                                             |
| Silent hops                         | The note `silent_hops`.                                                                                                                                                                    |
| ICMP blocked, TCP works             | A target counts as reached if any protocol answered. A series that got no answer at all is left out of the internet loss: a target ignoring one protocol filters it. Note `icmp_filtered`. |
| ICMP split into flows               | ICMP groups are part of the flow test. With flow-dependent loss, a ping target that never answers is the note `icmp_split_into_flows`, not a dead server.                                  |
| OS permission block                 | `blocked` probes and skipped gateway steps are not measurements. They give the warnings `local_network_blocked` or `probes_blocked`, never an outage.                                      |
| Network change                      | An invalidated run gives `run_invalidated` and nothing else.                                                                                                                               |
| Captive portal                      | Not detectable without G4. DNS answered with HTTPS refused gives `traffic_restricted` (circumstantial), which blames no segment.                                                           |
| Sleep, App Nap; self-inflicted load | Not applicable to a single scan: no monitors and no speed test run alongside it (S15, S22).                                                                                                |
| VPN                                 | The note `through_vpn`: "the provider" then includes the VPN.                                                                                                                              |
| Sample too small                    | The ladders (decision 3).                                                                                                                                                                  |
| DNS as a symptom                    | With flow-dependent loss, the DNS findings do not fire, and the loss finding clears `services` (DESIGN §2).                                                                                |

### 6. Where the loss is: honest limits (§8.5)

- `router_or_isp` (`cannot_determine`) accompanies every flow-dependent loss, unless the replies
  demonstrably reach this computer. Its next steps are bypassing the router, and a restart only
  after saving the evidence.
- When the counters show that the replies reach the interface (`on_this_computer`), the loss
  finding blames this computer instead (`loss_on_this_computer`, strong). So "router or ISP" is
  never unconditional.
- **`replies_lost` is circumstantial, and its text names both readings.** In the lab, dropping
  only the requests also gives `replies_lost` (decision 8, R4). A router answers a TTL-limited
  probe before its filter sees the packet, so the dead flow reaches the last hop before the
  destination in both cases. The text says the replies are lost on the way back, or the requests
  are dropped at that last router or by the destination.

### 7. Messages

- `locales/{en,pl}/findings.ftl` is shared by the CLI and the app (S13). Every finding has a title
  and a `-detail` text. There are also messages for every level, segment and next step, and an
  evidence line for every fact.
- `messages.rs` maps every enum to literal ids through exhaustive `match`es (ADR 001).
- The texts take the facts of the diagnosis as Fluent arguments named after the fact
  (`{ $flow_dead }`):
  - counts and hops are numbers, so plural forms work;
  - flags are `true`/`false` for selectors;
  - shares and p-values arrive formatted (`47%`, `3·10⁻⁴⁴`).
- Unit tests check that:
  - every message exists in English and Polish;
  - every finding's texts use only facts that each of its rules guarantees.

### 8. `lagtrail scan`

- **Text.** After the measurements comes a "Diagnosis" section. The main finding is first, then
  the other problems and locations, then warnings, then notes. Each problem and location shows:
  - its level;
  - "Where:" (suspects) and "Not the cause:" (cleared);
  - "Why do we think so?" (each fact and its value);
  - "What next:".

  The S08 line "These are measurements only" is gone.

- **JSON.** `--json` flattens the `ScanReport` and adds `diagnosis`, so the output still reads
  back as a report (ADR 013). Both are tested.

### 9. The fixture of the original session

- **One run, not five.** DESIGN §16 mentions five runs with expected conclusions; PLAN.md S10 asks
  for "the run". `fixtures/original-session.json` is one Quick scan report of that session.
  - What it reproduces:
    - about half of the flows dead over DNS, TCP 443 and ICMP;
    - DNS "losing" queries;
    - one ping target always silent;
    - the gateway skipped by the Local Network permission;
    - a rate-limited first hop and a silent hop;
    - the dead flow stopping after the router;
    - no replies reaching the interface.
  - It gives "flow-dependent loss, **certain**, router (WAN/NAT) or ISP", with DNS cleared and
    "router or ISP: cannot be determined from here".
  - The other runs of DESIGN §16 (after the router restart, on the wrong network) need the
    experiments and comparisons of S18. They are left to that session.
- **Generated, not typed.** `fixture::original_session()` describes the run in a few lines and
  builds it with S07's own analysis functions (flow statistics, hop classification, path
  comparison, the counter verdict), so the fixture is consistent with the engine. The JSON is
  its output (`cargo run -p lagtrail-diagnosis --example original_session`). A test compares
  the two as text, because serde_json's default float parsing may be one unit off.
- **No real data.** Only documentation addresses (RFC 5737), the synthetic LAN, an RFC 7042 MAC,
  AS64500 and "ExampleNet" appear. A test checks every IPv4 address in it. The targets are
  documentation addresses too (`192.0.2.53–55`), not the public resolvers.

### 10. The engine in the fault lab

- **How the scan runs there.** The lab has no route to 1.1.1.1, 8.8.8.8 or 9.9.9.9, and its zone
  has no `example.com`. Two changes make the scan runnable:
  - The Quick scan takes its targets as a parameter: `QuickScanTargets`, with
    `quick_scan()` = `quick_scan_with(&QuickScanTargets::public())`.
  - A new `lab-scan` binary runs `scan::run` with the real engine and `SystemEnv` on the lab's
    computer, without the watcher and the public lookups. `Lab::scan` returns its report.

  Rejected: giving the lab the public resolvers' addresses. That would make the lab impersonate
  real services, and `lab.sh` would need servers on them.

- **`labsrv.py`.** The resolver also accepts TCP 443, and the web server also answers DNS. The
  lab targets are the resolver (DNS and TCP 443, the sweeps), the ISP–internet link address and
  the web server.
- **Reference for dead flows** (ADR 011). The `dead-flows` scenario adds every flow it hashes out
  to the sets `dead4` and `dead6`, as `daddr . protocol . sport . dport` after NAT. Masquerade
  keeps the ports. `lab.sh preflight` checks the feature. `Lab::dead_flows` reads the sets.
  - The test compares the verdict on **every flow** with the lab's list. It checks the S07
    criteria: consistency ≥ 90 %, p < 10⁻⁶, and the share of dead flows **equal to the lab's
    share**, not a fixed 40–60 %. With 16 flows per group, a hash draw outside 15–85 % is rare.
    The expected level is derived from the lab's count: certain when the draw is inside the
    band.
- **`icmp-ratelimit --per minute`.** Traceroute paces each hop at one probe per second
  (ADR 011), so a limit of one per second never shows. The diagnosis test uses 10 per minute.
- **`lab/run-tests.sh`** runs and counts the tests of `tests/scenarios.rs` and
  `tests/diagnosis.rs`. The workflow's time limit goes from 30 to 45 minutes.

**Expected findings per scenario** (`tests/diagnosis.rs`):

| Scenario                      | Expected                                                                                                                                                              |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| baseline                      | `no_problem_found` and nothing else                                                                                                                                   |
| `dead-flows` both ways        | every flow matches the lab's list; `flow_dependent_loss` certain (when the draw is in 15–85 %), router WAN/NAT or ISP; `router_or_isp`; no DNS or random-loss finding |
| `dead-flows --direction down` | as above, and `replies_lost` (acceptance 3, R4); the lab's `dead_down` counter confirms the server answered                                                           |
| `dead-flows --direction up`   | as above, also `replies_lost` (the R4 limit, decision 6); `dead_down` is 0                                                                                            |
| `icmp-ratelimit` (10/minute)  | hop 2 classified `rate_limited`, the note `hop_rate_limited`, no problem (acceptance 4)                                                                               |
| `icmp-block`                  | the note `icmp_filtered`, no problem                                                                                                                                  |
| `mtu-blackhole`               | no problem: the Quick scan sends small packets only (D7 is S21)                                                                                                       |
| `netem` 10 % loss both ways   | `random_loss` as the main finding, no flow-dependent loss, nothing blamed before the router                                                                           |
| `dns-intercept`               | `dns_intercepted` at hop 1, the router; no other problem                                                                                                              |
| `captive-portal`              | `traffic_restricted` and no other problem                                                                                                                             |

## Results

**Fault lab.** `lab/run-tests.sh` passed all 21 lab tests (11 of S09, 10 of S10) in a privileged
Ubuntu 24.04 container under Colima, with kernel 6.8 and nftables 1.0.9. The diagnosis tests took
311 s. Per scenario:

| Scenario                   | Scan | Findings                                                              |
| -------------------------- | ---- | --------------------------------------------------------------------- |
| baseline                   | 12 s | `no_problem_found`                                                    |
| `dead-flows` both          | 69 s | `flow_dependent_loss` certain, `replies_lost`, `router_or_isp`        |
| `dead-flows` down          | 54 s | the same                                                              |
| `dead-flows` up            | 69 s | the same                                                              |
| `icmp-ratelimit` 10/minute | 16 s | `hop_rate_limited`, `no_problem_found`                                |
| `icmp-block`               | 23 s | `icmp_filtered`, `silent_hops`, `no_problem_found`                    |
| `mtu-blackhole`            | 12 s | `no_problem_found`                                                    |
| `netem` 10 % both ways     | 14 s | `random_loss` strong, `loss_starts_at_hop` (hop 2: router WAN or ISP) |
| `dns-intercept`            | 12 s | `dns_intercepted` (hop 1, router)                                     |
| `captive-portal`           | 23 s | `traffic_restricted`, `icmp_filtered`                                 |

- **Flow test against the lab's reference** (acceptance 2):
  - The verdict on every one of the 32 hashed flows per run matched the lab's list, in all three
    `dead-flows` runs.
  - Dead flows: DNS 6, 8 and 7 of 16; TCP 9, 7 and 7 of 16.
  - Consistency was 100 % and p was about 10⁻⁴⁷.
  - ICMP flows are not hashed, and none died.
- **Loss direction (acceptance 3, R4).**
  - The counter verdict was `no_replies_reach_interface` in all three directions. The live flows
    raised the interface's byte counter by 3,640 bytes per window, the dead flows by 0, against a
    noise of 1–21 bytes. The counter half of R4 is confirmed.
  - The dead flow reached hop 2 (the ISP), and the live one reached the destination at hop 3. That
    gives `replies_lost`, which is right when only replies are dropped.
  - It gives the same when only requests are dropped (decision 6). Beyond this computer, requests
    and replies cannot be told apart when the drop sits at the last hop before the destination.
- **ICMP rate limit** (acceptance 4):
  - The ISP's hop answered 1 of 3 traceroute probes and 2 of 10 MTR probes. It was classified
    `rate_limited`, and the destination answered every probe.
  - The lab's `icmp_limited` counter confirms the drops.
  - There was no loss finding.
- **Random loss:**
  - The MTR located the loss at hop 2 (9 of 10 answered).
  - The TCP flow group showed no loss, because TCP retransmits a lost SYN within the 2 s
    timeout.

**A real connection.** One `lagtrail scan` on the maintainer's Mac (macOS 27, Ethernet, 23 s)
gave:

- `local_network_blocked` (the CLI inherits the terminal's permission, ADR 010);
- `hop_rate_limited` and `silent_hops` (one and two hops), both notes and not loss;
- `no_problem_found`.

No addresses were recorded.

## Consequences

- **S11 and S13** call `diagnose` on the report:
  - the main finding card and "Why?" come from `Finding`;
  - the segment row comes from `Diagnosis::segments()`;
  - every text is already in `findings.ftl`;
  - S13 loads `fixtures/original-session.json` in demo mode.
- **S18 (experiments)** adds facts from comparisons. A run without the router resolves
  `router_or_isp`.
- **S20–S22** add the facts and rules of the branches listed as not evaluated.
- A new rule needs a fact (in `extract` and `Fact::ALL`), the rule, its messages in English and
  Polish, and a unit test. The table tests enforce the rest.
- The thresholds (16 flows, gateway 30 %/50 %, two hops for DNS interception beyond the router)
  are judgment. They passed the lab and one real connection, but deserve a look once real
  reports accumulate.
