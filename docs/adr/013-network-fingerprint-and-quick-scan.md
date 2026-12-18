# ADR 013: Network fingerprint, declarative suites and the Quick scan

- **Status:** accepted (S08, 2026-12-13)
- **Relates to:** DESIGN §5.2, §5.3, §6, §7 (C1–C3, D1–D8, E1, F1), §9.1, §15; ADR 005 (Local
  Network permission), ADR 009 (probe engine), ADR 010 (local adapters, change events),
  ADR 011 (flow test, sweeps, loss direction); PLAN.md S08, S10

## Context

S08 turns the measurements of S05–S07 into something a person can run: `lagtrail scan`. It needs
four things:

- a network fingerprint (DESIGN §9.1): gateway and MAC, DHCP, DNS, first public hop, public
  address and AS;
- test suites declared as data;
- a "Quick scan" suite that finishes within 3 minutes;
- a run that is thrown away when the network changes under it.

The scan reports measurements and statuses only. Findings and evidence levels belong to S10.

## Decisions

### 1. Where the code lives

The fingerprint, the suites and the runner are in `lagtrail-core`, in the modules `fingerprint`,
`suite` and `scan`. The CLI only renders.

PLAN.md §3 listed the fingerprint under `lagtrail-diagnosis` (now updated). It did not go there: the
fingerprint is measured, so it needs `lagtrail-platform` (the snapshot, DHCP) and
`lagtrail-probe` (the lookups, the traceroute). The diagnosis is better kept as pure rules over
results. S10 depends on `lagtrail-core` and reads its types.

The runner is generic over `ProbeRunner` (ADR 011) and over a small `ScanEnv` trait, which gives
the local fingerprint and a receive counter. `SystemEnv` is the real computer. The unit tests run
whole Quick scans on a fake network on tokio's paused clock (`testnet.rs`, tests only). The probe
crate's simulator is private to that crate, and the scan needs DNS answers it does not model.

### 2. The fingerprint

| Part                             | Source                                                                                                                                                                                                                                                            |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Interface, gateways, gateway MAC | `local::snapshot()` (S06). The MAC comes from the neighbor table and is often missing on macOS (ADR 005, decision 4).                                                                                                                                             |
| DHCP server                      | **New:** `local::dhcp::server()`. On macOS it runs `ipconfig getoption <if> server_identifier`; exit status 1 without output means "no lease". Windows and Linux report `unsupported` until S23 and S24.                                                          |
| DNS servers                      | The default resolver's servers from the snapshot.                                                                                                                                                                                                                 |
| VPN, proxy                       | The snapshot (active, full tunnel; any proxy, PAC or WPAD).                                                                                                                                                                                                       |
| Local Network permission         | The snapshot's check (ADR 005, 010).                                                                                                                                                                                                                              |
| Public IPv4 address              | `whoami.cloudflare`, TXT in class **CH**, asked at 1.1.1.1. Two tries.                                                                                                                                                                                            |
| AS, prefix, country, registry    | Team Cymru: TXT `<reversed address>.origin.asn.cymru.com` (or `origin6` for IPv6), then TXT `AS<n>.asn.cymru.com` for the name. Asked at 1.1.1.1, then at 9.9.9.9 if that gives no answer or a server failure.                                                    |
| First public hop                 | The first router of the Quick scan's ICMP traceroute whose address is not private, shared (100.64/10), link-local, loopback, unique-local or multicast. Documentation ranges count as public, so synthetic paths can contain one. The destination does not count. |

**Public address: options considered.** Team Cymru gives the AS of an address, but cannot tell
the computer its own address.

- **Chosen:** Cloudflare's `whoami.cloudflare` (class CH) at 1.1.1.1. The scan already probes
  1.1.1.1, so this adds no new third party. It needed one small probe change: DNS probes now take
  a query class (`DnsClass`, default `IN`, not serialized when `IN`), and `DnsAnswer` keeps TXT
  strings.
- **Rejected:** OpenDNS `myip.opendns.com`, a new third party. Google's `o-o.myaddr.l.google.com`
  through a resolver, which returns the resolver's address plus a client subnet, not ours. HTTP
  "what is my IP" services and RIPEstat, which need an HTTP probe (S21) and another party.

**Disclosure and opting out (DESIGN §15).** The Cymru query necessarily contains the public
address. The usage text of `lagtrail scan` names both services. The lookups are on by default,
and `--no-public-lookup` turns them off (the maintainer's decision on PR 15). With it, nothing is
sent to Cloudflare's `whoami` or to Team Cymru, and the address and the AS are reported as
`disabled`, a status of their own, not "unknown" or a failure. The first public hop still comes
from the traceroute, which is the scan's own measurement. The app's Settings switch follows in
S15/S16.

**No fallback for the public address.** On a network that intercepts DNS on port 53,
`whoami.cloudflare` fails, and the public address and the AS are reported as unknown. A fallback
would need a second party or an HTTP service. It is deferred to S21 (extended DNS and network
tests), as the maintainer decided on PR 15.

**Not in S08:** SSID and BSSID. The CLI cannot hold Location (ADR 005); the app adds them (S20).
No public IPv6 address is looked up.

### 3. What invalidates a run

- **Fast path.** The CLI starts S06's change `Watcher` before the fingerprint is read and bridges
  its events into the run over a channel. A thread polls every 200 ms and stops when dropped.
  - The first change with `Change::affects_path()` (primary interface or gateway) cancels the
    whole run at once.
  - Other changes (DNS servers, addresses of other interfaces) do not stop it.
- **Backstop.** At the end, the local fingerprint is read again (without the Local Network
  check) and compared by `fingerprint::compare`. It counts only values that are known on both
  sides:
  - The interface and the gateways count.
  - A gateway MAC that appears or disappears does not count (neighbor table), but two different
    MACs do.
  - Two different DHCP servers count; a DHCP state that could not be read does not.
  - The VPN state counts.
  - DNS servers, the proxy and the permission do not, as in ADR 010.
- **Not part of the comparison:** the public address and the AS. A carrier-grade NAT pool may
  rotate the public address while the network stays the same.
- **An invalidated run keeps no measurements.** The report keeps the fingerprint it started on,
  `outcome: invalidated` with the change or the changed fields, and no steps.
  - The measurements may belong to two networks.
  - Probes that failed while the network switched (the watcher debounces for up to 3 s) are not
    loss.
  - The CLI prints the change, using the `--watch` message, and exits with status 3.

### 4. Suites as data

A `Suite` has `stages`, and each stage has `steps`. Every type is serde (`Serialize` and
`Deserialize`), so a suite can later be loaded from a file. The steps of a stage run at the same
time; stages run one after another.

- **Steps:**
  - `series`: `count` probes, `interval` apart, each from a new source port (C1, C2, E1, F1);
  - `flow_test` (D3);
  - `trace`: traceroute with 3 rounds or fewer, MTR with more (D1, D2);
  - `dead_flow_path` (D4);
  - `loss_direction` (D5).
- **Symbolic targets:** `gateway`, `system_dns` (at most two servers, IPv6 link-local ones left
  out) and `address`. They are resolved against the fingerprint when the run starts. A target
  that does not resolve gives `skipped(no_gateway | local_network_blocked | no_dns_servers)`.
- **Conditional steps.** `dead_flow_path` and `loss_direction` run only when a flow-test group
  has dead and live flows to the same target; otherwise `skipped(no_dead_flows)`. Groups are
  preferred in the order DNS, ICMP, TCP, because TCP stretches the direction windows (ADR 009
  spacing). For TCP the direction step uses 4 rounds per window instead of 5.
- **Time limits.** Every step has its own limit. When it passes, the step is cancelled and keeps
  what it measured, with status `time_limit`. The suite has an overall limit (180 s) as a
  backstop: the stage running at that moment is cancelled, and later stages are
  `skipped(not_reached)`. `Suite::worst_case_duration()` adds the fingerprint (15 s), the
  longest step of each stage and the final check (5 s).
- **Packets.** `Suite::max_packets()` counts every sweep at `max_hops` in every round. It is an
  upper bound, not an estimate.

### 5. The Quick scan

| Stage       | Steps (at the same time)                                                                                                                                                                                                                                                                                                                                                                                                                                         | Limit                 |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------- |
| Fingerprint | snapshot with the Local Network check; at most 6 lookup queries                                                                                                                                                                                                                                                                                                                                                                                                  | 15 s                  |
| 1           | the gateway: 10 pings, 200 ms apart (C1, C2); the system DNS servers: 5 queries each (E1); 1.1.1.1, 8.8.8.8, 9.9.9.9: 10 pings each (F1); 1.1.1.1: 5 TCP connects to port 443 and 5 DNS queries; 9.9.9.9: 5 DNS queries; **flow test**: DNS and TCP 443 to 1.1.1.1, ICMP spread over the three resolvers, 10 flows × 6 attempts (D3); **traceroute**: ICMP to 1.1.1.1, 3 rounds (D1, gives the first public hop); **MTR**: a DNS flow to 1.1.1.1, 10 rounds (D2) | 60 s (flow test 45 s) |
| 2           | dead-flow path (D4)                                                                                                                                                                                                                                                                                                                                                                                                                                              | 40 s                  |
| 3           | loss direction (D5), on its own because it reads the interface counter                                                                                                                                                                                                                                                                                                                                                                                           | 55 s                  |
| End         | local fingerprint again                                                                                                                                                                                                                                                                                                                                                                                                                                          | 5 s                   |

- **Worst case:** 175 s, under the 3 minutes of PLAN S08. A unit test checks this, and that
  every series and the flow test fit their step limits (a dead flow takes 6 × (2 + 1 + 0.5) s
  plus 5 × 1 s = 26 s).
- **Packets:** the flow test sends 180 (DESIGN §15: about 100–200). On Windows it sends 120,
  because ICMP groups are left out until S23 (ADR 011). The upper bound of a whole run is about
  1,100 packets. A typical run of an 8-hop path without dead flows sends about 350 at no more
  than 100 per second.
- **D6 (multipath)** is computed from the sweeps the scan already runs, grouped by destination:
  the ICMP traceroute and the DNS MTR to 1.1.1.1, plus both dead-flow-path sweeps when they run.
  No extra sweeps. Different protocols to one destination are different flows, and the ECMP hash
  sees them the same way.
- **Local Network permission (DESIGN §6).** When macOS blocks this app's LAN traffic, the gateway
  steps are skipped (`local_network_blocked`), so a blocked permission is never shown as a dead
  router.
  - The real run found an exception. On the maintainer's network the gateway is also the DNS
    server. The check said "blocked", yet the gateway answered 10 of 10 pings. ADR 005 already
    noted that traffic to the DNS server is exempt; this shows the exemption covers ICMP too.
  - A gateway that is one of the DNS servers is therefore always probed.
  - The system DNS servers are never skipped for the permission.

### 6. Statuses and verdicts in `.ftl` (hand-off from ADR 009 and ADR 011)

Every enum the scan can show maps to its own message in `locales/{en,pl}/cli.ftl` through an
exhaustive `match` with literal ids, so `cargo xtask i18n check` sees each one. The enums are:

- `ProbeStatus` with its error codes, skip reasons, features and permissions;
- the flow-test group verdicts;
- the hop verdicts;
- the receive-counter verdicts and their reasons;
- the loss directions;
- the step statuses and skip reasons;
- the fingerprint fields.

The messages live in the CLI's namespace. The UI (S13) gets its own tab files and can take these
texts as its starting point. A unit test renders every value in English and Polish and fails if a
message id would be printed.

### 7. The command

`lagtrail scan [--json] [--no-lan-check] [--no-public-lookup]`.

- **Output.** Progress goes to standard error, one line per stage. The report goes to standard
  output.
- **JSON.** `--json` prints the `ScanReport` with every probe result. The report deserializes
  too, so S10 can keep hand-written report fixtures.
- **Exit status:**
  - 0: completed;
  - 1: stopped by the overall time limit;
  - 3: invalidated by a network change;
  - 4: the local network state could not be read in time (`no_fingerprint`), so nothing was
    measured;
  - 130: Ctrl+C, which cancels the run, prints what it has and marks it incomplete.
- **Engine.** One `Prober` (ADR 009 defaults: 100 packets per second, bursts of 10) on a
  current-thread runtime. The watchdog's overrun count is part of the report.

## Results

`lagtrail scan` on the maintainer's Mac (macOS 27, Ethernet), run from this app's shell
(2026-12-13). Only statuses and counts are recorded here.

- **Runs:** four. One `--json`, one text in Polish (the system language), one text with
  `--no-lan-check`, and one `--json` after the gateway fix. Every run `completed` in 21–27 s with
  exit status 0 and no watchdog overruns.
- **Fingerprint:**
  - Every part was found: interface, gateway, DHCP server, DNS server, public address (through
    `whoami.cloudflare` in class CH), origin AS with its name, and first public hop.
  - The gateway MAC was not visible, as ADR 005 expects.
  - The Local Network permission was "blocked" (ADR 010: the CLI inherits the terminal app's
    permission).
- **Series:** every one answered 5 of 5 or 10 of 10. In the first run the gateway pings were
  skipped as `local_network_blocked`. After the fix (§5) they ran and answered 10 of 10.
- **Flow test:** `no_loss` in all three groups, 180 of 180 attempts answered.
- **Paths:** the traceroute and the 10-round MTR reached the destination in 8 hops. Their
  classifications were one silent hop and one rate-limited hop, neither counted as loss.
  Multipath: 2–3 TTLs answered by different routers for the two flows.
- **Dead flows:** none, so the dead-flow path and the loss direction were `skipped(no_dead_flows)`
  on the real connection.

**A network change during a real scan** (the second acceptance criterion; the maintainer,
2026-12-13). With the cable as the default route and Wi-Fi connected, the maintainer unplugged
the cable during stage 1 of `lagtrail scan`. The scan stopped there and showed no measurements.
Its last line was "The scan was stopped because the network changed. The connection moved from
en… (Ethernet) to en… (Wi-Fi). …", and the exit status was 3. This exercised the whole path: the
watcher, the bridge thread and the run.

Unit tests on the fake network (paused clock, no packets):

- a healthy network;
- half of the DNS and TCP flows dead: `flow_dependent`; the dead flow stops after hop 3;
  direction `path_ends_after { ttl: 3 }`;
- a path change 4 s into the run: stopped at once, no steps kept;
- a change queued before the fingerprint is read;
- a different gateway at the end (`fingerprint_changed: [gateway]`), while a vanished MAC or an
  unreadable DHCP state is not a change;
- a blocked Local Network, with and without the DNS exemption;
- no gateway and no DNS servers;
- a silent gateway (10 lost);
- step and run time limits;
- Ctrl+C;
- JSON round trips.

## Not verified

- Windows and Linux ran only the unit tests; nobody has run the command there. DHCP is
  `unsupported` there.
- The dead-flow path and the loss direction inside the scan ran only on the fake network. Their
  real-world checks are S07's and S10's lab work.

## Consequences

- **S10** reads `ScanReport`: `FlowTestReport`, `PathTrace`, `DeadFlowPath`, `RxMeasurement`,
  `LossDirection` and the series summaries. It turns them into findings and adds them to the
  output. The fixture from the original session can be written as a hand-made `ScanReport`.
- **S11/S13** call `lagtrail_core::scan::run` with the app's own change source and progress
  callback.
- **S15:**
  - recognizes networks by their fingerprint (a stable network id is not defined yet);
  - pauses monitors on the same path changes;
  - adds the Settings switch for the external lookups (§2; the CLI has `--no-public-lookup`).
- **S20:** SSID and BSSID in the fingerprint.
- **S23, S24:** the DHCP server on Windows and Linux.
- `DnsClass` and the TXT strings are available to S21 (extended DNS tests), which also decides
  on a fallback for the public address (§2).
