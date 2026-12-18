# ADR 012: Fault lab

- **Status:** accepted (S09, 2026-12-13)
- **Relates to:** DESIGN §2, §8.4, §15, §16; ADR 004 (probes and privileges), ADR 008 (repository
  security), ADR 009 (probe engine); PLAN.md S09, S10

## Context

Lagtrail must tell apart faults that look alike from the computer: flow-dependent loss, random
loss, a hop that only rate-limits its ICMP, a path MTU black hole, DNS interception and a
captive portal. DESIGN §16 asks for a lab that reproduces them on Linux in CI. S09 builds it and
proves that each scenario behaves as intended. Running the diagnostic engine against the
scenarios is S10's job, so the lab also has to be easy to start and stop from S10's tests.

The lab cannot run on the maintainer's Mac. It runs on GitHub's Linux runners, which give root
through passwordless `sudo`.

## Decisions

### Topology: four network namespaces, no containers

```text
host (computer) ─ router (home router, NAT) ─ isp (ISP's router) ─ inet (internet)
```

- **Network namespaces and veth pairs only.** They are created and removed in about a tenth of
  a second, need no image or daemon, and give each node its own routes, sysctls, nftables and
  qdiscs. Containers (DESIGN §16 mentions them) would add an image and a runtime, and nothing
  the scenarios need.
- **Each veth pair is created inside a namespace**, so interface names (`eth0`, `lan0`, …) cannot
  clash with the runner's. No namespace is connected to the runner's own network, and no traffic
  leaves the lab (DESIGN §15).
- **Addresses:** the LAN is the synthetic placeholder `192.168.50.0/24` from
  `.privacy-allowlist`. The router–ISP link is `198.51.100.0/24`, the ISP–internet link
  `203.0.113.0/24`, and the servers sit on `192.0.2.0/24`. IPv6 uses `2001:db8::/32`. A unit
  test keeps `lab.sh` and the crate's `addr` module in step.
- **IPv4 is NATed by the router; IPv6 is routed.** This matches a typical home connection, and
  the ISP then sees the computer's flows as the router's address and ports, as in the original
  failure (DESIGN §2).
- **Three hops** (router, ISP, server), so a TTL sweep has a hop on each side of the ISP's link.
- **The baseline has no ICMP rate limit anywhere** (`icmp_ratelimit = 0`) and no duplicate
  address detection. Linux limits ICMP errors by default (ADR 004 note 3), which would blur
  every TTL and MTU test. Only the `icmp-ratelimit` scenario limits ICMP, by an explicit rule.
- **The computer may open ping sockets** (`ping_group_range` for every group, set in its
  namespace only), as on a desktop Linux. ICMP echo probes then work unprivileged. Forwarding
  is set explicitly on every node, because a new namespace may inherit it (Docker turns it on).

### Servers: one Python script

`lab/servers/labsrv.py` uses the Python standard library only. It runs UDP/TCP echo, a TCP port
that accepts and closes, HTTP (`/small`, `/big`, `POST /upload`) and a DNS server with a
three-name zone. The DNS name `resolver.lab.example` resolves to the address of the server that
answered, which makes interception visible in a single query. The script also runs the
router's intercepting resolver and the captive portal. `dnsmasq`, `socat` or a web server would
each cover only part of this, and each would need its own configuration and package.

### Scenarios

Each scenario is a file in `lab/scenarios/` sourced by `lab.sh`. It only adds nftables tables
named `mnd_scen*`, link qdiscs and MTUs, and servers started as `scenario-*`. That way
`lab.sh reset` can remove all of them. The fault sits where it sits in real networks:

| Scenario         | Where              | How                                                                                                               |
| ---------------- | ------------------ | ----------------------------------------------------------------------------------------------------------------- |
| `netem`          | router–ISP link    | `tc netem` on the router's WAN egress (up) and the ISP's egress towards it (down)                                 |
| `dead-flows`     | ISP, forward path  | `jhash` of the conntrack **original** 5-tuple into 100 buckets; flows in buckets 1–N are dropped up, down or both |
| `icmp-block`     | ISP                | drops ICMP/ICMPv6 in the forward, input and output paths (IPv6 neighbour discovery excepted)                      |
| `icmp-ratelimit` | ISP, output        | `limit rate over N/second burst B` on the ICMP the ISP itself sends                                               |
| `mtu-blackhole`  | router–ISP link    | MTU on both ends of the link; router and ISP drop the "fragmentation needed" / "packet too big" they generate     |
| `dns-intercept`  | router, prerouting | IPv4 UDP/TCP port 53 from the LAN is redirected to the router's own resolver                                      |
| `captive-portal` | router             | before login: DNS forwarded, IPv4 HTTP redirected to the portal (302), other TCP reset, the rest dropped          |

- **Dead flows hash the conntrack original tuple**, not the packet's addresses. A reply then
  falls into the same bucket as its request, so the scenario can drop only the replies
  (`--direction down`), which S10 needs to validate the loss direction method (R4). The
  protocol is part of the tuple, so TCP and UDP on the same ports are independent flows. The
  seed fixes the dead set; the same seed gives the same flows on every run.
- **Two counters for dead flows**, `dead_up` and `dead_down`, count packets of dead flows in
  each direction whether or not that direction is dropped. With `--direction down`, every
  request reaches the server, and its answer is dropped: the counters are equal.
- **The MTU sits on the link between router and ISP**, not at an endpoint. An endpoint's MTU
  would lower the TCP MSS it announces, and TCP would never send a packet too big for the path.
  Both ends get the MTU, so uploads stall at the router and downloads at the ISP.
  `--allow-icmp` is the control: with "fragmentation needed" delivered, path MTU discovery
  recovers.
- **Captive portal:** login is `lab.sh portal-login`, which adds the computer to the allowed
  sets. A web form would add nothing that the tests need.

### Tests

- **Crate `lagtrail-lab`**: the harness and the integration tests. It depends only on
  `lagtrail-probe`'s public API, `serde`, `serde_json` and `tokio`, all already in the
  workspace.
- **A fresh lab per test.** `Lab::start` runs `lab.sh up` (which removes any old lab) and
  applies the scenario; dropping the `Lab` runs `lab.sh down`. Otherwise conntrack entries,
  learned path MTUs and NAT mappings would leak from one test into the next. For example, the
  host would remember the 1280-byte path MTU learned in the control test, and the black hole
  test would pass. Building a lab takes about a tenth of a second. A process-wide lock keeps a
  single lab at a time, so the tests are also safe with several test threads.
- **The tests run as the normal user**, outside the namespaces. They call `sudo -n lab/lab.sh`
  for everything privileged. Probes run on the computer through `lab.sh run-host`, which enters
  its namespace and drops back to the calling user (`setpriv`). The probes therefore run
  unprivileged, as the app does (ADR 004). `lab-probe`, a small binary in the crate, runs a JSON
  batch of `ProbeSpec`s with one `Prober` (rounds in sequence, probes of a round in parallel
  under the batch's packet budget) and prints the `ProbeResult`s. This needs no `setns` and no
  `unsafe`, and the probe crate is used exactly as S07 and S08 will use it.
- **S10 runs its engine the same way**: `Lab::run_in_host("lagtrail", ["scan", "--json"], …)`.
  (S10 did it through `Lab::scan` and the `lab-scan` binary instead, with the lab's own
  targets, because the lab has no route to the public resolvers: ADR 014.)
- **Every command has a time limit.** Probes have their own timeouts, `lab-probe` gets the
  batch's worst case plus 10 s, `lab.sh` 60 s and `curl` 5 s. Server start-up and the IPv6
  readiness check give up after 10 s.
- **Each test checks the scenario against a control.** The control is the baseline test or
  `--allow-icmp`. For example, the ICMP rate limit test expects at most 6 of 20 paced Time
  Exceeded messages from the ISP, while the baseline expects all 20. Thresholds are wide: the
  random loss test allows about 5 standard deviations.
- **Lab tests are `#[ignore]`d**, so `cargo test --workspace` skips them on macOS, Windows and
  Linux. `lab/run-tests.sh` runs them with `--ignored --test-threads=1`. It fails unless the
  number that passed equals the number of lab tests in the file, so a test that stops running
  is noticed.

### CI

A separate workflow, `.github/workflows/lab.yml` (job `Fault lab (ubuntu-24.04)`), runs on
every pull request and on `main`:

- It installs `nftables`, `conntrack`, `iproute2` and `shellcheck`, and loads `sch_netem`,
  installing `linux-modules-extra-$(uname -r)` if the module is missing. `lab.sh preflight`
  checks every nftables feature the scenarios use in a scratch namespace, so a missing kernel
  feature fails before any test.
- It runs `shellcheck -x` on the scripts and `py_compile` on the server.
- On failure it prints `lab.sh status` (addresses, routes, qdiscs, rules, server logs). Only
  lab addresses appear there.
- It uses only the actions already allowed and pinned in `ci.yml` (ADR 008), and
  `permissions: contents: read`.

Only `cargo test -p lagtrail-lab` runs, so it needs none of the Tauri system packages.

## Left out (and where it goes)

- **NXDOMAIN hijacking and `netem` duplicates** are in DESIGN §16, but not in S09's scope
  (PLAN.md). Both would be small additions: a `--hijack-nxdomain` option for the router's
  resolver, and `duplicate` in `netem`. _Update (S21):_ NXDOMAIN rewriting is the
  `nxdomain-hijack` scenario, with the other DNS scenarios, the lab's CA and DNS over TLS, HTTPS
  and QUIC ([ADR 026](026-extended-dns-and-network-tests.md)).
- **IPv6 DNS interception and an IPv6 portal redirect.** IPv6 is blocked by the portal before
  login but not redirected, and DNS over IPv6 is not intercepted. The tests check both, so that
  S10 does not assume otherwise.
- **Loss direction (R4) and the flow test criteria on `dead-flows`** are S10's acceptance, run
  against these scenarios.

## Consequences

- A new check, `Fault lab (ubuntu-24.04)`, appears on pull requests. It is not required until the
  maintainer adds it to the "Protect main" ruleset (ADR 008: adding a job does not make it
  required).
- The lab's behaviour depends on the runner's kernel, nftables and iproute2. `preflight` names
  the versions in the log, and a change in the image shows up as a preflight or test failure,
  not as a silently weaker scenario.
- During development the tests also ran on macOS, in a privileged Ubuntu 24.04 container under
  Docker (Colima). The container's kernel then stood in for the runner's. `lab/README.md`
  describes this.
- New scenarios follow the three steps in `lab/README.md`. A unit test fails if a script has no
  `Scenario` variant.
