# Fault lab

A small internet in Linux network namespaces, with the faults Lagtrail has to recognise
(DESIGN §16, [ADR 012](../docs/adr/012-fault-lab.md)). The `Fault lab` workflow builds it on a
GitHub runner and runs one integration test per scenario.

```text
 mnd-host            mnd-router              mnd-isp                 mnd-inet
 (computer)          (home router, NAT)      (ISP's router)          (internet)
 eth0 ───────────── lan0    wan0 ─────────── cpe0    up0 ─────────── isp0    srv0
 192.168.50.10       192.168.50.1            198.51.100.1            203.0.113.2     192.0.2.10  web, echo
 2001:db8:50::10     2001:db8:50::1          2001:db8:1::1           2001:db8:2::2   192.0.2.53  DNS
                     198.51.100.2            203.0.113.1                             2001:db8:f::10
                     2001:db8:1::2           2001:db8:2::1                           2001:db8:f::53
```

- Hops from the computer: the router (TTL 1), the ISP (TTL 2), the server (TTL 3).
- IPv4 leaves the router through NAT (masquerade); IPv6 is routed.
- The internet runs `servers/labsrv.py` (Python standard library):
  - UDP and TCP echo on port 7;
  - HTTP on port 80: `/small`, `/big` (256 KiB) and `POST /upload`; on port 443 HTTPS with the
    same paths and DNS over HTTPS on `/dns-query` (web addresses), or a TCP port that accepts
    and closes (resolver addresses);
  - DNS over UDP and TCP on the resolver's addresses (the computer's resolver) and on the web
    addresses (a public resolver, which also speaks DNS over TLS on 853, and DNS over QUIC on
    UDP 853 through `lab-doq`). The zone: `www.lab.example` (A and AAAA);
    `resolver.lab.example`, whose A record is the address of the DNS server that answered;
    `signed.lab.example` (the AD bit from a validating resolver); `bogus.lab.example` (a broken
    signature: SERVFAIL when validated); `big.lab.example` (TXT, about 3.2 kB); `whoami.lab.example` (TXT in class CH, the
    asker's address, as `whoami.cloudflare`; scenario resolvers refuse it). The servers honour
    EDNS buffer sizes and truncate (TC) larger UDP answers.
- `lab.sh up` makes a throwaway certificate authority and a certificate for `dns.lab.example`,
  `www.lab.example` and the web and resolver addresses. `run-host` sets `SSL_CERT_FILE` to it,
  so programs on the computer trust the lab's TLS servers, and only them. `down` removes both.
- Nothing else answers: `192.0.2.99` is a silent address, UDP port 9 is closed.
- Every address is from a documentation range or the synthetic LAN placeholder in
  `.privacy-allowlist`. The namespaces have no link to the machine's network.
- No node rate-limits ICMP and the computer may open ping sockets, unless a scenario says
  otherwise.

## Speed-test server

`servers/speedsrv.py` (S22, [ADR 027](../docs/adr/027-speed-and-bufferbloat.md); Python standard
library, Linux) serves ndt7 over cleartext WebSocket (`/ndt/v7/download`, `/ndt/v7/upload`, with
server measurements from the kernel's `TCP_INFO`) and the "own HTTP server" option
(`GET /download?bytes=N`, `POST /upload`). It is not started by `lab.sh`; run it in a container of
your own and shape that container's link with `tc` (a `tbf` with a deep queue for bufferbloat,
`htb` with `fq_codel` for a managed queue; upload through an `ifb` device):

```sh
docker network create s22-net
docker run -d --name s22-speedsrv --network s22-net --cap-add NET_ADMIN \
  -p 127.0.0.1:18080:8080 -v "$PWD/lab/servers:/srv:ro" mnd-lab-dev python3 /srv/speedsrv.py
cargo run -p lagtrail-core --example speed_lab -- ndt7 ws://127.0.0.1:18080 127.0.0.1 10
docker rm -f s22-speedsrv && docker network rm s22-net
```

The client's latency probes do not cross Colima's port forwarder, so the bufferbloat grade needs
the client inside Linux (ADR 027, follow-ups).

## Scenarios

| Scenario          | What it does                                                                                                                                                     | Options                                                          |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| `netem`           | Delay, jitter and random loss on the router–ISP link (`tc netem`).                                                                                               | `--delay MS --jitter MS --loss PERCENT --direction up/down/both` |
| `dead-flows`      | The ISP drops a fixed subset of TCP/UDP flows: those whose 5-tuple hashes (nftables `jhash`, after NAT) into the first `PERCENT` of 100 buckets. ICMP passes.    | `--percent N --seed N --direction up/down/both`                  |
| `icmp-block`      | The ISP drops all ICMP: through it, to it and from it (echo, Time Exceeded, unreachables).                                                                       | —                                                                |
| `icmp-ratelimit`  | The ISP limits the ICMP it sends itself (Time Exceeded, unreachables, echo replies). Traffic through it is untouched.                                            | `--rate N --per second/minute --burst N`                         |
| `mtu-blackhole`   | The router–ISP link gets a smaller MTU, and the "fragmentation needed" / "packet too big" messages are dropped: a path MTU discovery black hole.                 | `--mtu N --allow-icmp` (control)                                 |
| `dns-intercept`   | The router redirects every IPv4 DNS query from the LAN to its own resolver, whatever server it was sent to.                                                      | —                                                                |
| `captive-portal`  | The router lets only DNS through, redirects plain HTTP to its login page, resets other TCP and drops the rest, until `lab.sh portal-login`.                      | —                                                                |
| `dns-block`       | The ISP drops DNS on chosen transports: port 53 to any address, or DoT, DoH and DoQ to the public resolver.                                                      | `--protocols udp,tcp,dot,doh,doq` (default `udp,tcp`)            |
| `dns-slow`        | The computer's resolver answers late, and names it has not seen yet later still.                                                                                 | `--delay MS --uncached-delay MS`                                 |
| `nxdomain-hijack` | The computer's resolver gives an address for names that do not exist.                                                                                            | `--address A` (default 203.0.113.80)                             |
| `dnssec-off`      | The computer's resolver does not validate DNSSEC.                                                                                                                | —                                                                |
| `dns-fragments`   | The ISP drops IP fragments, so large UDP DNS answers never arrive.                                                                                               | —                                                                |
| `router-igd`      | The router answers UPnP (SSDP, its description, SOAP), NAT-PMP and PCP as an "ExampleNet EX-1000" (a model that does not exist), reporting a chosen WAN address. | `--wan A` (default its real one, 198.51.100.2)                   |
| `router-dns`      | The router runs a DNS resolver of its own, which the computer does not use, and answers late.                                                                    | `--delay MS` (default 300)                                       |
| `tls-intercept`   | The router sends every HTTPS connection from the LAN to its own TLS server, with a certificate the computer does not trust.                                      | —                                                                |
| `port-block`      | The ISP drops chosen TCP and UDP ports to the web server.                                                                                                        | `--tcp LIST --udp LIST` (default UDP 443)                        |
| `ipv6-broken`     | The computer has IPv6 addresses and a default route, but the ISP forwards no IPv6.                                                                               | —                                                                |

`lab.sh usage <scenario>` lists the options and defaults. Scenarios name their nftables counters
(for example `dead_up` and `dead_down`), which `lab.sh counter <node> <name>` reads. `dead-flows`
also lists every dead flow it has seen in the sets `dead4` and `dead6` on the ISP
(`Lab::dead_flows`), the reference for the diagnosis tests (ADR 014).

## Running it

On Linux, as root, with iproute2, nftables, conntrack, python3, openssl, curl and util-linux:

```sh
sudo lab/lab.sh preflight                 # tools and kernel features (netem, nftables)
sudo lab/lab.sh up                        # build the lab (removes an old one first)
sudo lab/lab.sh up --doq target/debug/lab-doq   # also DNS over QUIC (the tests pass it)
sudo lab/lab.sh apply dead-flows --percent 30 --direction down
sudo lab/lab.sh run-host -- ping -c 3 192.0.2.10    # as you, on the computer
sudo lab/lab.sh counter isp dead_down
sudo lab/lab.sh reset                     # back to no fault
sudo lab/lab.sh status                    # addresses, routes, qdiscs, rules, server logs
sudo lab/lab.sh down
```

The integration tests need a user with passwordless `sudo` (GitHub runners have one):

```sh
lab/run-tests.sh                    # all lab tests; fails unless every one ran and passed
LAGTRAIL_LAB_DUMP=/tmp/d lab/run-tests.sh diagnosis   # keep the diagnosis tests' JSON
lab/run-tests.sh dead_flows         # a subset
LAGTRAIL_LAB_KEEP=1 lab/run-tests.sh mtu   # keep the last lab for `lab.sh status`
```

They also run on macOS in a privileged Linux container (for example with Docker under Colima),
with the repository mounted and a Rust toolchain inside the container. The container's kernel
then stands in for the runner's.

## From tests

The `lagtrail-lab` crate wraps `lab.sh` for Rust tests:

```rust
let lab = Lab::start(&Scenario::DeadFlows { percent: 50, seed: 1, direction: Direction::Both })?;
let results = lab.probe(env!("CARGO_BIN_EXE_lab-probe"), &ProbeBatch::new().round(specs))?;
let report = lab.scan(env!("CARGO_BIN_EXE_lab-scan"), &quick_scan_with(&lab_targets()))?;
// dropping `lab` removes it
```

- `Lab::start` builds a fresh lab for each test, so no state (conntrack entries, learned path
  MTUs) leaks between tests. Only one lab exists at a time: `start` waits for the previous one to
  be dropped.
- `Lab::probe` runs `lagtrail-probe` probes on the computer through the crate's `lab-probe`
  binary, and `Lab::dig` whole DNS queries (UDP, TCP, DoT, DoH, DoQ) through `lab-dig`.
- `Lab::start` passes the crate's `lab-doq` binary (DNS over QUIC, forwarding to TCP 53 on the
  same address) to `lab.sh up --doq`. Python's standard library has no QUIC.
- `Lab::scan` runs a scan suite there through the `lab-scan` binary and returns the
  `ScanReport`. `lab_targets()` points the Quick scan at the lab's servers, because the lab has
  no route to the public resolvers. `tests/diagnosis.rs` runs it for every scenario and checks
  the diagnosis engine's findings (S10, ADR 014). `lab_dns_targets()` does the same for the
  Full diagnostics' DNS tests (S21, ADR 026), and `tests/dns.rs` checks the DNS scenarios.
- `Lab::net` runs the Full diagnostics' network tests (S21 part 2) on the computer through the
  `lab-net` binary; `lab_net_targets()` points them at the lab: the web server's HTTPS, its
  HTTP/3 endpoint (`lab-doq --alpn h3 --port 443`), its ports, `/generate_204` for the
  connectivity check, and the router for UPnP, NAT-PMP and PCP. `tests/network.rs` checks the
  network scenarios.
- `Lab::run_in_host` runs any program there as the calling user.
- Lab tests are `#[ignore]`d, so `cargo test --workspace` skips them on every OS.

## Adding a scenario

1. Add `scenarios/<name>.sh` defining `scenario_summary`, `scenario_usage` and
   `scenario_apply`. Put nftables rules in tables named `mnd_scen*`, servers under
   `start_server <node> scenario-<id>`, and change only the link qdiscs and MTUs. `lab.sh reset`
   clears exactly these.
2. Add a `Scenario` variant in `crates/lagtrail-lab/src/lib.rs` (a unit test checks that every
   script has one).
3. Add an integration test in `crates/lagtrail-lab/tests/scenarios.rs` that shows the scenario
   does what it claims, next to a control (the baseline test or a variant of the scenario).
4. Add the findings the diagnosis should give in `crates/lagtrail-lab/tests/diagnosis.rs`, and
   to the table in ADR 014.
