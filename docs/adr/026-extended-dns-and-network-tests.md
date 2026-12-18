# ADR 026: Extended DNS and network tests

- **Status:** proposed (S21, 2026-12-17). Part 1: DNS (E2–E8), decisions 1–7. Part 2: router,
  route and services (C5–C7, D7, D9, F5–F7, G4), decisions 8–11, in a second pull request.
- **Relates to:** DESIGN §4.3 (libraries), §5.2 (suites), §7 E2–E8, §8 (diagnosis), §10.1
  (monitors), §15 (network etiquette), §16 (lab); ADR 009 (probe engine), ADR 012 (fault lab),
  ADR 013 (Quick scan, public lookups), ADR 014 (diagnosis), ADR 017 (Diagnostics tab), ADR 018
  (Tools tab), ADR 019 and 020 (monitors); PLAN.md S21

## Context

PLAN.md S21 asks for the DNS tests E2–E8 (protocols, cache, late answers, interception, NXDOMAIN
rewriting, DNSSEC, large answers), the router and addressing tests C5–C7, the route tests D7 and
D9, the service tests F5–F7 and G4, new diagnostic rules, and a fault-lab scenario for every test.
ADR 014 lists the branches the Quick scan leaves to S21, ADR 018 leaves DoT, DoH and DoQ to it,
and ADR 019/020 leave it the DNS monitor's other protocols.

That is too much for one reviewable pull request. The lab is the binding constraint: before S21
it had DNS over UDP only, no TLS and no QUIC.

## Decisions

### 1. Two pull requests

- **Part 1 (this one):** E2–E8 end to end: probe code, lab scenarios, facts and rules, the
  Diagnostics tab, the Tools tab and the DNS monitor.
- **Part 2:** C5–C7, D7, D9, F5–F7 and G4, on top of part 1's suite and lab infrastructure.

### 2. DNS over TLS, HTTPS and QUIC in `dig`, on the crate's one TLS stack

`lagtrail_probe::dig` (S14) gains three transports. It keeps its contract: one packet from the
prober's budget, one hard time limit for the whole exchange, cancellable at once.

| Transport | How                                                                                                   |
| --------- | ----------------------------------------------------------------------------------------------------- |
| DoT       | TCP to port 853, TLS with ALPN `dot`, then RFC 7766 framing (the TCP code, generic over the stream)   |
| DoH       | TCP to port 443, TLS with ALPN `http/1.1`, one `POST /dns-query` of `application/dns-message` (hyper) |
| DoQ       | QUIC to UDP port 853 with ALPN `doq`, one query on one bidirectional stream, message id 0 (RFC 9250)  |

- **One TLS configuration.** `http_timing`'s private `tls_config()` moved to a crate module
  `tls`: rustls with the `ring` provider and `rustls-platform-verifier`, built once per ALPN list.
  DoT, DoH, DoQ and HTTPS therefore trust exactly what the system trusts (ADR 018), and there is
  no second HTTP or TLS stack.
- **The server is an address, the certificate a name.** A query goes to the address under test
  (E2 compares transports to the same server), with `tls_name` as SNI, as the name checked and,
  for DoH, as `Host`. Without it the address is checked against the certificate (1.1.1.1 and
  8.8.8.8 carry their addresses).
- **Encrypted queries run on a thread of their own** with a small runtime. The system's
  verifier may block (ADR 018), and the engine's single thread must not. The packet is taken from
  the budget first, and a cancel returns at once.
- **EDNS(0)** can be added to a query (buffer size, DNSSEC OK). Answers report their own OPT
  record. `DnsRecordType` gains `DNSKEY` (a large signed answer for E8).
- **New error codes** `certificate`, `tls` and `http_status(code)` say why an encrypted query
  failed. In the flow test they count as answered (the server spoke).
- **`ProbeRunner::dig`**, a trait method with a default that skips (`unsupported(dns_message)`),
  lets the scan run whole-message queries through the same runner. Simulated runners need no
  change, and the core's tests stay packet-free.

**Facts checked before choosing** (2026-12-17, a few queries from the maintainer's Mac):

- DoH over HTTP/1.1: 1.1.1.1 and 8.8.8.8 answer; 9.9.9.9 answers `505 HTTP Version Not
Supported`. HTTP/2 would need `h2`, which is not in the tree. The scan therefore uses 1.1.1.1
  and 8.8.8.8 for DoH, and Quad9 stays a plain-DNS target.
- DoQ: none of 1.1.1.1, 8.8.8.8 and 9.9.9.9 answers QUIC on UDP 853. A QUIC version negotiation
  probe got answers on UDP 443 from all three (HTTP/3), so the probe itself was not the problem.

**New dependency: `quinn` 0.11** (MIT OR Apache-2.0), for DoQ and, in part 2, for F6 (QUIC).

- It adds five crates to `Cargo.lock`: `quinn`, `quinn-proto`, `quinn-udp`, `lru-slab` and
  `rand_pcg`. rustls, ring, tokio and the rest were already there.
- It uses the same rustls configuration, so DoQ checks certificates as DoT and DoH do.
- Size: about 0.6 MB in a release build (see "Results").
- _Rejected:_ `hickory-resolver` with its DoT/DoH/DoQ features (DESIGN §4.3 names it). It brings
  its own connection handling and HTTP/2 stack, hides the phases, and pulls in `quinn` anyway.
  A version-negotiation probe instead of a real DoQ query: it would prove that something speaks
  QUIC on port 853, not that it answers DNS, so it would not be E2.

### 3. The DNS tests: `lagtrail_probe::dns_checks`

A generic module over `ProbeRunner`, like `flow` and `trace`. For each server, the tests run one
after another, so their timings do not disturb each other; servers run at the same time.

| Test | What is sent                                                                                    | Verdict                                                                   |
| ---- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| E2   | The popular name over every transport of the server, two rounds                                 | Per transport: works, fails or mixed; median time and handshake           |
| E3   | The popular name once (to warm the cache), then 3 × the popular name and 3 × a random subdomain | Medians of cached and uncached lookups                                    |
| E4   | 5 probe-engine queries, 200 ms apart, timeout 1 s, late window 2 s                              | Answered, late, lost; median of the late answers                          |
| E5   | An identity question over UDP, and over the first encrypted transport that works                | `same`, `different`, `plain_failed` or `undetermined`                     |
| E6   | Random `mnd-…` labels under two parents that cannot have them                                   | NXDOMAIN answers, and answers with an address (rewritten)                 |
| E7   | A name with a broken signature and a signed name, both with DNSSEC OK                           | `validating` (SERVFAIL), `not_validating` (it resolves) or `undetermined` |
| E8   | A large answer over UDP with EDNS, over UDP without EDNS, and over TCP                          | `ok`, `udp_lost`, `tcp_fallback_broken` or `undetermined`                 |

- **E5 compares port 53 with TLS.** A middlebox can answer port 53 in a server's name, but it
  cannot answer inside TLS without the server's key. Cloudflare's `whoami.cloudflare` (class CH,
  ADR 013) returns the asker's address. Two outcomes point at interception:
  - `different`: the plain answer names someone else;
  - `plain_failed` while ordinary UDP queries to the server work: an interceptor that forwards
    ordinary queries cannot answer the identity question (ADR 013: `whoami.cloudflare` fails on
    such networks). This is the common case at home.
    Both make `dns_redirected` **strong, not certain**: the answer names the asker, and behind a
    pooled NAT or two uplinks two flows may leave from different addresses. Google's
    `o-o.myaddr.l.google.com` names the resolver instance, which may differ between two queries, so
    8.8.8.8 has no identity question. With port 53 dropped, `plain_failed` is E2's finding, not
    interception.
- **E8's verdicts need the context.** `udp_lost` requires that small UDP answers arrive (E2) and
  that TCP brings the same large answer. Public resolvers cap UDP at 1,232 bytes (DNS Flag Day
  2020), so on the internet E8 mostly tests EDNS and the TCP fallback; fragmentation shows with
  resolvers that send larger datagrams, such as some routers, and in the lab.
- **A test that measured nothing is absent** (DESIGN §5.3). A runner without `dig`, a blocked
  query or a cancelled one leaves its field empty, never "failed".
- About 30 queries per server; one server's worst case is 50 s.

### 4. The Full diagnostics suite

DESIGN §5.2 names "Full diagnostics" next to the Quick scan. S21 adds it as
`SuiteId::FullDiagnostics`: the Quick scan's stages unchanged, then one stage with a `dns_checks` step (time
limit 60 s, the whole suite 240 s). The Quick scan keeps its 3 minutes, its packet bounds and its
lab expectations (ADR 014).

- **Targets** (`DnsCheckTargets`, like `QuickScanTargets`): the system's resolvers over UDP and
  TCP; 1.1.1.1 (`cloudflare-dns.com`) and 8.8.8.8 (`dns.google`) over UDP, TCP, DoT and DoH, the
  Quick scan's own resolvers. An address declared twice is tested once (the system role and every
  transport kept). The lab passes its own.
- **Names:** `example.com` (IANA's) for the popular and the random (uncached) names;
  `mnd-<random>.invalid` (RFC 6761) and `mnd-<random>.com` for nonexistent names. Random labels
  under `example.com` and `example.net` get NOERROR without records, not NXDOMAIN (seen on
  1.1.1.1 on 2026-12-17), so they cannot show rewriting. Comcast's long-lived test domain
  `dnssec-failed.org` for E7; the root's `DNSKEY` (about 1.1 kB with signatures) for E8.
- **Etiquette and disclosure (DESIGN §15).** Nothing is scanned; each server gets about 30
  queries. `lagtrail scan --full` names the extra parties in its usage text. With the public
  lookups off (ADR 013's opt-out), the suite drops E5's `whoami.cloudflare` question
  (`DnsCheckTargets::without_identity`); the app does this when it builds the suite.
- **Where to start it:** a "Run full diagnostics" button in the Diagnostics tab's scan panel
  (`scan_start` takes an optional `suite`), and `lagtrail scan --full`. Overview's "Run
  diagnostics" still starts the Quick scan, and so do the tray, the alerts and the experiments.

### 5. Diagnosis: facts, findings, rules

Fifteen new facts read the `dns_checks` step (`facts::dns_checks`); counts cover the servers on
which a test could be judged. A Quick scan has none of them, so no new rule can fire on it (a unit
test checks this). All findings belong to the DNS stage.

| Finding                   | Kind    | When                                                                      | Level                          | Suspects        |
| ------------------------- | ------- | ------------------------------------------------------------------------- | ------------------------------ | --------------- |
| `dns_plain_blocked`       | problem | a public resolver's UDP fails while an encrypted transport works          | certain with 2 servers, strong | router WAN, ISP |
| `dns_redirected`          | problem | E5 `different`, or `plain_failed` on a server whose UDP works             | strong                         | router LAN, ISP |
| `nxdomain_rewritten`      | problem | the system resolver gives addresses for nonexistent names                 | certain with an honest control | services        |
| `dns_answers_late`        | problem | ≥ 3 late answers and ≥ 50 % of the system resolver's E4 queries; ≥ 2 late | strong; circumstantial         | services        |
| `dns_uncached_slow`       | problem | uncached lookups ≥ 300 ms slower than cached ones                         | circumstantial                 | services        |
| `dns_large_answers_lost`  | problem | E8 `udp_lost` on a server                                                 | strong                         | router WAN, ISP |
| `dns_tcp_fallback_broken` | problem | E8 `tcp_fallback_broken` on a server                                      | strong                         | services        |
| `dns_encrypted_blocked`   | note    | a public resolver's plain DNS works while every encrypted transport fails | strong                         | —               |
| `dnssec_not_validated`    | note    | the system resolver resolves the broken name                              | strong                         | —               |

- **Notes, not problems:** encrypted DNS filtered by a company or hotel network, and a resolver
  that does not validate DNSSEC (many providers' do not), are facts about the network, not faults
  of the connection. They never displace "No problem found".
- **`dns_redirected` next to `dns_intercepted`.** ADR 014's `dns_intercepted` comes from the
  traceroute and says where (hop 1: the router). `dns_redirected` comes from E5 and says that it
  happens. Both stand in the interception scenario.
- **Sample size (§8.4):** one late answer among a server's five E4 queries is not a finding; two
  are circumstantial.
- A new next step, `use_encrypted_dns`, ranks after "use a different DNS server".
- The finding texts quote only facts their rules require (an existing unit test checks this).

### 6. The Diagnostics tab, the Tools tab, the monitors

- **Diagnostics:** a "DNS tests" card under the main finding, for runs that have the step: one
  row per server with each transport (time, "no answer", or a dash for "not tested"), then one line
  per test that measured something. `DiagnosticsView.dnsTests` is `null` for a Quick scan (the demo
  view gains the field).
- **Tools (ADR 018):** the DNS tool offers DoT, DoH and DoQ, a TLS name (default: the server's
  name when one was typed) and a DoH path. A port typed after the server overrides the protocol's.
  Results show the handshake, the TLS version and cipher, and the technical detail of a failure.
  `DNSKEY` joins the record types.
- **Monitors (ADR 019, 020):** `MonitorConfig::Dns` gains `protocol` (default `udp`, left out
  when UDP), `tlsName` and `dohPath`. Rows written before S21 read as UDP: **no migration**.
  Over TCP and the encrypted protocols the shortest interval is 10 s, as for HTTP: each query
  opens a connection (and a handshake) to a public resolver. The
  editor offers the protocol and the TLS fields, the automatic name adds the protocol
  (`DNS 1.1.1.1 (DOT)`), and a template "DNS protocols" watches 1.1.1.1 over UDP, TCP, DoT and
  DoH next to the system's DNS, every 30 s. "Turn into a monitor" in the DNS tool now keeps any
  protocol; only a port other than the protocol's and a host name are refused.

### 7. The fault lab

- **A throwaway CA.** `lab.sh up` makes a CA and a server certificate (ECDSA P-256, two days) for
  `dns.lab.example`, `www.lab.example` and the web and resolver addresses, in the lab's state
  directory; `down` removes them. Nothing is committed. `run-host` exports `SSL_CERT_FILE` with
  the CA, which `rustls-platform-verifier` honours on Linux through `rustls-native-certs`: the
  probes trust the lab's CA, and only it, through the same verifier the app uses.
- **The web server is the public resolver** (192.0.2.10, 2001:db8:f::10): UDP and TCP 53, DoT
  on 853 and DoH on 443 (Python's `ssl`, replacing the accept-and-close server there; TCP connects
  still succeed). The resolver (192.0.2.53), which the computer uses, gains TCP 53 and keeps its
  accept-and-close 443 for the Quick scan.
- **DoQ needs a Rust server.** Python's standard library has no QUIC. `lab-doq`, a binary of
  `lagtrail-lab`, accepts DoQ and forwards each query over TCP to the DNS server on the same
  address, so the zone stays in one place. `Lab::start` finds it next to the test binary and
  passes `lab.sh up --doq`. `lab-dig` runs `dig` queries on the computer (`Lab::dig`).
- **The DNS server models what the tests look at:** EDNS buffer sizes and truncation (TC), the AD
  bit and SERVFAIL of a validating resolver (`signed.lab.example`, `bogus.lab.example`), a 3.2 kB
  TXT answer (`big.lab.example`), NXDOMAIN rewriting, delays, an extra delay for names not asked
  before (a cache), and `whoami.lab.example` in class CH, the asker's address, which only the
  internet's servers answer (scenario resolvers refuse it, as a router's forwarder refuses
  `whoami.cloudflare`).
- **`preflight`** also checks the new nftables features: `dnat to` an address and port, the
  fragment-offset match, `exthdr frag` and a chain at priority −450.
- **Scenario resolvers replace the computer's resolver by DNAT** on the internet node (port 53
  → 5353 on the same address), so the public resolver stays honest as a control. A first attempt
  with `redirect` failed: it rewrites to the incoming interface's address.

| Scenario                                  | Where              | What                                                                | Test |
| ----------------------------------------- | ------------------ | ------------------------------------------------------------------- | ---- |
| `dns-block --protocols udp,tcp`           | ISP, forward       | drops port 53 to every address                                      | E2   |
| `dns-block --protocols dot,doh,doq`       | ISP, forward       | drops the encrypted transports to the public resolver               | E2   |
| `dns-slow --delay 1500`                   | resolver           | every answer after 1.5 s                                            | E4   |
| `dns-slow --delay 0 --uncached-delay 400` | resolver           | a name not asked before after 400 ms                                | E3   |
| `dns-intercept` (S09)                     | router             | port 53 from the LAN answered by the router, which refuses `whoami` | E5   |
| `nxdomain-hijack`                         | resolver           | nonexistent names get 203.0.113.80                                  | E6   |
| `dnssec-off`                              | resolver           | does not validate                                                   | E7   |
| `dns-fragments`                           | ISP, before defrag | drops IPv4 fragments and IPv6 fragment headers                      | E8   |

- `tests/dns.rs` checks each scenario against a control; `tests/diagnosis.rs` runs the Full
  diagnostics on each and checks the findings. `lab/run-tests.sh` counts both files.

## Results

**Fault lab** (privileged Ubuntu 24.04 container under Colima, kernel 6.8, nftables 1.0.9): the
9 tests of `tests/dns.rs` and the 9 Full-diagnostics tests of `tests/diagnosis.rs` pass, with all
earlier lab tests.

| Scenario                   | Run  | Findings                                                                  |
| -------------------------- | ---- | ------------------------------------------------------------------------- |
| baseline                   | 14 s | `no_problem_found`, and every DNS fact judged with a count of 0           |
| `dns-block` udp, tcp       | 76 s | `dns_blocked` (Quick scan), `dns_plain_blocked` strong                    |
| `dns-block` dot, doh, doq  | 17 s | note `dns_encrypted_blocked`, `no_problem_found`                          |
| `dns-slow` 1500 ms         | 61 s | `system_dns_failing` (Quick scan, 1 s timeout), `dns_answers_late` strong |
| `dns-slow` uncached 400 ms | 17 s | `dns_uncached_slow` circumstantial                                        |
| `dns-intercept`            | 13 s | `dns_intercepted` (hop 1), `dns_redirected` strong                        |
| `nxdomain-hijack`          | 14 s | `nxdomain_rewritten` certain                                              |
| `dnssec-off`               | 14 s | note `dnssec_not_validated`, `no_problem_found`                           |
| `dns-fragments`            | 16 s | `dns_large_answers_lost` strong                                           |

**On a real network** (one `lagtrail scan --full`, 2026-12-17): it completed with no DNS
finding. It showed one thing the lab could not: random labels under `example.com` and
`example.net` get NOERROR without records from 1.1.1.1, not NXDOMAIN, so they cannot show
rewriting. E6 now uses `.invalid` and `.com` names (§4). Measurements of that network stay out of
the repository (ADR 007).

**Size** (release build of `lagtrail`, the CLI, macOS arm64, LTO): 2.9 MB on `main`, 5.2 MB
with S21. DoQ (`quinn`) accounts for 0.6 MB, measured by building once with the DoQ call stubbed
out. The other 1.6 MB are rustls, the platform verifier and hyper, which the CLI did not use
before `--full` and which the app has shipped since S14.

## Part 2: router, route and services (C5–C7, D7, D9, F5–F7, G4)

Added in the second pull request (S21 part 2, 2026-12-17). Decisions 1–7 still hold.

### 8. The network tests: `lagtrail_probe::net_checks`

One more step, `NetChecks`, in the Full diagnostics' last stage, next to the DNS tests (time
limit 45 s; they run at the same time). Like `dns_checks` it is generic over `ProbeRunner`:
`ProbeRunner::net` is a default method, so the core tests stay packet-free, and HTTP, TLS and
QUIC run on a thread of their own on the crate's one stack (`http_timing`, `tls`). The targets
(`NetCheckTargets::public()`) keep the gateway symbolic; the scan fills it in, and leaves D9 out
without an IPv6 default route. `max_packets` bounds a run.

| Test                 | What it sends                                                                                                                                                     | Result                                                     |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| C5 the router        | NAT-PMP "external address" and PCP ANNOUNCE (UDP 5351); UPnP IGD: an SSDP search, the description, `GetExternalIPAddress`, `GetStatusInfo`, the WAN byte counters | model, protocols, WAN address, uptime                      |
| C6 CGNAT, double NAT | nothing new: C5's WAN address and the traceroute's hops                                                                                                           | shared (100.64.0.0/10), private or public                  |
| C7 the router's DNS  | the DNS tests' round to the gateway's own resolver, when the system does not use it (`ServerRole::Router`)                                                        | answered, lost, median against the fastest public resolver |
| D7 path MTU          | a small HTTPS download (`example.com`) and a large one (at least 32 KiB, `one.one.one.one`)                                                                       | `ok`, `stalled` or undetermined                            |
| D9 IPv6              | TCP connects to 1.1.1.1 and 2606:4700:4700::1111 on 443                                                                                                           | answered and median per family                             |
| F5 HTTPS             | GET of `example.com`, `one.one.one.one`, `dns.google`                                                                                                             | timings, and why one failed (certificate, TLS, timeout…)   |
| F6 QUIC              | a QUIC handshake offering ALPN `h3` to 1.1.1.1 and 8.8.8.8 on UDP 443, next to a TCP connect                                                                      | handshake time or no answer                                |
| F7 outgoing ports    | TCP connects to 1.1.1.1 on 80, 443 and 853, to 8.8.8.8 on 443 and 853                                                                                             | open, closed (refused), filtered (no answer)               |
| G4 captive portal    | `http://connectivitycheck.gstatic.com/generate_204` (Android's and ChromeOS's check), expecting 204                                                               | open, portal, undetermined                                 |

- **Only the gateway's answers are used (C5).** The SSDP search goes to the multicast group, as the
  protocol asks, and to the gateway directly; an answer from another address, or a description URL
  on another host, is ignored: the test is about the router, and other devices on the LAN are none
  of its business. NAT-PMP, PCP and the HTTP calls go to the gateway only. Nothing is changed on the
  router: no port mapping is requested (PCP ANNOUNCE and NAT-PMP opcode 0 only read).
- **The router's answers stay on the computer.** Its model, WAN address and uptime go into the
  run's report in the local database and on the screen, like the rest of the fingerprint; they
  are never sent anywhere (ADR 007, DESIGN §15).
- **SOAP needs POST bodies,** and the description needs the response body, so `http_timing`
  gained both (`HttpSpec::post`, `keep_body`), with a body limit.
- **G4 uses plain HTTP on purpose:** a portal can only rewrite unencrypted traffic. The URL is
  Google's well-known check (Android, ChromeOS); it is disclosed in `scan --help` with every other
  address above, and by operator in the Full diagnostics' hint. A test keeps the help text and
  `NetCheckTargets::public()` in step. G4 has no opt-out of its own (maintainer's decision,
  2026-12-17): it is one light, disclosed request, and the other network tests contact the same
  operators without one; `--no-public-lookup` keeps covering the public address lookups only.
- **Fix of E4 (part 1):** an error (port unreachable, refused) was counted as an answer. Only an
  `ok` status is an answer now; an error is neither an answer nor loss.

### 9. Diagnosis: facts, findings, rules

17 facts (`RouterWanCgnat`, `RouterWanPrivate`, `TraceCgnatHop`, `RouterDns*`,
`LargeTransferStalled`, `Ipv6Route`, `Ipv4Answered`, `Ipv6Answered`, `Ipv6SlowerMs`,
`HttpsCertificateRejected`, `QuicBlocked`, `PortsFiltered`, `CaptivePortal`) and 11 findings.
A Quick scan leaves every one of these facts unset, so none of the rules fires on it.

| Finding              | Kind    | Stage    | When                                                                     |
| -------------------- | ------- | -------- | ------------------------------------------------------------------------ |
| `captive_portal`     | problem | Internet | the connectivity check got another answer (certain)                      |
| `ipv6_broken`        | problem | Internet | an IPv6 route, no IPv6 connect, at least 3 over IPv4 (strong)            |
| `ipv6_slower`        | note    | Internet | IPv6 connects at least 50 ms slower (circumstantial)                     |
| `cgnat`              | note    | Internet | the router's WAN address is shared (strong) or a hop is (circumstantial) |
| `double_nat`         | note    | Internet | the router's WAN address is private (strong)                             |
| `router_dns_failing` | problem | DNS      | at least 3 queries lost and 1 answered                                   |
| `router_dns_slow`    | problem | DNS      | ≥ 50 ms and ≥ 3× slower than the fastest public resolver, 2 answers      |
| `tls_intercepted`    | problem | Services | a certificate the system did not accept (strong)                         |
| `pmtu_black_hole`    | problem | Services | the large download stalled after the small one arrived (strong)          |
| `quic_blocked`       | note    | Services | QUIC got no answer where TCP to the same address did                     |
| `ports_blocked`      | note    | Services | a port got no answer where another port at that address opened           |

- **A new stage, `Services`**, between DNS and the radio stage (S20). After merging S20 and S22
  the order is Run, Permissions, Local, Gateway, Internet, Loss, Load, DNS, Services, Radio,
  Verdict. Load stays right after Loss, where S22 put it; Radio stays after every path stage, so
  a weak signal is the main finding only when nothing else is wrong.
- **CGNAT and double NAT are notes:** they explain why port forwarding and some games fail, but
  are not faults. QUIC and port filters are notes too: browsers and apps fall back to TCP.
- Every text quotes only facts its rule's `when` guarantees (the unit test from part 1).

### 10. The Diagnostics tab

A **Network tests** card under the DNS tests card, for Full diagnostics runs only: the router
(model, protocols, WAN kind, uptime), the login-page check, each HTTPS site, the large download,
IPv4 against IPv6, each QUIC endpoint and each port. Red only where the finding is a problem;
QUIC and port filters stay neutral; an untested part is a dash (§5.3). The DNS tests card names
the router's own resolver ("the router's") instead of calling it public. "Suggested next steps"
also got S20's `MoveCloser` and `CheckWifiChannel` into its effort order: missing, they sorted
first; a test now requires every `Next` to have a place.

### 11. The fault lab

- A fake home router **"ExampleNet EX-1000"** (a model that does not exist) in `labsrv.py`:
  SSDP, the IGD description and SOAP, NAT-PMP and PCP, with a chosen WAN address.
- `lab-doq --alpn h3 --port 443` is the web server's HTTP/3 endpoint for F6; `labsrv.py` serves
  `/generate_204` for G4; D7 uses S09's `/small` and `/big`. `lab-net` runs `net_checks` on the
  computer, and `lab_net_targets()` points them at the lab's servers.

| Scenario         | Where  | What it does                                                                     | Test   |
| ---------------- | ------ | -------------------------------------------------------------------------------- | ------ |
| `router-igd`     | router | answers UPnP, NAT-PMP and PCP; `--wan A` sets the WAN address                    | C5, C6 |
| `router-dns`     | router | a resolver of its own that the computer does not use, answering late (`--delay`) | C7     |
| `tls-intercept`  | router | sends LAN HTTPS to its own TLS server with an untrusted certificate              | F5     |
| `port-block`     | ISP    | drops chosen TCP and UDP ports (`--tcp`, `--udp`, default UDP 443)               | F6, F7 |
| `ipv6-broken`    | ISP    | forwards no IPv6; IPv4 untouched                                                 | D9     |
| `mtu-blackhole`  | ISP    | (S09) smaller MTU, ICMP "too big" dropped                                        | D7     |
| `captive-portal` | router | (S09) redirects plain HTTP to a login page                                       | G4     |

- `tests/network.rs` checks `net_checks` on each scenario against the baseline;
  `tests/diagnosis.rs` runs the Full diagnostics and checks the findings. `lab/run-tests.sh`
  counts both.

### Results of part 2

**Fault lab** (the same container as part 1, Linux kernel 6.8, nftables 1.0.9): all 57 lab
tests pass, of which 8 in `tests/network.rs` and 9 new Full-diagnostics cases in
`tests/diagnosis.rs` (2026-12-17, on the branch merged with S20 and S22).

| Test   | Lab scenario                              | `tests/network.rs` (net_checks)                                                                             | `tests/diagnosis.rs` (Full diagnostics) → finding                 |
| ------ | ----------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| all    | baseline                                  | HTTPS 200, large download ok, no portal, QUIC ok, ports open, IPv4 = IPv6 = 5/5; the router answers nothing | no problem, no note                                               |
| C5, C6 | `router-igd --wan 100.64.0.1`             | model "ExampleNet EX-1000", UPnP, NAT-PMP, PCP, shared WAN                                                  | note `cgnat` (strong), no problem                                 |
| C6     | `router-igd --wan 10.44.0.1`              | —                                                                                                           | note `double_nat`, not `cgnat`                                    |
| C5     | `router-igd` (its real WAN, 198.51.100.2) | —                                                                                                           | no note                                                           |
| C7     | `router-dns --delay 300`                  | the router's resolver answers, slowly                                                                       | `router_dns_slow`                                                 |
| D7     | `mtu-blackhole`                           | small download ok, large stalls                                                                             | `pmtu_black_hole`, not `flow_dependent_loss`                      |
| D9     | `ipv6-broken`                             | IPv4 connects, IPv6 does not                                                                                | `ipv6_broken`                                                     |
| F5     | `tls-intercept`                           | certificate rejected                                                                                        | `tls_intercepted`                                                 |
| F6, F7 | `port-block --tcp 853 --udp 443`          | QUIC no answer, TCP 853 filtered                                                                            | notes `quic_blocked`, `ports_blocked`, no problem                 |
| G4     | `captive-portal`                          | the connectivity check gets the login page                                                                  | `captive_portal` (certain, main finding) and `traffic_restricted` |

**On a real network** (one `lagtrail scan --full` from the CLI, 2026-12-17): no finding of part 2.
The three HTTPS sites, the large download (over 32 KiB), the connectivity check, both QUIC
handshakes and every port worked. C5, C7 and D9 rest on the lab: the unsigned CLI has no Local
Network permission, so it does not ask the gateway (by design). The card's layout is covered by the
UI tests only. Measurements of that network stay out of the repository (ADR 007).

## Left out (and where it goes)

- **UPnP beyond the gateway** (other IGDs, media servers on the LAN): not the router's
  question, and a list of the user's devices is more than the diagnosis needs.
- **Monitors and Tools for the network tests:** they run in the Full diagnostics only. A
  captive-portal or QUIC monitor can reuse `net_checks` later.
- **CGNAT from the public address alone** (comparing the router's WAN address with the address
  the internet sees): needs the public lookup; C6 uses what the router and the traceroute say.
- **DoQ in the public defaults:** no allowed public resolver speaks it (§2). DoQ is in the lab,
  the Tools tab and the monitors, for a resolver the user names.
- **DoH over HTTP/2** (Quad9 and others that refuse HTTP/1.1): needs `h2`; a decision for later.
- **Alert metrics for DNS protocols** (ADR 022 expected S20–S22 to add metrics): a DNS monitor
  per protocol already feeds the existing latency and loss alerts.
- **Overview's button** stays the Quick scan; making it the Full diagnostics adds a minute to
  the most-used action, a choice for the maintainer.

## Consequences

- The Quick scan, its stored reports and its lab expectations are unchanged. Stored reports and
  `fixtures/original-session.json` still read (the new step and fields are additions).
- `StepKind`, `StepResult`, `SuiteId`, `FindingId`, `Fact`, `Next`, `ErrorCode`, `Feature`,
  `DnsRecordType` and `Value` (a new `millis`) gain variants; S20 and S22 merge them with theirs.
- A run of the Full diagnostics sends about 30 DNS queries to each of the system's resolvers,
  1.1.1.1 and 8.8.8.8, on top of the Quick scan.
- The lab needs `openssl` (checked by `preflight`) and builds `lab-doq` with the lab tests.
- Part 2: a Full diagnostics run also sends at most `NetCheckTargets::max_packets()` probes and
  requests (about 40: the router's few UDP packets and HTTP calls, 5 HTTPS GETs, 2 QUIC
  handshakes, 10 TCP connects for ports and up to 10 for IPv6), all to the addresses in
  `scan --help`. `StepKind`, `StepResult`, `Stage`, `FindingId`, `Fact` and `ServerRole` gain
  variants; stored reports without the step still read.

## Verification

- Unit tests: `dig` (UDP, TCP, framing; the encrypted transports in the lab), `dns_checks` on a
  fake resolver (each verdict, nothing measured without `dig`), the suite (Full diagnostics after
  the Quick scan, bounds), the rules (each finding and its ladder, none on a Quick scan), the
  monitor configuration (old rows stay UDP; bad TLS names and DoH paths refused), the Tools
  request and its monitor mapping, the DNS tests view, and the UI (the card, the button, the DNS
  tool's fields, the monitor editor).
- Fault lab: as in "Results", locally and in the `Fault lab (ubuntu-24.04)` workflow.
- Part 2: unit tests of `net_checks` on a fake runner (each verdict; NAT-PMP, PCP and UPnP
  description parsing; only a description on the gateway is followed), the suite step and its
  bounds, each rule and its texts, the network tests view and its JSON names, the CLI help
  naming every address, the effort order, and the UI (the card, its states, the router's DNS
  role); the fault lab as in "Results of part 2".
