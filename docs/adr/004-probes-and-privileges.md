# ADR 004: Probes and privileges

- **Status:** accepted (S02, 2026-12-12)
- **Relates to:** DESIGN §4.1, §4.3, §6, §18 (R1, R2, R9); PLAN.md §5 (S02, S27), §6

## Context

The flow test (DESIGN §1, §8) sends probes from a **fixed source port** to a fixed destination and,
to find where a flow dies, the same probes with a **limited TTL**, matching each ICMP Time Exceeded
to the flow it belongs to. The core must do this without administrator or root rights. DESIGN §4.1
left several cells "to be verified": TCP traceroute on macOS and Linux (R2), per-flow UDP/TCP
traceroute on Windows (R1) and ICMP without root on Linux distributions (R9).

## How it was checked

`crates/lagtrail-probe/examples/capabilities` prints a matrix for one OS:

```sh
cargo run -p lagtrail-probe --example capabilities -- --target 1.1.1.1
```

| Check               | What it does                                                                                                                                                       |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `raw-icmp-socket`   | opens `SOCK_RAW`/`IPPROTO_ICMP` (reference: what classic traceroute needs)                                                                                         |
| `icmp-dgram-socket` | opens `SOCK_DGRAM`/`IPPROTO_ICMP` (unprivileged "ping" socket)                                                                                                     |
| `icmp-echo`         | 3 echo requests (ping socket; `IcmpSendEcho2` on Windows)                                                                                                          |
| `icmp-ttl`          | echo with TTL 1, 2, … until a router answers with Time Exceeded attributed to the request                                                                          |
| `udp-fixed-port`    | 3 DNS queries, each from a **new** socket bound to the same source port                                                                                            |
| `udp-ttl`           | UDP to port 53 with TTL 1, 2, …; Time Exceeded must be attributed to this flow; then 3 probes at that TTL                                                          |
| `tcp-fixed-port`    | 3 connections to port 443 from a new socket bound to the same port (no `SO_REUSEADDR`), closed with RST                                                            |
| `tcp-ttl`           | non-blocking `connect()` to port 443 with TTL 1, 2, … (TCP traceroute); Time Exceeded must be attributed to this flow; then 3 probes at that TTL, same source port |

Results are **works**, **no answer** (the OS permitted every step but nothing came back within the
timeout), **needs privileges** (EPERM, EACCES, WSAEACCES), **unsupported** or **fails**. Keeping
"permitted" apart from "answered" matters on hosted CI runners, whose networks drop ICMP. Probes
go only to 1.1.1.1, 8.8.8.8, 9.9.9.9 or RFC 5737 addresses, one at a time, each with a hard timeout.

Where it ran:

- **macOS 27.0.1** on the developer's Mac, as a standard user (uid 501), against 1.1.1.1 and
  9.9.9.9, with the sweep starting at TTL 1 (home gateway) and at TTL 2 (first ISP router, i.e.
  through the home NAT).
- **Ubuntu 24.04** (GitHub-hosted runner, kernel 7.0) as a separate user without capabilities
  (`CapEff 0`): in a lab of network namespaces (host `192.0.2.1` → router `192.0.2.2` /
  `198.51.100.1` → server `198.51.100.2`) with `ping_group_range` set to `1 0` and to
  `0 2147483647`, and against 1.1.1.1; as root for comparison.
- **Windows Server 2025** (GitHub-hosted runner, build 26100) as the elevated runner account and as a
  standard user, against 1.1.1.1. The standard user is a local account started through a scheduled
  task; `whoami /groups /priv` for it shows only `Users` (no `Administrators`), the Medium
  mandatory level and no privileges beyond `SeChangeNotifyPrivilege` and
  `SeIncreaseWorkingSetPrivilege`.

The temporary workflow and scripts were removed before merge; the table below summarises the raw
results.

## Results

| Capability                             | macOS (standard user)                                                                    | Linux (user without capabilities)                                                                 | Windows (standard user)                                                                      |
| -------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Raw ICMP socket                        | needs privileges (EPERM)                                                                 | needs privileges (EPERM)                                                                          | **opened, and an echo request was sent** (note 4); receiving unverified                      |
| ICMP datagram socket                   | **works**                                                                                | **works** if the user's group is in `ping_group_range`, otherwise needs privileges (EACCES)       | unsupported (WSAEPROTONOSUPPORT)                                                             |
| ICMP echo                              | **works** (datagram socket)                                                              | **works** (ping socket) under the same condition                                                  | `IcmpSendEcho2` permitted; replies **unverified** (note 1)                                   |
| ICMP with TTL + Time Exceeded          | **works**: the datagram socket receives Time Exceeded quoting the echo id/seq            | **works**: ping socket + `IP_RECVERR`, error queue returns the expired request                    | `IcmpSendEcho2` with TTL permitted; Time Exceeded **unverified** (note 1)                    |
| UDP from a fixed source port           | **works**                                                                                | **works**                                                                                         | **works**                                                                                    |
| UDP with TTL + Time Exceeded, per flow | **works**: separate ICMP datagram socket, matched by the quoted ports; also through NAT  | **works**: `IP_RECVERR` on the UDP socket; independent of `ping_group_range`                      | `IP_RECVERR` + `SIO_UDP_NETRESET` accepted; delivery **unverified** (notes 1, 2)             |
| TCP from a fixed source port, repeated | **works** (close with RST, rebind without `SO_REUSEADDR`)                                | **works**                                                                                         | **works**                                                                                    |
| TCP traceroute (`connect()` with TTL)  | **works**: ICMP datagram socket, matched by the quoted ports; the connect only times out | **works**: `IP_RECVERR`; the connect fails with EHOSTUNREACH and the error queue names the router | `TCP_FAIL_CONNECT_ON_ICMP_ERROR` accepted; `TCP_ICMP_ERROR_INFO` **unverified** (notes 1, 2) |

Notes:

1. **The hosted runners' network drops ICMP.** On Windows no echo reply and no Time Exceeded ever
   arrived, also for the elevated account and for `IcmpSendEcho2`, while UDP and TCP to the same
   resolver worked and TTL-limited TCP reached it at TTL 9. Ubuntu runners on the same network
   (runs 2 and 3) saw the same silence, and the same Ubuntu checks saw every answer on a runner
   hosted elsewhere (run 1) and in the lab. So the Windows "no answer" results say nothing about
   Windows itself: they only show that no step needs administrator rights.
2. **A local imitation of a router did not help.** An elevated script sent forged ICMP Time Exceeded
   messages (and, as a control, Port Unreachable) quoting the probe's ports to the host's own
   address, with and without its own IPv4 header, with the firewall on and off. Not even the
   control reached the UDP socket. The forged messages were not delivered, the cause was not
   determined, and the experiment says nothing about real Time Exceeded messages.
3. **Routers rate-limit Time Exceeded.** On the Mac, the third back-to-back group of TTL-1 probes
   (about 9 within 3 s) lost answers; the same probes after a pause got 3/3. Linux, for example,
   allows a burst of 6 ICMP errors and then 1 per second per destination by default. The spike
   pauses 4 s before each TTL check.
4. On the Windows runner the standard user (see above) **opened a raw ICMP socket and sent an echo
   request through it**; `DisableRawSecurity` (the registry switch that lifts the administrator
   check) was not set. Microsoft documents raw sockets as administrator-only, so this needs
   confirming on Windows 11. Receiving through such a socket could not be tested (note 1). If it
   works, a raw ICMP socket could be the Windows counterpart of the macOS ICMP listener.
5. `ping_group_range` on the Ubuntu 24.04 runner image is the kernel default `1 0` (nobody may open
   ping sockets). Desktop Ubuntu, Fedora, Arch and Flatpak sandboxes were **not checked**.
6. Once (in about 10 runs of 3 connections), an immediate reconnect from the same source port to
   1.1.1.1:443 after an RST close timed out on macOS (`tcp-fixed-port` 2/3); the cause is unknown.
   (Later: probably macOS RST rate limiting on a reused flow; see ADR 009.)
7. (Later, S07.) In S07 a TTL-limited connected UDP socket and a connecting TCP socket on macOS
   also got the Time Exceeded as a socket error (`EHOSTUNREACH`), often before the ICMP listener
   reported it; the spike had seen the TCP connect only time out. The cause of the difference was
   not determined. The probes now wait briefly for the listener's report, which names the router
   (ADR 011).

## Decision

**Unprivileged probes in the core** (`lagtrail-probe`, S05 and S07):

| OS      | ICMP echo                                         | ICMP errors for TTL-limited UDP/TCP probes                                                                                                                               |
| ------- | ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| macOS   | ICMP datagram socket                              | **one ICMP datagram socket per process** as a listener; it sees the host's ICMP (with the IPv4 header), so it dispatches by quoted protocol, source port and destination |
| Linux   | ping socket when permitted, otherwise not offered | `IP_RECVERR` on each probe socket and `recvmsg(MSG_ERRQUEUE)`; the kernel does the attribution                                                                           |
| Windows | `IcmpSendEcho2` (synchronous or with an event)    | `IP_RECVERR` + `SIO_UDP_NETRESET` (UDP) and `TCP_FAIL_CONNECT_ON_ICMP_ERROR` + `TCP_ICMP_ERROR_INFO` (TCP), **behind a capability check**                                |

- **Linux without ping sockets** (`ping_group_range` excludes the user): ICMP echo and ICMP
  traceroute are shown as unavailable with the two fixes from DESIGN §6 (sysctl or `setcap` on the
  helper); UDP and TCP probes, including per-flow traceroute, work unchanged.
- **Windows per-flow traceroute stays unconfirmed (R1 open).** It is implemented on the Winsock path
  above, which needs no administrator rights, and is marked experimental until the spike example
  is run on a real Windows 11 machine (S23 at the latest; one command). That run also shows whether
  a raw ICMP socket opens for a standard user there (note 4), which would allow a macOS-style ICMP
  listener as a second unprivileged path. If neither path delivers Time Exceeded, per-flow UDP/TCP
  traceroute on Windows moves to the privileged helper (S27) and the app offers ICMP traceroute
  (`IcmpSendEcho2`) only, as PLAN.md §6 foresees. The flow test
  itself (does this source port and destination work) needs no ICMP and is unprivileged on all
  three systems.
- **Flow test rules** that follow from the results:
  - TCP probes close with RST (`SO_LINGER` 0) so that the same source port can be reused at once,
    without `SO_REUSEADDR` and without TIME_WAIT; TTL-limited TCP probes set `SO_REUSEADDR`.
    (Later: the port, but on macOS not the same flow; see ADR 009.)
  - A single failed probe does not decide a flow's verdict (note 6): "always works" or "always
    fails" is judged over several probes.
  - Time Exceeded from a hop is rate-limited by the router: a silent hop is "unknown", not "loss",
    and TTL sweeps are paced (at most a few probes per hop per second).
  - Every probe has a hard timeout (`poll`/`SO_RCVTIMEO`, `connect_timeout`, the `IcmpSendEcho2`
    timeout).

**The privileged helper (S27)** gets only what is impossible without privileges: packet capture,
raw sockets for reliable loss direction (R4), ICMP echo on Linux systems that block ping sockets
(as an alternative to the sysctl), and per-flow traceroute on Windows if both unprivileged paths
above fail.

**`unsafe` code.** Windows probes call IP Helper and Winsock through FFI. `lagtrail-probe`
therefore uses its own lint table with `unsafe_code = "deny"` instead of the workspace's `forbid`;
only modules with an explicit `#[allow(unsafe_code)]` and a `SAFETY:` comment on each block may use
it (`examples/capabilities/windows.rs` and, since S05, `src/sys/windows.rs`). macOS and Linux probes stay safe Rust (`socket2`,
`nix`). The other crates keep `forbid`.

## Consequences

- R2 is closed: TCP traceroute without privileges works on macOS and Linux.
- R9 is partly closed: the behaviour with and without ping sockets is known and the core does not
  depend on them; the defaults of other distributions and Flatpak are still unknown (S24).
- R1 stays open until a run on Windows 11 (PLAN.md §7 already asks for a Windows machine).
- The ICMP listener on macOS receives ICMP meant for other applications; it must parse defensively
  and discard what it cannot attribute (the spike already ignores unrelated messages).
- `surge-ping` (DESIGN §4.3) was not evaluated: our own thin layer covers what is needed.
- The spike example stays in the repository as a diagnostic tool for S05, S07, S23 and S24, and its
  packet parser is unit-tested in `cargo test --workspace`.
