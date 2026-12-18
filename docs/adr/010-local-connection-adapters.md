# ADR 010: Local connection adapters

- **Status:** accepted (S06, 2026-12-12)
- **Relates to:** DESIGN §5.2, §5.3, §6, §7 (A1–A5, A7, A10); ADR 004, ADR 005, ADR 006

## Context

S06 reads the local connection: interfaces, addresses, gateway, routes, DNS, VPN and proxy,
interface counters, UDP/TCP statistics, permissions and network change events. macOS gets a full
implementation; Windows and Linux get what `netdev` provides and report the rest as unsupported.
ADR 005 leaves S06 two decisions: how often the Local Network check runs, and not relying on the
ARP table. ADR 006 assigns the macOS App Nap activity to S06 or S15.

## Options and decisions

### 1. Shape of the adapters

DESIGN §5.2 sketches traits (`InterfaceProvider`, `RouteProvider`, …). Each OS has exactly one
implementation, chosen at compile time, so traits would add indirection without a second
implementation to switch to. **Decision:** free functions behind `cfg` in
`lagtrail-platform::local`, as the S03 modules already do. `local::snapshot()` reads everything
once. Each part is a `Section<T>`: `ok` with a value, `unsupported` (not implemented on this OS)
or `failed` with an error for the log. The JSON therefore has the same keys on every OS.

### 2. Data sources

| Item (DESIGN §7)               | macOS                                                                      | Windows, Linux                        |
| ------------------------------ | -------------------------------------------------------------------------- | ------------------------------------- |
| Interfaces, addresses (A1)     | `netdev`                                                                   | `netdev`                              |
| Default route and gateway (A1) | `netdev`                                                                   | `netdev`                              |
| Routing table (A1)             | `sysctl(NET_RT_DUMP2)`                                                     | unsupported (S23, S24)                |
| Link speed (A2)                | `netdev` (`SIOCGIFMEDIA`)                                                  | `netdev`                              |
| Duplex, media active (A2)      | `SIOCGIFMEDIA`                                                             | none                                  |
| Counters (A3)                  | `sysctl(NET_RT_IFLIST2)`, 64-bit packets, bytes, errors, drops, collisions | `netdev`, bytes only                  |
| DNS (A4)                       | `scutil --dns`: default, per-domain and scoped resolvers                   | `netdev`: default interface's servers |
| Proxy (A5)                     | `scutil --proxy`                                                           | unsupported                           |
| VPN (A5)                       | tunnel interfaces + routes; services from `scutil --nc list`               | tunnel interfaces only                |
| UDP/TCP statistics (A7)        | `sysctl net.inet.{udp,tcp}.stats`                                          | unsupported                           |
| Permissions (A10)              | Location, Local Network, ICMP                                              | ICMP (Linux), Location (S03 code)     |
| Change events                  | `PF_ROUTE` socket                                                          | polling `netdev` every 2 s            |

- `netdev` became a dependency on every OS (it was macOS-only for the S03 spike).
- **Its byte counters are not used on macOS**: they come from the 32-bit `if_data` and wrap at
  4 GiB.
- **Binary parsing:** the routing messages and the `udpstat`/`tcpstat` structs are parsed by pure
  functions with explicit offsets, unit-tested on every OS with hand-built buffers. The offsets
  were printed with `offsetof` from the macOS 27 SDK headers (`rt_msghdr2` 92 bytes,
  `if_msghdr2` 160, `ifmediareq` 44). Only the leading, long-stable fields of `tcpstat` are read.
- **`scutil` instead of SystemConfiguration calls.** For DNS, the dynamic store key
  `State:/Network/Global/DNS` holds only the default resolver. `scutil --dns` prints the
  configuration the resolver actually uses (`dnsinfo`), including split DNS for VPNs and
  `/etc/resolver/*`. For proxies and VPN services, the text parsers are small, need no
  CoreFoundation `unsafe`, and are tested on every OS.
  - Each `scutil` run goes through `process::run`. It reads the output on a separate thread and
    kills the tool after 2 s (DESIGN §5.3).
  - Three runs take tens of milliseconds.
- **The ARP/NDP table is never used for decisions** (ADR 005, decision 4).
  - Entries with `RTF_LLINFO` or `RTF_WASCLONED` are dropped from the routing table.
  - The gateway MAC that `netdev` reads from the ARP table is passed through as
    `default_route.gateway_mac` and labeled informational.

- **Default route without a next hop.** `netdev` records a gateway only for routes with
  `RTF_GATEWAY`, which many VPN tunnels and PPP links do not have. Their default route is kept,
  with empty gateway lists, instead of being reported as "no default route".

### 3. Findings on macOS 27.0.1 that shaped the model

- **TCP statistics are hidden from unprivileged processes.**
  - `net.inet.tcp.disable_access_to_stats` is `1` by default, and the kernel then returns zeros.
    `netstat -s -p tcp` showed zeros too, while UDP counters were populated.
  - When access is disabled and the counters are all zero, `stack.tcp` is `null`. The CLI says
    "macOS shows these counters only to administrators".
  - That root sees real values is inferred from the sysctl's name, not tested.
- **Idle ports look "running".** `anpi*`, Thunderbolt `en1`–`en6` and `ap1` have
  `IFF_RUNNING` but inactive media. `Interface::link_up()` is "running and the media is not
  inactive", and `is_relevant()` decides what the text output and the change events track:
  - not loopback, bridge or peer-to-peer;
  - physical links: a routable address or a link that is up;
  - tunnels: up with a routable address.
  - `llw0` and `awdl0` are typed by name as peer-to-peer, because the OS reports `llw0` as
    Wi-Fi.
- **The system's own `utun` interfaces** have only an IPv6 link-local address, plus scoped
  `::/0` routes. They are not VPNs. A tunnel counts as a VPN when it has an address beyond
  link-local, or routes other than defaults, link-local and multicast.
  - It is a full tunnel when it carries the default route or the two half-default routes (`0/1` and `128/1`)
    pair.
  - `other_default_routes` keeps scoped defaults only for interfaces that carry traffic. This
    shows Wi-Fi and cable connected at the same time.

### 4. Network change events

- **How a change is found.**
  - An event is the difference between two `NetworkState` readings (`events::diff`, pure). The
    state holds the primary interface and its kind, the gateways, the relevant interfaces with
    link state and addresses, and the DNS servers.
  - With Wi-Fi and cable both connected, switching between them changes no link state, only the
    default route. So the primary interface is part of the state, and that change is reported
    first as `primary-interface`.
- **What triggers a new reading.**
  - macOS: the `PF_ROUTE` socket (`RTM_IFINFO`, `RTM_NEWADDR`/`DELADDR`, route add, delete and
    change). ARP and NDP churn is ignored.
  - A burst is debounced: 400 ms quiet, at most 3 s.
  - The state is also re-read every 10 s, because a DNS-only change may send no routing message.
  - Windows and Linux: polling every 2 s. S23 can switch to `NotifyIpInterfaceChange`, S24 to
    netlink.
  - Neither needs a run loop.
- **The watcher** is a thread with a stop flag checked every 200 ms. Dropping it stops the thread.
- `Change::affects_path()` (primary interface or gateway) is the signal for:
  - S08: invalidate a run;
  - S15: pause monitors;
  - the Local Network re-check below.

### 5. When the Local Network check runs (`local_network::CheckPolicy`)

One check sends two UDP datagrams and two TCP connection attempts on the LAN, plus one datagram to
TEST-NET-1, and takes 1–4 s. **Decision:** event-driven, never on a timer. Between checks the
last verdict is used.

| Trigger                                                                                                          | Runs if the last check was at least |
| ---------------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| Startup, no verdict yet                                                                                          | (always)                            |
| Network change that affects the path                                                                             | 5 s ago                             |
| A LAN result contradicts the verdict (immediate `EHOSTUNREACH` while not blocked, or a LAN answer while blocked) | 60 s ago                            |
| The user opens "Permission status" or asks to check again                                                        | 2 s ago                             |

Off macOS the verdict is "not applicable" and the check never runs again. `lagtrail local` runs
it once per call, or not at all with `--no-lan-check`. `--watch` follows the policy.

### 6. Other permissions (A10)

- **ICMP:** opening an ICMP datagram socket, with nothing sent, decides `granted` or `denied`.
  On Linux it fails with `EACCES` outside `ping_group_range`. Windows reports `not-required`,
  because `IcmpSendEcho2` needs no privileges (ADR 004).
- **Firewall:** unsupported on Windows until S23, and not required elsewhere.
- **Location:** the S03 code is reused as is.
  - The CLI reports `not-determined`, because a CLI cannot hold Location (ADR 005).
  - A location notice is added only while associated with Wi-Fi. Whether the SSID is visible is
    decided by what CoreWLAN returns.
- **`in_app_bundle`** is part of the JSON. For the CLI, both macOS decisions belong to the host
  app, and the text output says so.

### 7. App Nap (ADR 006, decision 4)

`activity::Activity::begin(reason, latency_critical)` holds
`NSActivityUserInitiatedAllowingIdleSystemSleep`, optionally with `NSActivityLatencyCritical`.
Dropping it calls `endActivity`.

- The guard is not `Send`: the token is an Objective-C object. S15 holds it on the thread that
  owns monitoring, for example the one that builds the scheduler.
- On Windows and Linux it does nothing.
- `lagtrail local --watch` holds one. Wiring it into the app is S15's job.

### 8. CLI

- `lagtrail local [--json] [--watch] [--no-lan-check]`. Arguments are parsed by hand: a parser
  library would print help text that is not in `.ftl` files.
- JSON keys are not translated.
- The text output and the watch lines come from `locales/*/cli.ftl`. Notices use the `.body` of
  the S03 messages, through the new `Localizer::format_attribute`.
- Watch lines name only the change and the interfaces, never addresses, so they can be quoted
  safely. `--watch --json` prints one event per line, with addresses.

## Results

On macOS 27.0.1 (Apple Silicon, Ethernet and Wi-Fi both connected):

- **Snapshot and output.** `lagtrail local --json` printed all sections as `ok`, with `tcp` as
  `null` (§3). Two runs in a debug build took 0.07 s and 0.32 s, including the Local Network
  check. The check answered at once because its verdict was "blocked"; with access granted it
  waits up to 1 s for the TCP attempt (ADR 005).
- **Kernel reads.** A throwaway script compared them with the system tools. No values are recorded
  here.
  - Default routes: the same interfaces and scoping as `netstat -rn`.
  - Per-interface packets and errors: equal to `netstat -ibn`, within the packets that arrived
    between the two reads.
  - UDP "dropped due to no socket" and "datagrams received": equal to `netstat -s -p udp`.
- **Local Network verdict.** For the CLI started from a desktop app's shell it was "blocked". This
  is the responsible-app effect from ADR 005.
- **Watch mode.** `--watch` started on the route socket. A unit test checks that dropping the
  watcher stops its thread in under 2 s. The process itself was ended with a signal, like Ctrl+C.
- **Wi-Fi ↔ cable switch (acceptance criterion).** The maintainer ran `local --watch` with the cable
  as the default route and Wi-Fi connected, unplugged the cable and plugged it back in (2026-12-13).
  - Unplugging: a primary interface change from Ethernet to Wi-Fi, then the cable's link down, its
    addresses removed and the DNS servers changed.
  - Plugging back: the cable's link up, a primary interface change from Wi-Fi to Ethernet, then
    its addresses and the DNS servers changed.

Not verified:

- Windows and Linux at run time: the CI tests run there, but nobody looked at real output.
- VPN, proxy and split DNS on a machine that has them: only the parsers' hand-written fixtures.
- TCP statistics as root.
- Whether the activity guard keeps a napped app's timers regular. ADR 006 measured the same call;
  this module only wraps it.

## Consequences

- **S08** (done, ADR 013)**:** builds the network fingerprint on `local::snapshot()` and aborts a run on
  `Change::affects_path()`.
- **S15:**
  - holds `Activity` while monitors are enabled;
  - pauses on path changes;
  - runs the Local Network check through `CheckPolicy`.
- **S20:** the Wi-Fi tab reads Wi-Fi separately (`wifi::read_current`); `local` only uses it for
  the location notice.
- **S23 (Windows), S24 (Linux):**
  - fill in routes, proxy, VPN services, UDP/TCP statistics and full counters;
  - replace polling with OS notifications;
  - S23 also adds the firewall check.
- The fixtures in the tests are hand-written with documentation addresses (ADR 007). Real
  `scutil` or `sysctl` output must never be pasted into them.
