# Lagtrail: design of an app for diagnosing and monitoring an internet connection

> **Status:** design (phase 0). Nothing is implemented yet.
> **Decisions from 2026-12-12** are in [section 20](#20-decisions).
> **Date:** 2026-12-12.
> **Platforms:** macOS, Windows, Linux.

---

## Table of contents

1. [Summary](#1-summary)
2. [Where this project comes from: lessons from a real diagnosis](#2-where-this-project-comes-from-lessons-from-a-real-diagnosis)
3. [Goals, users, non-goals](#3-goals-users-non-goals)
4. [Technology choice](#4-technology-choice)
5. [Architecture](#5-architecture)
6. [Permissions and platform differences](#6-permissions-and-platform-differences)
7. [Test catalog](#7-test-catalog)
8. [Diagnostic engine](#8-diagnostic-engine)
9. [Wizard, experiments and network fingerprint](#9-wizard-experiments-and-network-fingerprint)
10. [Continuous monitoring](#10-continuous-monitoring)
11. [UI: tabs and mockups](#11-ui-tabs-and-mockups)
12. [Charts, export and screenshots](#12-charts-export-and-screenshots)
13. [ISP report](#13-isp-report)
14. [Versatility: different network setups](#14-versatility-different-network-setups)
15. [Privacy, security and network etiquette](#15-privacy-security-and-network-etiquette)
16. [Quality: how to test a network-testing app](#16-quality-how-to-test-a-network-testing-app)
17. [Packaging, distribution, updates](#17-packaging-distribution-updates)
18. [Risks and things to verify](#18-risks-and-things-to-verify)
19. [Outline of stages](#19-outline-of-stages)
20. [Decisions](#20-decisions)
21. [Sources](#21-sources)

---

## 1. Summary

Lagtrail is a graphical desktop app. It answers the question **"what is wrong with my internet, and whose fault is it?"**. It also lets you observe connection quality over time.

It has three pillars:

1. **Diagnostics.** A wizard tests the connection segment by segment: computer → Wi-Fi or cable → router → ISP → internet → services (DNS, HTTPS). Every conclusion has a confidence level and evidence. The app is also honest about what cannot be determined from this computer.
2. **Comparison experiments.** The app guides the user through physical changes: cable instead of Wi-Fi, router restart, a different network, bypassing the router. It repeats the same test suite after each change and arranges the results into a comparison matrix. Along the way it makes sure results from different networks are not compared.
3. **Monitoring.** Configurable monitors (ping, DNS, TCP, HTTP, Wi-Fi, flow test, bufferbloat, speed) run in the background. Results go into a local database and onto charts, with export to CSV/JSON and PNG/SVG screenshots.

The end result is an **ISP report**: a clear support ticket text, evidence, charts and raw data, with an option to hide private data.

**Recommended technology:** Tauri 2. The measurement core is written in Rust, the UI in React + TypeScript, charts in Apache ECharts, data in SQLite.

---

## 2. Where this project comes from: lessons from a real diagnosis

The project grew out of a specific diagnostic session. Its findings are requirements.

| What happened in the session | Requirement for the app |
|---|---|
| DNS was "losing" queries, but the cause was something else: **about 50% of flows** (address + source port pair) were permanently dead. This also affected TCP/443. | The flow test is a key test. DNS must be treated as a possible *symptom*, not assumed to be the cause. |
| The first reading of the data looked like "one continuous block of failure". Closer analysis showed successes and failures interleaved. | Conclusions are drawn by an algorithm on raw data with statistical tests, not "by eye". |
| Ping to the gateway returned "No route to host", even though there was an ARP table entry and traceroute through the gateway worked. The cause was the **macOS "Local Network" permission**. | System-level blocks must be detected before testing and must not be reported as network failures (section 6). |
| Alternating asterisks on the first traceroute hop were caused by **ICMP response rate limiting** on the router, not by loss. | Safeguards against false alarms are needed (section 8.4). |
| Ping to some addresses had 100% loss, to others 0%. The result was constant for a given address. | ICMP is also subject to per-flow splitting. Ping "not working" ≠ "target not working". |
| The Wi-Fi network name could not be read, because that requires **location permission**. | The app requests permissions deliberately and with an explanation. Without them it runs in a limited mode. |
| TCP traceroute with the system tool did not work (no permission to capture packets). | A path *without administrator privileges* is needed as the default (section 6). |
| One test without a hard time limit **hung the whole run**. | Every probe has a timeout and can be cancelled. A watchdog is running (section 5.3). |
| After the router restart, the Mac **connected on its own to a different network**, with a different gateway and a different ISP. The results almost ended up in the comparison as "after restart". | Every run has a **network fingerprint**. A fingerprint change blocks comparison (section 9.1). |
| The router restart removed the problem, but also **destroyed the evidence**. The cause (router or ISP) could no longer be determined. | Before destructive actions, the wizard offers to save an evidence bundle. |
| We determined the loss direction by comparing the network card's received-packet counter for "good" and "bad" ports. | The interface counter becomes a standard loss direction test. |

---

## 3. Goals, users, non-goals

### Users

- **Non-technical person.** Wants to know "is it on my side or the ISP's?" and get a ready-made support ticket.
- **Enthusiast or IT person.** Wants details: MTR, per-hop data, raw data, export, 24/7 monitoring.
- **Tech support or family admin.** Receives an "evidence bundle" from someone and wants to open it in the same app.

### Goals

- A diagnosis in a few minutes, with confidence levels and a clear "I don't know" where appropriate.
- Works **without administrator privileges** in the default mode. An extended mode is optional.
- Versatility: Wi-Fi, cable, mesh, VPN, IPv6, CGNAT, corporate network, hotspot (section 14).
- Background monitoring with controlled bandwidth and battery usage.
- English (default) plus a Polish UI translation from the first version, with easy addition of more languages (§4.5).

### Non-goals (at least initially)

- We do not configure the router. At most we read data via UPnP or NAT-PMP, if the router exposes it.
- We do not scan other people's networks or ports beyond what the diagnosis needs.
- We are not a full packet analyzer (that is what Wireshark is for). Packet capture is an advanced option.
- We do not send telemetry to the app's authors.

---

## 4. Technology choice

### 4.1 What really drives the choice

Charts and tabs can be built with any technology. The difficulty lies elsewhere: in **low-level network probes that behave the same on three operating systems**, and without root. The matrix below shows what we need and how it looks on each system.

| Capability | macOS | Windows | Linux |
|---|---|---|---|
| ICMP echo without privileges | `SOCK_DGRAM` + `IPPROTO_ICMP` socket works out of the box (verified in S02) | `IcmpSendEcho2` (IP Helper API) is permitted for a standard user (S02); receiving replies **unverified** (the CI network drops ICMP) | ICMP DGRAM socket, if `net.ipv4.ping_group_range` includes the user's group (verified in S02; the Ubuntu 24.04 runner image has `1 0`, i.e. blocked: EACCES), otherwise `CAP_NET_RAW`; defaults of other distributions and Flatpak **unverified** |
| UDP/TCP with a **fixed source port** | yes (ordinary sockets; verified in S02, including immediate reuse after a TCP close with RST) | yes (verified in S02) | yes (verified in S02) |
| Probes with limited TTL + reading ICMP Time Exceeded (traceroute) | UDP with `IP_TTL` + receive via ICMP DGRAM socket, attributed by the quoted ports, also through NAT (verified in S02) | ICMP: `IcmpSendEcho2` with TTL. Per-flow UDP: `IP_RECVERR` + `SIO_UDP_NETRESET` are accepted for a standard user, but delivery of Time Exceeded is **unverified** (S02, ADR 004); fallback: a raw ICMP socket as a listener (a standard user could open one and send through it on the Windows Server 2025 CI runner; **unverified** on Windows 11 and for receiving) or Npcap in the helper | `IP_RECVERR` on a UDP/TCP/ping socket (this is how `tracepath` works) without privileges (verified in S02) |
| TCP traceroute | `connect()` with `IP_TTL` + ICMP DGRAM socket (verified in S02; the connect itself only times out) | `TCP_FAIL_CONNECT_ON_ICMP_ERROR` + `TCP_ICMP_ERROR_INFO` are accepted for a standard user, delivery **unverified** (S02, ADR 004); otherwise admin/Npcap in the helper | `IP_RECVERR` (verified in S02: the connect fails with `EHOSTUNREACH` and the error queue names the router) |
| Interface counters (packets, errors) | `getifaddrs` / `sysctl` | `GetIfTable2` | `/sys/class/net/*/statistics` |
| Wi-Fi parameters (RSSI, noise, channel, SSID) | CoreWLAN; SSID requires location permission | Native Wi-Fi API; since Windows 11 24H2 requires location permission | nl80211 (netlink); no special privileges needed for reading |
| Network change events | `SCDynamicStore` / Network.framework | `NotifyIpInterfaceChange` | netlink (rtnetlink) |
| Packet capture (optional) | BPF (root) | Npcap (installation + admin) | libpcap (`CAP_NET_RAW`) |

The probe rows were checked in the S02 spike; the details, the test setup and the decisions are in [ADR 004](adr/004-probes-and-privileges.md).

Conclusion: we need a **systems language** with good access to socket options and to each platform's native APIs. The UI can be web-based, because that is where the best charting libraries are.

### 4.2 Recommendation

| Layer | Choice | Why |
|---|---|---|
| App shell | **Tauri 2** | Small app (system WebView instead of bundled Chromium), mature 2.x ecosystem (2.1x releases in 2026), plugins for the system tray, notifications, auto-update and autostart. The Rust core runs in the same process. |
| Measurement core | **Rust** (`tokio`) | Full control over sockets (`socket2`: TTL, source ports, options), memory safety, easy calls to native APIs (`windows` crate, `objc2-*`, netlink). The same core will also serve the CLI version and the background agent. |
| UI | **React + TypeScript + Vite** | Largest ecosystem and many components. Easy to find people and examples. |
| UI components | **Mantine** | A complete set (tables, forms, notifications, dark mode) without manual assembly. |
| Charts | **Apache ECharts** | One library handles time series with downsampling of large datasets, heatmaps (flow test, loss calendar), percentile bands, `dataZoom` and PNG/SVG export. |
| Data | **SQLite** (`rusqlite`, WAL mode) | One file, zero configuration, fast range queries and easy export. |
| Reports | HTML/Markdown from templates, PDF via **Typst** (as a library) | The same template produces HTML and PDF, with no dependency on WebView printing. PDF via Typst is a **risk to verify** in a spike. |
| Language and translations | **Fluent** (`.ftl`) for the UI and the core: `@fluent/bundle` + `@fluent/react` in the UI, `fluent-bundle` in Rust | One format in one folder for the whole app. Findings and reports are generated by the core, so they must be translatable too. Details in §4.5. |

### 4.3 Core libraries (Rust)

| Area | Crate | Notes |
|---|---|---|
| Async | `tokio` | timers, timeouts, cancellation (`CancellationToken`) |
| Sockets | `socket2` | TTL, binding to port and interface, `IP_RECVERR` on Linux |
| ICMP | our own thin layer on `socket2` (+ `nix` for `IP_RECVERR` on Linux) + `IcmpSendEcho2` on Windows | Our own layer gives full control over ID/sequence and ports; S02 verified it on macOS and Linux (ADR 004). `surge-ping` was not evaluated (**unverified**) and is not needed. |
| DNS | `hickory-proto` (packet building and parsing) + `hickory-resolver` 0.26 (DoH/DoT/DoQ) | Sending through our own sockets gives a fixed source port, timing, and a distinction between a timeout and a "late" response |
| HTTP with timing breakdown | `hyper` + `tokio-rustls` (manual DNS → TCP → TLS → TTFB stages) | `reqwest` does not expose per-phase timings |
| HTTP/3 (QUIC) | `quinn` / `h3` | "does UDP/443 get through" test |
| Interfaces and routes | `netdev` | gateway, addresses, interface type; events natively per OS |
| Wi-Fi | macOS: `objc2-core-wlan` + `objc2-core-location`; Windows: `windows` crate (WLAN API); Linux: `neli` (nl80211) | common `WifiProvider` abstraction |
| Router | `igd-next` (UPnP IGD), NAT-PMP/PCP (small in-house implementation) | WAN address, double NAT and CGNAT detection |
| Time | SNTP (small in-house implementation or `sntpc`) | clock offset breaks TLS and event correlation |
| Speed | **ndt7** client (M-Lab, an `ndt7-client` crate exists, Apache-2.0) + configurable HTTP server | M-Lab terms in section 15 |
| Database | `rusqlite` | `refinery` migrations or our own |
| Export | `csv`, `serde_json`; optionally `arrow`/`parquet` | Parquet is useful for analysis in Python or Excel (Power Query) |
| Logs | `tracing` + file rotation | diagnostic log of the app itself |

Library versions will be pinned at the start of implementation. Here I only checked that Tauri 2 and `hickory-resolver` 0.26 are current (sources in section 21).

### 4.4 Alternatives considered

| Option | Pros | Why not (as the first choice) |
|---|---|---|
| **Go + Wails** | Excellent networking libraries (`x/net/icmp`, `pro-bing`), simple cross-compilation | A very good option, practically a tie. Smaller ecosystem of desktop plugins (tray, updates) than Tauri. Native APIs (CoreWLAN, WLAN) via cgo are less convenient. **Strong plan B.** |
| .NET 9 + Avalonia | Built-in `Ping`, good charts (ScottPlot, LiveCharts) | Socket options (TTL for UDP, `IP_RECVERR`) and Wi-Fi need P/Invoke anyway. Larger runtime. |
| Python + Qt (PySide6) | Fastest prototype | Packaging for three OSes is heavy, and probe concurrency and performance with many monitors are weaker. Good for an *algorithm prototype*, not for a product. |
| Electron + Node | Familiar stack | ICMP and socket options require native add-ons; the app is over 150 MB. |
| Flutter | Nice UI | Everything network-related through FFI; weaker analytical charts. |

A known drawback of Tauri: **different WebView engines** (WebKit on macOS and Linux, WebView2 on Windows). For our UI (canvas charts, forms) this is a minor issue, but WebKitGTK on Linux can be slower. This has to be checked on charts with a large number of points.

### 4.5 Translations and adding languages

**Assumptions:** English is the default and fallback language; Polish is fully supported as a UI translation. Adding a new language must not require knowing the code.

| Element | Solution |
|---|---|
| Format | **Fluent** (`.ftl`, a Mozilla project): supports languages with more than two plural forms (Polish, for example, uses separate `one`, `few` and `many` forms where English has `one` and `other`), variables and variants; readable for translators. One format for the UI and for texts from the core (findings, reports). |
| Structure | `locales/<language-code>/<area>.ftl`, e.g. `locales/pl/overview.ftl`, `locales/pl/diagnosis.ftl`, `locales/pl/report.ftl`. One folder per language, one file per tab or area. |
| Language selection | On first launch, the system language (if available), otherwise English. Changing it in Settings takes effect immediately, without a restart. The ISP report language is selected separately. |
| Missing translations | Missing text falls back to English, so a partial translation works right away. Settings show the completion level, e.g. "Deutsch: 63%". |
| Adding a language | 1) `cargo xtask i18n new de` creates `locales/de/` with a copy of the English files; 2) translate the texts; 3) add an entry to `locales/languages.toml` (code, native language name, writing direction). No code changes. |
| Language packs without a rebuild | A `translations/` folder in the app's data directory. A `<code>/` folder with `.ftl` files dropped there adds or overrides a language. Useful for testing translations and for the community. |
| Quality control | `cargo xtask i18n check` in CI: missing and unused keys, mismatched variables in translations, syntax errors. The `en-XA` pseudo-locale (lengthened texts with diacritics) catches hard-coded texts and texts truncated in the UI. |
| Numbers and dates | Locale-aware formatting: `Intl` in the UI, `icu4x` in reports generated in Rust. |
| Community translations (optional) | As an open-source project, it can use Weblate's free hosting for libre software (to be confirmed in S26). `.ftl` files are supported there. |

---

## 5. Architecture

### 5.1 Overview

```mermaid
flowchart LR
  subgraph UI["UI (WebView: React + ECharts)"]
    T1[Tabs and charts]
    T2[Diagnostics wizard]
    T3[Monitor editor]
  end

  subgraph Core["Core: lagtrail-core (Rust, tokio)"]
    SCH[Scheduler<br/>+ probe budget]
    PRB[Probes<br/>ICMP · UDP · TCP · DNS · HTTP · TTL]
    PLT[Platform adapters<br/>Wi-Fi · interfaces · events · permissions]
    DIA[Diagnostic engine<br/>rules + evidence]
    FP[Network fingerprint]
    REP[Report generator]
    EXP[Export]
  end

  DB[(SQLite<br/>samples · aggregates · events · runs)]
  HLP[[Optional privileged helper<br/>pcap / raw sockets]]
  CLI[[lagtrail-cli / background agent]]

  UI <-->|commands + event stream, Tauri IPC| Core
  SCH --> PRB
  PRB --> PLT
  PRB --> DB
  DIA --> DB
  FP --> PLT
  REP --> DB
  EXP --> DB
  Core -.->|local IPC, on demand only| HLP
  CLI --> Core
```

### 5.2 Modules

| Module | Responsibility |
|---|---|
| `probe` | Individual probes as pure async functions: input (target, protocol, source port, TTL, timeout), output (`ProbeResult` with timings, error code and raw data). They know nothing about the UI or the database. |
| `platform` | Traits `WifiProvider`, `InterfaceProvider`, `RouteProvider`, `PermissionProbe`, `NetworkEvents` with implementations for macOS, Windows and Linux. |
| `scheduler` | Runs monitors at their intervals, with random start offsets (*jitter*) so probes do not fire at the same instant. Enforces a **global packets/s budget** and pauses on sleep, network change and metered connections. |
| `suite` | Test suites (e.g. "Quick scan", "Full diagnostics") as declarative lists of probes with parameters. The same suites are used for comparison experiments. |
| `diagnosis` | Rules with evidence (section 8). Input: suite results. Output: findings, confidence levels, recommendations. |
| `fingerprint` | Network fingerprint (section 9.1). |
| `store` | Storage, aggregation, retention, queries for charts. |
| `report` | Report templates, anonymization, evidence bundle (`.zip`). |
| `api` | Tauri commands (`#[tauri::command]`) and a live event channel to the UI. The same contract will be available over a local socket for the background agent. |

### 5.3 Core reliability rules

- **Every probe has a hard timeout and a cancellation token.** A test suite has its own overall limit. A watchdog reports probes that exceeded their time instead of waiting forever.
- **No measurement ≠ loss.** We distinguish the statuses `ok`, `timeout`, `error(code)`, `skipped(reason)` and `blocked(permission)`. On a chart, computer sleep is a *gap*, not 100% loss.
- **Monotonic clock for measurements, wall clock for timestamps.** Measurements must not break when the system time changes.
- **App Nap / throttling.** On macOS we mark monitoring as an activity (`NSProcessInfo beginActivity`). On Windows we do not let the system throttle background timers. Without this, intervals "drift" and false latency spikes appear — **to be verified in a spike**.

### 5.4 Process model

- **Stage 1:** the core runs in the app process. Closing the window hides the app to the system tray, and monitoring continues. This is the simplest solution, and in addition, reading the SSID on macOS only works in a process with location permission. Background agents have known problems with this (sources in section 21).
- **Later stage (optional):** `lagtrail-agent` as a system service (launchd / Windows service / systemd) for 24/7 monitoring without a logged-in user. The UI connects to it via a local socket.
- **Privileged helper (optional):** a separate small program only for packet capture and raw sockets. Installed deliberately by the user (macOS: `SMAppService`, Windows: a service, Linux: `setcap cap_net_raw` or polkit). The core never runs as root.

### 5.5 Data model (SQLite, simplified)

```mermaid
erDiagram
  NETWORK ||--o{ RUN : "in network"
  NETWORK ||--o{ SAMPLE : "in network"
  MONITOR ||--o{ SAMPLE : "produces"
  MONITOR ||--o{ AGG_1M : "aggregates"
  RUN ||--o{ RESULT : "contains"
  RUN ||--o{ FINDING : "findings"
  EXPERIMENT ||--o{ RUN : "compares"
  EVENT }o--|| NETWORK : "concerns"

  NETWORK {
    int id
    text label
    json fingerprint
    ts first_seen
  }
  MONITOR {
    int id
    text kind
    json config
    int interval_ms
    bool enabled
  }
  SAMPLE {
    int monitor_id
    ts t
    real value_ms
    text status
    json meta
    int network_id
  }
  AGG_1M {
    int monitor_id
    ts t
    int n
    int lost
    real p10
    real p50
    real p90
    real max
  }
  RUN {
    int id
    text suite
    ts started
    int network_id
    int experiment_id
    text label
  }
  RESULT {
    int run_id
    text test_id
    json data
  }
  FINDING {
    int run_id
    text code
    text level
    json evidence
  }
  EXPERIMENT {
    int id
    text name
    ts created
  }
  EVENT {
    ts t
    text kind
    json data
    int network_id
  }
```

Default retention (configurable): raw samples **14 days**, per-minute aggregates **180 days**, hourly aggregates **unlimited**, diagnostic runs unlimited.

Size estimate: 10 monitors every 10 s gives about 86 thousand samples per day. At ~50 B per row, that is a few MB of raw data per day.

---

## 6. Permissions and platform differences

| Permission | OS | Used for | When missing |
|---|---|---|---|
| Local Network | macOS | Traffic to LAN addresses (gateway, router DNS, UPnP) | **We detect it** (ADR 005): a UDP send and a TCP connect to a random on-link address that is neither us nor the gateway both fail at once with `EHOSTUNREACH`. The gateway alone proves nothing, because traffic to the DNS server and to a proxy is exempt; the ARP table decides nothing. The check runs at startup, after a network change and on demand, never periodically (ADR 010). We show instructions and mark LAN tests as `blocked`, not "router is down". Requires `NSLocalNetworkUsageDescription` in `Info.plist`. |
| Location | macOS (since 14), Windows 11 24H2+ | SSID, BSSID, Wi-Fi network scan, and on Windows some Wi-Fi connection data | Limited mode: we show the signal where possible and clearly say what is missing. On Windows we will check `WlanConnectionProfileDetails.GetConnectedSsid`, which Microsoft points to as a path that does not require location. |
| ICMP without root | Linux | Ping, ICMP traceroute | We check `ping_group_range` (outside the range, opening the socket fails with `EACCES`) and suggest one of two things: a sysctl change or `setcap` on the helper. Until then we use TCP/UDP; per-flow UDP/TCP traceroute via `IP_RECVERR` does not depend on it (ADR 004). |
| Raw socket / pcap | all | Reliable loss direction, capture; per-flow traceroute on Windows if the unprivileged Winsock path fails verification (ADR 004) | "Advanced" features are grayed out with an explanation. The core works without them. |
| Firewall | Windows | Receiving ICMP Time Exceeded | The installer adds an app-only rule. The app detects when it is missing. Whether the rule is needed is **unverified** (S02 could not receive any ICMP on the CI network). |
| Notifications | all | Monitor alerts | Alerts are visible only inside the app. |

A **"Permission status" screen** in Settings shows what works and what is blocked, and provides buttons to open the relevant system settings.

---

## 7. Test catalog

Legend: 🟢 no privileges needed on any OS, 🟡 depends on the OS or a permission, 🔴 requires the privileged helper, 📶 uses a noticeable amount of data.

### A. Computer (host)

| ID | Test | What it measures / why | Req. |
|---|---|---|---|
| A1 | Interfaces and active route | Which interface is used, addresses, gateway, route metrics, multiple active interfaces at once | 🟢 |
| A2 | Wired link parameters | Speed and duplex. E.g. 100 Mb/s instead of 1 Gb/s means a bad cable or port | 🟢 |
| A3 | Interface counters and errors | RX/TX errors, drops, collisions, growth over time | 🟢 |
| A4 | System DNS configuration | Servers, search domains, per-domain resolvers (`scutil --dns`, NRPT on Windows, `resolvectl`) | 🟢 |
| A5 | VPN, proxy, tunnels | Active VPNs, `utun`/`wg`/TAP, system proxy and PAC, content filters | 🟢 |
| A6 | Firewall and filters | Firewall state, macOS network extensions, filter drivers on Windows (WFP) | 🟡 |
| A7 | UDP/TCP stack statistics | E.g. "dropped due to no socket" (late responses), TCP retransmissions | 🟢 |
| A8 | System clock | Offset relative to NTP. A large offset breaks TLS and correlation | 🟢 |
| A9 | Computer load | CPU, sleep and wake. Correlates latency spikes with load | 🟢 |
| A10 | Permissions | Local Network, location, ICMP, firewall (section 6) | 🟢 |

### B. Wi-Fi

| ID | Test | What it measures / why | Req. |
|---|---|---|---|
| B1 | Connection state | SSID, BSSID, band (2.4/5/6 GHz), channel, channel width, standard (Wi-Fi 4/5/6/7), security | 🟡 location |
| B2 | Signal quality over time | RSSI, noise, SNR, TX rate (MCS). Chart and "good/weak" thresholds | 🟡 |
| B3 | Roaming and disconnects | BSSID changes (mesh, repeaters), disconnects, reconnect time | 🟡 |
| B4 | Radio environment | Neighboring networks, channel overlap, suggestion of a better channel | 🟡 |
| B5 | Wi-Fi vs. router | Latency and jitter to the gateway **over Wi-Fi only** compared with the same over cable. Separates the radio from everything else | 🟢 |
| B6 | Power saving | Characteristic latency "spikes" to the gateway every ~100 ms (power save) | 🟢 |

### C. Local network and router

| ID | Test | What it measures / why | Req. |
|---|---|---|---|
| C1 | Gateway reachability | ARP/ND, ping, TCP to router services (53/80/443), combined with permission-block detection | 🟡 local network |
| C2 | Latency and jitter to the gateway | Baseline quality of the computer–router segment | 🟢 |
| C3 | DHCP | DHCP server, lease time, renewals, address changes | 🟢 |
| C4 | Gateway MAC change | Router replacement, failover to a backup, possible ARP spoofing | 🟢 |
| C5 | Router via UPnP / NAT-PMP / PCP | Model, WAN address, uptime, WAN counters (if the router exposes them) | 🟡 |
| C6 | Double NAT and CGNAT | Private WAN address, address in 100.64.0.0/10, WAN address different from the public one | 🟢 |
| C7 | Router DNS | Response time and timeouts of the router's resolver compared with public ones | 🟡 |
| C8 | Duplicate IP address | Address conflict in the LAN | 🔴 |
| C9 | LAN throughput (peer mode) | A second copy of Lagtrail in the LAN acts as the server. Measures Wi-Fi and LAN alone, without the ISP | 🟢 |

### D. ISP and route

| ID | Test | What it measures / why | Req. |
|---|---|---|---|
| D1 | Traceroute (UDP/ICMP) | Path and per-hop latency | 🟡 |
| D2 | Continuous MTR | Per-hop loss and latency over time, with protection against ICMP rate limits (section 8.4) | 🟡 |
| D3 | **Flow test** | N source ports × M repetitions × (UDP/53, TCP/443, ICMP to multiple addresses). Result: share of dead flows, share of consistent flows, statistical test | 🟢 |
| D4 | **Dead-flow path** | Traceroute *with the same source port* as the dead flow (fixed flow identifier, Paris traceroute style). Shows how far the packets get | 🟡 |
| D5 | **Loss direction** | Growth of the interface RX counter for a good and a dead flow. More reliable with the pcap helper | 🟢 / 🔴 |
| D6 | ECMP/LAG detection | Different addresses at the same hop for different flows | 🟡 |
| D7 | Path MTU | Actual MTU (e.g. 1492 with PPPoE) and PMTUD "black hole" detection | 🟡 |
| D8 | Public IP and ASN | ISP, country, AS (DNS query to Team Cymru or RIPEstat). Part of the network fingerprint | 🟢 |
| D9 | IPv4 vs. IPv6 | IPv6 availability, latency and loss comparison, Happy Eyeballs behavior | 🟢 |

### E. DNS

| ID | Test | What it measures / why | Req. |
|---|---|---|---|
| E1 | Resolver comparison | System, router and public (configurable): median, p95, timeouts | 🟢 |
| E2 | Protocols | UDP, TCP, DoT, DoH, DoQ to the same servers. E.g. UDP blocked while DoH works | 🟢 |
| E3 | Cached vs. uncached | Query for a random subdomain (always uncached) and for a popular name | 🟢 |
| E4 | Late responses | Response after the timeout (counted separately, not as "loss") | 🟢 |
| E5 | DNS interception | Does a query to 1.1.1.1 really reach 1.1.1.1 (`whoami`, response comparison) | 🟢 |
| E6 | NXDOMAIN hijacking | The ISP "substitutes" an ad page instead of an error | 🟢 |
| E7 | DNSSEC | Does the resolver validate (test domains with a deliberately broken signature) | 🟢 |
| E8 | Large responses | EDNS, UDP fragmentation, fallback to TCP | 🟢 |

### F. Quality and throughput

| ID | Test | What it measures / why | Req. |
|---|---|---|---|
| F1 | Latency, jitter, loss | To multiple targets at once (anycast and different networks), so that a single server does not distort the picture | 🟢 |
| F2 | Download and upload speed | ndt7 (M-Lab) or our own HTTP server | 📶 |
| F3 | **Bufferbloat / latency under load** | Latency increase during a speed test and an A–F grade (the most common cause of "it lags when someone is downloading something") | 📶 |
| F4 | Responsiveness (RPM) | The method from the IETF draft "Responsiveness under Working Conditions", against a server that supports it | 📶 🟡 |
| F5 | HTTP(S) timings | DNS → TCP → TLS → first byte for a list of popular sites | 🟢 |
| F6 | HTTP/3 / QUIC | Does UDP/443 get through (some corporate and hotel networks block it) | 🟢 |
| F7 | Blocked outbound ports | E.g. 25, 53, 123, 443/UDP, 853, 1194, 51820, via an echo server (configurable) | 🟢 |
| F8 | "Video call" stream | A continuous stream of small UDP packets at 50/s for 30 s, measuring jitter and loss. Requires an echo server or peer mode | 🟢 |

### G. Stability and events

| ID | Test | What it measures / why | Req. |
|---|---|---|---|
| G1 | Outage log | Start, end and scope of an outage (only DNS, the whole internet, or the router too) | 🟢 |
| G2 | Network changes | Change of interface, SSID, gateway, IP, public IP, ISP | 🟢 |
| G3 | Route changes | New hops and a change of transit provider | 🟡 |
| G4 | Captive portal | Hotel, airport: detection of a login page (standard OS connectivity-check URLs) | 🟢 |
| G5 | Sleep and wake | Markers on charts instead of false loss | 🟢 |
| G6 | Availability statistics | % of time without problems (day/week/month), e.g. for a complaint | 🟢 |

### H. Manual tools ("Tools" tab)

Ping, traceroute/MTR, DNS query (with server and protocol selection), TCP port check, HTTP test with timing breakdown, speed test, Wi-Fi scan, subnet calculator, "who is answering me" (public IP, ASN, ISP). Every tool has a "turn into a monitor" button.

---

## 8. Diagnostic engine

### 8.1 Model: path segments and hypotheses

We divide the path into **segments**: Computer → Local link (Wi-Fi/cable) → Router (LAN) → Router (WAN/NAT) → ISP → Internet → Services.

Each test provides **evidence** for or against hypotheses about the segments. Rules are declarative (e.g. in a YAML file or a Rust DSL), have unit tests and are translatable.

Example rule (pseudocode):

```yaml
id: flow_dependent_loss
when:
  - test: D3
    dead_flow_ratio: { between: [0.15, 0.85] }
    consistent_ratio: { gte: 0.9 }        # same flow = same result
    protocols_affected: { gte: 2 }        # e.g. UDP and TCP
    p_value_vs_random_loss: { lt: 1e-6 }
conclude:
  finding: "Flow-dependent loss"
  level: certain
  suspects: [router_wan_nat, isp]
  not_suspects: [dns_service]             # DNS is a symptom
  next: [D4, D5, experiment.bypass_router]
```

### 8.2 Decision tree (abridged)

```mermaid
flowchart TD
  S([Start]) --> P{Permission blocks?<br/>A10}
  P -- yes --> P1[Mark tests as blocked<br/>show instructions] --> L
  P -- no --> L{Interface has an IP<br/>and a gateway? A1}
  L -- no --> L1[Local problem:<br/>cable / Wi-Fi / DHCP]
  L -- yes --> G{Gateway reachable<br/>and stable? C1 C2}
  G -- no --> W{Wi-Fi?<br/>B2 B6}
  W -- weak signal --> W1[Radio segment] --> X
  W -- cable or good signal --> G1[Router or local link] --> X
  G -- yes --> I{Internet reachable?<br/>F1 multiple targets}
  I -- nothing works --> I1{ISP first hop<br/>reachable? D1}
  I1 -- no --> I2[Router WAN / ISP / CGNAT] --> X
  I1 -- yes --> I3[Further inside the ISP] --> X
  I -- partially --> F{Flow test D3:<br/>flow-dependent loss?}
  F -- yes --> F1[Dead-flow path D4<br/>+ loss direction D5] --> X
  F -- no, random --> R{Loss grows<br/>under load? F3}
  R -- yes --> R1[Bufferbloat / link congestion]
  R -- no --> R2[Random loss: MTR D2<br/>locates the hop]
  I -- works --> D{DNS problematic?<br/>E1–E5}
  D -- only one resolver --> D1[Resolver: change server]
  D -- all --> F
  D -- no --> H{Services slow?<br/>F5 F6 D7}
  H -- MTU --> H1[PMTUD black hole]
  H -- QUIC blocked --> H2[UDP/443 filter]
  H -- no --> OK([No problem found<br/>→ enable monitoring])
  X[[Comparison experiments<br/>section 9]]
```

### 8.3 Evidence levels

| Level | Meaning | Example |
|---|---|---|
| **Certain** | Direct, repeatable measurement, robust against known false alarms | 9/16 flows dead in two runs, statistical test p < 10⁻⁹ |
| **Strong** | Several independent tests point to the same thing | Router reachable: ARP entry + response at traceroute hop 1 |
| **Circumstantial** | A single test or an interpretation | The same hop appears in the paths of dead flows |
| **Cannot be determined from here** | Physically impossible to distinguish from this computer | Router (NAT) or ISP, when the router cannot be bypassed |

Every finding in the UI can be expanded into "**Why do we think so?**". It then shows the list of evidence with links to the raw results and charts.

### 8.4 Safeguards against false alarms

| Pitfall | How we recognize it | What we do |
|---|---|---|
| ICMP rate limiting on routers (asterisks on every other probe) | Alternating pattern, loss only at an intermediate hop, later hops without loss | We do not count it as loss; we mark it as "response rate limit" |
| Hops that never respond | Constant `*`, while later hops respond | "Silent hop", neutral |
| ICMP blocked to the target, while TCP works | Ping 0%, TCP 100% | We consider the target reachable; ICMP is not the only source of truth |
| ICMP split into flows | Ping works to some addresses and not to others, consistently | We treat it as evidence in the flow test, not as "the server is down" |
| OS permission block | Immediate `EHOSTUNREACH` despite an ARP entry (macOS) | Status `blocked`, not an outage |
| Computer sleep, App Nap | Gap in timestamps, wake event | A gap on the chart, not loss |
| Network change during a test | Fingerprint change (section 9.1) | We abort and invalidate the run |
| Captive portal | HTTP redirect, intercepted DNS | A separate finding and tests are paused |
| Self-inflicted load | Speed tests at the same time as latency measurement | The scheduler does not run them together (unless intentionally: F3) |
| VPN | Default route through the tunnel | Tests and the report separate "through VPN" and "outside VPN" (section 14) |
| Sample too small | Few attempts, wide confidence interval | The engine does not raise the evidence level and allows more attempts |

### 8.5 Honest limits

The engine must be able to say:

- "From this computer, the router cannot be distinguished from the ISP. Run experiment X."
- "The problem disappeared during the diagnosis. We saved what was visible before."
- "This looks like a problem on service Y's side, not with your connection."

---

## 9. Wizard, experiments and network fingerprint

### 9.1 Network fingerprint

Every run, monitor and sample is assigned to a network. The fingerprint consists of:

- interface type (Wi-Fi/cable/cellular/VPN) and its name;
- SSID and BSSID (if available), gateway IP address and its **MAC**;
- DHCP server and DNS servers;
- the **first public hop** and the ISP's **public IP and AS**;
- VPN and proxy state.

Networks get friendly names ("Home", "Office", "Phone hotspot"), and the app recognizes them on the next visit. Comparing runs with *different* fingerprints is possible, but clearly marked (column C in the comparisons mockup).

### 9.2 Guided experiments

The wizard proposes experiments in order of "**most information for the least effort**" and based on the results of the tests run so far.

| Experiment | What it rules out / confirms | Notes |
|---|---|---|
| **Save evidence** | — | Always before anything that wipes state (restart, reset) |
| Cable ↔ Wi-Fi (same router) | Cable, port, docking station, network card vs. radio | The app detects the switch and checks that it is the same network |
| Another device, same network | The computer vs. everything else | A second copy of Lagtrail (peer mode) or a simple test page on a phone (**to be considered**) |
| Another computer or safe mode | Software: VPN, antivirus, filter | |
| Router restart | Router state and the session at the ISP (both together!) | Warning: changes two things at once |
| Computer connected directly to the modem/ONT | Router vs. ISP | Sometimes impossible (router integrated with the modem) |
| A different router | Router vs. ISP | |
| A different network (hotspot, neighbor) | Computer vs. home | The fingerprint must differ, and that is expected here |
| A different DNS / DoH | Resolver vs. connection | |
| A different Wi-Fi channel or band | Radio interference | |

An experiment proceeds as follows:

1. Instructions with an illustration.
2. The app **waits for a network change** (system events) or for a click on "Done".
3. It checks the network fingerprint: "expected the same network, but you are on a different one" or the other way round.
4. It runs **the same test suite**.
5. It adds a column to the comparison matrix and updates the conclusions.

---

## 10. Continuous monitoring

### 10.1 Monitor types

| Type | Parameters | Default interval |
|---|---|---|
| ICMP ping | target(s), packets per cycle, size, timeout | 5 s |
| TCP connect | host:port, timeout | 10 s |
| DNS | server, protocol (UDP/TCP/DoT/DoH), name or random subdomain, record type | 10 s |
| HTTP(S) | URL, expected status code, timing breakdown | 60 s |
| Wi-Fi | — (RSSI, noise, SNR, TX rate, BSSID) | 10 s |
| MTR | target, number of hops | 30 s |
| Flow test | targets, number of ports, repetitions | 15 min |
| Bufferbloat | server, duration | 6 h 📶 |
| Speed | server (ndt7/HTTP), duration | 24 h 📶 (disabled by default) |
| Public IP/ASN | — | on network change + 1 h |
| Clock (NTP) | server | 1 h |

Ready-made **templates**: "Basic" (gateway + internet + DNS), "Gaming / video" (jitter, F8, bufferbloat), "Remote work" (VPN, HTTP to company services), "ISP complaint" (24/7, denser sampling, with a weekly report).

### 10.2 Scheduler and budget

- A **global limit** on packets per second (20/s by default) and on data per day (📶 tests).
- A random start offset for each monitor (*jitter*), so that probes do not pile up.
- Automatic pauses: sleep, metered connection (Windows: metered; macOS: `NWPath.isExpensive/isConstrained`), running on battery (optionally less often), an active video call (optional).
- After a network change, monitors resume in the new context, and samples get a new `network_id`.

### 10.3 Alerts and events

- Rules such as "**loss > 5% for 3 min**", "**DNS p95 > 200 ms**", "**RSSI < −75 dBm**", "**public IP change**".
- Hysteresis (trigger after N minutes, clear after M minutes) to avoid "flapping".
- System notifications, an entry on the event timeline and, optionally, an automatic full diagnostics run on alert. This captures a "snapshot" of the problem while it is happening.
- **User annotations** on the timeline (e.g. "router restart", "technician visited").

---

## 11. UI: tabs and mockups

### 11.1 Tabs

| Tab | Contents |
|---|---|
| **Overview** | Connection path with color-coded segments, KPI tiles, 24 h chart, recent events, "Full diagnostics" button |
| **Diagnostics** | Wizard, segments with evidence levels, flow test (heatmap), main finding, proposed experiments |
| **Monitors** | List of monitors with status and sparklines, charts for the selected monitor, settings and alerts editor |
| **Tools** | Manual tools from section 7.H |
| **Connection** | Everything about the local connection: interfaces, addresses, DNS, routes, VPN/proxy, DHCP, router (UPnP), public IP/ASN, permissions |
| **Wi-Fi** | Signal over time, radio environment (channel chart), roaming |
| **History and events** | Timeline of outages, network changes, alerts and annotations; availability calendar (day × hour heatmap) |
| **Comparisons** | Experiment matrix, comparison of two periods (e.g. this week vs. last week) |
| **Reports** | ISP report generator, evidence bundles, import of a bundle from someone else |
| **Settings** | Test targets, budget, retention, language, theme, permissions, privacy, updates |

Additionally: a system tray icon with a status color and a mini chart, and dark mode.

### 11.2 Mockups

The mockups are illustrative. They show the layout and the kind of information, not the final look. The scenario in the mockups is modeled on our diagnostic session, but the addresses, ISP, AS numbers and ports are fictional (RFC 5737 documentation ranges and AS 64496–64511). The public DNS servers (1.1.1.1, 8.8.8.8) are publicly available services.

**Overview:** connection path, KPIs, 24 h chart with a highlighted incident, events.

![Mockup: Overview](mockups/01-overview.svg)

**Diagnostics:** wizard, segments with evidence levels, measurement warning (macOS "Local Network" permission block), flow test heatmap, main finding and experiments.

![Mockup: Diagnostics](mockups/02-diagnostics.svg)

**Monitors:** list with intervals and status, SmokePing-style DNS chart (median + p10–p90 band), timeouts per minute, monitor editor.

![Mockup: Monitors](mockups/03-monitors.svg)

**Comparisons:** a matrix of five runs recreating the course of our session (with fictional addresses), with the run from a different network marked, automatic conclusions and a report generator.

![Mockup: Comparisons](mockups/04-comparisons.svg)

---

## 12. Charts, export and screenshots

### 12.1 Chart types

| Chart | Where | Why |
|---|---|---|
| Line with a percentile band (SmokePing style) | Monitors, Overview | Latency *and* its variability on one chart |
| Loss / timeout bars per minute | Monitors | When and how much |
| Flow heatmap (port × attempt) | Diagnostics | The "stripes" of dead flows are immediately visible |
| Availability calendar (day × hour) | History | Patterns: "always in the evening", "on weekends" |
| MTR table + per-hop sparkline | Tools, Diagnostics | Where on the route latency and loss increase |
| Latency histogram / CDF | Monitors | Comparing two servers or periods |
| Wi-Fi channel chart | Wi-Fi | Overlapping networks |
| Latency under load | Bufferbloat | Before, during and after a speed test |

Shared features: range zoom (`dataZoom`), time-axis synchronization across charts, vertical markers for events and annotations, **comparison with the previous period** (overlaid charts).

### 12.2 Data export

| Format | Contents | Notes |
|---|---|---|
| **CSV** | Samples or aggregates for the selected monitor and range | Excel, Google Sheets |
| **JSON / NDJSON** | Samples, runs, findings with evidence | Full structure, for import |
| **Parquet** (optional) | Same as CSV, columnar | Python, pandas, DuckDB |
| **Evidence bundle `.zip`** | JSON + CSV + chart PNGs + HTML report + manifest with version | For sending to someone. Opens back in Lagtrail (read-only mode) |

### 12.3 Chart screenshots

- Every chart has **PNG** (2× resolution), **SVG** and **copy to clipboard** buttons.
- **Screenshot of a whole tab** (e.g. Overview) as a single image, with the date, network name and a "Lagtrail" watermark.
- Optional blurring of IP addresses in screenshots (according to the privacy settings).

---

## 13. ISP report

Report contents:

1. **Plain-language summary** (1 paragraph) and a **technical version** for the ISP's network team.
2. Environment: connection type, ISP and AS, how the computer is connected, duration of the problem.
3. Evidence: table of tests with confidence levels, experiment matrix, key charts.
4. Timeline: when the problem occurred (from monitoring), what has already been done (restart, a different cable, etc.).
5. Appendix with raw data (optional).

Options:

- Report language: English or Polish.
- **Anonymization**: local addresses, MAC, SSID, public IP — each option separately.
- Formats: PDF, HTML, Markdown and **"copy support ticket text"**, i.e. a short version for the support hotline chat (like the text prepared in our session).

The report makes no accusations. It states observations and requests, e.g. "please check the aggregated links in the direction of the customer".

---

## 14. Versatility: different network setups

| Setup | What needs to be handled |
|---|---|
| **VPN** (full tunnel or split) | Detection, tests "through VPN" and "outside VPN" (binding the socket to the physical interface, if the OS allows it), a warning in the report |
| **Proxy / PAC / corporate network** | HTTP tests with and without the proxy, filter detection (DNS, TLS inspection: unusual certificate issuer) |
| **Several interfaces at once** | Choosing the interface for tests, binding sockets to an interface, comparing interfaces |
| **Mesh / repeaters** | BSSID roaming, separate statistics per access point |
| **CGNAT / double NAT** | Detection (C6) and explanation of the consequences (e.g. no port forwarding) |
| **IPv6-only / NAT64 / DS-Lite** | All tests in an IPv6 version, NAT64 detection (prefix 64:ff9b::/96) |
| **Phone hotspot / cellular connection** | Metered connection → no 📶 tests by default, higher latency variability treated as "normal" |
| **Starlink / satellite** | Different "normal" thresholds (latency, periodic spikes) |
| **Hotel / airport** | Captive portal, port blocking, client isolation |
| **No router (directly to the ONT)** | Some LAN tests unavailable, different segments |
| **Own DNS (Pi-hole, AdGuard)** | Detection and comparison with public resolvers |

**Configurable targets**: a default list of sensible targets (anycast from several providers, different networks) that can be edited. Important for users for whom certain services are blocked or unwanted, and in corporate networks.

---

## 15. Privacy, security and network etiquette

- **Zero telemetry.** Data stays on the computer. It is sent only through a deliberate export or report.
- **External services are disclosed**: a list in Settings (DNS to Team Cymru/RIPEstat for ASN, Cloudflare's resolver for the public address (`whoami.cloudflare`, ADR 013), speed test servers, monitor targets), each of which can be disabled.
- **M-Lab (ndt7)**: M-Lab test results, including the IP address, are **published as open data**. According to their policies, the client must obtain informed consent and link to the privacy policy. So before the first test we show a consent screen with an explanation, and offer our own HTTP server as an alternative.
- **Reasonable traffic**: a global packet budget, the flow test sends about 100–200 packets per run, no scanning of other people's addresses, and a rate limit on queries to public resolvers.
- **App security**: a strict CSP in the WebView, Tauri commands with an allowlist (capabilities), and the privileged helper performs only a narrow, defined set of operations (no arbitrary commands).
- **Signing and notarization** (section 17). Updates are signed with the updater's own key and verified before installing. **S25:** the update check contacts GitHub (`github.com` release downloads) only when the user presses "Check now" or turns on the daily check (off by default); the request carries no identifier (ADR 028).
- **Evidence bundles** from other people are opened read-only, as data. Nothing in them is executed.

---

## 16. Quality: how to test a network-testing app

- **Unit tests of diagnostic rules** on recorded results (JSON fixtures). The session the project grew out of will be the first fixture: 5 runs with expected conclusions, recreated on addresses from documentation ranges (no real network data).
- **Fault lab on Linux** (containers and network namespaces in CI):
  - `tc netem`: delays, jitter, random loss, duplicates;
  - **`nftables` with a 5-tuple hash**: dropping e.g. half of the flows, i.e. an exact reproduction of our failure;
  - ICMP blocking, ICMP rate limiting on the "router", reduced MTU with ICMP "fragmentation needed" blocked (PMTUD black hole);
  - DNS interception, NXDOMAIN hijacking, captive portal.
- **Tests on real systems**: a matrix of macOS (latest 2 versions), Windows 10/11 (including 24H2+), Ubuntu/Fedora/Arch. Permissions tested separately: granted, denied, not yet decided.
- **UI tests**: Playwright on the web layer; visual snapshots of charts.
- **Long-running tests**: monitoring for 72 h with sleeps and network changes (memory leaks, database size, timer drift).

---

## 17. Packaging, distribution, updates

| OS | Format | Requirements |
|---|---|---|
| macOS | `.dmg` (universal: Apple Silicon + Intel) | Developer ID signature + notarization; `Info.plist`: `NSLocalNetworkUsageDescription`, `NSLocationUsageDescription` |
| Windows | `.msi` or NSIS installer | Code signing (certificate); WebView2 (bootstrapper in the installer); firewall rule for ICMP |
| Linux | AppImage, `.deb`, `.rpm`; possibly Flatpak | WebKitGTK; sysctl or `setcap` for ICMP (harder in Flatpak: **to be verified**) |

In addition, a **CLI** (`lagtrail-cli`) as a separate, small binary for servers and scripts: the same tests, JSON output. Auto-update via the Tauri plugin, with signatures and stable/beta channels. **S25:** release pipeline, channels, unsigned builds until certificates exist, and installation guide: ADR 028, docs/RELEASING.md, docs/INSTALL.md.

---

## 18. Risks and things to verify

| # | Risk | How we will verify it (spike) |
|---|---|---|
| R1 | Per-flow UDP/TCP traceroute **on Windows without admin** may be impossible | Prototype with `IcmpSendEcho2` (TTL) + an attempt to receive ICMP for UDP; if that is not possible, the feature moves to the helper 🔴. **S02:** still open. All needed options (`IP_RECVERR`, `SIO_UDP_NETRESET`, `TCP_FAIL_CONNECT_ON_ICMP_ERROR`) are accepted for a standard user, but no ICMP reached the CI runner; to be run on Windows 11 (ADR 004). |
| R2 | TCP traceroute without privileges (macOS, Linux) | Prototype of `connect()` with TTL + ICMP DGRAM socket / `IP_RECVERR`. **S02:** closed, works on both (ADR 004). |
| R3 | SSID on macOS and Windows is sometimes empty despite permission (reports on Apple forums for various macOS versions) | Prototype of CoreLocation + CoreWLAN on the 2 latest macOS versions; Windows: `GetConnectedSsid` |
| R4 | Reliability of loss direction from interface counters (noise from other traffic) | Differential method: many packets, repetitions, comparison with the passive baseline; validation in the `nftables` lab |
| R5 | Background timer drift (App Nap, Windows power throttling) | 24 h of interval measurement on a laptop running on battery |
| R6 | Chart performance with ~1 million points in WebKitGTK | ECharts prototype with downsampling + aggregates from the database |
| R7 | PDF via Typst as a library (size, fonts with Polish diacritics) | 4-page report prototype |
| R8 | Availability and terms of servers for speed and RPM tests | Review of ndt7 (Locate API v2), alternatives, the own-server option. **S22:** closed for speed: M-Lab through Locate v2 with consent (results are published with the IP address; at most 4 automated tests a day), an own ndt7 or HTTP server as the alternative; accuracy checked against a shaped link in the lab. Still open for RPM: no public responsiveness server for third-party clients, so the app gives an approximate RPM (ADR 027). |
| R9 | Linux: ICMP without root depends on the distribution; Flatpak | Test on Ubuntu, Fedora, Arch, Flatpak. **S02:** partly closed: verified on Ubuntu 24.04 with `ping_group_range` open and closed; UDP/TCP probes do not depend on it. Fedora, Arch and Flatpak **unverified** (ADR 004). |

---

## 19. Outline of stages

The detailed plan, broken down into sessions, is in [PLAN.md](PLAN.md). Below is only the direction.

1. **Risk spikes** R1–R3, R5, R6 (small prototypes, no UI).
2. **Core + CLI**: probes, flow test, network fingerprint, "Quick scan" suite, JSON output. At this stage the tool is already useful.
3. **Tauri app, minimal version**: Overview, Diagnostics (without experiments), Connection, Tools.
4. **Monitoring**: scheduler, database, charts, CSV/JSON export, PNG screenshots.
5. **Experiments and comparisons + ISP report.**
6. **Wi-Fi, bufferbloat, speed, alerts, system tray.**
7. **Advanced features**: privileged helper, peer mode, 24/7 agent, Parquet.

---

## 20. Decisions

Made on 2026-12-12.

| # | Topic | Decision | Consequences |
|---|---|---|---|
| 1 | Technology | **Tauri 2 + Rust + React/TypeScript + ECharts + SQLite** | As in §4.2; plan B (Go + Wails) remains only in case the spikes fail |
| 2 | Name | **Lagtrail** (MyNetDiag until S25, [ADR 029](adr/029-application-name.md)) | Crate and CLI names: `lagtrail-*`, `lagtrail` |
| 3 | License and distribution | **Open source, MIT OR Apache-2.0** (dual license, standard in the Rust ecosystem); code and releases on GitHub | Public repository and CI; code-signing costs (Apple Developer, Windows certificate) before release |
| 4 | Platforms | **macOS first**; Windows and Linux build in CI from the start, full support in stage 7 | Features not implemented on a given OS return `Unsupported` |
| 5 | Speed test | **M-Lab ndt7 (with consent) + own HTTP server as an option** | Consent screen before the first M-Lab test (§15) |
| 6 | Peer mode and 24/7 agent | **After version 1.0** | Until 1.0, monitoring runs while the app is running (including when hidden in the system tray) |
| 7 | Languages | **English (default) + Polish as a UI translation**, easy addition of more languages | The §4.5 mechanism is built as early as S01 |

---

## 21. Sources

Verified while writing this design (as of December 2026):

- Tauri 2: [project blog (2.1x releases)](https://v2.tauri.app/blog/), [releases on GitHub](https://github.com/tauri-apps/tauri/releases)
- Hickory DNS: [hickory-resolver 0.26.1 on docs.rs](https://docs.rs/crate/hickory-resolver/latest)
- macOS, SSID and location: [Apple Developer Forums: "macOS get SSID changes?"](https://developer.apple.com/forums/thread/732431), [issue in launchd agents](https://developer.apple.com/forums/thread/816619)
- Windows 11 24H2, Wi-Fi API and location: [Microsoft Learn: Wi-Fi access location changes](https://learn.microsoft.com/en-us/windows/win32/nativewifi/wi-fi-access-location-changes)
- ICMP without privileges: [surge-ping on docs.rs](https://docs.rs/crate/surge-ping/latest), [ping-async (behavior on macOS and Linux)](https://docs.rs/crate/ping-async/latest)
- ndt7 and M-Lab: [ndt7 protocol specification](https://raw.githubusercontent.com/m-lab/ndt-server/main/spec/ndt7-protocol.md), [ndt7-client crate](https://docs.rs/crate/ndt7-client/0.3.0), [M-Lab Acceptable Use Policy](https://www.measurementlab.net/aup/), [M-Lab privacy policy](https://www.measurementlab.net/privacy/)

The remaining library and API names come from general knowledge. Versions and details will be verified at the start of implementation (section 18).
