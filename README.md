<h1 align="center">Lagtrail</h1>

<p align="center">
  <strong>Your connection keeps dropping. Lagtrail finds out why, and whose fault it is.</strong>
</p>

<p align="center">
  <a href="https://github.com/marcinmela/lagtrail/actions/workflows/ci.yml"><img src="https://github.com/marcinmela/lagtrail/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License: MIT OR Apache-2.0"></a>
  <img src="https://img.shields.io/badge/platforms-macOS%20(Windows%20and%20Linux%20coming)-lightgrey" alt="Platforms: macOS, with Windows and Linux coming">
  <img src="https://img.shields.io/badge/status-build%20from%20source-orange" alt="Status: no release yet, build from source">
</p>

> [!NOTE]
> **Works on macOS, no release yet.** Every feature described below works on macOS when you
> [build the app from source](#building-from-source). There is no installer or signed release yet.
> Windows and Linux builds compile and pass the tests in CI, and full support for them comes next,
> together with signed releases and version 1.0. Details may still change.

<p align="center">
  <img src="docs/screenshots/diagnostics.png" alt="Diagnostics tab showing the demo run: the connection path with evidence levels per segment and the main finding" width="900">
  <br>
  <sub>Diagnostics tab with the built-in demo (example data)</sub>
</p>

## The problem

Video calls freeze for a few seconds. Pages hang on "resolving host". Games lag, then everything is
fine again. The speed test says you have plenty of bandwidth, and support tells you to restart the
router.

**Is it your computer, your Wi-Fi, your router or your ISP?**

Lagtrail is a desktop app that answers that question with evidence. It tests your connection
segment by segment, watches it over time, walks you through simple experiments and hands you a
report you can send straight to your ISP.

## What it does

### Diagnostics with evidence levels

A scan checks every segment of the path: computer, Wi-Fi or cable, router, ISP, internet and
services such as DNS and HTTPS. Every finding comes with a confidence level (**certain**,
**strong**, **circumstantial**), a "Why do we think so?" view that links to the raw measurements,
and suggested next steps. When something cannot be determined from your computer, Lagtrail says
so instead of guessing.

It also avoids the classic false alarms: routers that rate-limit ICMP, operating-system permission
blocks that look like outages, a laptop going to sleep, or a network switch in the middle of a test.

There are two scans:

- **Quick scan** (up to 3 minutes): the local connection, the router, loss and latency to the
  internet, the flow test and DNS.
- **Full diagnostics**: the Quick scan plus
  - **DNS tests** for your resolvers, 1.1.1.1 and 8.8.8.8: plain DNS, DNS over TLS, HTTPS and QUIC,
    cached and uncached lookups, interception, NXDOMAIN rewriting, DNSSEC and large answers;
  - **network tests**: the router's UPnP, NAT-PMP and PCP answers (read-only), carrier-grade or
    double NAT, the router's own DNS, path MTU black holes, IPv4 against IPv6, TLS interception,
    QUIC, blocked outgoing ports and captive portals.

The same scans run from the command line: `lagtrail scan` and `lagtrail scan --full`.

### Flow test: catch per-connection black holes

Some failures only hit _certain_ connections. A faulty load balancer or NAT table can silently drop
every packet of one address and port pair while the next one works perfectly. Pings look fine, the
speed test looks fine, yet half of your DNS queries and HTTPS connections disappear.

The flow test sends small probes over many source ports, repeats them, and shows the result as a
heatmap. Dead flows show up as clear stripes, and a statistical test tells them apart from random
loss. Then Lagtrail traces the dead flow's own path to see how far its packets get.

<p align="center">
  <img src="docs/screenshots/flow-test.png" alt="Diagnostics demo: the flow test heatmap with dead flows and the findings" width="900">
  <br>
  <sub>Flow test in the demo run</sub>
</p>

### Wi-Fi

The Wi-Fi tab shows the connection (signal, noise, SNR, rate, channel, band, width, standard,
security) with a good, fair or weak badge, the signal over time with roaming and disconnects, and,
on request, nearby networks by channel with a suggested quieter channel. A Wi-Fi monitor records
the signal every 10 seconds without sending a single packet.

<p align="center">
  <img src="docs/screenshots/wifi.png" alt="Wi-Fi tab on synthetic data: the connection and the signal over a week with roaming and disconnects" width="900">
  <br>
  <sub>Wi-Fi tab on a synthetic week of data</sub>
</p>

<p align="center">
  <img src="docs/screenshots/wifi-nearby.png" alt="Wi-Fi tab: nearby networks on the 5 GHz band with a channel chart, a table and a suggested quieter channel (synthetic scan)" width="900">
  <br>
  <sub>Nearby networks (synthetic scan)</sub>
</p>

### Speed and bufferbloat

The speed test measures download, upload and latency idle and under load, and grades the
bufferbloat from A to F. It runs against Cloudflare by default, or M-Lab's nearest ndt7 server, or
a server of your own. Before the first test it explains what the server sees (M-Lab publishes every
result with your IP address) and asks for consent. It stays off on metered connections, has daily
data limits, and pauses the other monitors so its own load never reaches their charts.

<p align="center">
  <img src="docs/screenshots/speed-test.png" alt="Speed test in the Tools tab with the consent notice and the recent tests with their bufferbloat grades" width="900">
  <br>
  <sub>Speed test with synthetic recent tests</sub>
</p>

### Monitors, history and alerts

Keep an eye on your connection in the background: DNS response time, packet loss, round-trip time,
ping, HTTP, Wi-Fi signal, speed and bufferbloat. Start from a template or choose your own targets
and intervals.

- Charts show latency with its spread (median and percentile band), plus timeouts per minute.
- Zoom in, compare with the previous period, and see events and your own notes on the timeline.
- Alerts such as "loss above 5% for 3 minutes" or "DNS p95 above 200 ms", with a system
  notification and, if you want, an automatic Full diagnostics run.
- The History tab shows an availability calendar (day by hour) and a timeline of alerts, scans
  and your own notes.
- Export to CSV or JSON. Save any chart as PNG or SVG, or copy it to the clipboard.

<p align="center">
  <img src="docs/screenshots/monitors.png" alt="Monitors tab on synthetic data: the list of monitors and a latency chart with a percentile band" width="900">
  <br>
  <sub>Monitors tab on a synthetic week of data</sub>
</p>

<p align="center">
  <img src="docs/screenshots/history.png" alt="History and events tab on synthetic data: a calendar and a timeline of alerts and events" width="900">
  <br>
  <sub>History and events on the same synthetic week</sub>
</p>

### Tools

Ping, traceroute and MTR, DNS queries (including DoT, DoH and DoQ), a TCP port check, HTTP timing
and "who is answering me", each with Stop and "Copy results". A tool's settings can be saved as a monitor.

### Comparison experiments

The fastest way to find a culprit is to change one thing and measure again. Lagtrail guides you
through it: cable instead of Wi-Fi, a different network such as a phone hotspot, a different router,
or plugging straight into the modem. It runs the same test suite after each change and lines up
the results in a comparison matrix with automatic conclusions.

Every run carries a network fingerprint, so results from two different networks are never compared
by accident. Before anything that wipes the evidence, such as a router restart, it offers to save it
first.

<p align="center">
  <img src="docs/screenshots/comparisons.png" alt="Comparisons tab demo: a matrix of test runs under different conditions with automatic conclusions" width="900">
  <br>
  <sub>Comparisons tab with the built-in demo</sub>
</p>

### A report your ISP can act on

One click turns a scan or an experiment into a support ticket: a plain-language summary, a
technical section for the network team, the evidence, the comparison matrix and a timeline, in
English or Polish whatever the app's language. Save it as PDF, HTML or Markdown, or copy a short
version into the support chat. You choose what to hide (local addresses, MAC addresses, Wi-Fi name,
public IP).

For a friend or an IT person, save an **evidence bundle**: one `.zip` file with the data and the
report, which opens back in Lagtrail read-only.

<p align="center">
  <img src="docs/screenshots/report.png" alt="Reports tab: preview of the ISP report for the demo run" width="900">
  <br>
  <sub>Report preview for the demo run</sub>
</p>

## Why Lagtrail

- **No root or admin rights.** Every core test runs as a normal user. Advanced extras are optional.
- **Cross-platform.** macOS today, Windows and Linux next.
- **Private by design.** No telemetry. Your measurements stay in a local database on your computer
  and leave it only when you export or send a report. Every external service the app talks to is
  listed and can be turned off.
- **Honest.** Findings come with evidence and a confidence level, and "can't tell from here" is a
  valid answer.
- **Good network citizen.** A global packet budget keeps the probes light, and nothing scans other
  people's networks.
- **Open source** under MIT or Apache-2.0, at your option.
- **Your language.** English and Polish, and a new translation needs no code
  ([how to translate](docs/TRANSLATING.md)).

## How it works

Lagtrail splits the path into segments and collects evidence for or against each one:

```mermaid
flowchart LR
  C[Computer] --> L[Wi-Fi or cable] --> R[Router] --> I[ISP] --> N[Internet] --> S[Services<br/>DNS, HTTPS]
```

A measurement core written in Rust sends the probes (ICMP, UDP, TCP, DNS, HTTP, limited-TTL traces)
with strict timeouts. A rule-based engine turns the results into findings. Monitors store samples in
a local SQLite database, and the interface draws them with Apache ECharts. The full design is in
[docs/DESIGN.md](docs/DESIGN.md).

## Platforms and status

| Platform | Status                                                                              |
| -------- | ----------------------------------------------------------------------------------- |
| macOS    | Every feature works when built from source. No signed release yet                   |
| Windows  | Builds and passes the tests in CI. Full platform support and an installer come next |
| Linux    | Builds and passes the tests in CI. Full platform support and packages come next     |

Next on the roadmap: full Windows and Linux support, notarized and signed releases with automatic
updates, long-running tests on all three systems, and version 1.0. The roadmap is in
[docs/PLAN.md](docs/PLAN.md), and every design decision is recorded in [docs/adr/](docs/adr/).

## Tech stack

[Tauri 2](https://tauri.app/) · Rust (`tokio`) · React + TypeScript + [Mantine](https://mantine.dev/)
· [Apache ECharts](https://echarts.apache.org/) · SQLite · [Fluent](https://projectfluent.org/)
translations

## Building from source

Releases, once published, are installed as described in [docs/INSTALL.md](docs/INSTALL.md);
maintainers release with [docs/RELEASING.md](docs/RELEASING.md).

You need:

- **Rust** stable with `rustfmt` and `clippy` (the repository's `rust-toolchain.toml` selects them
  when you use `rustup`);
- **Node.js** 22 or newer, with npm;
- **macOS:** Xcode Command Line Tools;
- **Windows:** the MSVC build tools and WebView2 (included in Windows 10 and 11);
- **Linux:** the WebKitGTK development packages listed in [CI](.github/workflows/ci.yml).

Then:

```bash
npm ci                    # UI dependencies and the Tauri CLI
npm run tauri dev         # run the app in development mode
npm run tauri build       # build the app bundle (unsigned)
npm test                  # UI tests
cargo test --workspace    # Rust tests
cargo run -p lagtrail-cli -- scan        # the command-line Quick scan (add --full)
```

On macOS the app asks for **Location** access to read the Wi-Fi network's name (macOS hides it from
apps without it) and for **Local Network** access to reach your router. Both are optional: without
them the app still measures, and it says what it cannot see.

Want to look around without measuring your own network? The Diagnostics and Comparisons tabs have
a built-in demo, and the Reports tab can make a report from it. For the Monitors, History and Wi-Fi
tabs, build a debug bundle and seed an empty data folder with a generated week of synthetic data
(macOS):

```bash
npm run tauri build -- --debug --bundles app
mkdir -p /tmp/lagtrail-demo
LAGTRAIL_DATA_DIR=/tmp/lagtrail-demo target/debug/lagtrail-app --monitors-seed-week
open -n --env LAGTRAIL_DATA_DIR=/tmp/lagtrail-demo target/debug/bundle/macos/Lagtrail.app
```

A database seeded this way never runs its monitors.

## Contributing

Ideas, issues and pull requests are welcome. Before you start:

- read the design ([docs/DESIGN.md](docs/DESIGN.md)) and the roadmap ([docs/PLAN.md](docs/PLAN.md));
  decisions are recorded in [docs/adr/](docs/adr/);
- enable the privacy check once per clone with `git config core.hooksPath .githooks`
  ([ADR 007](docs/adr/007-privacy-guard.md));
- use only documentation addresses in examples and test data (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`, AS 64496–64511), never data from a real network.

To report a security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

**Translations** are a great first contribution. `cargo xtask i18n new <language>` creates the
files, and [docs/TRANSLATING.md](docs/TRANSLATING.md) explains the rest.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE), at your option.
