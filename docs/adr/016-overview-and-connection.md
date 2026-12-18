# ADR 016: Overview and Connection tabs, network names

- **Status:** accepted (S12, 2026-12-13)
- **Relates to:** DESIGN §9.1, §9.2, §11.1, §12.1; mockup 01; ADR 005 (permissions), ADR 006 (charts),
  ADR 010 (local adapters), ADR 013 (fingerprint), ADR 014 (diagnosis), ADR 015 (bridge); PLAN.md S12

## Context

S12 fills two tabs on the S11 bridge:

- **Overview**, after mockup 01: the connection path, key figures, a chart and events. Monitors
  (S15, S16) do not exist yet, so PLAN.md says to feed it from the last scan for now.
- **Connection**: the local connection of S06 (ADR 010), the network fingerprint (ADR 013), and
  names for networks, stored in the database.

Naming a network means recognizing it the next time. ADR 015 left network identity to S15 and
`run.network_id` empty. S12 and S15 run in parallel, so S12 needs the smallest identity that lets
a name stick, without deciding how S15 tags runs and samples.

## Decisions

### 1. Recognizing a network (`lagtrail_core::network`)

[`agreement(a, b)`](../../crates/lagtrail-core/src/network.rs) compares two fingerprints:

- **The gateway address must be equal.** Without a gateway (offline, or a tunnel without a next
  hop) a network cannot be recognized, and the UI does not offer a name.
- **The interface does not count.** Cable and Wi-Fi to one router are one network (DESIGN §9.2,
  "Cable ↔ Wi-Fi"). This is the difference from `fingerprint::compare`, which invalidates a run
  when the interface changes.
- **Values known on both sides must agree:** the gateway MAC (case ignored), the DHCP server and
  the public origin AS. A value missing on one side neither confirms nor contradicts: macOS often
  hides the MAC (ADR 005), and the AS needs a scan.
- **Not counted:** DNS servers, the proxy, the VPN state and the public address. They change while
  the network stays the same (ADR 010, ADR 013: a carrier-grade NAT pool may rotate the address).
- `best_match` picks, among stored networks, the one whose known values agree most; on a tie, the
  oldest. `merge` keeps values known earlier (MAC, DHCP server, public part) when a later reading
  lacks them, so a network named over cable, with its MAC visible, is still told apart from
  another router with the same address when seen again over Wi-Fi without the MAC.

**Known limit.** Two networks with the same private gateway address, and no MAC, DHCP server or AS
known on one side, look the same. Common with default router addresses and phone hotspots. The
SSID and BSSID (S20) will help; until then the name may be shown on the wrong network.

_Rejected:_

- A hash key of the fingerprint: a MAC that appears or disappears would change the key.
- `fingerprint::compare` as is: it separates cable and Wi-Fi.
- The public address or AS as a required part: they need lookups, and the Connection tab sends
  nothing.

### 2. Storing names (`lagtrail-store::networks`)

- The existing `network` table (`label`, `fingerprint`, `first_seen`) is enough: **no migration**.
  S15 is likely to add the next migrations, and a migration of S12 would only add a renumbering.
- A row is written only when the user names a network. Viewing a network records nothing.
- The row keeps the merged fingerprint (decision 1) as JSON. Names are trimmed and limited to 64
  characters; an empty name removes the name, not the row.
- **`run.network_id` stays empty.** Tagging runs, samples and events with a network, and creating
  rows for networks without a name, is S15's: it can reuse `network::best_match` and the rows
  written here.

### 3. Connection tab

- `connection_read` takes the snapshot (ADR 010) **without the Local Network check**, which sends
  LAN packets and takes 1–4 s (ADR 010 §5). The permission shown is the app's last verdict (from a
  scan or "Check now" in Settings). **Opening the tab sends nothing.**
- The public address, its AS and the first public hop come from the newest stored scan **on the
  same network** (decision 1), with the scan's time shown. The tab never runs the lookups itself
  (DESIGN §15); without a scan it says that a quick scan finds them.
- `snapshot` and `fingerprint` reach the UI as the JSON of `lagtrail local --json` and
  `lagtrail scan --json` (snake_case), typed in `tabs/connection/types.ts`.
- Everything of S06 is shown: interfaces (relevant ones by default, as `Interface::is_relevant`;
  a switch shows all), the default route and other connections, DNS resolvers, VPN tunnels and
  services, proxy, the routing table and the counters with UDP/TCP statistics (folded). Sections
  a system does not support say so. Permissions are the Settings screen's (`permissions_status`),
  with a link to it.
- Commands: `connection_read`, `connection_networks`, `connection_name_network` (the current
  network; `not-supported` without a gateway), `connection_rename_network`. Existing error codes
  only, so the shared `errors.ts` and `shell.ftl` are not touched.

### 4. Overview tab: fed from the last scan

`overview_summary` computes everything in Rust (`commands/overview/summary.rs`), so the UI needs
no types of the report (S13 owns those).

- **The scan:** the newest stored run that has measurements (completed, stopped by the time limit
  or cancelled). Invalidated and interrupted runs are listed as events only.
- **The connection path** has six boxes in the mockup's order. The colour comes from the
  findings **as stored** with the scan, not from a new diagnosis (ADR 015: history shows what was
  said then):

  | Box        | Segments (ADR 014)             | Line 1                 | Line 2                              |
  | ---------- | ------------------------------ | ---------------------- | ----------------------------------- |
  | Computer   | `computer`                     | OS and version (now)   | watchdog stalls of the scan         |
  | Connection | `local_link`                   | kind and speed (now)   | interface errors, duplex (now)      |
  | Router     | `router_lan`, `router_wan_nat` | gateway (now)          | median, loss; or why it was skipped |
  | ISP        | `isp`                          | first public hop       | its traceroute time, AS             |
  | Internet   | `internet`                     | number of ping targets | median, loss                        |
  | DNS        | `services`                     | system DNS servers     | median, timeouts                    |

  Red: blamed with certain or strong evidence; orange: circumstantial or "cannot be determined";
  green: measured and not blamed; grey: not measured. A click opens Connection (computer,
  connection, router, DNS) or Diagnostics (ISP, internet).

- **Key figures:** internet latency (median and p95 of the ICMP pings to the public targets),
  packet loss (lost of sent; late answers are not loss), jitter (mean difference between
  consecutive answers of one target), DNS (median of the system resolvers, timeouts = lost or
  late). Percentiles are nearest-rank.
- **The chart** shows the scan, one point per round of probes: gateway, the internet targets'
  median, the system DNS servers' median, and internet loss per round as bars. Lost rounds are
  gaps (NaN), no sampling, no animation, modular imports, typed arrays (ADR 006). ECharts starts
  only once its element has a size, which also skips a hidden tab.
- **Events:** the eight newest scans with their main finding or outcome, until S17 adds the event
  table to them. "all scans →" opens Diagnostics.
- **Header:** the network's name, connection kind, interface and speed, and the provider's AS,
  with the main finding as the status. A scan made on another network is marked (decision 1).
- **Refresh:** when the tab opens, when a scan finishes (`scanFinished`) and with a button.
  Nothing polls (ADR 015).

### 5. Where the tabs differ from mockup 01

The layout and order follow the mockup. What has no data yet is shown as such, never with
placeholder numbers (DESIGN §5.3):

- "1 h median", "24 h" loss and "Availability 24 h" need monitoring: the tiles say "last scan",
  and availability shows "—" with "needs continuous monitoring".
- The range buttons 1 h / 6 h / 24 h / 7 days are shown but disabled, with "Last scan" selected.
- No PNG / CSV buttons: export is S17 (ADR 006 decision 7).
- No CPU load in the Computer box: no adapter reads it yet. It shows the OS and the scan's
  measurement stalls instead.
- "refreshed every 10 s" becomes "from the last scan"; events are scans only (no notes, DHCP or
  sleep events until S15, S17).
- "Run full diagnostics" is "Run diagnostics": it runs the Quick scan, the only suite so far, and
  opens Diagnostics.
- The sidebar box "Monitors: 9 active · Probe budget" belongs to S15/S16.

## Consequences

- **S15:** reuses `network::best_match` / `merge` and the `network` rows to fill `network_id`
  of runs and samples, and may create rows for networks without a name. If it changes the
  identity rule, this ADR's decision 1 is the one to amend. Monitors then feed the Overview's
  ranges, availability and the chart (aggregates, ADR 006).
- **S16/S17:** the Overview's chart and events switch to monitor data and the event table; export
  buttons arrive with S17.
- **S20:** SSID and BSSID join the identity (decision 1, known limit).
- The Connection tab shows the user's real identifiers on screen. Tests use hand-written
  snapshots with documentation addresses; screenshots of the live tab are not committed.

## Verification

- Rust: the identity rule (cable vs Wi-Fi, unknown values, each known difference, no gateway,
  best match, merge); the store module; naming, renaming and recognizing over cable without the
  MAC; the public part taken from a scan of the same network only; the Overview summary on the
  S10 fixture (path colours, skipped gateway, figures, chart gaps), with no scan, and with a scan
  from another network; the newest usable run chosen over a newer interrupted one.
- UI (Vitest): the Overview's header, path, tiles, events, navigation, "Run diagnostics", refresh
  on `scanFinished`, the no-scan and other-network states, Polish; the chart option (gaps, no
  sampling, no animation, typed arrays); the Connection tab's fingerprint, interfaces, DNS, VPN
  and proxy, permissions, naming and renaming, a network without a gateway, Polish.
- **Live, macOS 27** (ad-hoc signed debug bundle opened with `open`, its own `LAGTRAIL_DATA_DIR`,
  in Polish, 2026-12-13). No values are recorded here.
  - Before any scan, the Overview showed the network chip (unnamed, cable, speed), "No scan yet",
    grey boxes and "—" in the tiles.
  - "Run diagnostics" started a Quick scan and opened Diagnostics. Back in the Overview after it
    finished, every box was green with its values, the tiles were filled, the chart showed the
    gateway, internet and DNS lines with their rounds, and the header showed the provider's AS
    and "No problem found".
  - The Connection tab showed the fingerprint, with the public part "from the scan of …", the
    permissions, the relevant interfaces, the default route with the other connection, DNS
    resolvers, VPN and proxy. Naming the network changed the title and listed it as current
    among named networks.
  - Fixed afterwards and checked only by the tests: the macOS version text ("Version … (Build
    …)") is cut to its number; the tiles and the chart beside the events now use the medium
    breakpoint (the tiles wrapped 3 + 2 at a 1200-pixel window); the loss axis has no title
    above it any more, which overlapped the latency axis.
