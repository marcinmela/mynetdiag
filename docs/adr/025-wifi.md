# ADR 025: Wi-Fi

- **Status:** proposed (S20, 2026-12-17)
- **Relates to:** DESIGN §6 (Location), §7 B1–B6, §8.2 (the Wi-Fi branch), §9.1 (fingerprint),
  §10.1 (Wi-Fi monitor), §10.3 (RSSI alert), §11.1 (Wi-Fi tab), §15 (privacy); ADR 005 (Wi-Fi and
  OS permissions), ADR 006 (charts), ADR 014 (diagnosis), ADR 016 (network identity), ADR 019
  (scheduler), ADR 020 (Monitors tab), ADR 021 (experiments), ADR 022 (alerts, screenshots),
  ADR 023 (anonymisation); PLAN.md S20

## Context

S03 (ADR 005) proved that CoreWLAN gives the signal, noise, channel and rate to any process, and
the network's name (SSID) and access point (BSSID) only to an app bundle with Location. S20 turns
that spike into the product:

- the **Wi-Fi tab**: signal over time, the radio environment by channel, roaming;
- a **Wi-Fi monitor** in S15's scheduler, with its editor and list support (ADR 020 left it here);
- **diagnostic rules for the radio segment** in S10's engine, with fixtures;
- **SSID and BSSID in the network fingerprint**, where ADR 016 and ADR 019 expected them, and in
  S19's anonymisation (ADR 023 already had the `Ssid` class with nothing to fill it).

macOS first. Windows and Linux return `not-supported` until stage 7, although the S03 code can
read them. The user's real SSID, BSSIDs and neighbours turn up on the development machine; none of
it may reach the repository (ADR 007).

## Decisions

### 1. Reading: a reason for every "nothing", never a fault

`lagtrail_core::wifi::read` returns a `WifiRead`: `Associated(connection)`, or why there is
nothing to measure: `NotAssociated` (powered on, no network: a disconnect), `Off`, `NoInterface`,
`Failed`, `Unsupported`. Readers are injected (`WifiReader`), so no test reads the real radio, and
CoreWLAN never runs on the engine thread (`spawn_blocking`, as S14's HTTP).

The platform reading gains the **standard** (PHY mode → Wi-Fi 4/5/6/7; 802.11be is the next value
after 802.11ax, which the SDK the bindings come from does not list) and the **security** (open,
OWE, WEP, WPA, WPA2, WPA3, WPA3 transition, enterprise). BSSIDs are stored **zero-padded and lower
case** (`format_mac`): CoreWLAN may write octets without their leading zero, and the anonymiser
finds MACs by shape.

### 2. The Wi-Fi monitor: RSSI as the value, nothing sent

`MonitorConfig::Wifi {}` (kind `wifi`): default interval 10 s (DESIGN §10.1), shortest 2 s
(CoreWLAN refreshes about once a second), **0 packets per run**, so it costs nothing of the
20 packets/s budget.

| Reading            | Status    | Value     | `meta`                                                                                         |
| ------------------ | --------- | --------- | ---------------------------------------------------------------------------------------------- |
| Associated, signal | `ok`      | RSSI, dBm | `noise`, `rate`, `ch`, `band`, `width`, `std`, `bssid`                                         |
| Anything else      | `skipped` | —         | `reason`: `not-associated`, `wifi-off`, `no-wifi`, `not-supported`, `read-failed`, `no-signal` |

- **No measurement ≠ loss (DESIGN §5.3).** A radio that is off, a computer without Wi-Fi or an OS
  without support is `skipped`, never `error` or `timeout`, so the failures alert and the History
  tab's availability calendar never report an outage for it. **A disconnect is `skipped` too**
  (`not-associated`): it is shown in the Wi-Fi tab (decision 4) rather than as failures, because a
  computer deliberately on a cable with Wi-Fi on but not joined would otherwise look down all day.
- The SSID is **never** in a sample: the network's name belongs to the fingerprint.
- **Storage (no migration).** The value column holds the RSSI, so S15's aggregates (p10/p50/p90 per
  minute, 5 minutes and hour) are the signal's. Noise, rate, channel and BSSID live in `meta` of
  raw samples only, so **they disappear with the raw samples after 14 days**; the hourly RSSI stays
  forever. A Wi-Fi monitor adds about 0.8 MB of raw data per day (8 640 samples of about 100 bytes),
  within ADR 019's 10 MiB per day for the soak set. _Rejected:_ a migration with Wi-Fi columns or a
  Wi-Fi aggregate table; it would collide with S21/S22's migrations for little gain, and the tab's
  week view needs only the RSSI.
- The Monitors-tab consumers that assumed milliseconds, found by looking at the seeded week: the
  chart's unit is the kind's (`valueUnit`: dBm for Wi-Fi), its axis starts below the lowest
  negative value instead of at zero, the list's sparkline scales negative values between their
  extremes (it drew nothing before), compared monitors are always of one kind, and the failures
  chart stays at zero.

### 3. The signal alert is "below the threshold"

`alerts::Metric::SignalP50` (`signal-p50`): the minute's median RSSI. Unlike the other metrics, a
minute is bad when the value is **below** the threshold (DESIGN §10.3, "RSSI < −75 dBm"); the peak
is the lowest value. Thresholds are −120 … 0 dBm. `Metric::fits` keeps the signal for Wi-Fi
monitors and the other metrics for the rest; the command refuses a mismatch with `alert-invalid`
(`metric`). The editor offers only the fitting metrics, with −75 dBm as the default rule. The
History tab, the export and the notification have their texts. No migration: `metric` is text.

### 4. History, roaming and disconnects are derived, not stored

`wifi::history` builds the Wi-Fi tab's signal points and events from the monitor's samples:

- **Roamed** (B3): the BSSID of two associated samples differs.
- **Disconnected**: from the first `not-associated` sample after an associated one to the next
  associated one; the duration is the reconnect time. One still open at the end of the range has
  no length.
- **Channel changed**: without BSSIDs (no Location) a new channel is all that is visible.
- Two samples more than 5 minutes apart are not compared (a sleep or a pause): a new access point
  after a gap is a reconnection, not roaming. A radio switched off is not a disconnect.

Nothing new is written for this, so the timeline in the History tab does not list Wi-Fi events
yet (follow-up). The tab thins more than 4 000 points to the weakest of each slice, so a dip is
never lost.

### 5. The radio environment: on request only, kept nowhere

`wifi_scan` (B4) runs CoreWLAN's scan **only when the user clicks**: a scan takes the radio off
its channel for a few seconds, which would add self-inflicted latency to every monitor (§8.4), so
**no monitor ever scans**. It has a 20 s limit. Its result is returned to the tab and **stored
nowhere**: not in the database, a run, an export or a bundle. The neighbours' names are not the
user's to share, and an unregistered SSID would slip past the report's anonymiser.

`wifi::channels` turns a scan into the load of each candidate channel and a suggestion:

- **Candidates:** 1, 6 and 11 on 2.4 GHz (the non-overlapping ones); the non-DFS channels 36–48
  and 149–161 on 5 GHz; the preferred scanning channels on 6 GHz.
- **Overlap:** on 2.4 GHz by spectrum (5 MHz between channel numbers, a 20 MHz channel spans
  ±2, a 40 MHz network is taken as spanning both sides because its secondary channel is not
  reported); on 5 and 6 GHz by the aligned 20/40/80/160 MHz block that holds the primary channel.
- **Weight:** a neighbour at −60 dBm or stronger counts 1, at −95 dBm almost nothing.
- **The computer's own access point** is not interference: found by BSSID, or, without Location,
  as the network on the current channel whose signal is within 6 dB of the connection's.
- **A suggestion** is made only within the current band and only when the best candidate has at
  least one strong neighbour's worth (1.0) less load. The tab says the channel is set on the router.

What a scan returns without Location (names and BSSIDs hidden) is handled as "hidden" in the tab;
**it was not observed live in this session** (see Verification).

### 6. Wi-Fi names in the fingerprint and the network identity

`LocalFingerprint` gains `ssids` (a list) and `bssid`, both optional in JSON (old rows, fixtures
and bundles still parse). They are filled **only when the default route's interface is the Wi-Fi
interface**: ADR 005's own setup had Wi-Fi associated while the route went over a cable, and
then the Wi-Fi says nothing about the network being measured.

The identity rule (ADR 016 §1, `network::agreement`) for Wi-Fi names, as a test table:

| Case                                                                        | Result                                         |
| --------------------------------------------------------------------------- | ---------------------------------------------- |
| Cable ↔ Wi-Fi on one router (a name on one side only)                       | one network (neither confirms nor contradicts) |
| Location denied on one visit (no name)                                      | one network                                    |
| A shared name                                                               | agreement +1                                   |
| Roaming: the same name, another BSSID                                       | one network; **the BSSID never decides**       |
| One router, two names (`ExampleNet`, `ExampleNet-5G`), the same gateway MAC | one network                                    |
| Two homes behind the same router address, different names, MAC unknown      | **two networks**                               |
| Different names and different MACs                                          | two networks                                   |

The second-to-last and the one-router-two-names cases pull against each other. **The tie-breaker
is the gateway MAC:** names with nothing in common are different networks unless the MAC is known
on both sides and equal. `merge` keeps **every name seen** on a network (up to 8), the current one
first, and a cable visit keeps them; so once a router's 5 GHz name was seen with the MAC, it is
recognised later without it. **Known limit:** a router with two names whose MAC macOS hides
(ADR 005) is two networks until both names were seen with the MAC once. ADR 021's "another Wi-Fi
band" experiment then asks the user to confirm the network.

`fingerprint::compare` (a run's start against its end) gets `WifiNetwork`: names on both sides with
none in common invalidate the run; a new BSSID does not (roaming is noted, decision 7).

### 7. The radio segment in the diagnosis

A new stage, **Radio**, after DNS and before the verdict: the main finding is the first problem
in stage order, so **a weak signal leads only when nothing else is wrong**; a flow-dependent loss
or a DNS failure stays the main finding with the radio as extra evidence. The run's report records
the radio at the start and at the end (`ScanReport::wifi`, `RunWifi`, only over Wi-Fi), **without
identifiers**, and whether the BSSID changed in between. RSSI and noise need no Location, so the
rules work in the CLI too.

| Finding                  | Kind     | When                                                                               | Level                                         |
| ------------------------ | -------- | ---------------------------------------------------------------------------------- | --------------------------------------------- |
| `weak_wifi_signal` (B2)  | problem  | over Wi-Fi, weaker RSSI < −75 dBm and/or lower SNR < 15 dB                         | strong with both, circumstantial with one     |
| `loss_on_wifi_link`      | location | `gateway_loss` and `weak_wifi_signal`, loss ≥ 30 %                                 | strong; suspect: local link; next: cable      |
| `slow_wifi_link` (B5)    | note     | over Wi-Fi, fastest gateway ping ≥ 10 ms and median ≥ 30 ms                        | circumstantial; next: a cable, the channel    |
| `wifi_power_save` (B6)   | note     | over Wi-Fi, fastest < 5 ms, ≥ 30 % of pings ≥ 20 ms, slowest ≤ 320 ms, loss ≤ 10 % | circumstantial (ten pings are a small sample) |
| `wifi_roamed_during_run` | note     | the BSSID changed during the run                                                   | certain (observed)                            |

- Thresholds are `lagtrail_core::wifi`'s: RSSI −67 dBm fair, −75 dBm weak; SNR 25 dB fair, 15 dB
  weak. The tab's quality badge uses the same.
- New facts: `on_wifi`, `wifi_rssi`, `wifi_snr`, `wifi_roamed`, `gateway_rtt_min`,
  `gateway_rtt_median`, `gateway_rtt_max`, `gateway_slow_share`; a new value kind `Measure` (dBm,
  dB, ms, the unit in the message). New next steps: `move_closer`, `check_wifi_channel`.
- B5 proper (Wi-Fi against a cable on the same router) is S18's experiment; the rule only says the
  radio link to the router is slow and a cable decides. It is a **note**, not a problem: many
  routers answer pings slowly while forwarding traffic fine (§8.4), ten pings are a small sample,
  and its thresholds have not met a real radio yet. _Decision for the maintainer:_ promote it to a
  problem once live data supports the thresholds.
- **Fixtures:** `original-session.json` and `original-experiment.json` get synthetic names
  (`ExampleNet-5G` at home, `Neighbour-1` on the other network), RFC 7042 access points and a good
  signal; the original diagnosis is unchanged (flow-dependent loss, certain). The new
  `weak-wifi-session.json` (home network, Local Network granted, 4 of 10 pings to the router lost,
  −80 dBm over −90 dBm noise) must give loss to the router located on the radio (strong).

### 8. Anonymisation and screenshots

- `Anonymizer::learn_fingerprint` registers **every run's** Wi-Fi names (an experiment may span
  networks). Fields named `ssid`, `ssids` and `bssid` in raw data are replaced **whole**, whatever
  their length (the free-text search ignores values shorter than 3 characters, which a real SSID
  can be). Unpadded MACs (`0:0:5e:…`) get the same placeholder as padded ones.
- The report's environment names the home Wi-Fi network ("Wi-Fi network: [wifi-1]" by default).
- S19's "no identifiers after anonymisation" test now also requires that no output contains the
  fixture's Wi-Fi names or BSSIDs, and that the search finds them with anonymisation off.
- **Limit:** a registered name is replaced wherever it appears in the report's text, so an SSID
  that is also an ordinary word or the provider's name hides that word too (safe, but odd).
- Screenshots (ADR 022): text inside an element marked `data-mask="wifi-name"` is replaced; the Wi-Fi
  tab marks every network name, and its channel chart draws masked names while a screenshot hides
  addresses. BSSIDs are MACs and were masked already.

### 9. The tab

- **Connection** (B1, B2): name, access point, RSSI, noise, SNR, rate, channel/band/width,
  standard, security, interface, a quality badge, and whether the default route uses this Wi-Fi.
  Read every 5 s while the tab is open: a local OS read, nothing sent.
- **Location** (DESIGN §6, ADR 005): when the name is hidden, the tab shows the existing
  `permissions.ftl` notice that fits (not asked yet → "Continue" shows the system prompt; denied or
  Location Services off → opens System Settings; CLI; R3 "granted yet hidden") and says that signal,
  noise and channel are still measured. Denial is a mode, never an error.
- **Signal over time** (1 h, 6 h, 24 h, 7 days) with the fair and weak thresholds, a summary
  (median, weakest, share of weak), and the roaming and disconnect list. Without a Wi-Fi monitor
  the tab offers "Start the Wi-Fi monitor" (`wifi_start_monitor`); it measures nothing itself.
- **Nearby networks** (B4): "Scan" with a warning that the Wi-Fi pauses briefly, a channel chart
  per band, the table, and the suggestion.
- **Synthetic mode:** on a database seeded with `--monitors-seed-week` (ADR 020) the tab shows a
  synthetic connection and scan and the seed's Wi-Fi monitor (a week with evening roaming, a weak
  hour, a −75 dBm signal alert rule that the seed does not replay, a 40 s disconnect a day). This is how the tab is developed and pictured
  without the real network.

### 10. Not in S20

- Windows and Linux (stage 7): `not-supported` in the tab, the monitor's samples are
  `skipped`/`not-supported`, templates leave the Wi-Fi monitor out there.
- Wi-Fi events on the History timeline and markers on charts; DESIGN §7 H's Wi-Fi scan in the
  Tools tab (the Wi-Fi tab has it).
- Noise and rate beyond 14 days (decision 2).

## Consequences

- **S21, S22:** a new `FindingId`, `Fact`, `Next`, `Stage` or metric must extend the `ALL` arrays,
  `messages.rs` and `findings.ftl`; the Radio stage sits before the verdict.
- **S23, S24:** turn on `wifi::SUPPORTED` per OS once ADR 005's Windows and Linux results are in;
  Windows needs the location consent flow.
- **S25:** a stable signing identity, or the Location prompt returns after every rebuild (ADR 005).
- **ADR 016's limit** ("two homes behind the same router address") is closed for Wi-Fi with
  visible names; it stays for cable.
- `lagtrail-report`: any new structure with a Wi-Fi name must use a field named `ssid`, `ssids`
  or `bssid`, or register it.

## Verification

- Rust: the identity table (`network::tests`), the run's radio and roaming on the fake network
  (`scan::tests::a_run_over_wifi_keeps_the_radio_and_notices_roaming`), the monitor's samples and
  skips, history, channels (`wifi::tests`), the signal alert, the radio rules and the weak-Wi-Fi
  fixture (`lagtrail-diagnosis`), anonymisation (`lagtrail-report`), the commands' status and
  Location notices, the synthetic week (`lagtrail-app`).
- UI: the tab on a fake backend (connection, hidden name with the notice and the prompt only on a
  click, the monitor button, scan only on a click with the suggestion, Polish, screenshot masking),
  chart options, the Monitors tab's Wi-Fi kind and signal rule.
- Live, the debug bundle opened with `open -n` and its own data folder:
  - **synthetic database** (`--monitors-seed-week`): the tab shows the synthetic connection, the
    week's signal, and a scan with the suggestion; layout fixed after looking at it (the nearby
    networks need the full width; the 5 GHz axis picks its own steps);
  - **this Mac** (macOS 27.0.1): its Wi-Fi was switched off and the route went over a cable. The
    tab showed "Wi-Fi is switched off" without an error, the Wi-Fi monitor stored `skipped` samples
    with `wifi-off`, and the scan, tried before it was disabled for that state, failed with the
    translated `wifi-scan-failed`.
  - **this Mac over Wi-Fi** (cable unplugged, a weak 5 GHz link): before Location the tab showed
    the not-determined notice, hidden name and access point, and the radio fields; they matched
    `system_profiler` (802.11n, channel 40, 40 MHz, signal and noise). The monitor stored `ok`
    samples; a scan found the nearby networks with names and BSSIDs hidden and found the own
    access point by signal; a Quick scan gave `weak_wifi_signal` (strong) as the main finding, no
    power-save or slow-link note (gateway pings of 2–4 ms), and a radio part without identifiers.
    After the maintainer allowed Location in the system prompt, the name and the access point
    appeared, the scan showed names and BSSIDs and found the own access point by BSSID, and the
    stored network's fingerprint gained its name and BSSID.
  - Fixed after this run: WPA/WPA2 mixed mode was shown as WPA alone (`Security::WpaWpa2`), and
    the channel chart cut off a 160 MHz network.
  - **Not observed live:** the "Don't allow" answer (the denied notice is covered by tests),
    roaming between access points, a disconnect, a second macOS version. Nothing read from the
    real radio is committed or pasted.
