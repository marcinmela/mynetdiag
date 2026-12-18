# ADR 005: Wi-Fi and OS permissions

- **Status:** accepted (S03 spike, 2026-12-12)
- **Relates to:** DESIGN §2, §4.1, §4.3, §6, §7 (A10, B1–B3), §18 (R3)

## Context

Two lessons from DESIGN §2 drive this spike. The macOS Local Network permission made the router
look dead, and the Wi-Fi name could not be read without location permission. The app must detect
both and report "blocked by a permission", never a network fault. Risk R3 adds that the SSID is
sometimes empty even with permission.

Questions:

1. Which Wi-Fi fields can each OS read, with and without the location permission?
2. What does a macOS app need for Location: signing, Info.plist and entitlements?
3. How can the app detect that the Local Network permission is missing?
4. How do Windows 11 24H2+ (WLAN API, `GetConnectedSsid`) and Linux (nl80211) behave?

## What was built

Spike code that is not wired into the UI. It can move into the core in S06 and S20.

| Piece                                              | What it does                                                                                                                                                                                                                                                                     |
| -------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `lagtrail-platform::wifi`                          | `read_current()` returns a `WifiConnection`: SSID (raw bytes), BSSID, RSSI, noise, channel, band, width, TX rate and, on Windows, signal quality. Every field is optional. Each OS call and its outcome is kept in `api_calls`.                                                  |
| `wifi/macos.rs`                                    | CoreWLAN (`objc2-core-wlan`).                                                                                                                                                                                                                                                    |
| `wifi/windows.rs`                                  | `AppCapability.CheckAccess` (`location`, `wiFiControl`); WinRT `WlanConnectionProfileDetails.GetConnectedSsid`; WLAN API `WlanQueryInterface` (`current_connection`, `channel_number`, `rssi`) and `WlanGetNetworkBssList` (band from the center frequency).                     |
| `wifi/linux.rs`, `wifi/nl80211.rs`                 | Generic netlink: `GET_INTERFACE` (SSID, frequency, width), `GET_STATION` (BSSID, signal, TX rate) and `GET_SURVEY` (noise). Socket receive timeout 0.5 s; 2 s deadline per dump. The parser is unit-tested on every OS.                                                          |
| `permissions::location`                            | Core Location: status and `requestWhenInUseAuthorization` (macOS).                                                                                                                                                                                                               |
| `permissions::local_network`                       | Local Network block detection (below). The decision is a pure function, `classify`, and is unit-tested.                                                                                                                                                                          |
| `permissions::Notice`                              | The user-facing messages and their Fluent ids (`locales/*/permissions.ftl`).                                                                                                                                                                                                     |
| `report`                                           | A redacted JSON report. The SSID and BSSID appear only as `present (n bytes)`, `empty`, `zero` or `absent`, and no addresses are included.                                                                                                                                       |
| `examples/wifi_spike.rs`                           | The CLI view: `cargo run -p lagtrail-platform --example wifi_spike`.                                                                                                                                                                                                             |
| App feature `wifi-spike`                           | The bundle view. At startup it reads Wi-Fi and checks Local Network access, asks for Location on the main thread, watches for the user's answers, reads everything again and writes `~/Library/Logs/org.lagtrail.desktop/wifi-spike-<time>.json`. The feature is off by default. |
| `Info.plist`, `Entitlements.plist` (app/src-tauri) | Usage descriptions and the location entitlement (below).                                                                                                                                                                                                                         |

How to run the bundle view (macOS):

```bash
APPLE_SIGNING_IDENTITY=- npm run tauri -- build --debug --bundles app --features wifi-spike
open target/debug/bundle/macos/Lagtrail.app
```

The bundle must be started with `open` (LaunchServices). A binary started from a shell has the
shell's app as its "responsible process", so both permissions would be decided for that app.

## Results on macOS

Test setup: macOS 27.0.1 (26A434) on Apple Silicon. The Mac was on a 5 GHz Wi-Fi network and on
Ethernet at the same time, with the default route on Ethernet. The app was a debug bundle, ad-hoc
signed by Tauri. The user answered the system prompts. **Only one macOS version was available, so
R3's "two latest versions" is half done.** The second version is unverified.

### Wi-Fi fields (CoreWLAN)

| Context                                         | SSID, BSSID | RSSI, noise, channel, band, width, TX rate |
| ----------------------------------------------- | ----------- | ------------------------------------------ |
| CLI (example), any state                        | `nil`       | available                                  |
| App, Location not determined                    | `nil`       | available                                  |
| App, Location denied (switched off in Settings) | `nil`       | available                                  |
| App, Location granted                           | available   | available                                  |
| Wi-Fi switched off                              | `nil`       | none (`powerOn = false`, no channel)       |

- Without permission CoreWLAN returns `nil`, never an empty or all-zero value. The "SSID missing
  despite permission" case from R3 did **not** occur: with Location granted, the SSID came back in
  every run.
- A CLI tool cannot hold Location authorization of its own. This matches the Apple forum threads in
  DESIGN §21, so the CLI always runs in limited mode.

### Location: signing, entitlement, status

- Tauri signs bundles with the **hardened runtime**, ad-hoc builds included. Under the hardened
  runtime, `requestWhenInUseAuthorization` showed **no prompt**, and the status stayed "not
  determined" for the full 90 s. With the entitlement
  `com.apple.security.personal-information.location` (`app/src-tauri/Entitlements.plist`,
  `bundle.macOS.entitlements`), the prompt appeared. The entitlement is required, not optional.
- Info.plist needs `NSLocationUsageDescription` (macOS) and `NSLocationWhenInUseUsageDescription`.
  Tauri merges `app/src-tauri/Info.plist` into the bundle.
- **Ad-hoc signing (`-`) is enough to get the prompt and the grant.** No Apple ID or certificate is
  needed. However, each rebuild is a new code identity: after both rebuilds where the user reported
  what they saw, the app was asked for Location again. In those runs CoreWLAN already returned the
  SSID _before_ the new prompt was answered, so CoreWLAN's check and Core Location's status seem
  not to agree on the app's identity.
  Development: expect a prompt after each rebuild, or use a stable identity (a self-signed
  code-signing certificate or "Apple Development"). Release: Developer ID (S25).
- Reading the status: every status read right after launch said "not determined", even in an app
  that was authorized (CoreWLAN already returned the SSID). This was true for the deprecated class
  method `+[CLLocationManager authorizationStatus]` at startup and for the instance property of a
  new manager. The instance property showed the real value at the first poll, 0.5 s later. Wait
  for `locationManagerDidChangeAuthorization` (or poll briefly) before deciding; the class method
  was not tested later in a run.
- Not tested: Location Services switched off for the whole Mac.

### Local Network permission

DESIGN §2 and §6 assumed this test: there is an ARP entry for the gateway, but `connect`/`sendto`
to it fails at once with `EHOSTUNREACH`. **In this setup the gateway never showed the block.**

- **The gateway was exempt here because it is a DNS server.** Apple TN3179 says traffic to the
  configured DNS server and to a proxy on the local network does not need the permission. On the
  test network the gateway is one of the configured DNS servers (checked with `scutil --dns`; no
  proxy). In every state (prompt pending, denied, granted), UDP to the gateway was accepted and TCP
  to it connected; ICMP was not tried. On such networks a check against the gateway alone would
  always say "allowed". On a network whose DNS servers are elsewhere (public resolvers, DoH), the
  gateway is presumably not exempt and fails like any LAN host, as in DESIGN §2. That case was
  **not tested**.
- **Other LAN hosts are blocked.** For an on-link address other than the gateway, with the
  permission denied _or the prompt still pending_, a UDP send and a TCP connect both failed at once
  (< 0.1 ms) with `EHOSTUNREACH` (errno 65). A UDP `connect()` (no packet) **succeeded** even
  while denied. TN3179 says `connect()` triggers the prompt, and it did, but it does not detect the
  block.
- **Granted:** the UDP send was accepted. The TCP connect to an absent host timed out after 1 s.
- **False positive: the negative ARP cache.** Once an ARP request for an absent host has failed,
  macOS rejects further sends to that address at once for a while: UDP with `EHOSTUNREACH`, TCP
  with `EHOSTDOWN` (64). With the permission granted, the second check against the same address
  looked "blocked".
- **Prompt timing.** The prompt appears at the first local network operation, and until the user
  answers, the operation is refused (TN3179 says the same). The spike saw blocked → allowed after
  "Allow", and blocked → blocked after "Don't Allow". A run with the permission switched on later
  in System Settings was allowed.
- **Who is "responsible".**
  - The app started with `open` is responsible for itself, and it appears in System Settings → Local
    Network after its first local network operation.
  - The CLI example started from a shell hosted by a desktop app other than Terminal was
    **blocked**. The likely reason is that this host app is the responsible app and has no Local
    Network access on this Mac (not confirmed).
  - TN3179 says command-line tools started from Terminal or SSH, launchd daemons and root are
    allowed automatically. Not tested here.
- **Resetting the decision for tests.** macOS 27.2 adds a remove (−) button to the Local Network
  list. Before 27.2 there is no reset (TN3179). With ad-hoc signing, a rebuild acts as a reset,
  because the new identity is asked again.
- **The ARP table is not reliable from inside the app.**
  - `sysctl(NET_RT_FLAGS, RTF_LLINFO)` returned **no entries** to the CLI started from that shell,
    so `netdev` reported an all-zero gateway MAC. It did return them inside the app bundle.
  - `/usr/sbin/arp -n <gateway>` started by either process answered "no entry", while the same
    command run directly from that shell showed the entry. The cause was not found.
  - The ARP state is kept in the report as evidence, but it does not decide anything.

### Detection algorithm (`permissions::local_network::check`)

1. Gateway: the IPv4 default gateway from `netdev`. The on-link target is a host address in the
   default interface's subnet, other than ours and the gateway, **picked at random for each check**
   to avoid the negative ARP cache.
2. The probes, each bounded by a 1 s timeout:
   - On-link target: UDP `connect`, a 1-byte UDP send to port 9 and a TCP connect to port 80.
   - Gateway: a UDP send to port 9 and a TCP connect to port 80.
   - Off-link control: a UDP send to `192.0.2.1:9` (RFC 5737).
3. Verdict:
   - **Blocked**: the on-link UDP send _and_ TCP connect both fail with `EHOSTUNREACH` in under
     50 ms.
   - **Allowed**: the on-link UDP send is accepted or the TCP connect gets an answer.
   - **Inconclusive**: anything else, such as `EHOSTDOWN` from the ARP cache.
   - Fallback when there is no spare host (/31, /32): immediate `EHOSTUNREACH` to the gateway while
     the off-link control is accepted counts as blocked, and reaching the gateway counts as allowed.
     The latter is weak evidence, because the gateway may be exempt as a DNS server.

The setup above produced each verdict as expected: blocked while pending and when denied, allowed
when granted. About 30 consecutive checks while granted, each with a new random target, produced no
false positive.

## Results on Windows (not run: no Windows machine)

The code path compiles in CI. Its **runtime behavior is unverified.** According to Microsoft Learn
("Changes to API behavior for Wi-Fi access and location", DESIGN §21), the following applies on
Windows 11 24H2 and later without location consent:

- `WlanQueryInterface(wlan_intf_opcode_current_connection)`, `WlanGetNetworkBssList`,
  `WlanGetAvailableNetworkList` and `WlanScan` fail with `ERROR_ACCESS_DENIED`. As a result, the
  SSID, the BSSID, the signal quality, the TX rate and the band (which comes from the BSS entry's
  frequency) are all missing.
- The page recommends `WlanConnectionProfileDetails.GetConnectedSsid` for the SSID. It does not say
  whether that call needs consent. The spike reads both and records which ones fail.
- Consent: `AppCapability.CheckAccess` reports `UserPromptRequired`, `DeniedByUser`,
  `DeniedBySystem` or `Allowed`. A Win32 app triggers the one-time prompt with
  `Geolocator.RequestAccessAsync`. The settings page is `ms-settings:privacy-location`.
- The WLAN API has no noise value. `wlan_intf_opcode_rssi` and `channel_number` are not on
  Microsoft's list of gated calls, so they probably work without consent. Unverified.

S23 must run `cargo run -p lagtrail-platform --example wifi_spike` with location on and off and
fill this section in.

## Results on Linux (not run: no Linux machine with Wi-Fi)

nl80211 needs no privileges for reading and no permission prompt exists. The code path compiles in
CI and the parser is unit-tested; the **runtime behavior is unverified**. Expected gaps: some
drivers do not implement `GET_SURVEY` (noise unknown), and with no cfg80211 driver the `nl80211`
family is missing (reported as "no Wi-Fi interface"). S24 runs the example on real hardware.

## Decisions

1. **Wi-Fi data is per field, and missing fields are a mode, not a fault.** No SSID or BSSID →
   "limited mode" (`permissions-wifi-limited`). Signal, noise and channel are still measured, and no
   test fails because of the missing fields. Fields are compared by presence, never by an
   "empty = hidden" guess.
2. **macOS Location:**
   - The app (not the CLI) asks from the main thread, after explaining why
     (`permissions-location-not-determined-macos`).
   - The bundle carries `Entitlements.plist` with `com.apple.security.personal-information.location`
     and both usage strings in `Info.plist`.
   - Status comes from the `CLLocationManager` instance after its first callback. The class method
     is not used.
   - Whether the SSID is visible is decided by what CoreWLAN actually returns, not by the
     authorization status alone, because the two can disagree.
3. **macOS Local Network detection is the algorithm above.** Reaching the gateway is not proof of
   the permission. When the verdict is "blocked":
   - LAN tests that fail at once with `EHOSTUNREACH` are marked `blocked`
     (`permissions-test-blocked`), not failed. This includes the router: it is exempt only when it
     is the DNS server or proxy.
   - LAN tests that succeed (typically the router as DNS server) are reported as usual.
4. **The ARP table is not used for decisions in the app** (S06: do not rely on `netdev`'s gateway
   MAC on macOS).
5. **Signing:**
   - Development uses ad-hoc signing (`APPLE_SIGNING_IDENTITY=-`, local environment only), or a
     stable personal identity when a prompt after every rebuild gets in the way.
   - Release uses Developer ID with the hardened runtime and the location entitlement (S25).
6. **Linux uses a small hand-written nl80211 client** instead of `neli` (DESIGN §4.3). `neli` 0.7
   defines only a few nl80211 attributes (no frequency, width, station info or survey), and its
   synchronous socket has no receive timeout. The hand-written client is about 550 lines without tests, has a
   timeout on every call and its parser is unit-tested.
7. **`unsafe` in `lagtrail-platform`:**
   - The crate replaces the workspace lint `unsafe_code = "forbid"` with `"deny"`, because `forbid`
     cannot be relaxed per module.
   - Each FFI module (`wifi/{macos,windows,linux}.rs`, `permissions/location.rs`) opts in with
     `#![allow(unsafe_code)]` and gives a `SAFETY` comment for each block.
   - CI runs clippy only on Linux, so the macOS module is linted locally and the Windows module
     only compiles in CI (it was also checked locally with `cargo clippy --target
x86_64-pc-windows-msvc`).
8. **User-facing messages** are drafts in `locales/{en,pl}/permissions.ftl`:

   | Message id                                  | Shown when                                                      |
   | ------------------------------------------- | --------------------------------------------------------------- |
   | `permissions-location-not-determined-macos` | before the app asks for Location (explains the prompt)          |
   | `permissions-location-denied-macos`         | Location denied for the app                                     |
   | `permissions-location-services-off-macos`   | Location Services off for the whole Mac                         |
   | `permissions-location-unavailable-cli`      | the CLI on macOS (no SSID possible)                             |
   | `permissions-location-denied-windows`       | Windows hides Wi-Fi details (no location consent)               |
   | `permissions-wifi-limited`                  | together with any of the above: what limited mode means         |
   | `permissions-local-network-blocked`         | the Local Network verdict is "blocked"                          |
   | `permissions-local-network-inconclusive`    | the verdict is "inconclusive" and LAN tests fail                |
   | `permissions-test-blocked`                  | status label of a test that did not run because of a permission |

   Each message has a `.body` and, where the user can fix the problem, an `.action` button label.
   The Info.plist usage strings are shown by macOS itself and cannot come from `.ftl`. Their
   translations need `<lang>.lproj/InfoPlist.strings` in the bundle (S25).

## Consequences

- **S06:** adopt `permissions::local_network` and `permissions::location` for the A10 permission
  checks and the "Permission status" screen. Replace the ARP-based reasoning in DESIGN §2 and §6
  with this ADR's algorithm.
- **S20:** builds the Wi-Fi tab on `wifi::read_current` and shows limited mode.
- **S23** and **S24** fill in the Windows and Linux results.
- **S25:**
  - Developer ID signing with the hardened runtime and the location entitlement.
  - `InfoPlist.strings` for the usage strings.
  - A unique bundle id per variant. All spike bundles currently share `org.lagtrail.desktop`,
    which mixes their permission decisions.
- **R3:** partly answered. On macOS 27.0.1 the SSID is reliable with permission. A second macOS
  version and Windows are still open.
- One Local Network check sends a handful of small packets: two UDP datagrams and two TCP
  connection attempts on the local network (plus an ARP request) and one UDP datagram to
  TEST-NET-1. This fits DESIGN §15 (network etiquette); S06 decides how often it runs.
