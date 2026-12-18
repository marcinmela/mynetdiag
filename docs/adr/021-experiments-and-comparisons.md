# ADR 021: Guided experiments and the comparison matrix

- **Status:** accepted (S18, 2026-12-13)
- **Relates to:** DESIGN §9.1, §9.2, §16; mockup 04; ADR 001 (translations), ADR 013 (fingerprint),
  ADR 014 (diagnosis, fixture), ADR 015 (bridge), ADR 016 (network identity), ADR 017 (Diagnostics
  tab), ADR 019 (storage); PLAN.md S18

## Context

S18 starts milestone M4 ("problem → diagnosis → experiments → report to the ISP"). DESIGN §9.2 asks
for experiments that run **the same test suite** after one change each (a cable instead of Wi-Fi,
another network, a router restart, …). Each run is checked against the network fingerprint, so
results from a different network are never compared as if they were home. Automatic conclusions
come from the comparison matrix of mockup 04.

Acceptance: replaying the original session on fixtures (cable → Wi-Fi → an unintended different
network → restart → Wi-Fi → cable) gives the matrix and the conclusions of mockup 04. S10 made one
run of that session (ADR 014 §9) and left the other four to S18. S13 showed the "Start" buttons of
experiments disabled (ADR 017 §2).

## Decisions

### 1. An experiment is a series of stored runs, each with the change made before it

- `experiment` (name, created) and `run.experiment_id` exist since migration 0001. **No
  migration.** The change made before a run is stored in `run.label` as a snake_case token
  (`to_wifi`, `router_restart`, …). New module `lagtrail-store::experiments`: create, list,
  rename, delete (the runs stay as ordinary scans), add and remove a run, and the runs in order.
- The runs are ordinary Quick scans started through the shared `Scans` (ADR 015). A run joins the
  experiment right after `scan_start` returns, so `scan/mod.rs` is untouched. A run belongs to one
  experiment.
- The restart is not a separate row. It is the change before the first run after it, so "before /
  after restart" and "changed two things at once" follow from the order of the runs.

_Rejected:_ an `experiment_step` table (migration 0003, which S16 may also need) and a JSON label.
One token is enough while a step has no other data. An unknown token, written by a newer version,
reads as "again, without a change", which expects the same network.

### 2. The catalog of changes (`lagtrail_diagnosis::experiments::Change`)

| Change                       | Expects           | Waits for a network change | Notes                                                               |
| ---------------------------- | ----------------- | -------------------------- | ------------------------------------------------------------------- |
| Current state (`baseline`)   | anything          | no                         | The first run; defines the home network                             |
| Again, without a change      | same network      | no                         | Steady or intermittent fault                                        |
| Cable instead of Wi-Fi       | same, Ethernet    | yes                        | DESIGN §9.2 "Cable ↔ Wi-Fi"                                         |
| Wi-Fi instead of cable       | same, Wi-Fi       | yes                        |                                                                     |
| Another Wi-Fi channel / band | same, Wi-Fi       | yes                        | Radio interference                                                  |
| Without VPN, antivirus       | same network      | no                         | Software on this computer                                           |
| Another DNS server           | same network      | no                         | Resolver vs connection                                              |
| Router restart               | same network      | yes                        | Save evidence first; changes two things                             |
| Without the router           | different network | yes                        | Router vs ISP                                                       |
| Another router               | different network | yes                        | Router vs ISP                                                       |
| Another network              | different network | yes                        | This computer vs home; DESIGN §9.2 says the fingerprint must differ |

The catalog's order is "the most information for the least effort", and the restart comes after
the cheap changes. Peer mode ("another device") is after 1.0 (DESIGN §20), so it is not here.

### 3. Same or different network: S12's rule against the home network

- **Home** is the first run with a gateway. Its fingerprint is merged (`network::merge`) with the
  later runs that are the same network, so a MAC seen only over cable still counts later.
- Each column is `same`, `different` or `unknown`. `same_network == false` also means "no
  gateway", so a third state is needed. The comparison is always **against home**, not against
  the previous run: a run on another network followed by one back home is home again.
- A column is marked when its network is not what its change expected (`unexpectedNetwork`, for
  example the "unintended" run C) or its connection kind is not (`unexpectedInterface`).

### 4. The matrix: one reader of the report, nothing invented

`Measures::of(report)` sits next to `facts::extract` (ADR 014: one reader of the report's
layout). Rows: gateway and interface, first ISP hop, provider AS, good flows per protocol
(UDP/53, TCP 443, ICMP), ping addresses answering, system DNS queries answered, dead flows, and
the verdict (the stored main finding: a problem or location is a fault, the healthy verdict is
OK, an invalidated or empty run is not usable). A value that was not measured is `null` and shows
"—" with "Not measured", never zero (DESIGN §5.3).

### 5. Automatic conclusions: rules over the columns

`experiments::conclude` gives conclusions with ids, a kind (ruled out, cause, note, advice) and the
columns they rest on. The texts are in `comparisons.ftl` and take the column letters.

- **A run from a different network never feeds a same-network conclusion.** It can only clear
  this computer ("works on another network") or point at it ("fails there too"). Then it is
  noted as saying nothing about the home router. A test checks that a restart run landing on
  another network does not read as "the restart fixed it".
- Home runs are grouped into **epochs** split at each router restart, so cable vs Wi-Fi and
  "another network while home fails" compare runs in one state of the router.
- The rules, in reading order:
  - cable ≈ Wi-Fi with the same fault (link ruled out), or the fault only on one of them;
  - another network OK while home fails in the same epoch (computer ruled out), or failing too;
  - the other-network note;
  - a change on this computer or the Wi-Fi that cleared the fault; a repeat that flipped
    (intermittent);
  - the restart: cleared (no fault after it), or did not help (the **same** main finding
    after it). Another finding right after a restart (the router's internet side still coming
    up) is neither;
  - without the router / another router: the router is the cause, or the cause is beyond it;
  - if the restart cleared it and no router test was made: "router (NAT) or the ISP session,
    cannot be told apart", and "if it returns: save the evidence first, then bypass the router";
  - unusable runs, too few runs, no fault at all.
- Not fed back into the single-run diagnosis (ADR 014 expected "facts from comparisons"): the
  Diagnostics tab still shows one run. The comparison is the Comparisons tab's, and S19's report
  can take both.

### 6. A step: instructions, waiting, the check, the same suite

`commands/comparisons/steps.rs` holds the one step in progress, in memory. `comparisons_step`
reads it and `experimentUpdated` announces changes (ADR 015). A step cut short by quitting leaves
nothing behind.

1. `comparisons_begin`: the instructions (`.how`, `.tests` of the change's message). An empty
   experiment always starts with the current state.
2. For changes of network, a thread watches the platform's network events (`Watcher`, S06). After
   a change it waits until the network has been quiet for 4 s, because joining a network comes as
   a burst of events. The user can always click **Done** (`comparisons_check`), which is also the
   only way when the watcher is unavailable or after 15 minutes.
3. The check reads the local fingerprint as the Connection tab does (`connection::read_current`,
   which sends nothing). The public part comes from the newest stored scan of the same network.
   No gateway yet means it keeps waiting.
4. If the check is as expected, the UI starts the run at once (`comparisons_run`). Otherwise it
   says so ("expected the same network, but you are on a different one") and offers **Run
   anyway**, which the column then marks, or **Check again**.
5. The scan's own fingerprint decides the column afterwards: the pre-check is local only, and two
   routers with the same gateway address and no MAC known are the ADR 016 limit.

The run is started from the UI, not from the watcher thread: the thread has no engine, and the
user sees why a run starts.

### 7. Save the evidence before a restart

A restart wipes the state that shows the fault (DESIGN §9.2). Before the restart step, the tab
shows **"Save the evidence first"**:

- the newest home run shows the fault and is under 30 minutes old: it is named as the evidence (it
  stays stored);
- it is older: "run the tests once more", with a button that runs "again, without a change";
- the newest home run is fine: nothing to save.

Exporting the evidence bundle is S19, so the Diagnostics tab's export button stays disabled.

### 8. Diagnostics: the "Start" buttons work

For the experiment next steps (cable, router restart, without the router, another network), the
stored run shown becomes the experiment's first run, named after its main finding. If the run is
already in an experiment, that experiment opens. The change's step begins and the Comparisons tab
opens. "Compare with a cable" over a cable becomes "Wi-Fi instead of cable". In the Diagnostics
demo, "Start" opens the Comparisons demo and writes nothing.

### 9. The fixture: five runs, generated

- `fixture::original_experiment()` describes the five runs. A parameterized builder replaces the
  body of `original_session()`, which stays **byte-identical** (its text test, S13's
  `demo-view.json` and the Overview tests still pass unchanged). `original_session()` is run B.
- Run A is cable `en5` with the same fault on a different set of dead flows (A ≈ B, not A = B). C,
  D and E are healthy: the dead-flow path and the loss direction are `Skipped(NoDeadFlows)`, as
  the scan does.
- **Run C, the unintended network:** the change was "again, without a change", but the computer
  had joined another network. Its gateway is the allowlisted placeholder `10.44.0.1`, its MAC
  `00:00:5e:00:53:02`, AS64501 "ExampleMobile", public address `198.51.100.77`, first hop
  `198.51.100.200`. **Its probes record no local address:** only the gateway is an allowlisted
  value on that LAN, and no other address was added to the allowlist.
- `fixtures/original-experiment.json` is the builder's output (`cargo run -p lagtrail-diagnosis
--example original_experiment`). A test compares the two as text, and another checks every IPv4
  address in it. Prettier ignores it, like `original-session.json`.
- The JSON is large (about 0.8 MB, five pretty-printed reports). The app's demo
  (`comparisons_demo`) calls the builder instead of compiling the JSON in, and the test keeps both
  equal.
- As in S13, a Rust test writes `app/ui/src/tabs/comparisons/demo-view.json`, and the Vitest tests
  render the tab from it.

## Mockup 04 and the fixture

The screen shows the fixture's values. The layout follows the mockup: the matrix with the marked
column, automatic conclusions beside it, and the next experiment below them.

| Mockup 04                                              | Screen (fixture)                                                                 |
| ------------------------------------------------------ | -------------------------------------------------------------------------------- |
| First ISP hop 198.51.100.17                            | 198.51.100.1 (S10's path)                                                        |
| B: UDP/53 19–44 %, TCP 443 25–60 % (ranges of repeats) | One run per column: 50%, 60% (A and B alike)                                     |
| Ping: 6 / 13 addresses, 12 / 12, 13 / 13               | The Quick scan pings 3 addresses: 2 / 3 with the fault, 3 / 3 without            |
| "Interface errors" row                                 | Not in the Quick scan report; rows for ping flows, system DNS and the AS instead |
| "Computer, cable and dock ruled out (A ≈ B)"           | "Cable, port, dock and network card ruled out (A, B)": run C clears the computer |
| C: "⚠ different fingerprint"                           | "Other network · different network", shaded; the change under it                 |
| "ISP report" panel                                     | S19                                                                              |
| Sidebar "Monitors: 9 active · Probe budget"            | S16                                                                              |

## Consequences

- **S19** can read an experiment through `comparisons_view` (matrix and conclusions) for the
  report's "experiment matrix" and "what has already been done". The save-evidence advice gets an
  export button there.
- **S20** (SSID, BSSID) strengthens the check: the same gateway address on two routers is then
  told apart. "Another Wi-Fi channel or band" can then check the band itself.
- A new change needs the enum variant, its expectations, an id in `view::change_id`, EN and PL
  texts with `.how` and `.tests`, and the TypeScript union. A new conclusion needs its rule, a test,
  `view::conclusion_id` and texts.
- Shared files touched (one line or variant each): `commands/mod.rs` (`setup`), `events.rs` and
  `api/types.ts` (`experimentUpdated`), the `lib.rs` of the store and the diagnosis crate,
  `.prettierignore`, and S13's `FindingCards.tsx` (the Start buttons).

## Verification

- `cargo test -p lagtrail-diagnosis experiments`:
  - the fixture's verdicts (A, B certain flow-dependent loss; C, D, E no problem);
  - the matrix and the six conclusions of mockup 04;
  - a different network never counting as the fault clearing;
  - each rule on hand-made columns: restart that does not help, bypassing the router, only Wi-Fi
    or only cable, a fault elsewhere too, intermittent, a cleared change, unusable and too few
    runs;
  - the pre-run check;
  - the JSON and its addresses.
- `cargo test -p lagtrail-store experiments`: order, one experiment per run, rename, remove and
  delete.
- `cargo test -p lagtrail-app comparisons`:
  - the step: waiting, settling, no network, checked, running, then cleared when the scan ends;
  - a replaced step stopping its watcher;
  - the waiting loop, which checks only after the network settles and gives up;
  - the demo view;
  - suggestions while the fault is present;
  - ids and labels;
  - the JSON contract.
- `npm test` (`tabs/comparisons/comparisons.test.tsx`):
  - the demo matrix and conclusions, with the demo starting and storing nothing, and in Polish;
  - beginning a change, with suggestions first and the evidence advice;
  - waiting and "Done";
  - "Run anyway" on an unexpected network, and the automatic run when as expected;
  - a new experiment starting with the current state;
  - the Diagnostics "Start" buttons, demo and stored;
  - the evidence advice.
- Not exercised live: a real network change, the system watcher's events and a real restart.
  They need the user's clicks.
- The ad-hoc signed debug bundle was built and launched with its own `LAGTRAIL_DATA_DIR`, then
  quit, **without viewing the tab**: the window tools address an app by its bundle id, which the
  running soak instance (ADR 019) shares, so a click could have reached the soak app. The demo's
  layout is checked only by the Vitest tests.
