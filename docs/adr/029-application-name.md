# ADR 029: The application name, Lagtrail

- **Status:** accepted (S25, 2026-12-18). The owner chose the name on 2026-12-18.
- **Relates to:** ADR 028 §8 (where the name lives); ADR 015 (database), ADR 019 (one app per
  database), ADR 007 (privacy guard); PLAN.md S25

## Context

PLAN S25 asked for the final name before the first release. The working name, MyNetDiag, reads
as "my network diagnostics". A screen of public sources on 2026-12-18 (package registries, app
stores, GitHub, domains and trademark aggregators; not a legal clearance) found:

- the exact string free everywhere, but the "NetDiag" root crowded **in the same category**: a
  desktop network-diagnostics app for macOS and Windows, two Microsoft Store listings, several
  phone apps, taken package names, all four `netdiag` domains, and a legacy Windows command;
- that a descriptive name like this makes a weak mark and gets lost among those apps in store
  searches.

Three coined names came out clean in every check: NetCulprit, **Lagtrail** and Blamewire. A
dozen others were dropped for collisions (an app in exactly this niche, active products,
registered domains, prior marks). The full notes stay with the project's working notes; this ADR
keeps the conclusion.

## Decision

1. **The application is called Lagtrail.** It is short, coined and easy to say, and "trail" fits
   the 24/7 monitors and the evidence the app keeps. The known trade-off: "lag" leans towards
   latency and gaming, while the app is as much about dropouts.
2. **Renamed at once, before the first release:** the product name, the package identifier
   (`org.lagtrail.desktop`), the crates (`lagtrail-*`), the binaries (`lagtrail-app`,
   `lagtrail`), the npm package, the environment overrides (`LAGTRAIL_*`), formats written by the
   app (`lagtrail-evidence-bundle`, `lagtrail-export`, `lagtrail.sqlite3`), the docs, the
   website, and the repository (`marcinmela/lagtrail`, with update endpoints and links). The
   repository slug stays in the `repository!` macro (`app/src-tauri/src/updates.rs`), the name
   in `tauri.conf.json` (ADR 028 §8).
3. **Nothing written before the rename is lost** (`app/src-tauri/src/legacy.rs`):
   - at the first start, the old app data folder (`org.mynetdiag.desktop`) moves to the new one,
     with `mynetdiag.sqlite3` (and its `-wal` and `-shm` files) renamed to `lagtrail.sqlite3`;
     the database moves last, so a start cut short tries again. Nothing is overwritten. While the
     old app holds its lock (ADR 019), Lagtrail exits without creating a database, so the data
     moves at the next start after MyNetDiag quits. If moving fails, results stay in memory for
     that session (the UI says they are not saved) and the next start tries again;
   - `MYNETDIAG_DATA_DIR` still works when `LAGTRAIL_DATA_DIR` is not set, and a database of the
     old name in that folder is renamed in place;
   - evidence bundles of the old format (`mynetdiag-evidence-bundle`) are still read.
4. **Not carried over:** what the system keeps per package identifier. The UI's preferences kept
   by the web view (language and colour scheme) fall back to the defaults once, and macOS asks
   again for Local Network, Location and notification permissions. The privacy guard keeps
   matching both names.
5. **History keeps the old name:** CHANGELOG entries before the rename stay as written. The
   other docs (earlier ADRs, DESIGN, PLAN) describe the current app, so they use the new name
   throughout.
6. **Registering anything is the owner's step**, not part of this change: domains, crates.io and
   npm names, store names, and a trademark clearance by an attorney before 1.0 (the screen above
   is not one). The maintainer of the project renames the GitHub repository just before this
   change is merged; GitHub redirects the old URLs.

## Consequences

- No release was published under the old name, so no installed copy depends on the old update
  addresses or identifier.
- A user who ran a development build keeps their data, translation packs and history.
- `org.mynetdiag.desktop` stays behind with only the old lock file in it; it can be deleted.
