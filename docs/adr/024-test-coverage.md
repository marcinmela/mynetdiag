# ADR 024: Test coverage report

- **Status:** accepted (2026-12-15)
- **Relates to:** ADR 002 (tooling), ADR 008 (repository security, required checks), ADR 012 (fault
  lab); PLAN.md section 2 (definition of done)

## Context

CI runs `npm test` and `cargo test --workspace` on three systems, but nothing measured how much of
the code those tests run. A one-off local measurement on `main` (8137c76, macOS) gave:

| Part                     | Lines covered    | Notes                                                      |
| ------------------------ | ---------------- | ---------------------------------------------------------- |
| Rust, whole workspace    | 84.5 % of 21,692 | 450 tests run, 22 ignored (fault lab, internet)            |
| UI, every file in `src/` | 82.3 % of 2,275  | 106 tests; without the S04 benchmark page in `src/spikes/` |

Low spots in Rust: `lagtrail-lab` and `lagtrail-core/src/monitor/exec.rs`, whose tests need the
Linux fault lab and are `#[ignore]`d elsewhere (ADR 012), and the thin Tauri command and tray
modules in `app/src-tauri`.

## Options

1. **No coverage measurement.** Cheap, but the gaps stay invisible.
2. **A report in CI, no threshold.** Every run shows the numbers and keeps the full report as an
   artifact; nothing fails because of them.
3. **A threshold (required check).** Stops coverage from dropping, but invites tests written for
   the number, and the macOS-only measurement would punish code for Linux and Windows.
4. **A hosted service (Codecov, Coveralls).** PR comments and history, but a third party, an upload
   token and a new place where data from the repository goes.

Tools: `cargo-llvm-cov` (source-based coverage of rustc, works on macOS, Linux and Windows) rather
than `cargo-tarpaulin` (ptrace, mainly Linux; macOS is the primary platform). For the UI, Vitest's
own `@vitest/coverage-v8` provider, pinned to the Vitest version.

## Decision

Option 2.

- New CI job **`Coverage (macos-latest, report only)`** in `ci.yml`. It is not a required status
  check (ADR 008) and has no threshold. It runs `npm run test:coverage` and
  `cargo llvm-cov --workspace`, writes the totals and the per-file tables to the job summary and
  uploads `target/coverage/` (LCOV and HTML for both parts) as the artifact `coverage`, kept 14
  days.
- macOS because it is the only platform with real adapters until stage 7; on Linux and Windows most
  of `lagtrail-platform` returns `Unsupported`.
- `cargo-llvm-cov` is installed with `cargo install --version 0.9.4 --locked`. ADR 008 allows only
  GitHub-owned actions plus `dtolnay/rust-toolchain` and `Swatinem/rust-cache`, so an install
  action would need a settings change. `Swatinem/rust-cache` caches `~/.cargo/bin` by default, so
  later runs should skip the build.
- The UI counts **every** file under `app/ui/src`, also one no test imports, except tests, the test
  setup and `src/spikes/` (the S04 benchmark page, built only with `LAGTRAIL_SPIKES=1`).
  `npm test` is unchanged; coverage runs only with `npm run test:coverage`.
- No hosted coverage service.

## Consequences

- Each PR shows its coverage in the job summary; a reviewer compares it with `main` by hand.
- The job adds one macOS run (an instrumented build of the workspace) to every CI run; it runs in
  parallel with the others.
- Tests ignored outside the fault lab do not count, so `lagtrail-lab` looks worse than it is. Code
  behind `cfg(target_os = "linux")` or `"windows"` is not measured at all until those platforms get
  a coverage run of their own.
- A threshold can be added later (Option 3), once the numbers have been stable for a few stages.
