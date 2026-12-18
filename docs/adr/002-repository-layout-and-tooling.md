# ADR 002: Repository layout and tooling

- **Status:** accepted (S01, 2026-12-12)
- **Relates to:** PLAN.md §3, DESIGN §4.2

## Context

PLAN.md §3 lists the target directories, but does not settle where `package.json` lives, how to run
the Tauri CLI, which tool versions to pin, or how to prepare the layout for parallel sessions.

## Decisions

- **A single `package.json` in the root directory** (no npm workspaces). Vite has its `root` in
  `app/ui`. This way `npm test`, `npm run lint` and `npm run tauri` work from the root directory, the
  same way locally and in CI. The Tauri CLI finds `app/src-tauri/tauri.conf.json` on its own.
- **The Tauri CLI as an npm dependency** (`@tauri-apps/cli`), not via `cargo install` or Homebrew
  (Homebrew has no formula). The version is pinned in `package-lock.json` and identical in CI.
- **Versions** (as of 2026-12-12): Tauri 2.13 (the crate and the npm package must have the same
  minor version), React 19.3, Mantine 9.9, Vite 8.4, Vitest 5.1, ESLint 10.
  - **TypeScript 6.0**, not 7.0: `typescript-eslint` 8.75 supports only `<6.1`.
  - **`rust-version = 1.92`**: Cargo resolver 3 picks dependencies that match the MSRV; with a lower
    MSRV it chose Tauri 2.11, which does not match the npm package 2.13.
  - `rust-toolchain.toml`: the `stable` channel with `rustfmt` and `clippy`.
- **The app's `build.rs` creates an empty `app/ui/dist`**, because `tauri::generate_context!`
  requires that folder. This lets `cargo test` and `cargo clippy --workspace` run without a prior
  `npm run build`. The real app is always built through `npm run tauri build`, which builds the UI.
- **`cargo xtask`** as an alias in `.cargo/config.toml` (an `xtask` crate in the workspace).
- **"One tab = one folder" layout** already in S01 (PLAN.md §4 schedules it for S11, but S02–S04 and
  later sessions are meant to run in parallel):
  - `app/ui/src/tabs/<id>/` + one line in `app/ui/src/tabs/registry.ts`;
  - `locales/<language>/<id>.ftl`;
  - `app/src-tauri/src/commands/<id>.rs` + lines in `commands/mod.rs` (`handler()`),
    `build.rs` (`COMMANDS`) and `capabilities/default.json`. Since S11 the build finds the
    commands itself and each module has `capabilities/<id>.json` (ADR 015 §2).
    Tab identifiers are English words: `overview`, `diagnostics`, `monitors`, `tools`,
    `connection`, `wifi`, `history`, `comparisons`, `reports`, `settings`.
- **No router** in S01: the active tab is React state. A router and TanStack Query/Zustand arrive in
  S11. (S11 added TanStack Query and Zustand, and kept the tab in a store plus the URL hash
  instead of a router; ADR 015 §6.)
- **Icons:** `@tabler/icons-react` (the standard in the Mantine ecosystem).
- **Theme:** Mantine `defaultColorScheme="auto"`, with the choice stored in `localStorage`.
- **The bundle identifier** `org.lagtrail.desktop` is a working one, like the name; it changes in
  S25.
- **The empty `lab/` and `fixtures/` directories** have a README so that the layout from §3 is
  visible from the start.

## Consequences

- Later sessions each add one line to the registries; merge conflicts are limited to these lists.
- Updating Tauri requires bumping the crates and the npm packages together (the CLI checks this).
- Locally, Rust from Homebrew (`rustup`, a keg-only formula) requires adding
  `/opt/homebrew/opt/rustup/bin` to `PATH` (README).
