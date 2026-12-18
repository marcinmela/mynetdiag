# ADR 028: Releases, updates and the project website

- **Status:** accepted (S25, 2026-12-18), without code signing (see §6). The owner confirmed the
  installer set, the website and the update-check default on 2026-12-18.
- **Relates to:** DESIGN §15, §17; ADR 003 (no plugin permissions in the UI), ADR 007 (privacy
  guard), ADR 008 (repository security); PLAN.md S25

## Context

PLAN S25 asks for a release pipeline for three systems, a notarized universal `.dmg`, signed
auto-update with stable and beta channels, an installation guide, a project website and the final
name. The owner has no Apple Developer ID or Windows certificate yet and decided to do everything
that needs no certificate now, with signing as a step that switches on later.

## Decisions

### 1. One workflow, a draft at the end

`.github/workflows/release.yml`:

| Trigger                                | What happens                                                                                     |
| -------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Tag `v1.2.3` or `v1.2.3-beta.1`        | Builds, `SHA256SUMS`, `latest.json`, and a **draft** release (a prerelease when the tag has `-`) |
| Release published (by the owner)       | `beta.json` in the release `updates` follows the published version, when newer (§3)              |
| `workflow_dispatch`, PRs that touch it | Dry run: the same builds, kept only as workflow artifacts                                        |

- Builds: macOS universal (`--target universal-apple-darwin`, `.app` + `.dmg`), Windows x64 (NSIS
  and MSI), Linux x64 on **ubuntu-22.04** (AppImage, `.deb`, `.rpm`), so the AppImage runs on
  systems with that glibc or newer.
- **Betas ship no MSI:** WiX accepts only numeric pre-release versions (`1.2.0-beta.1` fails).
- The tag must name the version in `Cargo.toml`, `package.json` and `tauri.conf.json`
  (`cargo xtask release version`), so a release never carries a different version than its tag.
- `cargo xtask release` writes `latest.json` and `SHA256SUMS` and picks the newer beta manifest.
  It is ordinary, tested Rust; no third-party release action. Only the `draft` and `channels`
  jobs get `contents: write`, and only for a tag or a published release.
- The workflow never publishes. A draft is invisible to users until the owner reviews and
  publishes it (docs/RELEASING.md).
- `workflow_dispatch` only exists once the file is on `main`, so pull requests that change the
  pipeline run the same dry run.

### 2. The updater: the Tauri plugin, from Rust only

- `tauri-plugin-updater` 2.14, registered in Rust and driven by `crate::updates`; the UI calls six
  `updates_*` commands and has **no `updater:*` permission** (ADR 003).
- **Signatures:** the plugin verifies every download with the minisign public key in
  `tauri.conf.json` (`plugins.updater.pubkey`). This key is the updater's own and independent of
  OS code signing, so updates are verified even while installers are unsigned.
  `requireSignedVersion: true`: the signed version must equal the announced one, so an old,
  validly signed build cannot be served as a newer version. No downgrades.
- **The key is the owner's:** generated on the owner's computer, the private key and password
  stored only as the secrets `TAURI_SIGNING_PRIVATE_KEY(_PASSWORD)`; the committed public key is
  an empty placeholder until the owner fills it in (docs/RELEASING.md). **A build without a key
  never contacts the update server**, and the Settings section says why.
- The release workflow turns on `bundle.createUpdaterArtifacts` only when the key secret exists
  (the CLI refuses a public key without the private one), so unsigned dry runs still build.
- **What updates itself:** macOS (`.app`, from the `.dmg`), Windows (NSIS, MSI), the AppImage.
  `.deb` and `.rpm` installs only learn that an update exists: the plugin would run `pkexec` or a
  password dialog to install a package, and the package manager is the better place for that.
  The manifest therefore lists only `darwin-*`, `windows-x86_64[-nsis|-msi]` and
  `linux-x86_64[-appimage]`; both macOS architectures use the universal bundle.
- Windows installs in `passive` mode (a progress bar, no questions) and closes the app;
  elsewhere the user restarts it from Settings.

### 3. Channels without a server

- **Stable:** `https://github.com/<repo>/releases/latest/download/latest.json`. GitHub's "latest"
  release is never a draft or a prerelease, so this needs no maintenance.
- **Beta:** `…/releases/download/updates/beta.json`, then the stable manifest. GitHub has no
  "newest including prereleases" address, so a release named `updates` (a prerelease, never
  "latest") holds `beta.json`; the `channels` job keeps it at the newest published version,
  prerelease or stable, so beta users also get stable releases.
- The app enforces the channel too: on stable a prerelease is never an update, whatever a manifest
  says. A user who leaves the beta keeps it until a newer stable version.
- _Rejected:_ manifests on GitHub Pages (couples updates to the website being enabled), on a
  branch through `raw.githubusercontent.com` (pushes from CI to the repository), and asking the
  GitHub API for the newest release (rate limits, another host, more code).

### 4. Privacy

- **No automatic check by default** (confirmed by the owner, 2026-12-18). The user checks with "Check now" or turns on the daily check
  (an hour-long tick; at most once in 24 hours; a notification when an update appears; nothing is
  installed without a click). This follows the consent pattern of the speed test (ADR 027).
- The update addresses carry nothing about the copy (no version, OS, architecture or identifier
  placeholders); GitHub sees the IP address and a user agent, as for any download. The Settings
  section and INSTALL.md say exactly this. No telemetry.
- `kv` keys `updates.settings` (channel, automatic check) and `updates.last_check`; no migration.

### 5. Unsigned builds for now

- macOS: **ad-hoc signed** (`signingIdentity: "-"`), because a bundle with no signature at all is
  reported as damaged on Apple silicon. Gatekeeper then offers "Open Anyway" in Privacy &
  Security (INSTALL.md). Side effect: the ad-hoc identity changes with every build, so macOS may
  ask again for Local Network and Location permission after an update.
- Windows: unsigned; SmartScreen's "More info → Run anyway". Smart App Control blocks unsigned
  apps with no per-app exception, which INSTALL.md says.
- Every release has `SHA256SUMS`; INSTALL.md shows how to check a download.

### 6. Signing later, as secrets

Each signer switches on when its secrets exist (names in docs/RELEASING.md):

- macOS: `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY` sign with
  the hardened runtime and `Entitlements.plist`; `APPLE_ID`/`APPLE_PASSWORD`/`APPLE_TEAM_ID` or
  `APPLE_API_ISSUER`/`APPLE_API_KEY`/`APPLE_API_KEY_P8` notarize. The Tauri CLI does both.
- Windows: `WINDOWS_CERTIFICATE` (base64 `.pfx`) and its password, imported into the runner's
  store and used by thumbprint, SHA-256 digest, a timestamp. Certificates that live in an HSM or
  a cloud service (Azure Trusted Signing, which new EV certificates increasingly require) need a
  `bundle.windows.signCommand` instead; that is a change to this one step.
- Linux packages stay unsigned (checksums and, for the AppImage, the updater signature).
- Not verified yet, since no certificate exists: the signing and notarization steps themselves.

### 7. Website: a static page for GitHub Pages

- `website/`: one HTML page and one stylesheet, no JavaScript, no web fonts, no analytics, no
  third-party requests; screenshots are the README's (English UI, synthetic data).
- `.github/workflows/pages.yml` deploys it with GitHub's own Pages actions, but **only when the
  repository variable `PAGES_ENABLED` is `true`**: enabling Pages (Settings → Pages → Source:
  GitHub Actions) and setting the variable are the owner's decisions.
- _Rejected:_ a static-site generator (a toolchain for one page), a separate repository or host.

### 8. The name

Research for the working name, MyNetDiag, and alternatives went to the owner, who chose
**Lagtrail** (2026-12-18). The rename is a separate pull request with its own ADR
([029](029-application-name.md)), so this one stays about releases. A rename touches the bundle identifier, the data folder and the update addresses, which
are built into every release, so it lands before the first public release. To keep it mechanical,
the name lives in few places here: `productName` and `identifier` in `tauri.conf.json` (the
bundles' file names and the draft release's title follow `productName`) and the `repository!`
macro in `app/src-tauri/src/updates.rs` (every update address).

## Consequences

- The first release needs the owner's key (§2) before it can update itself; releases built
  without it need a manual reinstall once.
- The `updates` release must not be deleted; beta users read it.
- Open for after the certificates: signed and notarized builds, removing the "unsigned" notes in
  INSTALL.md and the website, and a check that in-app updates keep macOS permissions.
- S23/S24 add per-OS installer details (the Windows ICMP firewall rule, Linux ping setup) to the
  same workflow.
