# Releasing Lagtrail

The maintainer's checklist for a release (S25, [ADR 028](adr/028-releases-and-updates.md)). The
pipeline is `.github/workflows/release.yml`; users' instructions are in [INSTALL.md](INSTALL.md).

## Once: the updater key

The updater checks every update against a minisign public key built into the app. This key is the
updater's own, separate from Apple and Windows code signing. Whoever holds the private key can
ship updates to every user, so:

- generate it on your own computer, never in CI or in a chat with an assistant;
- never commit, paste or print the private key or its password;
- keep an offline backup. **A lost key cannot be replaced** for installed copies: they would
  need a manual reinstall with a new key.

1. Generate the keypair with a password (the Tauri CLI comes with the repository):

   ```bash
   npm run tauri -- signer generate -w ~/.tauri/lagtrail-updater.key
   ```

   It asks for a password and writes `~/.tauri/lagtrail-updater.key` (private) and
   `~/.tauri/lagtrail-updater.key.pub` (public). Store the password in your password manager.

2. Store the private key and its password as repository secrets (the GitHub CLI reads them from
   the file and a prompt, so they never appear in your shell history):

   ```bash
   gh secret set TAURI_SIGNING_PRIVATE_KEY < ~/.tauri/lagtrail-updater.key
   ```

   ```bash
   gh secret set TAURI_SIGNING_PRIVATE_KEY_PASSWORD
   ```

3. Put the **public** key into `app/src-tauri/tauri.conf.json`, `plugins.updater.pubkey` (the
   whole one-line content of the `.pub` file), and commit it in a pull request. Until then, builds
   never check for updates and the release workflow skips the updater files.

Releases built before step 3 cannot update themselves; their users install the next version by
hand once.

## Code signing (later, optional)

Each signer switches on when its secrets exist; nothing else changes. Without them, builds are
unsigned (macOS: ad-hoc) and [INSTALL.md](INSTALL.md) explains the warnings.

| Secret                                                  | What                                                                                    |
| ------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `APPLE_CERTIFICATE`                                     | The Developer ID Application certificate with its key, as base64 of the exported `.p12` |
| `APPLE_CERTIFICATE_PASSWORD`                            | The `.p12` export password                                                              |
| `APPLE_SIGNING_IDENTITY`                                | e.g. `Developer ID Application: <name> (<team id>)`                                     |
| `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`           | Notarization with an Apple ID and an app-specific password, or…                         |
| `APPLE_API_ISSUER`, `APPLE_API_KEY`, `APPLE_API_KEY_P8` | …with an App Store Connect API key (issuer id, key id, and the `.p8` file's text)       |
| `WINDOWS_CERTIFICATE`, `WINDOWS_CERTIFICATE_PASSWORD`   | An Authenticode code signing certificate as base64 of a `.pfx`, and its password        |

Set each with `gh secret set <NAME>` (it prompts for the value), or `< file` for files. A
certificate held in a cloud HSM (e.g. Azure Trusted Signing, required for new EV certificates)
needs a `bundle.windows.signCommand` step instead; see ADR 028 §6.

After the first signed release, also remove the "unsigned" sections from INSTALL.md and the
website.

## Once, optional: the website

`website/` is deployed by `.github/workflows/pages.yml` only when you allow it:

1. Settings → Pages → Source: **GitHub Actions**.
2. Settings → Secrets and variables → Actions → Variables: add `PAGES_ENABLED` = `true`.
3. Run the workflow once (`gh workflow run pages.yml`) or push a change under `website/`. The
   site is at `https://marcinmela.github.io/lagtrail/`.

## Every release

1. **Set the version** in the three places the tag check reads, in one pull request:
   `Cargo.toml` (`[workspace.package] version`), `package.json` and
   `app/src-tauri/tauri.conf.json`, then run `cargo check` so `Cargo.lock` follows. Stable:
   `1.2.0`. Beta: `1.2.0-beta.1` (WiX cannot build an MSI for it, so betas ship NSIS only on
   Windows). Add the release to `docs/CHANGELOG.md`.
2. **Tag** the merged commit on `main` and push the tag:

   ```bash
   git tag -a v1.2.0 -m "Lagtrail 1.2.0" && git push origin v1.2.0
   ```

   The workflow checks the tag against the versions, builds the three systems, and creates a
   **draft** release with the installers, `SHA256SUMS` and `latest.json` (the updater manifest).
   A tag with `-` (e.g. `v1.2.0-beta.1`) becomes a prerelease.

3. **Check the draft:** download an installer per system, check it with `SHA256SUMS`, install it,
   and start it. Edit the release notes (they are a stub).
4. **Publish** the draft. Then:
   - a stable release becomes GitHub's "latest" release, and the stable channel
     (`releases/latest/download/latest.json`) sees it at once;
   - for every published release the workflow's `channels` job copies its `latest.json` to
     `beta.json` in the release named **`updates`** when it is newer than what is there. The job
     creates that release (a prerelease, never "latest") the first time. Do not delete it: beta
     users read it.

To test the pipeline without releasing anything: **Actions → Release → Run workflow** (optionally
with a version such as `0.1.1-beta.1`). It builds everything and keeps the files only as workflow
artifacts.

## If something goes wrong

- **A bad release was published:** publish a fixed, higher version. The updater never downgrades,
  and it rejects a signature for a different version than the manifest announces, so an old,
  validly signed build cannot be replayed as an update.
- **A wrong `beta.json`:** upload a corrected file to the `updates` release
  (`gh release upload updates beta.json --clobber`).
- **The private key leaked:** remove the secrets, generate a new keypair, release a version with
  the new public key **signed with the old key** if you still have it (so installed copies accept
  it), and tell users to reinstall by hand if you do not.

## Renaming the app or the repository

The bundle identifier (`org.lagtrail.desktop`), the data folder and the update addresses
(`app/src-tauri/src/updates.rs`, pointing at this repository) are built into every release. A
rename after a public release needs a bridge release that still reads the old addresses. GitHub
redirects a renamed repository's release downloads, but do not rely on that alone.
