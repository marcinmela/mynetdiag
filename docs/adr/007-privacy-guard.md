# ADR 007: Privacy guard

- **Status:** accepted (2026-12-12)
- **Relates to:** README "Rules", DESIGN §2

## Context

Lagtrail grew out of a live diagnosis of a real home network, and it is a tool whose whole job is
to read network identifiers: addresses, gateways, MAC addresses, SSIDs, ISP names and AS numbers.
Real values therefore keep turning up in logs, notes, fixtures and screenshots while we work. The
repository is public, so anything that lands in a commit, a pull request or a release is cached,
forked and indexed. Deleting it afterwards does not really remove it.

The project rule (documentation ranges only) was already written down, but a written rule alone
does not stop a value from slipping into a commit message, a fixture or a squash-merge commit made
on github.com.

## Options

1. A written rule only (README, `CLAUDE.md`). It is cheap, but nothing enforces it.
2. A secret scanner such as gitleaks. It finds tokens, but not network identifiers or this machine's
   own identity, and it is a separate install.
3. A small checker of our own (Python 3.9 standard library, no install) run in three places: by the
   AI assistant before it publishes, by git before a push, and in CI on every pull request and push
   to `main`.

## Decision

Option 3: [`tools/privacy-guard/privacy_guard.py`](../../tools/privacy-guard/privacy_guard.py).

### What it checks

Added lines, commit messages, author and committer e-mail addresses, file names and branch names of
every commit that is about to leave the machine. Commits that reach a branch through a merge are
included.

| Severity | Finding                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| BLOCK    | This machine's own identifiers, detected at run time and never stored: interface addresses, the gateway, DNS servers, addresses in the local subnet, MAC addresses, the SSID, the hostname, the username in paths. Also: secrets (tokens, private keys, webhooks), sensitive files (`.env`, keys, `.pcap`, `.har`), a commit identity that is not a GitHub noreply address, and Claude attribution trailers. |
| REVIEW   | Generic patterns: IPv4/IPv6 addresses and CIDRs outside the documentation ranges, MAC addresses outside `00:00:5e:00:53:xx`, AS numbers outside 64496–64511, e-mail addresses, home paths, LAN hostnames, router-default SSIDs, credentials in URLs or headers, and images or binaries nobody has looked at.                                                                                                 |

Allowed without a finding: RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`),
`2001:db8::/32`, AS 64496–64511, `00:00:5e:00:53:xx` (RFC 7042), well-known public resolvers
(`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, …), generic private range definitions (`10.0.0.0/8`,
`172.16.0.0/12`), `example.com` addresses and GitHub noreply addresses.

Synthetic values that are fine to publish (such as the private-LAN placeholders in the mockups) go
into [`.privacy-allowlist`](../../.privacy-allowlist). A BLOCK finding cannot be allowlisted, except
for the commit e-mail address of an outside contributor who chooses to publish it.

### Where it runs

1. **Before publishing, in the maintainer's AI assistant.** A Claude Code `PreToolUse` hook,
   configured locally outside this repository, stops `git commit`, `git push`, `gh pr …`, `gh api`
   and GitHub tool calls whose content has findings.
2. **On push**, in [`.githooks/pre-push`](../../.githooks/pre-push). Enable it once per clone with
   `git config core.hooksPath .githooks`. REVIEW findings pass only with `PRIVACY_ACK=1 git push`.
   BLOCK findings must be fixed.
3. **In CI**, in [`.github/workflows/privacy.yml`](../../.github/workflows/privacy.yml), on pull
   requests and pushes to `main`. It does not detect any machine identity, since the runner's
   identity is irrelevant. Values are masked in the log. Images only produce a warning.

## Consequences

- Images cannot be checked automatically. Every added PNG, JPG or PDF must be looked at before
  pushing; screenshots are the most likely leak (terminal output, Wi-Fi names, notifications,
  browser tabs). Mockups should be built from synthetic data. SVG files are scanned as text.
- The checker uses patterns. It cannot tell whether a private address in prose is real, which is
  why REVIEW findings exist and the allowlist is part of the repository.
- When pushing from the GitHub web UI or merging there, the account's e-mail privacy settings
  decide the author address. Merge with `gh pr merge --author-email <noreply>`, or enable "Keep my
  email addresses private" on the account.
- A finding in CI comes too late to stop the data being published (the push has already happened),
  so the local pre-push hook is the primary check, and CI catches clones that do not have it.
