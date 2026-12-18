# Security policy

## Supported versions

Lagtrail has not been released yet. Only the current `main` branch is supported, and fixes land
there.

## Reporting a vulnerability

Please do not open a public issue, pull request or discussion for a security problem.

Report it privately through GitHub instead: open the
[Security tab](https://github.com/marcinmela/lagtrail/security) and choose **Report a
vulnerability**, or use
[this direct link](https://github.com/marcinmela/lagtrail/security/advisories/new). Only the
maintainer can see the report.

A useful report includes:

- what is affected (a file, a command, a probe, the app's IPC or its permissions);
- the steps to reproduce it and what an attacker gains;
- the platform and version (macOS, Windows or Linux) if it matters.

**Do not send real network data.** Logs, packet captures, HAR files and screenshots from a real
network carry addresses, MAC addresses, SSIDs and ISP details. Replace them with documentation
values (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`,
`00:00:5e:00:53:xx`) before attaching anything.

## What to expect

This is a small project run by one maintainer, so reports are handled on a best-effort basis. A
confirmed problem is fixed on `main` and then published as a GitHub security advisory with credit
to the reporter, unless they prefer to stay anonymous.

## Scope

In scope: the code in this repository, its build and CI configuration, and the privacy guard in
`tools/privacy-guard/`.

Out of scope: problems in third-party dependencies that are already reported upstream (Dependabot
tracks those here), and findings that need an already compromised machine or administrator rights
that the app never asks for.
