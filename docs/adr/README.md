# Architecture decision records (ADR)

Every non-trivial decision and every spike ends with a short record `NNN-title.md`
(docs/PLAN.md, section 2). Structure: **Context → Options → Decision → Consequences**.

| No.                                              | Title                                                      | Session |
| ------------------------------------------------ | ---------------------------------------------------------- | ------- |
| [001](001-translations.md)                       | Translations: Fluent in the UI and in Rust, language packs | S01     |
| [002](002-repository-layout-and-tooling.md)      | Repository layout and tooling                              | S01     |
| [003](003-csp-and-tauri-permissions.md)          | CSP and Tauri permissions                                  | S01     |
| [004](004-probes-and-privileges.md)              | Probes and privileges                                      | S02     |
| [005](005-wifi-and-os-permissions.md)            | Wi-Fi and OS permissions                                   | S03     |
| [006](006-charts-and-timer-limits.md)            | Charts and timer limits                                    | S04     |
| [007](007-privacy-guard.md)                      | Privacy guard                                              | —       |
| [008](008-repository-security.md)                | Repository security settings                               | —       |
| [009](009-probe-engine.md)                       | Probe engine: results, packet budget, timeouts             | S05     |
| [010](010-local-connection-adapters.md)          | Local connection adapters                                  | S06     |
| [011](011-flow-test-and-paths.md)                | Flow test, path sweeps and loss direction                  | S07     |
| [012](012-fault-lab.md)                          | Fault lab                                                  | S09     |
| [013](013-network-fingerprint-and-quick-scan.md) | Network fingerprint, declarative suites and the Quick scan | S08     |
| [014](014-diagnostic-engine.md)                  | Diagnostic engine v1                                       | S10     |
| [015](015-ui-bridge-and-app-shell.md)            | Core ↔ UI bridge and application shell                     | S11     |
| [016](016-overview-and-connection.md)            | Overview and Connection tabs, network names                | S12     |
| [017](017-diagnostics-tab.md)                    | Diagnostics tab                                            | S13     |
| [018](018-tools-tab.md)                          | Tools tab                                                  | S14     |
| [019](019-scheduler-monitors-and-storage.md)     | Scheduler, monitors and storage                            | S15     |
| [020](020-monitors-tab.md)                       | Monitors tab                                               | S16     |
| [021](021-experiments-and-comparisons.md)        | Guided experiments and the comparison matrix               | S18     |
| [022](022-export-history-and-alerts.md)          | Export, screenshots, history and alerts                    | S17     |
| [023](023-isp-report-and-evidence-bundle.md)     | ISP report, anonymisation and the evidence bundle          | S19     |
| [024](024-test-coverage.md)                      | Test coverage report                                       | —       |
| [025](025-wifi.md)                               | Wi-Fi                                                      | S20     |
| [026](026-extended-dns-and-network-tests.md)     | Extended DNS and network tests                             | S21     |
| [027](027-speed-and-bufferbloat.md)              | Speed test, latency under load and the speed monitors      | S22     |
| [028](028-releases-and-updates.md)               | Releases, updates and the project website                  | S25     |
| [029](029-application-name.md)                   | The application name, Lagtrail                             | S25     |
