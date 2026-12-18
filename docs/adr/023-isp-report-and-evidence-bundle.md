# ADR 023: ISP report, anonymisation and the evidence bundle

- **Status:** proposed (S19, 2026-12-15); the binary size of §3 waits for the maintainer
- **Relates to:** DESIGN §12.2 (evidence bundle), §13 (ISP report), §15 (privacy, bundles from
  others), §18 risk R7; ADR 001 (translations), ADR 003 (CSP), ADR 007 (privacy guard), ADR 014
  (diagnosis), ADR 015 (bridge), ADR 021 (experiments); ADR 022 (S17: export, screenshots);
  PLAN.md S19

## Context

S19 completes milestone M4: problem → diagnosis → experiments → **report to the provider**.
DESIGN §13 asks for:

- a plain summary and a technical version;
- the environment (connection type, provider and AS, how the computer is connected, how long the
  problem lasted);
- the evidence with confidence levels, the experiment matrix and a timeline;
- an optional appendix of raw data.

The options are the report's language (English or Polish), anonymisation of local addresses, MAC
addresses, SSIDs and the public address, each one separately, and the formats PDF, HTML, Markdown
and "copy support ticket text". The report states observations and requests, never accusations.
DESIGN §12.2 adds the `.zip` evidence bundle with a manifest, opened back read-only.

Risk R7: PDF through Typst as a library (binary size, fonts with Polish letters).

Acceptance:

- a PDF with Polish characters;
- with anonymisation on, no local address and no MAC address in the output, checked by an automated
  test that searches it;
- an imported bundle is displayed correctly.

## Decisions

### 1. One crate, pure: `lagtrail-report`

| Module      | Role                                                                              |
| ----------- | --------------------------------------------------------------------------------- |
| `anonymize` | Which values identify the user, and their placeholders (§2)                       |
| `compose`   | Stored runs → `Report`: the document, the ticket text, the bundle's data files    |
| `document`  | The report as text in sections and blocks: what every renderer and an import read |
| `render`    | HTML and Markdown from the document, escaped                                      |
| `pdf`       | Typst as a library (§3), behind the default feature `pdf`                         |
| `bundle`    | Writing and reading the `.zip` (§4)                                               |
| `time`      | Dates at a fixed offset from UTC, so a report renders the same anywhere           |

- **Input.** `compose::build` takes the runs as the app stores them: the change before each run,
  the times, the `ScanReport`, and the findings stored with it. The facts for the texts come
  from `facts::extract` (ADR 014). An experiment is compared with `experiments::compare`
  (ADR 021). One run is an experiment of one column, without the experiment section.
- **Texts.** Everything is translated with the catalog the UI uses (built-in languages and
  packs). Finding texts come from `findings.ftl`, and changes, conclusions and matrix rows from
  `comparisons.ftl`, so the report says what the tabs say. Report-only texts are in
  `reports.ftl` (`reports-doc-*`, `reports-request-*`, `reports-ticket-*`). The message ids of
  changes and conclusions moved from the app to `lagtrail_diagnosis::experiments::messages`, so
  the Comparisons tab and the report share one table.
- **Which run is the evidence.** The newest run on the home network with the fault, else the
  newest run with the fault, else the newest usable run. Its findings fill "Evidence" and the
  technical summary. The matrix, the conclusions and the timeline cover every run.
- **Requests.** One per main finding. Flow-dependent loss, for example, asks to "check the
  aggregated links (LAG, ECMP) and load-balanced paths towards this customer". There is also a
  generic request. When the evidence points at this side of the router (the computer, the link,
  the router's LAN side), the provider is asked for nothing and the report is "for your records".
  When the router restart cleared the fault, the report asks for the session and NAT logs from
  before it.
- **"Copy report text"** is a separate, short text (at most about 20 lines): the problem with its
  evidence level and how many runs showed it, four lines of evidence, the provider and the public
  address, what was already tried, and the request.
- **Not in this stage:**
  - **Charts:** "key charts" of §13 and the chart PNGs of the §12.2 bundle. The report has no
    image, and the bundle no PNG. They belong with S17's chart export (ADR 022), and the bundle
    can take them as more listed files without a new version.
  - **Monitoring in the timeline.** The timeline lists the runs and the changes. The monitoring
    history and S17's events are not in it yet.

### 2. Anonymisation: classes, consistent placeholders, a final scrub

- `IdentifierKind`: `LocalAddress`, `MacAddress`, `Ssid`, `PublicAddress`. They match the four
  options of §13. `AnonymizeOptions` switches each one.
- **Found by shape:**
  - local addresses: RFC 1918, link-local 169.254/16, CGNAT 100.64/10, IPv6 ULA and link-local,
    IPv4-mapped forms;
  - MACs: `aa:bb:…`, `aa-bb-…`, `aabb.ccdd.eeff`.

  **Found by value:** what is [registered](../../crates/lagtrail-report/src/anonymize.rs): the
  public address from the fingerprint, also in its dashed form (`203-0-113-7` inside a reverse DNS
  name), and the computer's own global addresses (the `local_addr` of its probes, for IPv6).
  SSIDs are registered too once the fingerprint has them (S20).

- **Placeholders** are `[local-1]`, `[mac-1]`, `[wifi-1]` and `[public-1]`. The same value gets
  the same placeholder everywhere in one report: in the environment, the matrix, the ticket and
  the raw data. So "the gateway" stays recognisable. A placeholder never looks like an address,
  and it is the same in every language. The report says once what the brackets mean.
- **Two passes.** Typed addresses go through `Anonymizer::ip`. Then every finished text goes
  through `Anonymizer::text`: the document, the ticket, the CSV, and every string and object key
  of the raw data. That catches an address inside free text, such as a finding detail or a DNS
  server list. Addresses of the provider's routers and the AS stay: they are the evidence the
  provider needs.
- **For S17.** `find(text)` returns the identifiers in a text (byte ranges and class) without
  replacing anything, so screenshot blurring can mark the same values. `counts()` gives how many
  values of each class were replaced, for the manifest. The values themselves are never stored.
- **The default in the tab** hides local addresses, MACs and SSIDs, and keeps the public address:
  the provider needs it to find the line. The tab says so next to the option.
- **Limits.**
  - An SSID or a host name is found only when registered.
  - A public address written in an unusual form (reversed octets, hexadecimal) is not found.
  - A run's fingerprint has no SSID yet, so the SSID option replaces nothing until S20.
  - The public address's origin (the AS and its announced prefix, for example a /24) stays when
    the public address is hidden: in the environment ("Provider (AS)") and in the raw data
    (`data/runs.ndjson`). It narrows the user down to the provider's block, not to one line. Hiding
    it too would need a fifth option.

### 3. PDF through Typst 0.15 as a library (R7)

- **How:** `typst` with `typst-layout` and `typst-pdf` 0.15.1, all Apache-2.0. A static
  template, `report.typ`, reads the finished document from a virtual `/report.json`, so no text is
  ever spliced into Typst markup: a string shows as written.
- **Offline:** the Typst "world" serves exactly two files, the template and the JSON. It has no
  file system and no package manager. `cargo tree` shows no network crate under `typst`
  (no `ureq`, `reqwest`, `hyper` or TLS).
- **Fonts:** Libertinus Serif (regular, bold, italic) and DejaVu Sans Mono are compiled in. They
  are copied from `typst-assets` 0.15.1 into `crates/lagtrail-report/fonts/` with their licences
  (OFL 1.1, the DejaVu licence). No system font is read, so a report looks the same everywhere.
  The `fonts` feature of `typst-assets` would compile in all 31 files, about 8 MB more.
- **No date, author or computer name** in the PDF's metadata; the creator is "Lagtrail".
- **Measured on this Mac (arm64, release, LTO, `codegen-units = 1`):**

  | Build                                                                 | Binary  | Stripped    |
  | --------------------------------------------------------------------- | ------- | ----------- |
  | `lagtrail-app` before S19                                             | 14.9 MB | 12.4 MB     |
  | `lagtrail-app` with S19                                               | 50.8 MB | 43.3 MB     |
  | Spike: Typst, the four fonts and a minimal world (empty Rust: 0.5 MB) | —       | 30.8 MB     |
  | Spike with the `fonts` feature instead                                | —       | about 39 MB |
  - The template passes only the language subtag to Typst, plus the region when there is one
    (`pt-BR` → `lang: "pt"`, `region: "BR"`), so a language from a translation pack works too.
  - A 5-page report (the demo with the appendix) takes about 10 ms to lay out and write once the
    fonts are loaded. A PDF without the appendix has 3 pages and is about 150 KB.
  - Build cost: Typst adds 227 crates to `Cargo.lock`. The app's release build with S19, from
    the warm cache of the build before it, took 4 min 05 s (568 s of CPU). The release spike
    took 56 s of wall time (320 s of CPU) on this Mac from a clean target. CI builds debug, where
    the cost is smaller.
  - A universal macOS build carries the code twice.

- **Licences of the new crates** (`cargo tree --format "{p} {l}"`): mostly MIT and/or Apache-2.0,
  plus Unicode-3.0 (ICU data), BSD-2/3-Clause, Zlib, ISC and 0BSD/CC0. `self_cell` is "Apache-2.0
  OR GPL-2.0-only", so it can be used under Apache-2.0. Nothing is copyleft-only.
- **Rejected:**
  - `printpdf` or `genpdf` with our own layout: line breaking, tables and pages written by hand,
    and `genpdf` is unmaintained.
  - Printing the HTML from the WebView: a print dialog, no file without the user, different on
    each OS, and Linux's WebKitGTK prints differently.
  - Typst as a separate binary: the same size, plus a process to ship and sign.
- **The decision left to the maintainer:** PDF is the default feature `pdf`. Without it the app
  saves HTML and Markdown and offers no PDF. That would also take PDF out of the acceptance this
  stage asks for.

### 4. The evidence bundle

| Entry              | What                                                                                                                                                                                                                 |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `manifest.json`    | format `lagtrail-evidence-bundle`, version 1, app and version, when, language, the anonymisation options and how many values of each class were replaced, every other file with its size and SHA-256                 |
| `report.json`      | the document (§1): what an import shows                                                                                                                                                                              |
| `report.html`      | self-contained, with no script or external resource, and a CSP that forbids both                                                                                                                                     |
| `report.md`        | GitHub-flavoured Markdown                                                                                                                                                                                            |
| `ticket.txt`       | the short text                                                                                                                                                                                                       |
| `data/matrix.csv`  | the comparison matrix (experiments only)                                                                                                                                                                             |
| `data/runs.ndjson` | only with "raw data": S17's NDJSON export (ADR 022), its header, then per run `{"type": "reportRun", "letter", "change", "started", "durationMs", "verdict", "main", "findings", "report"}`, every string anonymised |

- **Reproducible:** the zip has fixed times (1980-01-01) and permissions (0644). Nothing is taken
  from the computer: no owner, no path, no user name. The same report gives the same bytes, and a
  test checks it.
- **NDJSON and S17.** The bundle's raw data uses S17's export format (ADR 022) and its writer,
  `lagtrail_core::export::JsonWriter`: the same header line (`format` `lagtrail-export`,
  version 1, `contents` `report-runs`), then records with a `type`. A run here is a `reportRun`
  record, not S17's `run`, `result` and `finding` records: it carries what the report used (the
  experiment's letter, the change, the verdict and the scan report as `lagtrail scan --json`
  prints it), not the stored rows. A new record type does not change the format's version. A test
  checks the header.
- **Reading is display only** (DESIGN §15):
  - everything happens in memory, with at most 32 MB per bundle, 64 entries, 64 MB per file and
    128 MB in all, even when a header lies about a size;
  - only the files the manifest lists are read, and their size and hash must match;
  - paths with `..` or a leading `/` are refused;
  - another format, a newer version or a damaged file is refused with its own message.

  The app shows `report.json` through its own components. The bundle's HTML is never rendered
  (`frame-src 'none'`, ADR 003). Nothing is written to the database, so **no migration** is
  needed. Opening the bundle again shows it again.

### 5. The app: the Reports tab, dialogs from Rust

- Commands (`commands/reports.rs`, ADR 015):
  - `reports_preview`: the document and the ticket text for a stored run, an experiment or the
    demo, in the chosen language and with the chosen anonymisation;
  - `reports_save`: PDF, HTML, Markdown or the bundle, to a file picked in the system's save
    dialog. The suggested name is `lagtrail-report-<date>`, in Downloads;
  - `reports_import`: opens a bundle picked in the system's open dialog.
- **Dialogs:** `tauri-plugin-dialog` 2.9 (MIT/Apache-2.0), called from Rust only. No JavaScript
  permission of the plugin is granted, so the WebView cannot open dialogs or read files itself.
  S17 can use the same plugin for its exports.
- **Clipboard:** "Copy report text" uses the WebView's `navigator.clipboard.writeText` on the
  click. If the WebView refuses, the tab says so and suggests the Markdown file.
- **Entry points:**
  - the Diagnostics "Export evidence (.zip)" button (disabled since S13) opens the tab on that
    run, or on the demo;
  - the Comparisons tab gets "Report for the provider" for the experiment shown.
- The tab shows the report through its own components, the same ones that show an imported
  bundle, which comes with a "from someone else, read-only" banner and its manifest's details.

## Consequences

- The release binary grows from 14.9 MB to 50.8 MB (from 12.4 MB to 43.3 MB stripped) on arm64 (§3). That is the main cost of this stage.
- S17's screenshot blurring can call `anonymize::find`. The bundle can take chart PNGs and more of
  S17's records (samples, timeline) as more files listed in the manifest.
- S20 should register the SSID (and BSSID as a MAC) in the fingerprint. The anonymiser and the
  report then hide it with no other change.
- A new finding that needs its own request gets an arm in `compose::request_id` and a
  `reports-request-*` text.
- Shared files touched: `app/src-tauri/Cargo.toml` and `main.rs` (the dialog plugin, one line
  each), `Cargo.lock`, `comparisons/view.rs` (message ids moved, behaviour unchanged),
  `ComparisonsPage.tsx` (one button), S13's `WizardCard.tsx` and its test (the export button),
  `diagnostics.ftl` (the unused "later version" text removed), `docs/CHANGELOG.md`,
  `docs/adr/README.md`.
