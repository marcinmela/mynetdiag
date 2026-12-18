# Application shell: sidebar, common texts.

-app-name = Lagtrail

shell-app-name = { -app-name }
shell-navigation = Main navigation
shell-empty-tab = This tab is empty for now. Its content arrives in a later version.

## System tray (ADR 015)

shell-tray-open = Open { -app-name }
shell-tray-scan = Run quick scan
shell-tray-quit = Quit { -app-name }
shell-tray-tooltip = { -app-name }
shell-tray-tooltip-scanning = { -app-name }: scan in progress

## Scan progress, shown in the sidebar and in the Diagnostics tab

shell-scan-running = Scan in progress
shell-scan-phase-starting = Starting…
shell-scan-phase-fingerprint = Reading the network fingerprint
# $stage – number of the running stage, from 1; $stages – number of stages
shell-scan-phase-stage = Stage { $stage } of { $stages }
shell-scan-phase-final-check = Checking that the network did not change

## Storage problems (a banner above every tab)

shell-storage-newer-schema = Results are not being saved
    .body = The database was created by a newer version of { -app-name }. Update the app. Until then, results are kept only until { -app-name } quits.
shell-storage-open-failed = Results are not being saved
    .body = The database could not be opened. Results are kept only until { -app-name } quits.

## Errors of commands

shell-error-scan-already-running = A scan is already running.
shell-error-storage-failed = The database could not be read or written.
shell-error-engine-stopped = The measurement engine has stopped. Restart { -app-name }.
shell-error-not-supported = This is not available on this system.
shell-error-open-failed = The system settings could not be opened.
shell-error-check-failed = The check could not be run.
shell-error-monitor-invalid = The monitor's settings are not valid.
shell-error-monitor-over-budget = The monitors would send more than 20 packets per second. Lengthen an interval or turn a monitor off.
shell-error-monitor-not-found = This monitor no longer exists.
shell-error-alert-invalid = The alert rule is not valid.
shell-error-alert-not-found = This alert rule no longer exists.
shell-error-annotation-invalid = The note needs a text of at most 500 characters, and its end cannot be before its start.
shell-error-annotation-not-found = This note no longer exists.
shell-error-export-failed = The file could not be written.
shell-error-wifi-scan-failed = The Wi-Fi scan did not finish. Try again in a moment.
shell-error-speed-consent-required = The speed test needs your consent first.
shell-error-speed-metered = The connection is metered: the speed test is off unless you allow it for this test.
shell-error-speed-data-limit = Today's data limit for speed tests is used up.
shell-error-speed-mlab-limit = M-Lab's tests for today are used up (4 by monitors, 40 in all). Try again tomorrow or use your own server.
shell-error-settings-invalid = A setting is outside its limits.
shell-error-update-not-configured = This build cannot check for updates.
shell-error-update-check-failed = The update check failed. Check the connection and try again.
shell-error-update-none-pending = No update is waiting to be installed. Check for updates first.
shell-error-update-install-failed = The update could not be downloaded or verified, so nothing was installed.
shell-error-unknown = Something went wrong.

## Export and screenshots (S17, ADR 022)

shell-export-menu = Export
shell-export-png = Image (PNG, 2×)
shell-export-svg = Vector image (SVG)
shell-export-copy = Copy image
shell-export-csv = Data (CSV for spreadsheets)
shell-export-ndjson = Data (NDJSON)
shell-export-json = Data (JSON)
shell-export-saved = Saved { $file }.
shell-export-saved-records =
    { $count ->
        [one] Saved { $file } (one row).
       *[other] Saved { $file } ({ $count } rows).
    }
shell-export-copied = Copied to the clipboard.
shell-capture = Screenshot of this tab
shell-capture-title = Screenshot of the tab
shell-capture-hide = Hide IP and MAC addresses
shell-capture-hide-hint = Addresses are replaced with dots in the picture: blurring can sometimes be undone, a replacement cannot.
shell-capture-save = Save as PNG
shell-capture-copy = Copy
shell-capture-copied = Screenshot copied ({ $width } × { $height }).
shell-capture-watermark = { -app-name } · { $date }
shell-capture-network = Network: { $network }

# Column titles of CSV exports.
shell-export-column-time = Time
shell-export-column-unix-ms = Unix time (ms)
shell-export-column-monitor = Monitor
shell-export-column-monitor-id = Monitor ID
shell-export-column-seq = Probe in cycle
shell-export-column-value-ms = Value (ms)
shell-export-column-status = Status
shell-export-column-late-ms = Tick delay (ms)
shell-export-column-network-id = Network ID
shell-export-column-meta = Details (JSON)
shell-export-column-bucket = Bucket
shell-export-column-probes = Probes
shell-export-column-timeouts = Timeouts
shell-export-column-errors = Errors
shell-export-column-p10-ms = p10 (ms)
shell-export-column-p50-ms = Median (ms)
shell-export-column-p90-ms = p90 (ms)
shell-export-column-max-ms = Maximum (ms)
shell-export-column-run-id = Run ID
shell-export-column-suite = Suite
shell-export-column-state = State
shell-export-column-duration-ms = Duration (ms)
shell-export-column-label = Label
shell-export-column-main-finding = Main finding
shell-export-column-evidence-level = Evidence level
shell-export-column-end-time = End
shell-export-column-end-unix-ms = End, Unix time (ms)
shell-export-column-kind = Kind
shell-export-column-description = Description
