settings-tab = Settings
settings-description = Test targets, budget, data retention, language, theme, permissions, privacy and updates.

settings-appearance = Appearance
settings-theme = Theme
settings-theme-light = Light
settings-theme-dark = Dark
settings-theme-system = System

settings-language = Language
settings-language-help = Changes apply immediately. Missing texts are shown in English.
# $language – name of the language chosen from the system settings
settings-language-system = System ({ $language })
# $language – the language's own name; $completion – share of translated texts, formatted as a percentage
settings-language-partial = { $language } ({ $completion } translated)
# $count – number of texts missing in the selected language
settings-language-missing =
    { $count ->
        [one] { $count } text is not translated yet and is shown in English.
       *[other] { $count } texts are not translated yet and are shown in English.
    }

settings-translations = Translation packs
settings-translations-help = A folder with .ftl files (for example de/) placed in this folder adds a language or overrides texts of an existing one. No reinstall is needed.
settings-translations-folder = Folder
settings-translations-reload = Reload translations
settings-translations-unavailable = Translation packs are available in the desktop app only.
# $count – number of problems found in translation packs
settings-translations-issues =
    { $count ->
        [one] { $count } problem in translation packs:
       *[other] { $count } problems in translation packs:
    }
settings-translations-issue-folder-name = The folder name is not a language code (examples: de, pt-BR); the folder is skipped.
settings-translations-issue-manifest = language.toml cannot be read; the pack is used without it.
settings-translations-issue-unreadable = The file cannot be read and is skipped.
settings-translations-issue-empty = The folder has no .ftl files and is skipped.

## Permission status (DESIGN §6, ADR 015)

settings-permissions = Permission status
settings-permissions-help = What the operating system lets { -app-name } do. A test stopped by a missing permission is reported as blocked, not as a network fault.
settings-permissions-local-network = Local network access
settings-permissions-location = Location (Wi-Fi network name)
settings-permissions-icmp = Ping without administrator rights
settings-permissions-not-checked = Not checked yet. The check sends a few packets to your local network.
# $time – date and time of the check
settings-permissions-checked = Checked { $time }
# $time – date and time of the scan
settings-permissions-checked-scan = Checked during the scan of { $time }
settings-permissions-check = Check now
settings-permissions-refresh = Refresh

## Speed test (S22, ADR 027)

settings-speed = Speed test
settings-speed-help = Where the speed test sends its data, how much it may use, and the consents you gave. Monitors and manual tests share the daily limit.
settings-speed-server = Server
settings-speed-server-mlab = M-Lab
settings-speed-server-cloudflare = Cloudflare
settings-speed-server-ndt7 = Own ndt7 server
settings-speed-server-http = Own HTTP server
settings-speed-server-mlab-help = The nearest server of Measurement Lab, found automatically. M-Lab publishes every test with your public IP address.
settings-speed-server-cloudflare-help = Cloudflare's public speed test endpoints (speed.cloudflare.com), over HTTPS. Cloudflare sees your IP address like any website; Lagtrail sends it no results, so nothing is published.
settings-speed-ndt7-url = ndt7 server address
settings-speed-ndt7-url-help = The base address of an ndt-server you run, starting with wss:// or ws://.
settings-speed-download-url = Download URL
settings-speed-download-url-help = A large file or an endpoint that streams data; it is asked again when it ends.
settings-speed-upload-url = Upload URL
settings-speed-upload-url-help = Accepts POST requests with a body and answers once it has read it. Without it, only the download is measured.
settings-speed-streams = Parallel connections
settings-speed-per-test = Data per test
settings-speed-daily = Data per day
settings-speed-latency-target = Latency measured to
# $used – MB used today; $daily – MB a day
settings-speed-used-today = Used today: { $used } of { $daily } MB.
settings-speed-save = Save
settings-speed-saved = Saved.
settings-speed-consents = Consents
settings-speed-consent-mlab = Tests on M-Lab (results published)
settings-speed-consent-cloudflare = Tests on Cloudflare
settings-speed-consent-own = Tests on your own server
# $time – when the consent was given
settings-speed-consent-given = Given { $time }
settings-speed-consent-none = Not given
settings-speed-consent-withdraw = Withdraw

## Updates (S25, ADR 028)

settings-updates = Updates
settings-updates-help = Lagtrail looks for a new version only when you press "Check now", or once a day if you turn on automatic checks. A check downloads a small file from GitHub, which sees your IP address as with any download. It sends no identifier, nothing about your network and no usage data. Every update is verified with the project's signing key before it is installed.
# $version – the version of this copy, e.g. 1.0.0
settings-updates-current = Installed version: { $version }
settings-updates-unavailable = Updates are available in the desktop app only.
settings-updates-not-configured-title = This copy does not update itself
settings-updates-not-configured = It was built without the update signing key (for example, built from source), so it never contacts the update server. New versions are on the releases page.
settings-updates-open-releases = Open the releases page
settings-updates-channel = Channel
settings-updates-channel-stable = Stable
settings-updates-channel-beta = Beta
settings-updates-channel-help = Beta gets new versions earlier and may have more bugs. After switching back to Stable you keep the beta until a newer stable version comes out.
settings-updates-auto = Check automatically once a day
settings-updates-auto-help = Off by default. When an update is found you get a notification; nothing is installed without you.
settings-updates-check = Check now
# $time – date and time of the last check
settings-updates-last-check = Last checked { $time }
settings-updates-last-failed = The last check failed.
settings-updates-up-to-date = You have the latest version.
# $version – the new version, e.g. 1.1.0
settings-updates-available = Version { $version } is available
settings-updates-install-help = Lagtrail downloads it, checks its signature and installs it. Monitors pause while the app restarts.
settings-updates-install = Download and install
settings-updates-package-manager = This copy was installed from a .deb or .rpm package: install the update with your package manager, or download it from the releases page.
settings-updates-dev-build = This copy is not an installed app (for example, a development build), so it cannot install updates itself.
# $version – the version that was installed
settings-updates-installed = Version { $version } is installed
settings-updates-restart-help = Restart Lagtrail to finish the update.
settings-updates-restart = Restart now
# System notification when the automatic check finds an update. $version – the new version
settings-updates-notification-title = Lagtrail { $version } is available
settings-updates-notification-body = Open Settings → Updates to install it.
