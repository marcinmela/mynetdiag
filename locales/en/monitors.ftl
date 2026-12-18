monitors-tab = Monitors
monitors-description = Continuous monitors with their state, charts of the selected monitor and its settings and alerts.

## Header

monitors-range = Time range
monitors-range-1h = Last 1 h
monitors-range-6h = Last 6 h
monitors-range-24h = Last 24 h
monitors-range-7d = Last 7 days
monitors-pause = Pause all
monitors-resume = Resume
monitors-paused = Measurements are paused: { $reason }.
monitors-synthetic = This database holds a generated week of sample data (documentation addresses only). Nothing is measured.

## List

monitors-list-title = Monitors
monitors-list-empty = No monitors yet. Add one, or start from a template.
monitors-add = Add monitor
monitors-add-empty = Empty monitor…
monitors-add-template = From a template
monitors-column-name = Name
monitors-column-type = Type
monitors-column-every = Every
monitors-column-state = State
monitors-column-last-hour = Last 1 h
monitors-sparkline = Last hour of { $name }
monitors-state-ok = OK
monitors-state-warn = Warn
monitors-state-down = Down
monitors-state-off = Off
monitors-state-waiting = Waiting
monitors-state-alert = Alert
monitors-every-seconds = { $n } s
monitors-every-minutes = { $n } min
monitors-every-hours = { $n } h
monitors-budget = Total probe budget: { $used } packets/s (limit { $limit }/s)
monitors-database = Database: { $size } · raw samples 14 days · 1-minute aggregates 180 days
monitors-size-kb = { $n } kB
monitors-size-mb = { $n } MB
monitors-size-gb = { $n } GB

## Automatic names and types

monitors-name-gateway = Gateway
monitors-name-dns = DNS { $server }
monitors-name-dns-gateway = DNS router
monitors-name-dns-system = DNS (system)
# $name – the DNS monitor's name; $protocol – e.g. "DOT"
monitors-name-dns-protocol = { $name } ({ $protocol })
monitors-name-public-ip = Public address
monitors-name-wifi = Wi-Fi signal
monitors-name-speed = Speed test
monitors-name-bufferbloat = Latency under load
monitors-kind-icmp = ICMP
monitors-kind-tcp = TCP
monitors-kind-dns = DNS
monitors-kind-http = HTTP
monitors-kind-https = HTTPS
monitors-kind-mtr = MTR
monitors-kind-flow-test = Flow
monitors-kind-public-ip = Public IP
monitors-kind-ntp = NTP
monitors-kind-wifi = Wi-Fi
monitors-kind-speed = Speed
monitors-kind-bufferbloat = Bufferbloat
monitors-type-icmp = Ping (ICMP)
monitors-type-tcp = TCP connect
monitors-type-dns = DNS query
monitors-type-http = HTTP(S) request
monitors-type-mtr = MTR (path)
monitors-type-flow-test = Flow test
monitors-type-public-ip = Public address and AS
monitors-type-ntp = Clock (NTP)
monitors-type-wifi = Wi-Fi signal
monitors-type-speed = Speed test
monitors-type-bufferbloat = Bufferbloat (latency under load)

## Charts

monitors-chart-select = Select a monitor to see its charts.
monitors-chart-icmp = Round-trip time (p10–p90)
monitors-chart-tcp = TCP connect time (p10–p90)
monitors-chart-dns = DNS response time (p10–p90)
monitors-chart-http = HTTP total time (p10–p90)
monitors-chart-mtr = Round trip to the destination, MTR (p10–p90)
monitors-chart-ntp = NTP round trip (p10–p90)
monitors-chart-wifi = Wi-Fi signal, RSSI (p10–p90)
monitors-chart-load = Latency added under load
monitors-chart-runs = Runs
monitors-chart-no-value = This type of monitor records no time; the chart below shows its failed runs.
monitors-chart-failures-title = Timeouts and errors (% { $per })
monitors-per-minute = per minute
monitors-per-5-minutes = per 5 minutes
monitors-per-hour = per hour
monitors-chart-ms = ms
monitors-chart-dbm = dBm
monitors-chart-percent = %
monitors-chart-max = Maximum
monitors-chart-stalled = Late tick (not evidence)
monitors-chart-gaps = No measurement
monitors-chart-lost = timeouts
monitors-chart-errors = errors
monitors-chart-zoomed = Zoomed · show all
monitors-resolution-raw = Every sample
monitors-resolution-1m = 1-minute buckets
monitors-resolution-5m = 5-minute buckets
monitors-resolution-1h = 1-hour buckets
monitors-resolution-hint = Long ranges show the 10th–90th percentile of each bucket and the median; zoom in for finer buckets.
monitors-gap-sleep = The computer was asleep
monitors-gap-network-change = The network changed
monitors-gap-metered = Metered connection
monitors-gap-offline = Offline
monitors-gap-paused = Paused by you
monitors-gap-not-running = Lagtrail was not running
monitors-gap-load = A speed test was running

## Editor

monitors-editor-title = Monitor settings: { $name }
monitors-editor-new = New monitor
monitors-field-type = Type
monitors-field-name = Name
monitors-field-name-automatic = Automatic
monitors-field-enabled = On
monitors-field-start-now = Start measuring
monitors-field-target = Target
monitors-field-target-hint = A host name, an address, or "gateway" for the router of the current network.
monitors-field-port = Port
monitors-field-count = Requests per cycle
monitors-field-timeout = Timeout
monitors-field-default = Default
monitors-field-dns-server = DNS server
monitors-field-dns-server-hint = "system" for the system's resolvers, "gateway" for the router, or an address.
monitors-field-dns-name = Name to look up
monitors-field-record-type = Record type
monitors-field-random-subdomain = Random subdomain
monitors-field-random-subdomain-hint = Asks for a new name each time, so no cache can answer.
monitors-field-dns-protocol = Protocol
monitors-dns-protocol-udp = UDP
monitors-dns-protocol-tcp = TCP
monitors-dns-protocol-dot = DNS over TLS (DoT)
monitors-dns-protocol-doh = DNS over HTTPS (DoH)
monitors-dns-protocol-doq = DNS over QUIC (DoQ)
monitors-field-tls-name = TLS name
monitors-field-tls-name-hint = The name the server's certificate must carry. Empty: the server's address.
monitors-field-doh-path = DoH path
monitors-field-url = URL
monitors-field-expect-status = Expected status
monitors-field-expect-status-any = Any 2xx or 3xx
monitors-field-max-hops = Maximum hops
monitors-field-flows = Flows
monitors-field-repetitions = Repetitions
monitors-field-flow-port = TCP port
monitors-field-flow-port-icmp = ICMP echo
monitors-field-ntp-server = NTP server
monitors-field-public-ip-hint = Looks up the public address and its network (AS) every interval and after every network change.
monitors-field-wifi-hint = Reads the signal, noise, transmit rate, channel and access point of the Wi-Fi from the system. It sends nothing. The Wi-Fi tab shows its history, roaming and disconnects.
monitors-field-load-hint = Runs the speed test on the server set in Settings, with its consent and data limits. It never runs on a metered connection, and other monitors pause while it runs. M-Lab asks for at most four tests a day.
monitors-field-load-duration = Load each way
monitors-field-interval = Interval
monitors-field-interval-unit = Interval unit
monitors-unit-seconds = seconds
monitors-unit-minutes = minutes
monitors-unit-hours = hours
monitors-retention = Retention: raw samples 14 days, then 1-minute, 5-minute and hourly aggregates.
monitors-invalid-target = Enter a host name or an address this type accepts.
monitors-invalid-port = Enter a port from 1 to 65535.
monitors-invalid-count = Enter 1 to 10 requests per cycle.
monitors-invalid-timeout = Enter a timeout of at most 30 000 ms.
monitors-invalid-name = Enter a valid DNS name.
monitors-invalid-url = Enter an http:// or https:// URL.
monitors-invalid-hops = Enter 1 to 64 hops.
monitors-invalid-flows = Enter at least 2 flows and 2 repetitions.
monitors-invalid-duration = Enter 3 to 15 seconds.
monitors-invalid-interval = This interval is too short or too long for this type of monitor.
monitors-save = Save
monitors-create = Create monitor
monitors-revert = Undo changes
monitors-cancel = Cancel
monitors-close = Close
monitors-run-now = Run now
monitors-delete = Delete
monitors-delete-confirm = Delete with its data?

## Templates (DESIGN §10.1)

monitors-template-basic = Basic
monitors-template-basic-description = The gateway, two public resolvers by ping and the system's DNS: is it the home network, the internet or the name lookups?
monitors-template-gaming = Gaming / video
monitors-template-gaming-description = Jitter to the gateway and the internet (five requests per cycle), connection set-up time, the flow test that finds a broken path among parallel ones, and latency under load every 6 hours (created off: turn it on once the speed test has your consent).
monitors-template-remote-work = Remote work
monitors-template-remote-work-description = Your company's service by name: HTTPS, the TCP connection and its DNS lookup, plus the local link.
monitors-template-isp-complaint = ISP complaint
monitors-template-isp-complaint-description = Around the clock with denser sampling: every segment of the path, MTR, the flow test and the public address, as evidence for your provider.
monitors-template-dns-protocols = DNS protocols
monitors-template-dns-protocols-description = The same public resolver over UDP, TCP, DNS over TLS and DNS over HTTPS, next to the system's DNS: shows when one protocol is filtered or slow while the others work.
monitors-template-host = Company host name
monitors-template-host-hint = For example your VPN or intranet server.
monitors-template-missing-bufferbloat = Bufferbloat is not measured yet; it arrives in a later version.
monitors-template-missing-weekly-report = The weekly report arrives in a later version; the monitors collect its data from now on.
monitors-template-existing = A monitor you already have for the same target and settings is not added again. Where yours runs at another interval or is off, it stays as it is unless you tick it above. All new monitors start at once.
monitors-template-have = already there
monitors-template-yours =
    { $enabled ->
        [on] You have it every { $interval }.
       *[off] You have it every { $interval }, turned off.
    }
monitors-template-adopt =
    { $enabled ->
        [on] Change it to every { $interval }
       *[off] Change it to every { $interval } and turn it on
    }
monitors-template-apply = Add these monitors
monitors-template-added =
    { $count ->
        [one] Added one monitor.
       *[other] Added { $count } monitors.
    }
monitors-template-updated =
    { $count ->
        [one] Changed one existing monitor.
       *[other] Changed { $count } existing monitors.
    }
monitors-template-nothing = You already have all of these monitors.

## Alerts (S17, ADR 022). Notifications are made in Rust.

monitors-alert-auto-name = { $kind } { $target }
monitors-alert-raised-title = Alert: { $monitor }
monitors-alert-body-failures = Timeouts and errors above { $threshold } % for { $minutes } min (worst minute: { $peak } %).
monitors-alert-body-latency-p50 = Median latency above { $threshold } ms for { $minutes } min (worst minute: { $peak } ms).
monitors-alert-body-latency-p95 = 95th percentile of latency above { $threshold } ms for { $minutes } min (worst minute: { $peak } ms).
monitors-alert-body-signal-p50 = Median Wi-Fi signal below { $threshold } dBm for { $minutes } min (worst minute: { $peak } dBm).
monitors-alert-diagnosing = Full diagnostics started.
monitors-alert-cleared-title = Resolved: { $monitor }
monitors-alert-cleared-body = The problem lasted { $minutes } min.

## Alert rules in the editor (S17)

monitors-alert-title = Alerts
monitors-alert-add = Add alert
monitors-alert-none = No alerts. A rule notifies you when a problem lasts, not on a single spike.
monitors-alert-save-first = Save the monitor to add alerts.
monitors-alert-metric-failures = Timeouts and errors
monitors-alert-metric-latency-p50 = Median latency
monitors-alert-metric-latency-p95 = 95th percentile of latency
monitors-alert-metric-signal-p50 = Wi-Fi signal (median RSSI)
monitors-alert-field-metric = When
monitors-alert-field-threshold = is above ({ $unit })
monitors-alert-field-trigger = for (minutes)
monitors-alert-field-clear = clear after (minutes)
monitors-alert-field-notify = System notification
monitors-alert-field-diagnose = Run full diagnostics
monitors-alert-hysteresis-hint = Raised after { $trigger } measured minutes above the threshold in a row; cleared after { $clear } below it. Minutes without measurements (sleep, pause) count for neither.
monitors-alert-invalid-threshold = Enter a threshold from 0 to below 100 % (or 60 000 ms).
monitors-alert-invalid-minutes = Enter 1 to 120 minutes.
monitors-alert-save = Save alert
monitors-alert-edit = Change alert
monitors-alert-delete = Delete alert
monitors-alert-summary = { $metric } > { $threshold } { $unit } for { $trigger } min → { $actions } (clears after { $clear } min)
monitors-alert-action-notify = system notification
monitors-alert-action-diagnose = full diagnostics
monitors-alert-action-timeline = timeline only
monitors-alert-phase-ok = OK
monitors-alert-phase-pending = Watching
monitors-alert-phase-raised = Alert
monitors-alert-phase-clearing = Clearing
monitors-alert-active-since = Since { $time }
monitors-export-latency = Export the latency chart
monitors-export-failures = Export the failures chart
