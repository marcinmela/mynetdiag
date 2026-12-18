tools-tab = Tools
tools-description = Manual tools: ping, traceroute, DNS query, TCP port, HTTP timing, speed test.

## Tool names

tools-ping = Ping
tools-trace = Traceroute / MTR
tools-dns = DNS query
tools-tcp = TCP port
tools-http = HTTP timing
tools-whoami = Who is answering me
tools-speed = Speed test

tools-ping-help = Sends ICMP echo requests and measures the round-trip time, loss and jitter.
tools-trace-help = Shows the routers on the way to a host. One round is a traceroute; more rounds give MTR statistics per hop. A router that does not answer is not necessarily losing packets.
tools-dns-help = Asks one DNS server one question and shows every record of the answer.
tools-tcp-help = Opens a TCP connection to a port: open (it answers), closed (it refuses) or filtered (no answer).
tools-http-help = Requests one URL and splits the time into DNS, connection, TLS, waiting for the first byte and download. Redirects are not followed.
tools-whoami-help = Shows the public address the internet sees and the network (AS) it belongs to. Asks Cloudflare's resolver and Team Cymru over DNS.

## Form fields

tools-field-target = Host or address
tools-field-target-placeholder = example.com
tools-field-count = Count
tools-field-interval = Interval (ms)
tools-field-timeout = Timeout (ms)
tools-field-payload = Payload (bytes)
tools-field-protocol = Protocol
tools-field-tls-name = TLS name
tools-field-tls-name-help = The name the server's certificate must carry. Empty: the server's name or address.
tools-field-doh-path = Path
tools-field-port = Port
tools-field-max-hops = Max hops
tools-field-mode = Mode
tools-mode-traceroute = Traceroute
tools-mode-mtr = MTR
tools-field-rounds = Rounds
tools-field-server = DNS server
tools-field-server-placeholder = An address, optionally with :port
tools-server-system = System: { $address }
tools-field-name = Name
tools-field-name-placeholder = example.com, or an address for PTR
tools-field-record-type = Record type
tools-field-url = URL
tools-field-url-placeholder = https://example.com/
tools-field-method = Method

tools-protocol-icmp = ICMP
tools-protocol-udp = UDP
tools-protocol-tcp = TCP
tools-protocol-dot = DNS over TLS (DoT)
tools-protocol-doh = DNS over HTTPS (DoH)
tools-protocol-doq = DNS over QUIC (DoQ)

## Running

tools-start = Start
tools-stop = Stop
tools-copy = Copy results
tools-copied = Copied
tools-monitor = Turn into a monitor
# $id – the monitor's number
tools-monitor-saved = Saved as monitor { $id }, paused. It can be turned on once the Monitors tab is available.
tools-monitor-failed = The monitor could not be saved.
tools-monitor-dns-server = A DNS monitor asks an address on its protocol's port: enter the server as an address without a port.
tools-monitor-http-method = HTTP monitors use GET: switch the method to GET to save this request as a monitor.
tools-monitor-trace-protocol = MTR monitors use ICMP: switch the protocol to ICMP to save this trace as a monitor.

tools-state-running = Running…
tools-state-completed = Completed
tools-state-stopped = Stopped
tools-state-time-limit = Stopped at the time limit
tools-state-failed = Failed
# $seconds – the run's time limit in seconds
tools-time-limit = Stops after { $seconds } s at the latest.

tools-failure-not-resolved = The name could not be resolved to an address.
tools-failure-ipv6 = This tool cannot measure IPv6 addresses with ICMP yet. Use an IPv4 address or another protocol.
tools-failure-interrupted = The run was interrupted.

tools-error-invalid = Check the field “{ $field }”.
tools-error-busy = Too many tools are running. Stop one and try again.

## Statuses of a probe

tools-status-ok = answered
tools-status-timeout = no answer
tools-status-late = late answer
tools-status-refused = connection refused
tools-status-port-unreachable = port unreachable
tools-status-host-unreachable = host unreachable
tools-status-network-unreachable = network unreachable
tools-status-prohibited = blocked by a router (administratively prohibited)
tools-status-network-down = network is down
tools-status-malformed = malformed answer
tools-status-certificate = certificate not accepted
tools-status-tls = encrypted connection failed
# $code – the HTTP status code
tools-status-http = the server answered HTTP { $code }
# $code – technical error code
tools-status-error = error ({ $code })
tools-status-cancelled = stopped
tools-status-unsupported = not supported on this system
tools-status-blocked = not allowed by the system

## Numbers

# $value – milliseconds
tools-ms = { NUMBER($value, maximumFractionDigits: 1) } ms
# $value – a share, 0–1
tools-percent = { NUMBER($value, style: "percent", maximumFractionDigits: 1) }
tools-none = —

## Ping and TCP

tools-summary-sent = Sent
tools-summary-answered = Answered
tools-summary-lost = Lost
tools-summary-late = Late
tools-summary-errors = Errors
tools-summary-not-measured = Not measured
tools-summary-min = Min
tools-summary-avg = Avg
tools-summary-max = Max
tools-summary-stdev = Std dev
tools-summary-jitter = Jitter
tools-col-seq = #
tools-col-from = From
tools-col-result = Result
# $shown – samples in the table, $total – all samples
tools-samples-recent = Last { $shown } of { $total }

tools-tcp-open = Open: the port accepts connections.
tools-tcp-closed = Closed: the host refuses connections on this port.
tools-tcp-filtered = Filtered: no answer, a firewall may drop the connection.
tools-tcp-mixed = Mixed results: see the attempts below.

## Traceroute / MTR

tools-col-ttl = Hop
tools-col-router = Router
tools-col-missing = No answer
tools-col-last = Last
tools-col-verdict = Assessment
# $rounds, $planned – rounds done and planned
tools-trace-rounds = Round { $rounds } of { $planned }
tools-trace-reached = Reached the destination at hop { $ttl }.
tools-trace-not-reached = The destination did not answer.
# $loss – the destination's loss (0–1)
tools-trace-loss = Loss at the destination: { NUMBER($loss, style: "percent", maximumFractionDigits: 1) }.
tools-trace-loss-from = The loss starts at hop { $ttl } or just before it.
tools-trace-silent = (no answer)
tools-verdict-responding = answers
tools-verdict-silent = does not answer (not loss)
tools-verdict-rate-limited = limits its answers (not loss)
tools-verdict-lossy = loss continues from here
tools-verdict-destination = destination
tools-verdict-inconclusive = unclear
tools-verdict-beyond-reach = beyond the last answer

## DNS

tools-dns-rcode = Response code
tools-dns-time = Time
tools-dns-connect = TCP connection
tools-dns-handshake = TLS/QUIC handshake
tools-dns-tls = Encryption
tools-dns-flags = Flags
tools-dns-size = Size
# $bytes – size in bytes
tools-bytes = { $bytes } B
tools-dns-answers = Answer
tools-dns-authority = Authority
tools-dns-additional = Additional
tools-dns-no-records = No records.
tools-dns-truncated = The answer was truncated: ask again over TCP to see all of it.
tools-dns-flag-aa = authoritative
tools-dns-flag-tc = truncated
tools-dns-flag-rd = recursion desired
tools-dns-flag-ra = recursion available
tools-dns-flag-ad = authenticated data
tools-dns-flag-cd = checking disabled
tools-col-name = Name
tools-col-ttl-seconds = TTL
tools-col-type = Type
tools-col-data = Data

## HTTP

tools-http-phase-dns = DNS
tools-http-phase-connect = TCP connection
tools-http-phase-tls = TLS handshake
tools-http-phase-wait = Waiting for the first byte
tools-http-phase-body = Download
tools-http-total = Total
tools-http-status = Status
tools-http-address = Address
tools-http-tls = TLS
tools-http-server = Server
tools-http-location = Redirects to
tools-http-content-type = Content type
tools-http-body = Body
# $bytes – bytes read
tools-http-body-truncated = { $bytes } B (stopped reading at the limit)
tools-http-url-phase = checking the URL
tools-http-request-phase = sending the request
tools-http-response-phase = reading the answer
tools-http-body-phase = reading the body
# $phase – where it stopped (a phase name), $reason – why
tools-http-failed = Failed during { $phase }: { $reason }.
tools-http-error-invalid-url = not an http:// or https:// URL
tools-http-error-timeout = the time limit ran out
tools-http-error-cancelled = stopped
tools-http-error-name = the name could not be resolved
tools-http-error-refused = the connection was refused
tools-http-error-unreachable = the host is unreachable
tools-http-error-reset = the connection was closed early
tools-http-error-certificate = the certificate was not accepted
tools-http-error-tls = the TLS handshake failed
tools-http-error-protocol = the answer is not valid HTTP
tools-http-error-blocked = not allowed by the system
tools-http-error-other = an unexpected error

## Who is answering me

tools-whoami-address = Public address
tools-whoami-asn = Network (AS)
tools-whoami-as-name = Operator
tools-whoami-prefix = Announced prefix
tools-whoami-country = Country
tools-whoami-registry = Registry
tools-whoami-not-found = Not found.
tools-whoami-failed = The lookup got no answer.
tools-whoami-skipped = Not looked up.

## Speed test (S22)

tools-speed-help = Measures download and upload speed, and how much latency grows while the connection is busy (bufferbloat), graded A to F. Other monitors pause while it runs.
tools-speed-start = Start the speed test
tools-speed-server-mlab = Server: the nearest M-Lab server
tools-speed-server-cloudflare = Server: Cloudflare (speed.cloudflare.com)
tools-speed-server-own-settings = Server: your own (Settings)
# $host – the server's host name or address
tools-speed-server-own = Server: { $host }
# $perTest – MB a test may use; $used – MB used today; $daily – MB a day
tools-speed-limits = Up to { $perTest } MB per test · { $used } of { $daily } MB used today
tools-speed-consent-title = Before the first speed test
tools-speed-consent-mlab-what = The test runs against Measurement Lab (M-Lab), a public research platform. Your computer downloads and uploads data to its nearest server for about 20 seconds.
tools-speed-consent-mlab-published = M-Lab publishes every test as open data, including your public IP address, the time and the result. Published data is kept indefinitely.
# $limit – MB a test may use
tools-speed-consent-mlab-data = A test uses up to { $limit } MB of data; on a fast connection it stops early at that limit.
tools-speed-consent-mlab-alternative = If you do not want your address published, choose Cloudflare or a server of your own in Settings instead: nothing is published then.
tools-speed-consent-privacy = M-Lab privacy policy
tools-speed-consent-aup = M-Lab acceptable use policy
tools-speed-consent-accept-mlab = I agree: run tests on M-Lab
tools-speed-consent-cloudflare-what = The test downloads and uploads data to Cloudflare's speed test servers (speed.cloudflare.com) for about 20 seconds.
tools-speed-consent-cloudflare-ip = Cloudflare sees your public IP address, as any website does, under its privacy policy. Lagtrail does not send Cloudflare the results, and nothing is published.
tools-speed-consent-accept-cloudflare = I agree: run tests on Cloudflare
tools-speed-consent-cloudflare-privacy = Cloudflare privacy policy
tools-speed-consent-own-what = The test downloads and uploads data to the server you set in Settings for about 20 seconds. Nothing is published.
# $limit – MB a test may use
tools-speed-consent-own-data = A test uses up to { $limit } MB of data.
tools-speed-consent-accept = I agree: run tests on my server
tools-speed-metered-title = Metered connection
tools-speed-metered-body = This connection is metered (for example a phone hotspot or Low Data Mode). The speed test is off here by default: it can use a lot of data.
tools-speed-metered-allow = Run this one test anyway
tools-speed-phase-locate = Finding the nearest server…
tools-speed-phase-idle = Measuring latency on the idle connection…
tools-speed-phase-download = Download, with latency under load…
tools-speed-phase-upload = Upload, with latency under load…
tools-speed-download = Download
tools-speed-upload = Upload
tools-speed-idle = Latency (idle)
tools-speed-grade = Bufferbloat grade
# $grade – A to F
tools-speed-grade-label = Bufferbloat grade { $grade }
# $value – milliseconds added under load
tools-speed-added = +{ $value } ms under load
tools-speed-latency = Latency under load
tools-speed-loaded-download = During download
tools-speed-loaded-upload = During upload
tools-speed-col-median = Median
tools-speed-col-p90 = 90th percentile
tools-speed-col-added = Added
tools-speed-col-lost = Lost
tools-speed-col-when = When
tools-speed-data = Data used
# $target – the address measured
tools-speed-probe-icmp = Latency: ping to { $target }
tools-speed-probe-tcp = Latency: TCP connects to { $target }
tools-speed-failed-locate = No M-Lab server could be found (it may be busy). Try again later or use your own server.
tools-speed-failed-transfer = No data could be moved to or from the server.
tools-speed-history = Recent tests
tools-speed-by-monitor = monitor
# $value – megabits per second
tools-speed-mbps = { NUMBER($value, maximumFractionDigits: 1) } Mbit/s
# $value – megabytes
tools-speed-mb = { NUMBER($value, maximumFractionDigits: 1) } MB
