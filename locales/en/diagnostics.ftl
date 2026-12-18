diagnostics-tab = Diagnostics
diagnostics-description = Step-by-step wizard, path segments with evidence levels, the flow test and the main finding.

## Quick scan (S11)

diagnostics-scan-title = Quick scan
diagnostics-scan-help = Takes 1–3 minutes. Tests this computer, the router, the internet provider and DNS, and explains what it found.
diagnostics-scan-start = Run quick scan
diagnostics-scan-start-full = Run full diagnostics
diagnostics-scan-full-help = The full diagnostics also test DNS: protocols (TCP, DNS over TLS, HTTPS and QUIC), caching, late answers, interception, rewritten errors, DNSSEC and large answers. They also test the network: the router (UPnP, NAT-PMP, PCP), path MTU, IPv6, HTTPS, QUIC, outgoing ports and login pages, against example.com, Cloudflare (1.1.1.1), Google (8.8.8.8) and Google's connectivity check. About one minute more.
diagnostics-scan-stop = Stop
diagnostics-scan-finished-saved = The scan has finished and its results are saved.
diagnostics-scan-finished-not-saved = The scan has finished, but its results could not be saved.

diagnostics-runs-title = Saved scans
diagnostics-runs-empty = No scans yet.
diagnostics-runs-started = Started
diagnostics-runs-duration = Duration
diagnostics-runs-outcome = Outcome
diagnostics-runs-show = Show
# $started – date and time of the scan
diagnostics-runs-show-label = Show the scan of { $started }
diagnostics-runs-main-finding = Main finding

# $seconds – whole seconds
diagnostics-duration-seconds = { $seconds } s
# $minutes, $seconds – whole minutes and the remaining seconds
diagnostics-duration-minutes = { $minutes } min { $seconds } s

diagnostics-outcome-running = In progress
diagnostics-outcome-completed = Completed
diagnostics-outcome-time-limit = Stopped at the time limit
diagnostics-outcome-invalidated = The network changed
diagnostics-outcome-no-fingerprint = Network state not read
diagnostics-outcome-cancelled = Stopped
diagnostics-outcome-interrupted = Interrupted

## The run shown (S13, mockup 02)

diagnostics-empty = No scan to show yet. Run a quick scan, or look at the demo to see what the results look like.
diagnostics-run-missing = This scan is no longer stored.
# $id – the run's number (as text)
diagnostics-chip-run = Run #{ $id }
diagnostics-chip-demo = Demo
diagnostics-demo-show = Show demo
diagnostics-demo-close = Close demo
diagnostics-demo-title = Demo: example data
diagnostics-demo-body = These are the results of the session Lagtrail grew out of, with made-up addresses. They are not measurements of your network, and nothing of them is saved.

diagnostics-link-cable = cable
diagnostics-link-wifi = Wi-Fi
diagnostics-link-cellular = mobile
diagnostics-link-tunnel = tunnel
diagnostics-link-other = link

## Wizard

diagnostics-wizard-title = Wizard
diagnostics-step-quick-scan = Quick scan
diagnostics-step-path-segments = Path segments
diagnostics-step-flow-test = Flow test
diagnostics-step-loss-direction = Loss direction
diagnostics-step-experiments = Experiments
diagnostics-step-isp-report = Report for the provider
diagnostics-state-done = Done
diagnostics-state-partial = Partly done
diagnostics-state-skipped = Skipped
diagnostics-state-failed = Not usable
diagnostics-state-not-needed = Not needed
diagnostics-state-current = Next step
diagnostics-state-pending = Not yet
# $duration – e.g. "2 min 14 s"
diagnostics-scan-time = Scan time: { $duration }
# $count – probes sent by the scan
diagnostics-probes-sent = Probes sent: { $count }
# $state – one of the three texts below
diagnostics-fingerprint = Network fingerprint: { $state }
diagnostics-fingerprint-match = unchanged
diagnostics-fingerprint-changed = changed during the scan
diagnostics-fingerprint-not-checked = not checked at the end
diagnostics-repeat-scan = Repeat scan
diagnostics-export-evidence = Export evidence (.zip)

## Path segments

diagnostics-segments-title = Path segments
diagnostics-segments-level = evidence level
diagnostics-segment-computer = This computer
diagnostics-segment-local-link = Wi-Fi or cable
diagnostics-segment-router-lan = Router (local network)
diagnostics-segment-router-wan-nat = Router (internet side, NAT)
diagnostics-segment-isp = Internet provider
diagnostics-segment-internet = Internet beyond the provider
diagnostics-segment-services = Services (DNS)
# $finding – the title of the finding that blames the segment
diagnostics-segment-suspect = { $finding }
# $finding – the title of the finding that clears the segment
diagnostics-segment-cleared = Not the cause ({ $finding })
diagnostics-segment-not-implicated = Nothing points here
# $title – the warning's title
diagnostics-warning-title = Measurement warning: { $title }
diagnostics-open-local-network-settings = Open Local Network settings

## Flow test

diagnostics-flow-title = Flow test
diagnostics-flow-none = This scan has no flow test.
diagnostics-flow-group = Protocol
# $targets – addresses; $protocol – e.g. "UDP/53 (DNS)"; $flows, $repetitions – numbers
diagnostics-flow-subtitle = { $targets } · { $protocol } · { $flows } flows × { $repetitions } tries
# $port – the port (as text)
diagnostics-protocol-dns = UDP/{ $port } (DNS)
diagnostics-protocol-udp = UDP/{ $port }
diagnostics-protocol-tcp = TCP/{ $port }
diagnostics-protocol-icmp = ICMP (ping)
# $protocol – as above
diagnostics-flow-heatmap = Flows of { $protocol }, one row per flow
# $port – the source port (as text); $target – the address
diagnostics-flow-row-target = { $port } → { $target }
# $flow – the flow's name; $answered, $attempts – numbers
diagnostics-flow-row = Flow { $flow }: { $answered } of { $attempts } answered
diagnostics-attempt-answered = answered
diagnostics-attempt-late = late
diagnostics-attempt-lost = lost
diagnostics-attempt-rejected = rejected
diagnostics-attempt-not-measured = not measured
diagnostics-flow-verdict-no-loss = No loss
diagnostics-flow-verdict-random-loss = Random loss
diagnostics-flow-verdict-flow-dependent = Flow-dependent
diagnostics-flow-verdict-all-flows-dead = No flow answers
diagnostics-flow-verdict-inconclusive = Too few flows to judge
# $dead, $flows, $consistent – numbers of flows
diagnostics-flow-dead = Dead flows: { $dead }/{ $flows } · consistent: { $consistent }/{ $flows }
# $p – the p-value, formatted
diagnostics-flow-p-value = Chance of this under random loss: p = { $p }
# $dead, $flows – flows of all protocols; $groups – protocols with flow-dependent loss of $total
diagnostics-flow-overall = All protocols: { $dead }/{ $flows } flows dead, flow-dependent in { $groups } of { $total }
diagnostics-flow-cancelled = The flow test was stopped early; these are the attempts it made.

## Findings

diagnostics-main-title = Main finding
diagnostics-main-none = This scan gave no finding to show. See the measurement warnings above.
# $segments – a list of path segments
diagnostics-main-suspects = Where it may sit: { $segments }
# $segments – a list of path segments
diagnostics-main-cleared = Not the cause, only a symptom: { $segments }
diagnostics-why = Why do we think so?
diagnostics-next-title = Suggested next steps
diagnostics-next-order = most information for the least effort first
diagnostics-next-experiment = An experiment: the app will guide you and compare the results.
diagnostics-next-start = Start
diagnostics-other-problems = Other problems
diagnostics-notes-title = Also seen (not faults)

## DNS tests (Full diagnostics, S21)

diagnostics-dns-title = DNS tests
diagnostics-dns-server = DNS server
diagnostics-dns-role-system = this computer's
diagnostics-dns-role-public = public
diagnostics-dns-role-router = the router's
diagnostics-dns-udp = UDP
diagnostics-dns-tcp = TCP
diagnostics-dns-dot = DoT
diagnostics-dns-doh = DoH
diagnostics-dns-doq = DoQ
diagnostics-dns-not-tested = –
diagnostics-dns-works = works
# $ms – the median time to the answer, in milliseconds
diagnostics-dns-works-ms = { $ms } ms
diagnostics-dns-fails = no answer
# $answered, $attempts – numbers
diagnostics-dns-mixed = { $answered } of { $attempts }
# $cached, $uncached – milliseconds
diagnostics-dns-cache = Names in the cache: { $cached } ms; new names: { $uncached } ms
# $late, $sent – numbers
diagnostics-dns-late = Answers after the time limit: { $late } of { $sent }
diagnostics-dns-identity-same = Plain and encrypted queries reached the same server
diagnostics-dns-identity-different = Plain queries were answered by another server
diagnostics-dns-identity-plain-failed = Only encrypted queries were answered
diagnostics-dns-nxdomain-kept = Nonexistent names: answered correctly
# $rewritten, $queries – numbers
diagnostics-dns-nxdomain-rewritten = Nonexistent names given an address: { $rewritten } of { $queries }
diagnostics-dns-dnssec-validating = Checks DNSSEC signatures
diagnostics-dns-dnssec-not-validating = Does not check DNSSEC signatures
diagnostics-dns-large-ok = Large answers arrive
diagnostics-dns-large-udp-lost = Large answers are lost over UDP
diagnostics-dns-large-tcp-broken = Shortened answers cannot be fetched over TCP

## Network tests (Full diagnostics, S21 part 2)

diagnostics-net-title = Network tests
diagnostics-net-test = Test
diagnostics-net-result = Result
diagnostics-net-not-tested = –
diagnostics-net-works = works
diagnostics-net-failed = failed
diagnostics-net-no-answer = no answer
# $ms – milliseconds
diagnostics-net-ms = { $ms } ms
diagnostics-net-router = Router (UPnP, NAT-PMP, PCP)
diagnostics-net-router-silent = Answered none of UPnP, NAT-PMP and PCP
diagnostics-net-router-unnamed = Did not give its model
# $protocols – the protocols the router answered, e.g. "UPnP, NAT-PMP"
diagnostics-net-router-protocols = Answered: { $protocols }
diagnostics-net-wan-public = Internet side: a public address
diagnostics-net-wan-shared = Internet side: a shared address (carrier-grade NAT)
diagnostics-net-wan-private = Internet side: a private address (a second router in front)
# $hours – whole hours
diagnostics-net-uptime-hours = Running for { $hours } h
# $days, $hours – whole days and the hours left over
diagnostics-net-uptime-days = Running for { $days } d { $hours } h
diagnostics-net-captive = Login page (captive portal)
diagnostics-net-captive-open = none
diagnostics-net-captive-portal = a login page answered
diagnostics-net-https = HTTPS
diagnostics-net-https-certificate = certificate not accepted
diagnostics-net-large = Large download (path MTU)
diagnostics-net-large-ok = arrived whole
diagnostics-net-large-stalled = stalled
diagnostics-net-ipv6 = IPv4 and IPv6
diagnostics-net-ipv6-no-route = No IPv6 route: not tested
# $family – IPv4 or IPv6; $answered, $sent – connections
diagnostics-net-ipv6-family = { $family }: { $answered } of { $sent } connected
# $family – IPv4 or IPv6; $answered, $sent – connections; $ms – median time in milliseconds
diagnostics-net-ipv6-family-ms = { $family }: { $answered } of { $sent } connected, { $ms } ms
diagnostics-net-quic = QUIC (HTTP/3)
diagnostics-net-port = Outgoing port
diagnostics-net-port-open = open
diagnostics-net-port-closed = refused (the network let it through)
