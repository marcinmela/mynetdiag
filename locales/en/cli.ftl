# Command-line version (lagtrail-cli).

cli-usage =
    Usage: lagtrail <command> [options]

    Commands:
      local    Show the local connection: interfaces, routes, DNS, proxy, VPN, counters and permissions.
      scan     Run the Quick scan (at most 3 minutes): the network fingerprint, latency and loss, the flow test, traceroute and MTR.

    Options for "local":
      --json           Print JSON instead of text.
      --watch          Keep running and report network changes as they happen. Ctrl+C stops.
      --no-lan-check   Skip the macOS Local Network permission check, which sends a few packets on the local network.

    Options for "scan":
      --json           Print JSON instead of text.
      --no-lan-check   Skip the macOS Local Network permission check.
      --no-public-lookup   Do not ask Cloudflare and Team Cymru for the public address and its network operator.
      --full           Run the full diagnostics: the Quick scan, then the DNS tests (protocols including DNS over TLS, HTTPS and QUIC, caching, late answers, interception, rewritten errors, DNSSEC, large answers) and the network tests (the router, path MTU, IPv6, HTTPS, QUIC, outgoing ports, login pages), about one minute more.

    The scan asks Cloudflare (1.1.1.1) for the public address and Team Cymru (via DNS) for its network operator, unless --no-public-lookup is given.
    With --full, the DNS tests also ask the system's resolvers, 1.1.1.1 and 8.8.8.8 over TLS and HTTPS, about example.com, random names under .invalid and .com, the root's keys and dnssec-failed.org (a test domain with a broken signature), and 1.1.1.1 for whoami.cloudflare unless --no-public-lookup is given.
    With --full, the network tests also ask the router (NAT-PMP, PCP and UPnP, whose search also goes to the local network's multicast group; only the router's answer is used) for its model, internet address and uptime and query its own DNS server; fetch https://example.com/, https://one.one.one.one/ and https://dns.google/; fetch http://connectivitycheck.gstatic.com/generate_204 (Google's connectivity check) to notice a login page; open QUIC to 1.1.1.1 and 8.8.8.8 on UDP port 443; connect to 1.1.1.1 on TCP ports 80, 443 and 853 and to 8.8.8.8 on 443 and 853; and, with an IPv6 route, connect to 1.1.1.1 and 2606:4700:4700::1111 on port 443.
    If the network changes during the scan, the results are discarded (exit status 3).
    Exit status: 0 done, 1 time limit reached, 3 network changed, 4 network state unreadable, 130 interrupted.
cli-error-unknown-command = Unknown command: { $command }
cli-error-unknown-option = Unknown option: { $option }

## Interface kinds

cli-kind-ethernet = Ethernet
cli-kind-wifi = Wi-Fi
cli-kind-cellular = cellular
cli-kind-tunnel = VPN or tunnel
cli-kind-ppp = PPP
cli-kind-bridge = bridge
cli-kind-loopback = loopback
cli-kind-peer-to-peer = peer-to-peer Wi-Fi
cli-kind-other = other
# An interface with its kind, e.g. "en0 (Wi-Fi)".
cli-interface = { $name } ({ $kind })

## Permission states

cli-permission-granted = allowed
cli-permission-denied = blocked
cli-permission-not-determined = not asked yet
cli-permission-restricted = blocked by a policy
cli-permission-service-disabled = Location Services are off
cli-permission-not-required = not needed on this system
cli-permission-unknown = could not be determined
cli-permission-not-checked = not checked

## "lagtrail local"

cli-local-title = { -app-name }: local connection
cli-local-unsupported = not available on this system yet
cli-local-failed = could not be read ({ $error })
cli-local-none = none
cli-local-default-route = Default route: { $interface }, gateway { $gateway }
cli-local-default-route-no-gateway = Default route: { $interface }, no gateway
cli-local-no-default-route = No default route: the computer is not connected to a network.
cli-local-other-route = Also connected: { $interface }, gateway { $gateway }
cli-local-interfaces = Interfaces:
cli-local-interface-connected = { $interface }: connected
cli-local-interface-no-link = { $interface }: no link
# Link speed in megabits per second.
cli-local-link-speed = { $speed } Mb/s
cli-local-duplex-full = full duplex
cli-local-duplex-half = half duplex
cli-local-dns = DNS:
cli-local-dns-default = all names: { $servers }
cli-local-dns-domain = names under { $domain }: { $servers }
cli-local-dns-search = search domains: { $domains }
cli-local-proxy = Proxy:
cli-local-proxy-server = { $protocol } proxy: { $server }
cli-local-proxy-pac = automatic configuration file: { $url }
cli-local-proxy-wpad = automatic proxy discovery is on
cli-local-vpn = VPN:
cli-local-vpn-full = { $interface }: { $addresses }, carries all traffic
cli-local-vpn-split = { $interface }: { $addresses }, carries only part of the traffic
cli-local-vpn-service = configured VPN "{ $name }": { $status }
cli-local-routes = Routing table: { $count ->
    [one] one route
   *[other] { $count } routes
} (--json shows them).
cli-local-counters = Interface counters:
cli-local-counters-full = { $interface }: packets received { $rx_packets } (errors { $rx_errors }, dropped { $rx_drops }), packets sent { $tx_packets } (errors { $tx_errors }, dropped { $tx_drops }), collisions { $collisions }
cli-local-counters-bytes = { $interface }: bytes received { $rx_bytes }, bytes sent { $tx_bytes }
cli-local-stack = UDP and TCP since the system started:
cli-local-stack-udp = UDP: datagrams for a port with no socket (often late replies) { $no_socket }, dropped because a receive buffer was full { $full }
cli-local-stack-tcp = TCP: data segments sent { $sent }, retransmitted { $retransmitted }, retransmission timeouts { $timeouts }
cli-local-stack-tcp-hidden = TCP: macOS shows these counters only to administrators.
cli-local-permissions = Permissions:
cli-local-permission-location = Location (Wi-Fi network name): { $state }
cli-local-permission-local-network = Local network: { $state }
cli-local-permission-icmp = Ping without administrator rights: { $state }
cli-local-permission-cli = On macOS, the command-line tool gets these permissions from the app it runs in, such as the terminal, not from { -app-name }.

## "lagtrail local --watch"

cli-watch-started = Watching for network changes ({ $source }). Press Ctrl+C to stop.
cli-watch-source-route-socket = notified by the system
cli-watch-source-polling = checked every 2 seconds
cli-event-primary-changed = The connection moved from { $from } to { $to }.
cli-event-primary-gained = Connected through { $to }.
cli-event-primary-lost = Disconnected: there is no default route.
cli-event-gateway = The gateway changed.
cli-event-interface-up = { $interface } connected.
cli-event-interface-down = { $interface } disconnected.
cli-event-addresses = { $interface }: addresses changed.
cli-event-dns = The DNS servers changed.
cli-event-local-network = Local network permission: { $state }

## "lagtrail scan"

cli-scan-title = { -app-name }: Quick scan
cli-scan-progress-fingerprint = Reading the network fingerprint…
cli-scan-progress-stage = Measuring, part { $index } of { $count } (at most { $seconds } s)…
cli-scan-progress-final = Checking that the network has not changed…
cli-scan-watch-unavailable = Network changes cannot be watched during this scan ({ $error }). The network is compared only at the end.
cli-scan-error-runtime = The scan could not start ({ $error }).
cli-scan-no-fingerprint = The network could not be read, so nothing was measured.

## Network fingerprint

cli-scan-network = Network:
cli-scan-connection = Connection: { $interface }
cli-scan-offline = Connection: none (no default route)
cli-scan-gateway = Gateway: { $gateway }
cli-scan-gateway-mac = Gateway: { $gateway }, MAC address { $mac }
cli-scan-no-gateway = Gateway: none
cli-scan-dhcp-server = DHCP server: { $server }
cli-scan-dhcp-none = DHCP server: none (the address was not assigned by DHCP)
cli-scan-dhcp-unknown = DHCP server: not available on this system yet
cli-scan-dns-servers = DNS servers: { $servers }
cli-scan-dns-none = DNS servers: none
cli-scan-vpn-off = VPN: off
cli-scan-vpn-split = VPN: on, carries only part of the traffic
cli-scan-vpn-full = VPN: on, carries all traffic
cli-scan-proxy-on = Proxy: configured
cli-scan-proxy-off = Proxy: none
cli-scan-local-network = Local network permission: { $state }
cli-scan-public-address = Public address: { $address }
cli-scan-public-unknown = Public address: unknown ({ $reason })
# $asn is the autonomous system number, $name the operator's registered name.
cli-scan-as = Network operator: AS{ $asn } { $name } (prefix { $prefix }, country { $country })
cli-scan-as-unnamed = Network operator: AS{ $asn } (prefix { $prefix }, country { $country })
cli-scan-as-unknown = Network operator: unknown ({ $reason })
cli-scan-lookup-not-found = the service gave no usable answer
cli-scan-lookup-skipped = not looked up
cli-scan-lookup-disabled = turned off with --no-public-lookup
cli-scan-first-hop = First public hop: { $address }
cli-scan-first-hop-none = First public hop: not found

## Probes and targets

cli-scan-probe-icmp = ping
cli-scan-probe-tcp = TCP connection to port { $port }
cli-scan-probe-dns = DNS query
cli-scan-probe-udp = UDP to port { $port }
cli-scan-target-gateway = gateway { $address }
cli-scan-target-dns = DNS server { $address }
cli-scan-target-gateway-none = gateway
cli-scan-target-dns-none = system DNS servers

## Probe statuses

cli-status-ok = answered
cli-status-timeout = no answer
cli-status-cancelled = cancelled
cli-status-unsupported = not supported on this system ({ $feature })
cli-feature-icmp-v6-echo = ping over IPv6
cli-feature-icmp-echo = ping
cli-feature-icmp-ttl = ping with a hop limit
cli-feature-dns-message = whole DNS messages
cli-status-blocked-icmp-socket = blocked: this user may not send pings (Linux ping_group_range)
cli-status-blocked-os = blocked by the system (error { $code })
cli-error-connection-refused = connection refused
cli-error-port-unreachable = port unreachable
cli-error-host-unreachable = host unreachable
cli-error-network-unreachable = network unreachable
cli-error-admin-prohibited = blocked by a router or firewall
cli-error-unreachable = unreachable (ICMP code { $code })
cli-error-time-exceeded = hop limit exceeded on the way
cli-error-addr-in-use = source port already in use
cli-error-addr-not-available = source address not available
cli-error-network-down = network down
cli-error-malformed-reply = malformed answer
cli-error-certificate = certificate not accepted
cli-error-tls = TLS or QUIC handshake failed
cli-error-http-status = HTTP status { $code }
cli-error-invalid-spec = invalid probe settings
cli-error-os = system error { $code }

## Steps

cli-scan-step-time-limit = stopped at its time limit
cli-scan-step-cancelled = stopped with the scan
cli-scan-step-skipped = skipped: { $reason }
cli-scan-step-failed = could not start: { $reason }
cli-scan-fail-no-ports = no free source ports
cli-scan-fail-invalid = the settings were rejected
cli-scan-skip-no-gateway = there is no gateway
cli-scan-skip-local-network = macOS does not allow this app to reach the local network
cli-scan-skip-no-dns = there is no DNS server to ask
cli-scan-skip-no-dead-flows = there are no dead flows
cli-scan-skip-not-reached = the scan stopped before this step

## Latency and loss

cli-scan-latency = Latency and loss:
# A target and a kind of probe, e.g. "gateway 192.0.2.1, ping".
cli-scan-series-label = { $target }, { $probe }
cli-scan-series-counts = { $answered } of { $sent } answered
cli-scan-series-rtt = round trip { $min } / { $avg } / { $max } ms (min / avg / max), jitter { $jitter } ms
cli-scan-series-late =
    { $count ->
        [one] one answer arrived late
       *[other] { $count } answers arrived late
    }
# A count and a probe status, e.g. "3 × no answer".
cli-scan-series-status = { $count } × { $status }

## Flow test

cli-flow-title = Flow test ({ $flows } source ports × { $attempts } attempts per protocol):
cli-flow-group = { $probe } to { $targets }: { $verdict }
cli-flow-counts = of { $flows } flows { $alive } alive, { $dead } dead, { $mixed } mixed; { $answered } of { $attempts } attempts answered
# $p is a probability, e.g. 2.0e-24.
cli-flow-p-value = probability under random loss { $p }
cli-flow-not-run = not run
cli-flow-no-loss = no loss
cli-flow-random-loss = random loss
cli-flow-flow-dependent = loss depends on the flow
cli-flow-all-flows-dead = no flow gets an answer (the target does not answer this protocol)
cli-flow-inconclusive = too few measurements

## Paths

cli-path-title = Paths:
cli-path-traceroute = Traceroute to { $target }, { $probe }
cli-path-mtr = MTR to { $target }, { $probe }, { $rounds } rounds
cli-path-reached =
    { $hops ->
        [one] destination reached in one hop
       *[other] destination reached in { $hops } hops
    }
cli-path-not-reached = destination not reached
cli-path-destination-loss = loss at the destination { $percent } %
cli-path-loss-from = loss starts at hop { $hop }
cli-path-stopped = stopped: { $status }
cli-path-hop-rtt = { $avg } ms
cli-path-hop-routers = , { $count } routers answer
cli-path-multipath = { $target }: several routers answer at hops { $hops } (load balancing)
cli-hop-responding = answers
cli-hop-silent = silent (unknown, not loss)
cli-hop-rate-limited = limits its answers (not loss)
cli-hop-lossy = loss continues from here
cli-hop-destination = destination
cli-hop-inconclusive = last answer, unclear
cli-hop-beyond-reach = beyond the last answer

## Dead flows

cli-dead-title = Dead flows:
cli-dead-path = Path of a dead flow ({ $probe }): { $result }
cli-dead-path-not-run = Path of a dead flow: { $reason }
cli-dead-path-reaches-destination = it reaches the destination this time
cli-dead-path-stops-after = it gets no further than hop { $hop }, which a working flow passes
cli-dead-path-reaches-last-hop = it reaches the last hop before the destination
cli-dead-path-unclear = the path does not show where it stops
cli-direction = Loss direction: { $direction } (interface counter: { $counters })
cli-direction-not-run = Loss direction: { $reason }
cli-direction-on-this-computer = the answers arrive and are lost on this computer
cli-direction-replies-lost = the answers are lost on the way back
cli-direction-path-ends-after = the packets get no further than hop { $hop }
cli-direction-before-this-computer = lost before this computer, at an unknown place
cli-direction-undetermined = undetermined
cli-rx-replies-reach = answers reach the network interface
cli-rx-no-replies = no answers reach the network interface
cli-rx-inconclusive = no verdict: { $reason }
cli-rx-counter-unavailable = the counter cannot be read
cli-rx-no-flows = no flows to compare
cli-rx-cancelled = stopped early
cli-rx-good-flows-silent = the working flows got no answers
cli-rx-counter-misses-replies = the counter does not see the answers
cli-rx-too-noisy = too much other traffic
cli-rx-dead-flows-answer = the dead flows answered this time
cli-rx-partial = only some answers arrive

## End of the scan

# $reason is a full sentence, e.g. "The connection moved from en0 (Wi-Fi) to en8 (Ethernet)."
cli-scan-invalidated = The scan was stopped because the network changed. { $reason } The results are discarded, because they could mix two networks. Run the scan again.
cli-scan-fingerprint-changed = At the end of the scan, these differ from the start: { $fields }.
cli-scan-field-interface = connection
cli-scan-field-gateway = gateway
cli-scan-field-gateway-mac = gateway MAC address
cli-scan-field-dhcp-server = DHCP server
cli-scan-field-vpn = VPN
cli-scan-field-wifi-network = Wi-Fi network
cli-scan-finished = Scan finished in { $seconds } s.
cli-scan-time-limit = The scan reached its time limit after { $seconds } s; the results above are incomplete.
cli-scan-cancelled = Scan interrupted after { $seconds } s; the results above are incomplete.
cli-scan-watchdog =
    { $count ->
        [one] One probe overran its time limit and was stopped.
       *[other] { $count } probes overran their time limits and were stopped.
    }
cli-diag-title = Diagnosis
cli-diag-none = Nothing to conclude from these measurements.
# $title – the finding, $level – how certain it is
cli-diag-finding = { $title } ({ $level })
cli-diag-suspects = Where: { $segments }
cli-diag-cleared = Not the cause: { $segments }
cli-diag-why = Why do we think so?
cli-diag-next = What next:
