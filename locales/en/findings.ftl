# Findings of the diagnosis engine (lagtrail-diagnosis, ADR 014), shared by the CLI and the app.
#
# Each finding has a title and a "-detail" text. The detail may use the facts of the diagnosis as
# variables, named as in the "diag-fact-" messages below (e.g. { $flow_dead }). Counts and hop
# numbers are numbers; shares ("40%") and p-values ("2·10⁻²⁴") arrive already formatted.

## Evidence levels (DESIGN §8.3)

diag-level-certain = certain
diag-level-strong = strong
diag-level-circumstantial = circumstantial
diag-level-cannot-determine = cannot be determined from here

## Path segments (DESIGN §8.1)

diag-segment-computer = this computer
diag-segment-local-link = Wi-Fi or cable
diag-segment-router-lan = router (local network)
diag-segment-router-wan-nat = router (internet side, NAT)
diag-segment-isp = internet provider
diag-segment-internet = internet beyond the provider
diag-segment-services = services (DNS)

## Findings: the run

diag-run-invalidated = The network changed during the scan
diag-run-invalidated-detail = The results could belong to two different networks, so none of them were used.
diag-no-measurements = Nothing was measured
diag-no-measurements-detail = The state of the local network could not be read in time.
diag-run-incomplete = The scan did not finish
diag-run-incomplete-detail = The findings below rest on part of the tests and are never more than strong.
diag-watchdog-fired = Some measurements had to be stopped
diag-watchdog-fired-detail =
    { $watchdog_overruns ->
        [one] The safety timer stopped a probe that overran its limit.
       *[other] The safety timer stopped { $watchdog_overruns } probes that overran their limit.
    } The findings below are never more than strong.

## Findings: permissions

diag-local-network-blocked = macOS blocks this app's access to the local network
diag-local-network-blocked-detail = Tests of the router were skipped. This is a permission, not a fault of the network.
diag-probes-blocked = The system refused some probes
diag-probes-blocked-detail =
    { $probes_blocked ->
        [one] A probe could not be sent for lack of a permission. It is not counted as a loss.
       *[other] { $probes_blocked } probes could not be sent for lack of a permission. They are not counted as losses.
    }

## Findings: the local connection

diag-no-connection = No connection to a network
diag-no-connection-detail = This computer has no active network interface with a default gateway.
diag-through-vpn = All traffic goes through a VPN
diag-through-vpn-detail = Everything beyond this computer was measured through the VPN tunnel, so the "internet provider" here includes the VPN.

## Findings: the router

diag-gateway-unreachable = The router does not answer, and nothing beyond it does
diag-gateway-unreachable-detail = None of { $gateway_sent } pings to the router were answered, and no internet target answered either.
diag-gateway-loss = Packets are lost between this computer and the router
diag-gateway-loss-detail = { $gateway_loss } of the pings to the router were lost ({ $gateway_answered } of { $gateway_sent } answered).
diag-gateway-ignores-ping = The router does not answer pings
diag-gateway-ignores-ping-detail = The router ignored { $gateway_sent } pings, yet the internet is reachable through it. Many routers do this; it is not a fault.

## Findings: the internet

diag-internet-unreachable = The internet is unreachable
diag-internet-unreachable-detail = None of the { $internet_targets } internet targets answered any probe.
diag-traffic-restricted = Internet access is restricted
diag-traffic-restricted-detail = DNS works, but { $tcp_refused } connections to the internet were refused. This is typical of a network that wants you to log in (a captive portal) or of a firewall.
diag-icmp-filtered = Some targets do not answer pings, but are reachable
diag-icmp-filtered-detail =
    { $icmp_filtered_targets ->
        [one] A target ignored every ping but answered other probes.
       *[other] { $icmp_filtered_targets } targets ignored every ping but answered other probes.
    } Ping is filtered on the way; this is not lost traffic.

## Findings: loss

diag-flow-dependent-loss = Flow-dependent loss
diag-flow-dependent-loss-detail =
    { $flow_dead ->
        [one] One connection (flow) never got an answer, while the others always did.
       *[other] { $flow_dead } connections (flows) never got an answer, while the others always did.
    } Random loss does not do that (p = { $flow_p_value }). Anything that uses an affected connection fails, DNS included.
diag-loss-on-this-computer = The replies arrive and are lost on this computer
diag-loss-on-this-computer-detail = The network interface receives the replies of the dead connections, but they never reach the application: a firewall, VPN or security software on this computer may drop them.
diag-replies-lost = The replies do not come back
diag-replies-lost-detail = The packets of a dead connection reach the last router before the destination, but no reply reaches this computer. The replies are lost on the way back, or the requests are dropped at that last router or by the destination.
diag-path-ends-after-hop = The dead connections get no further than hop { $direction_path_ends_after }
diag-path-ends-after-hop-detail = A dead connection gets answers up to hop { $direction_path_ends_after }, while a working one goes further. Its packets, or the answers about them, are lost after that hop.
diag-loss-before-this-computer = Nothing comes back for the dead connections
diag-loss-before-this-computer-detail = No reply reaches the network interface. The packets are lost before this computer, in one direction or the other.
diag-direction-undetermined = The direction of the loss could not be measured
diag-direction-undetermined-detail = The interface counters were too noisy, or could not be read.
diag-router-or-isp = Router or internet provider: cannot be told apart from here
diag-router-or-isp-detail = The router's internet side (NAT) and the provider's network look the same from this computer. Connecting without the router, or a router restart after saving the evidence, tells them apart.
diag-icmp-split-into-flows = Pings to some addresses always fail
diag-icmp-split-into-flows-detail =
    { $icmp_silent_targets ->
        [one] One address never answered a ping while others always did.
       *[other] { $icmp_silent_targets } addresses never answered a ping while others always did.
    } Pings are split into flows too, so this is the same flow-dependent loss, not a server that is down.
diag-random-loss = Random packet loss
diag-random-loss-detail = Probes are lost now and then on every connection alike, not on particular ones.
diag-loss-starts-at-hop = The loss starts at hop { $loss_from_hop }
diag-loss-starts-at-hop-detail = Hops before { $loss_from_hop } answer every probe; from this hop to the destination, answers go missing.
diag-hop-rate-limited = A router limits its answers to traceroute
diag-hop-rate-limited-detail =
    { $rate_limited_hops ->
        [one] A router on the path skips some answers while later ones answer: it limits the replies it sends itself.
       *[other] { $rate_limited_hops } routers on the path skip some answers while later ones answer: they limit the replies they send themselves.
    } This is not loss.
diag-silent-hops = A router on the path never answers traceroute
diag-silent-hops-detail =
    { $silent_hops ->
        [one] A router never answers while later ones do. It forwards traffic but does not reply to traceroute.
       *[other] { $silent_hops } routers never answer while later ones do. They forward traffic but do not reply to traceroute.
    } This is not loss.

## Findings: latency under load (speed test, S22)

diag-bufferbloat = Latency grows under load (bufferbloat)
diag-bufferbloat-detail = While the connection was busy, round trips took { $load_increase } longer than when it was idle. A queue in the router or the modem fills up: calls, games and browsing lag whenever someone downloads or uploads.
diag-loss-under-load = Packets are lost only under load
diag-loss-under-load-detail = { $load_loss } of the latency probes were lost while the connection was busy, but hardly any while it was idle. A queue overflows under load (congestion); this is not random loss on the line.
diag-low-latency-under-load = Latency stays low under load
diag-low-latency-under-load-detail = Round trips grew by only { $load_increase } while the connection was busy: no bufferbloat.
diag-load-not-measured = Latency under load could not be measured
diag-load-not-measured-detail = Only { $load_answered } latency probes were answered during the test, too few to compare with the idle connection. The speeds stand; the bufferbloat grade is unknown.

## Findings: DNS

diag-system-dns-failing = The DNS server of this network does not answer
diag-system-dns-failing-detail = The DNS servers this computer uses answered none of their queries, while public DNS servers did.
diag-one-dns-server-failing = One DNS server does not answer
diag-one-dns-server-failing-detail =
    { $system_dns_failing ->
        [one] One of the DNS servers this computer uses answered none of its queries, while the others did.
       *[other] { $system_dns_failing } of the DNS servers this computer uses answered none of their queries, while the others did.
    }
diag-dns-blocked = DNS does not work at all
diag-dns-blocked-detail = Neither the network's nor public DNS servers answered, although the internet is reachable. DNS is blocked or filtered on the way.
diag-dns-intercepted = DNS queries are answered on the way
diag-dns-intercepted-detail = DNS queries to a public server were answered at hop { $dns_answered_at_hop }, sooner than that server is reached by ping. Something on the way answers DNS in its place.
diag-dns-plain-blocked = Plain DNS is blocked, encrypted DNS works
diag-dns-plain-blocked-detail =
    { $dns_plain_blocked ->
        [one] A public DNS server did not answer ordinary DNS queries (port 53), but answered the same queries over an encrypted connection (DNS over TLS, HTTPS or QUIC). Something on the way filters port 53.
       *[other] { $dns_plain_blocked } public DNS servers did not answer ordinary DNS queries (port 53), but answered the same queries over an encrypted connection (DNS over TLS, HTTPS or QUIC). Something on the way filters port 53.
    }
diag-dns-encrypted-blocked = Encrypted DNS is blocked on this network
diag-dns-encrypted-blocked-detail = A public DNS server answered ordinary DNS queries, but not the same queries over DNS over TLS, HTTPS or QUIC. Many company and hotel networks filter encrypted DNS. This is not a fault of the connection, but a browser or system set to use only encrypted DNS will not resolve names here.
diag-dns-redirected = DNS queries are answered by another server
diag-dns-redirected-detail = An ordinary DNS query to a public server and the same query sent to it over an encrypted connection were not answered alike: the plain answer named someone else, or only the encrypted query was answered. Something on the way (the router or the provider) answers port 53 in the server's name; only the encrypted query reached the server.
diag-nxdomain-rewritten = The DNS server answers names that do not exist
diag-nxdomain-rewritten-detail = This computer's DNS server gave an address for names that do not exist, instead of saying they do not exist (NXDOMAIN). Typing errors then lead to a search or advertising page, and some programs mistake a missing server for a working one.
diag-dns-answers-late = The DNS server answers too late
diag-dns-answers-late-detail = This computer's DNS server answered { $system_dns_late } queries only after the time limit of one second. Programs that do not wait that long treat these names as unreachable; pages then load slowly or fail now and then.
diag-dns-uncached-slow = New names resolve slowly
diag-dns-uncached-slow-detail = This computer's DNS server answers names it has just looked up quickly ({ $system_dns_cached_ms }), but names it has not seen yet slowly ({ $system_dns_uncached_ms }). The server's own lookups on the internet are slow; the first visit to a site waits for them.
diag-dns-large-answers-lost = Large DNS answers are lost
diag-dns-large-answers-lost-detail = Small DNS answers arrive over UDP, and a large one arrives over TCP, but the same large answer over UDP never does. Something on the way drops fragmented or large packets. Signed (DNSSEC) and long answers may then fail.
diag-dns-tcp-fallback-broken = Truncated DNS answers cannot be fetched
diag-dns-tcp-fallback-broken-detail = A DNS server shortened a large answer and asked for it to be fetched over TCP, but DNS over TCP did not work. Names with long answers may then fail to resolve.
diag-dnssec-not-validated = The DNS server does not check DNSSEC
diag-dnssec-not-validated-detail = This computer's DNS server gave an address for a test name whose DNSSEC signature is deliberately broken. It does not validate signatures, so a forged answer would not be noticed. Many providers' servers work this way; it is not a fault of the connection.
diag-captive-portal = A login page stands between this computer and the internet
diag-captive-portal-detail = A standard connectivity check, which normally gives an empty answer, got another page or a redirect. The network shows a login or terms page (a hotel, an airport, a café) and lets little else through until you accept it.
diag-ipv6-broken = IPv6 is set up but does not work
diag-ipv6-broken-detail = This computer has an IPv6 route, but no connection over IPv6 opened, while the same service answered over IPv4. Programs try IPv6 first and wait before they fall back, so pages may open slowly.
diag-ipv6-slower = IPv6 is slower than IPv4
diag-ipv6-slower-detail = Connections over IPv6 took { $ipv6_slower_ms } longer than the same connections over IPv4. The two travel different routes; programs that prefer IPv6 get the slower one.
diag-cgnat = The provider shares a public address among customers (carrier-grade NAT)
diag-cgnat-detail = The router's internet side has an address from the range providers use behind their own NAT (100.64.0.0/10). Incoming connections (port forwarding, hosting, some games and calls) cannot reach this network. It is not a fault of the connection.
diag-double-nat = There are two routers doing NAT
diag-double-nat-detail = The router reports a private address on its internet side, so another device (often the provider's modem) translates addresses too. Port forwarding and some games and calls need both to be set up; putting the provider's device in bridge mode avoids it.
diag-router-dns-slow = The router's DNS server is slow
diag-router-dns-slow-detail = The router answers DNS in { $router_dns_ms }, several times slower than a public DNS server. Devices that use the router for DNS wait longer for every new name.
diag-router-dns-failing = The router's DNS server loses queries
diag-router-dns-failing-detail = The router's own DNS server left { $router_dns_lost } queries unanswered, while it answered others. Devices that use the router for DNS see names fail now and then.
diag-tls-intercepted = Secure connections are intercepted
diag-tls-intercepted-detail = Websites presented certificates this computer does not trust, so something between them and this computer decrypts secure connections: security software on this computer, or a company or public network's filter. Browsers show certificate warnings.
diag-pmtu-black-hole = Large packets are lost on the way (path MTU black hole)
diag-pmtu-black-hole-detail = A connection opened and a small download worked, but a large one from the same server stalled. Packets larger than some link on the way allows are dropped without the notice that would make the sender shrink them. Some pages and downloads hang while others work.
diag-quic-blocked = QUIC (HTTP/3) is blocked on this network
diag-quic-blocked-detail = A server answered over TCP but not over QUIC on UDP port 443. Browsers fall back to TCP, so pages still open; this is a filter of the network, not a fault.
diag-ports-blocked = Some outgoing ports are blocked
diag-ports-blocked-detail = { $ports_filtered ->
        [one] One port got no answer at an address where other ports opened.
       *[other] { $ports_filtered } ports got no answer at an address where other ports opened.
    } The network filters them; services that need them (for example DNS over TLS on 853, VPNs) will not work here.

## Findings: the radio (Wi-Fi, S20)

diag-weak-wifi-signal = The Wi-Fi signal is weak
diag-weak-wifi-signal-detail = The signal is below −75 dBm, or less than 15 dB above the noise. Expect lost and repeated packets and a lower speed. Moving closer to the router, another channel or band, or a cable helps.
diag-loss-on-wifi-link = The loss is likely on the Wi-Fi
diag-loss-on-wifi-link-detail = { $gateway_loss } of the pings to the router were lost while the Wi-Fi signal was weak. The radio between this computer and the router is the likely place; a cable to the same router decides it.
diag-slow-wifi-link = The Wi-Fi link to the router is slow
diag-slow-wifi-link-detail = Even the fastest ping to the router took { $gateway_rtt_min } ms (median { $gateway_rtt_median } ms); over a cable a router answers in about a millisecond. A busy or noisy channel is likely, or a router slow to answer pings. A cable to the same router tells them apart.
diag-wifi-power-save = The Wi-Fi saves power between packets
diag-wifi-power-save-detail = The router answered within { $gateway_rtt_min } ms, yet { $gateway_slow_share } of the pings waited 20 ms or more. This is the usual pattern of Wi-Fi power saving: the radio sleeps between the router's beacons. It delays the first packets after a pause, which calls and games may notice; it is not loss and not a fault of the network.
diag-wifi-roamed-during-run = The computer switched access points during the scan
diag-wifi-roamed-during-run-detail = The computer moved to another access point of the same Wi-Fi network during the scan (a mesh node, a repeater or the other band). Losses around that moment may come from the switch itself.

## Findings: the verdict

diag-no-problem-found = No problem found
diag-no-problem-found-detail = The router, the internet targets, the flow test and DNS all behaved normally. Problems that come and go need monitoring over time. Bufferbloat, path MTU and blocked QUIC are not part of this scan.

## Next steps

diag-next-repeat-scan = Run the scan again on a stable network.
diag-next-grant-local-network = Allow local network access in System Settings → Privacy & Security → Local Network.
diag-next-allow-icmp = Allow this user to send pings (Linux: net.ipv4.ping_group_range).
diag-next-check-connection = Check the cable or the Wi-Fi connection, and that the network gives this computer an address.
diag-next-try-cable = Compare with a cable instead of Wi-Fi.
diag-next-restart-router = Restart the router, after saving the evidence (a restart may make the problem disappear along with its cause).
diag-next-bypass-router = Connect the computer to the provider without the router, to tell the router from the provider.
diag-next-try-other-network = Compare with another network, for example a phone hotspot.
diag-next-check-this-computer = Check the firewall, VPN and security software on this computer.
diag-next-contact-isp = Report the problem to the internet provider, with this evidence.
diag-next-log-in-to-network = Open a web page in the browser and log in to the network if asked.
diag-next-change-dns-server = Use a different DNS server.
diag-next-use-encrypted-dns = Use encrypted DNS (DNS over HTTPS or TLS) in the system or the browser.
diag-next-check-bufferbloat = Run the speed test (Tools) to see whether latency grows under load (bufferbloat).
diag-next-enable-sqm = Turn on smart queue management (SQM, for example fq_codel or CAKE) on the router, set a little below the line's speed.
diag-next-repeat-speed-test = Repeat the speed test while nothing else uses the connection.
diag-next-enable-monitoring = Keep watching the connection with monitors.
diag-next-move-closer = Move closer to the router or the access point, or move it somewhere more open.
diag-next-check-wifi-channel = Look at the radio environment in the Wi-Fi tab: another channel or band may be less busy.

## Evidence ("Why do we think so?")
# $value is the fact's value: a number, a formatted share or p-value, or "true"/"false".

diag-fact-run-invalidated = The network changed during the run
diag-fact-no-fingerprint = The local network state could not be read
diag-fact-run-incomplete =
    { $value ->
        [true] The scan did not finish
       *[false] The scan finished
    }
diag-fact-watchdog-overruns = Probes stopped by the safety timer: { $value }
diag-fact-local-network-denied =
    { $value ->
        [true] Local network permission: denied
       *[false] Local network permission: not denied
    }
diag-fact-gateway-skipped-for-permission = Router tests skipped because of the permission
diag-fact-probes-blocked = Probes refused by the system: { $value }
diag-fact-has-interface =
    { $value ->
        [true] Active network interface: yes
       *[false] Active network interface: none
    }
diag-fact-has-gateway =
    { $value ->
        [true] Default gateway: yes
       *[false] Default gateway: none
    }
diag-fact-vpn-full-tunnel =
    { $value ->
        [true] A VPN carries all traffic
       *[false] No VPN carries all traffic
    }
diag-fact-gateway-sent = Pings to the router: { $value }
diag-fact-gateway-answered = Answered by the router: { $value }
diag-fact-gateway-loss = Lost on the way to the router: { $value }
diag-fact-internet-targets = Internet targets probed: { $value }
diag-fact-internet-targets-reached = Internet targets that answered: { $value }
diag-fact-internet-sent = Probes to targets that answer: { $value }
diag-fact-internet-loss = Lost of those probes: { $value }
diag-fact-icmp-silent-targets = Targets that never answered a ping: { $value }
diag-fact-icmp-filtered-targets = Of those, reachable by other probes: { $value }
diag-fact-tcp-answered = Completed connections (TCP 443): { $value }
diag-fact-tcp-refused = Refused connections (TCP 443): { $value }
diag-fact-path-beyond-gateway =
    { $value ->
        [true] Traceroute got answers beyond the router
       *[false] Traceroute got no answer beyond the router
    }
diag-fact-system-dns-servers = DNS servers of this computer tested: { $value }
diag-fact-system-dns-failing = Of those, answering nothing: { $value }
diag-fact-system-dns-all-failing =
    { $value ->
        [true] None of this computer's DNS servers answered
       *[false] This computer's DNS servers answered
    }
diag-fact-system-dns-loss = Queries to this computer's DNS servers lost: { $value }
diag-fact-public-dns-answered = Queries answered by public DNS servers: { $value }
diag-fact-public-dns-loss = Queries to public DNS servers lost: { $value }
diag-fact-flow-flows = Flows tested: { $value }
diag-fact-flow-dead = Dead flows (never answered): { $value }
diag-fact-flow-dead-share = Share of dead flows: { $value }
diag-fact-flow-consistency = Flows that always or never work: { $value }
diag-fact-flow-p-value = Chance of this under random loss: p = { $value }
diag-fact-flow-protocols = Protocols with flow-dependent loss: { $value }
diag-fact-flow-loss = Lost attempts in the flow test: { $value }
diag-fact-flow-dependent =
    { $value ->
        [true] Flow test: flow-dependent loss
       *[false] Flow test: no flow dependence
    }
diag-fact-flow-random =
    { $value ->
        [true] Flow test: random loss
       *[false] Flow test: no random loss
    }
diag-fact-flow-all-dead-groups = Protocols a target ignores entirely: { $value }
diag-fact-destination-loss = Lost answers of the destination (MTR): { $value }
diag-fact-loss-from-hop = Loss starts at hop: { $value }
diag-fact-rate-limited-hops = Routers limiting their answers: { $value }
diag-fact-silent-hops = Routers that never answer: { $value }
diag-fact-dns-hops-shorter = DNS answered this many hops sooner than ping: { $value }
diag-fact-dns-answered-at-hop = DNS answered at hop: { $value }
diag-fact-dead-flow-reach = A dead flow got answers up to hop: { $value }
diag-fact-rx-ratio = Interface counter, dead flows compared with working ones: { $value }
diag-fact-direction-on-this-computer = Replies reach the network interface
diag-fact-direction-replies-lost = No replies reach the interface; requests reach the last router
diag-fact-direction-path-ends-after = No replies reach the interface; the dead flow stops after hop { $value }
diag-fact-direction-before-this-computer = No replies reach the network interface
diag-fact-direction-undetermined = The loss direction could not be measured
diag-fact-on-wifi =
    { $value ->
        [true] Connected over Wi-Fi
       *[false] Not connected over Wi-Fi
    }
diag-fact-wifi-rssi = Wi-Fi signal (RSSI): { $value } dBm
diag-fact-wifi-snr = Signal above the noise (SNR): { $value } dB
diag-fact-wifi-roamed =
    { $value ->
        [true] Another access point during the scan
       *[false] The same access point for the whole scan
    }
diag-fact-gateway-rtt-min = Fastest ping to the router: { $value } ms
diag-fact-gateway-rtt-median = Median ping to the router: { $value } ms
diag-fact-gateway-rtt-max = Slowest ping to the router: { $value } ms
diag-fact-gateway-slow-share = Pings to the router taking 20 ms or more: { $value }
diag-fact-dns-plain-blocked = Public DNS servers reachable only over encrypted DNS: { $value }
diag-fact-dns-encrypted-blocked = Public DNS servers reachable only over plain DNS: { $value }
diag-fact-dns-tcp-failing = DNS servers that answer over UDP but not over TCP: { $value }
diag-fact-system-dns-cached-ms = Lookup of a name in the cache: { $value }
diag-fact-system-dns-uncached-ms = Lookup of a name not in the cache: { $value }
diag-fact-system-dns-uncached-extra-ms = Extra time for a name not in the cache: { $value }
diag-fact-system-dns-late = DNS answers after the time limit: { $value }
diag-fact-system-dns-late-share = Share of DNS answers after the time limit: { $value }
diag-fact-dns-redirected = DNS servers whose plain answers came from someone else: { $value }
diag-fact-dns-identity-plain-failed = DNS servers that answered "who are you?" only over an encrypted connection: { $value }
diag-fact-system-dns-nxdomain-rewritten = Nonexistent names given an address: { $value }
diag-fact-public-dns-nxdomain-kept = Nonexistent names public servers answered correctly: { $value }
diag-fact-system-dns-not-validating = DNS servers of this computer not checking DNSSEC: { $value }
diag-fact-public-dns-validating = Public DNS servers checking DNSSEC: { $value }
diag-fact-dns-large-udp-lost = DNS servers whose large answers are lost over UDP: { $value }
diag-fact-dns-tcp-fallback-broken = DNS servers whose shortened answers cannot be fetched over TCP: { $value }
diag-fact-router-wan-cgnat =
    { $value ->
        [true] The router's internet side has a shared (carrier-grade NAT) address
       *[false] The router's internet side has no shared address
    }
diag-fact-router-wan-private =
    { $value ->
        [true] The router's internet side has a private address
       *[false] The router's internet side has no private address
    }
diag-fact-trace-cgnat-hop =
    { $value ->
        [true] A router beyond yours answered from a shared (carrier-grade NAT) address
       *[false] No router beyond yours answered from a shared address
    }
diag-fact-router-dns-answered = Queries the router's DNS server answered: { $value }
diag-fact-router-dns-lost = Queries the router's DNS server left unanswered: { $value }
diag-fact-router-dns-ms = Time of the router's DNS server: { $value }
diag-fact-router-dns-slower-ms = Slower than the fastest public DNS server by: { $value }
diag-fact-router-dns-ratio = Router's DNS time compared with the fastest public one: { $value }
diag-fact-large-transfer-stalled =
    { $value ->
        [true] A large download stalled after a small one worked
       *[false] A large download arrived whole
    }
diag-fact-ipv6-route =
    { $value ->
        [true] This computer has an IPv6 route
       *[false] This computer has no IPv6 route
    }
diag-fact-ipv4-answered = Connections over IPv4 that opened: { $value }
diag-fact-ipv6-answered = Connections over IPv6 that opened: { $value }
diag-fact-ipv6-slower-ms = IPv6 slower than IPv4 by: { $value }
diag-fact-https-certificate-rejected = Websites whose certificate was not accepted: { $value }
diag-fact-quic-blocked = Servers reachable over TCP but not over QUIC: { $value }
diag-fact-ports-filtered = Ports with no answer where others opened: { $value }
diag-fact-captive-portal =
    { $value ->
        [true] The connectivity check got a login page
       *[false] The connectivity check got its normal answer
    }
diag-fact-load-idle-rtt = Round trip while idle: { $value }
diag-fact-load-increase = Latency added under load: { $value }
diag-fact-load-down-increase = Latency added during the download: { $value }
diag-fact-load-up-increase = Latency added during the upload: { $value }
diag-fact-load-answered = Latency probes answered under load: { $value }
diag-fact-load-loss = Latency probes lost under load: { $value }
diag-fact-load-idle-loss = Latency probes lost while idle: { $value }
diag-fact-load-down-rate = Download speed: { $value }
diag-fact-load-up-rate = Upload speed: { $value }
