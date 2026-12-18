//! macOS "Local Network" permission check (DESIGN §2 and §6; ADR 005).
//!
//! macOS has no API that reports this permission (TN3179). The check is indirect:
//!
//! 1. **Main probe:** an on-link address in the default interface's subnet that is neither us nor
//!    the gateway: UDP `connect()` (no packet; TN3179 says it triggers the prompt), a 1-byte UDP
//!    send and a TCP connect. If the OS refuses both sends at once with `EHOSTUNREACH`, the
//!    permission is missing.
//! 2. **The gateway alone proves nothing:** traffic to the DNS server and to a proxy on the local
//!    network is exempt from the permission (TN3179), and the router is often the DNS server.
//!    Then the gateway is reachable *without* the permission, while other LAN devices are not.
//!    The gateway attempts are kept as evidence ("the router is reachable") and decide only when
//!    no on-link target can be chosen: immediate `EHOSTUNREACH` to the gateway while a datagram to
//!    an off-link address (through the same gateway) is accepted.
//!
//! ARP is recorded but does not decide: on macOS 27 the ARP table is not reliably visible to the
//! process. `sysctl(NET_RT_FLAGS, RTF_LLINFO)` returned no entries to a CLI process (so `netdev`
//! reported a zero gateway MAC) but did return them inside the app bundle, and
//! `/usr/sbin/arp -n` answered "no entry" when started by either, while the same command in a
//! terminal showed the entry (ADR 005).
//!
//! Traffic: 1-byte UDP datagrams to the discard port (9) of the gateway, of the on-link address and
//! of the documentation address `192.0.2.1` (RFC 5737); TCP connection attempts to port 80 of the
//! gateway and of the on-link address (closed right away; the latter usually times out). Every
//! step has a timeout.

use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};

use super::{Notice, PermissionState};

/// Off-link control target: TEST-NET-1, never routed on the internet, so the datagram dies at
/// the gateway or the ISP; only the local send result matters.
pub const CONTROL_TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9);
/// Discard port on the gateway.
pub const GATEWAY_UDP_PORT: u16 = 9;
/// Usually the router's web UI; a refusal (RST) also proves the router is reachable.
pub const GATEWAY_TCP_PORT: u16 = 80;
pub const TIMEOUT: Duration = Duration::from_secs(1);
/// A failure faster than this did not wait for ARP or the network: the OS refused locally.
pub const IMMEDIATE: Duration = Duration::from_millis(50);

/// Outcome of one send or connect attempt.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Attempt {
    /// The target answered or accepted the datagram (for TCP: connected or refused).
    pub reached: bool,
    pub host_unreachable: bool,
    pub timed_out: bool,
    pub raw_os_error: Option<i32>,
    pub error: Option<String>,
    pub elapsed_ms: f64,
}

impl Attempt {
    fn from_result(result: io::Result<()>, started: Instant, refused_is_reached: bool) -> Self {
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        match result {
            Ok(()) => Attempt {
                reached: true,
                host_unreachable: false,
                timed_out: false,
                raw_os_error: None,
                error: None,
                elapsed_ms,
            },
            Err(e) => Attempt {
                reached: refused_is_reached && e.kind() == io::ErrorKind::ConnectionRefused,
                host_unreachable: e.kind() == io::ErrorKind::HostUnreachable,
                timed_out: matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ),
                raw_os_error: e.raw_os_error(),
                error: Some(e.to_string()),
                elapsed_ms,
            },
        }
    }

    fn immediate_host_unreachable(&self) -> bool {
        self.host_unreachable && self.elapsed_ms < IMMEDIATE.as_secs_f64() * 1000.0
    }
}

/// Sends one 1-byte UDP datagram.
pub fn udp_send(target: SocketAddrV4) -> Attempt {
    let started = Instant::now();
    let result = (|| {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        socket.send_to(&[0], &SocketAddr::V4(target).into())?;
        Ok(())
    })();
    Attempt::from_result(result, started, false)
}

/// Connects a UDP socket (no packet is sent). Local network operation per TN3179.
pub fn udp_connect(target: SocketAddrV4) -> Attempt {
    let started = Instant::now();
    let result = (|| {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.connect(&SocketAddr::V4(target).into())?;
        Ok(())
    })();
    Attempt::from_result(result, started, false)
}

/// An on-link address to probe in the subnet `own/prefix`, chosen by `offset` among the host
/// addresses other than ours and the gateway. `None` for /31 and /32 (no spare host).
///
/// The address changes from check to check on purpose: after an ARP request for an absent host
/// fails, macOS answers further sends to that address at once with `EHOSTUNREACH` (UDP) or
/// `EHOSTDOWN` (TCP) for a while, which looks like the permission block (seen in S03).
pub fn on_link_target(
    own: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
    offset: u32,
) -> Option<Ipv4Addr> {
    if prefix > 30 {
        return None;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    let network = u32::from(own) & mask;
    let hosts = !mask - 1; // excludes the network and broadcast addresses
    let first = offset % hosts;
    (0..3)
        .map(|i| Ipv4Addr::from(network + 1 + (first + i) % hosts))
        .find(|a| *a != own && *a != gateway)
}

/// An offset for [`on_link_target`] that differs between checks (not cryptographic).
pub fn fresh_offset() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32).rotate_left(16))
        .unwrap_or_default()
}

/// Opens (and immediately closes) one TCP connection, with [`TIMEOUT`].
pub fn tcp_connect(target: SocketAddrV4) -> Attempt {
    let started = Instant::now();
    let result = (|| {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        socket.connect_timeout(&SocketAddr::V4(target).into(), TIMEOUT)?;
        Ok(())
    })();
    Attempt::from_result(result, started, true)
}

/// Everything the verdict is based on.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Evidence {
    pub gateway_found: bool,
    /// UDP `connect()` (no packet) to an on-link, non-gateway address ([`on_link_target`]).
    pub on_link_udp_connect: Option<Attempt>,
    /// 1-byte UDP datagram to the same address.
    pub on_link_udp_send: Option<Attempt>,
    /// TCP connection attempt to the same address (usually times out: nobody is there).
    pub on_link_tcp: Option<Attempt>,
    /// The gateway has a complete ARP entry (from `arp -n`).
    pub gateway_in_arp: bool,
    /// `arp -n` could not be run or its output was not understood.
    pub arp_unknown: bool,
    /// `netdev` resolved a non-zero gateway MAC (it reads the ARP table through `sysctl`).
    pub netdev_gateway_mac: bool,
    pub gateway_udp: Option<Attempt>,
    pub gateway_tcp: Option<Attempt>,
    pub control_udp: Option<Attempt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// LAN traffic leaves the machine.
    Allowed,
    /// The OS blocks LAN traffic for this process: Local Network permission missing.
    Blocked,
    /// The pattern does not match either case; LAN tests run but failures are not blamed on
    /// the permission.
    Inconclusive,
    /// No IPv4 default gateway, nothing to check.
    NoGateway,
    /// Not macOS.
    NotApplicable,
}

impl Verdict {
    pub fn permission_state(self) -> PermissionState {
        match self {
            Verdict::Allowed => PermissionState::Granted,
            Verdict::Blocked => PermissionState::Denied,
            Verdict::NotApplicable => PermissionState::NotRequired,
            Verdict::Inconclusive | Verdict::NoGateway => PermissionState::Unknown,
        }
    }

    pub fn notice(self) -> Option<Notice> {
        match self {
            Verdict::Blocked => Some(Notice::LocalNetworkBlocked),
            Verdict::Inconclusive => Some(Notice::LocalNetworkInconclusive),
            _ => None,
        }
    }
}

/// Decides from the evidence. Pure, so every combination is unit-tested.
pub fn classify(e: &Evidence) -> Verdict {
    if !e.gateway_found {
        return Verdict::NoGateway;
    }
    let reached = |a: &Option<Attempt>| a.as_ref().is_some_and(|a| a.reached);
    let refused_now =
        |a: &Option<Attempt>| a.as_ref().is_some_and(Attempt::immediate_host_unreachable);

    // The on-link probes decide when there are any: they are not covered by the DNS exemption.
    // Blocked needs *both* sends refused with EHOSTUNREACH at once: a negative ARP cache entry
    // makes TCP fail with EHOSTDOWN instead. A successful UDP `connect()` proves nothing (it
    // succeeded while denied).
    if e.on_link_udp_send.is_some() {
        return if refused_now(&e.on_link_udp_send) && refused_now(&e.on_link_tcp) {
            Verdict::Blocked
        } else if reached(&e.on_link_udp_send) || reached(&e.on_link_tcp) {
            Verdict::Allowed
        } else {
            Verdict::Inconclusive
        };
    }

    // Fallback without an on-link target (/31, /32): the gateway. It may be reachable without
    // the permission (DNS exemption), so reaching it only means "router reachable".
    if reached(&e.gateway_tcp) || reached(&e.gateway_udp) {
        return Verdict::Allowed;
    }
    let gateway_refused_locally =
        refused_now(&e.gateway_udp) && (e.gateway_tcp.is_none() || refused_now(&e.gateway_tcp));
    if gateway_refused_locally && reached(&e.control_udp) {
        return Verdict::Blocked;
    }
    Verdict::Inconclusive
}

/// The result of [`check`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Check {
    pub verdict: Verdict,
    pub evidence: Evidence,
}

/// Runs the check on the IPv4 default gateway's network. Blocking: each step is bounded by
/// [`TIMEOUT`]; about 1 s when the permission is granted (the TCP attempt to an absent on-link
/// host times out), at most about 4 s.
pub fn check() -> Check {
    #[cfg(target_os = "macos")]
    {
        let gateway = netdev::get_default_gateway().ok();
        let ipv4 = gateway.as_ref().and_then(|g| g.ipv4.first().copied());
        let netdev_mac = gateway
            .as_ref()
            .is_some_and(|g| g.mac_addr != netdev::MacAddr::zero());
        let evidence = match ipv4 {
            None => Evidence::none(),
            Some(ip) => {
                let arp = arp_entry(ip);
                let on_link = netdev::get_default_interface().ok().and_then(|iface| {
                    let net = iface.ipv4.first()?;
                    on_link_target(net.addr(), net.prefix_len(), ip, fresh_offset())
                });
                let target = |port| on_link.map(|a| SocketAddrV4::new(a, port));
                Evidence {
                    netdev_gateway_mac: netdev_mac,
                    on_link_udp_connect: target(GATEWAY_UDP_PORT).map(udp_connect),
                    on_link_udp_send: target(GATEWAY_UDP_PORT).map(udp_send),
                    on_link_tcp: target(GATEWAY_TCP_PORT).map(tcp_connect),
                    ..probe(ip, arp)
                }
            }
        };
        Check {
            verdict: classify(&evidence),
            evidence,
        }
    }
    #[cfg(not(target_os = "macos"))]
    Check {
        verdict: Verdict::NotApplicable,
        evidence: Evidence::none(),
    }
}

impl Evidence {
    /// No gateway, nothing tried.
    pub fn none() -> Self {
        Evidence {
            gateway_found: false,
            on_link_udp_connect: None,
            on_link_udp_send: None,
            on_link_tcp: None,
            gateway_in_arp: false,
            arp_unknown: false,
            netdev_gateway_mac: false,
            gateway_udp: None,
            gateway_tcp: None,
            control_udp: None,
        }
    }
}

/// Why a Local Network check is being considered. See [`CheckPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The app or a test run starts and has no verdict yet.
    Startup,
    /// A debounced network change that may mean another network: a new primary interface or
    /// gateway ([`crate::local::events::Change::affects_path`]).
    NetworkChanged,
    /// A LAN result contradicts the cached verdict: an immediate `EHOSTUNREACH` from a LAN host
    /// while the verdict is not "blocked", or a LAN host that answered while it is "blocked".
    /// The user can change the permission in System Settings at any time.
    Contradiction,
    /// The user opened the "Permission status" screen or asked to check again.
    UserRequest,
}

/// Minimum time between checks caused by a network change.
pub const MIN_INTERVAL_NETWORK_CHANGE: Duration = Duration::from_secs(5);
/// Minimum time between checks caused by a contradicting LAN result.
pub const MIN_INTERVAL_CONTRADICTION: Duration = Duration::from_secs(60);
/// Minimum time between checks the user asked for (protects against repeated clicks).
pub const MIN_INTERVAL_USER: Duration = Duration::from_secs(2);

/// When to run [`check`] (decided in S06).
///
/// One check sends two UDP datagrams and two TCP connection attempts on the LAN plus one UDP
/// datagram to TEST-NET-1 and takes 1–4 s, so it is event-driven, never periodic:
///
/// - once at startup;
/// - after each network change that may mean another network, at most every
///   [`MIN_INTERVAL_NETWORK_CHANGE`];
/// - when a LAN result contradicts the verdict, at most every [`MIN_INTERVAL_CONTRADICTION`];
/// - when the user asks, at most every [`MIN_INTERVAL_USER`].
///
/// Between checks the last verdict is used. Off macOS the verdict is "not applicable" and no
/// check runs again.
#[derive(Debug, Clone, Default)]
pub struct CheckPolicy {
    last: Option<(Instant, Verdict)>,
}

impl CheckPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether to run a check now.
    pub fn should_check(&self, trigger: Trigger, now: Instant) -> bool {
        let Some((at, verdict)) = self.last else {
            return true;
        };
        if verdict == Verdict::NotApplicable {
            return false;
        }
        let since = now.saturating_duration_since(at);
        match trigger {
            Trigger::Startup => false,
            Trigger::NetworkChanged => since >= MIN_INTERVAL_NETWORK_CHANGE,
            Trigger::Contradiction => since >= MIN_INTERVAL_CONTRADICTION,
            Trigger::UserRequest => since >= MIN_INTERVAL_USER,
        }
    }

    /// Records the verdict of a check that finished at `now`.
    pub fn record(&mut self, verdict: Verdict, now: Instant) {
        self.last = Some((now, verdict));
    }

    /// The cached verdict.
    pub fn verdict(&self) -> Option<Verdict> {
        self.last.map(|(_, v)| v)
    }
}

/// ARP state of `ip` according to `/usr/sbin/arp -n`:`Some(true)` complete entry,
/// `Some(false)` none or incomplete, `None` the tool failed or timed out ([`TIMEOUT`]).
pub fn arp_entry(ip: Ipv4Addr) -> Option<bool> {
    let mut child = Command::new("/usr/sbin/arp")
        .arg("-n")
        .arg(ip.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < TIMEOUT => {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    child.stdout.take()?.read_to_string(&mut out).ok()?;
    parse_arp_output(&out)
}

/// Parses one `arp -n <ip>` answer.
pub fn parse_arp_output(out: &str) -> Option<bool> {
    let line = out.lines().next()?;
    if line.contains("no entry") || line.contains("(incomplete)") {
        Some(false)
    } else if let Some((_, rest)) = line.split_once(" at ") {
        let mac = rest.split_whitespace().next()?;
        Some(crate::wifi::parse_mac(mac).is_some_and(|m| m != [0; 6]))
    } else {
        None
    }
}

/// The three attempts against a known gateway. `arp`: see [`arp_entry`].
pub fn probe(gateway: Ipv4Addr, arp: Option<bool>) -> Evidence {
    Evidence {
        gateway_found: true,
        on_link_udp_connect: None,
        on_link_udp_send: None,
        on_link_tcp: None,
        gateway_in_arp: arp == Some(true),
        arp_unknown: arp.is_none(),
        netdev_gateway_mac: false,
        gateway_udp: Some(udp_send(SocketAddrV4::new(gateway, GATEWAY_UDP_PORT))),
        gateway_tcp: Some(tcp_connect(SocketAddrV4::new(gateway, GATEWAY_TCP_PORT))),
        control_udp: Some(udp_send(CONTROL_TARGET)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> Option<Attempt> {
        Some(Attempt {
            reached: true,
            host_unreachable: false,
            timed_out: false,
            raw_os_error: None,
            error: None,
            elapsed_ms: 0.3,
        })
    }

    fn unreachable(ms: f64) -> Option<Attempt> {
        Some(Attempt {
            reached: false,
            host_unreachable: true,
            timed_out: false,
            raw_os_error: Some(65),
            error: Some("No route to host".into()),
            elapsed_ms: ms,
        })
    }

    fn timeout() -> Option<Attempt> {
        Some(Attempt {
            reached: false,
            host_unreachable: false,
            timed_out: true,
            raw_os_error: Some(60),
            error: Some("timed out".into()),
            elapsed_ms: 1000.0,
        })
    }

    fn evidence(
        in_arp: bool,
        udp: Option<Attempt>,
        tcp: Option<Attempt>,
        control: Option<Attempt>,
    ) -> Evidence {
        Evidence {
            gateway_found: true,
            on_link_udp_connect: None,
            on_link_udp_send: None,
            on_link_tcp: None,
            gateway_in_arp: in_arp,
            arp_unknown: false,
            netdev_gateway_mac: false,
            gateway_udp: udp,
            gateway_tcp: tcp,
            control_udp: control,
        }
    }

    #[test]
    fn the_blocked_pattern_from_the_original_diagnosis() {
        let e = evidence(true, unreachable(0.1), unreachable(0.2), ok());
        assert_eq!(classify(&e), Verdict::Blocked);
        assert_eq!(classify(&e).permission_state(), PermissionState::Denied);
        assert_eq!(classify(&e).notice(), Some(Notice::LocalNetworkBlocked));
    }

    #[test]
    fn allowed_when_anything_reaches_the_gateway() {
        assert_eq!(
            classify(&evidence(true, ok(), timeout(), ok())),
            Verdict::Allowed
        );
        assert_eq!(
            classify(&evidence(true, unreachable(0.1), ok(), ok())),
            Verdict::Allowed
        );
        assert_eq!(
            classify(&evidence(false, ok(), None, None)),
            Verdict::Allowed
        );
    }

    #[test]
    fn slow_unreachable_is_a_network_problem_not_the_permission() {
        // ARP resolution failed after a while: the router may really be gone.
        let e = evidence(true, unreachable(3000.0), unreachable(1000.0), ok());
        assert_eq!(classify(&e), Verdict::Inconclusive);
    }

    #[test]
    fn needs_working_off_link_traffic_but_not_a_visible_arp_entry() {
        let no_arp = evidence(false, unreachable(0.1), unreachable(0.1), ok());
        assert_eq!(classify(&no_arp), Verdict::Blocked);
        let all_down = evidence(true, unreachable(0.1), unreachable(0.1), unreachable(0.1));
        assert_eq!(classify(&all_down), Verdict::Inconclusive);
        let tcp_timeout = evidence(true, unreachable(0.1), timeout(), ok());
        assert_eq!(classify(&tcp_timeout), Verdict::Inconclusive);
    }

    #[test]
    fn on_link_probe_decides_over_the_dns_exempt_gateway() {
        // S03 run, permission denied: gateway reachable (DNS exemption), on-link refused at once.
        let blocked = Evidence {
            on_link_udp_connect: ok(),
            on_link_udp_send: unreachable(0.06),
            on_link_tcp: unreachable(0.06),
            ..evidence(false, ok(), ok(), ok())
        };
        assert_eq!(classify(&blocked), Verdict::Blocked);
        // Permission granted, nobody at the address: UDP accepted, TCP times out.
        let allowed = Evidence {
            on_link_udp_connect: ok(),
            on_link_udp_send: ok(),
            on_link_tcp: timeout(),
            ..evidence(false, ok(), ok(), ok())
        };
        assert_eq!(classify(&allowed), Verdict::Allowed);
    }

    #[test]
    fn negative_arp_cache_is_not_the_permission() {
        // S03 run, permission granted, second probe of the same absent host: UDP EHOSTUNREACH,
        // TCP EHOSTDOWN (64), both at once.
        let host_down = Some(Attempt {
            reached: false,
            host_unreachable: false,
            timed_out: false,
            raw_os_error: Some(64),
            error: Some("Host is down".into()),
            elapsed_ms: 0.08,
        });
        let e = Evidence {
            on_link_udp_connect: ok(),
            on_link_udp_send: unreachable(0.06),
            on_link_tcp: host_down,
            ..evidence(false, ok(), ok(), ok())
        };
        assert_eq!(classify(&e), Verdict::Inconclusive);
    }

    #[test]
    fn on_link_targets() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let (own, gw) = (ip("192.0.2.10"), ip("192.0.2.1"));
        for offset in [0, 1, 8, 9, 252, 253, 1000, u32::MAX] {
            let t = on_link_target(own, 24, gw, offset).unwrap();
            assert!(t != own && t != gw, "{offset}: {t}");
            assert!(
                t > ip("192.0.2.0") && t < ip("192.0.2.255"),
                "{offset}: {t}"
            );
        }
        // Different offsets give different targets.
        assert_ne!(
            on_link_target(own, 24, gw, 100),
            on_link_target(own, 24, gw, 101)
        );
        // /30: two hosts, both taken.
        assert_eq!(
            on_link_target(ip("198.51.100.1"), 30, ip("198.51.100.2"), 7),
            None
        );
        // /29: hosts .1–.6 minus own and gateway.
        let t = on_link_target(ip("203.0.113.5"), 29, ip("203.0.113.1"), 3).unwrap();
        assert!([2, 3, 4, 6].contains(&t.octets()[3]), "{t}");
        assert_eq!(
            on_link_target(ip("203.0.113.5"), 31, ip("203.0.113.4"), 0),
            None
        );
    }

    #[test]
    fn arp_output() {
        let complete = "? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp_output(complete), Some(true));
        let missing = "192.0.2.1 (192.0.2.1) -- no entry\n";
        assert_eq!(parse_arp_output(missing), Some(false));
        let incomplete = "? (192.0.2.1) at (incomplete) on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp_output(incomplete), Some(false));
        assert_eq!(parse_arp_output(""), None);
        assert_eq!(parse_arp_output("arp: bad input\n"), None);
    }

    #[test]
    fn check_policy() {
        let t0 = Instant::now();
        let s = |secs: u64| t0 + Duration::from_secs(secs);
        let mut p = CheckPolicy::new();
        // Without a verdict, everything checks.
        for trigger in [
            Trigger::Startup,
            Trigger::NetworkChanged,
            Trigger::Contradiction,
            Trigger::UserRequest,
        ] {
            assert!(p.should_check(trigger, t0), "{trigger:?}");
        }
        p.record(Verdict::Allowed, t0);
        assert_eq!(p.verdict(), Some(Verdict::Allowed));
        // Never again at startup, and never just because time passed.
        assert!(!p.should_check(Trigger::Startup, s(3600)));
        assert!(!p.should_check(Trigger::NetworkChanged, s(4)));
        assert!(p.should_check(Trigger::NetworkChanged, s(5)));
        assert!(!p.should_check(Trigger::Contradiction, s(59)));
        assert!(p.should_check(Trigger::Contradiction, s(60)));
        assert!(!p.should_check(Trigger::UserRequest, s(1)));
        assert!(p.should_check(Trigger::UserRequest, s(2)));
        // A clock that went backwards (or `now` before the record) does not panic.
        assert!(!p.should_check(Trigger::UserRequest, t0));
        // Off macOS nothing runs again.
        p.record(Verdict::NotApplicable, s(10));
        assert!(!p.should_check(Trigger::UserRequest, s(1000)));
    }

    #[test]
    fn no_gateway() {
        let e = Evidence::none();
        assert_eq!(classify(&e), Verdict::NoGateway);
        assert_eq!(classify(&e).notice(), None);
    }

    #[test]
    fn local_send_and_connect_are_bounded() {
        // Loopback: the UDP send succeeds; TCP to a closed port is refused (= reached).
        let udp = udp_send(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));
        assert!(udp.reached, "{udp:?}");
        let tcp = tcp_connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));
        assert!(
            tcp.elapsed_ms < 2.0 * TIMEOUT.as_secs_f64() * 1000.0,
            "{tcp:?}"
        );
    }
}
