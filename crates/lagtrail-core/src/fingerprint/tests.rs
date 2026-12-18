//! Fingerprint tests on hand-written data (documentation addresses, AS 64496, ADR 007).

use std::net::{IpAddr, Ipv4Addr};

use lagtrail_platform::local::dns::{DnsConfig, DnsSource, Resolver, ResolverScope};
use lagtrail_platform::local::interfaces::{DefaultRoute, InterfaceKind};
use lagtrail_platform::local::proxy::ProxyConfig;
use lagtrail_platform::local::vpn::{Tunnel, VpnState};
use lagtrail_platform::local::{LocalSnapshot, Permissions, Section};
use lagtrail_platform::permissions::PermissionState;
use lagtrail_probe::trace::analysis::{HopAnswer, HopRecord, HopSample, analyze};
use lagtrail_probe::{CancellationToken, ProbeStatus};

use super::*;
use crate::testnet::{self, FakeNet, Model};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn resolver(scope: ResolverScope, servers: &[&str]) -> Resolver {
    Resolver {
        scope,
        domain: None,
        search_domains: Vec::new(),
        nameservers: servers.iter().map(|s| s.to_string()).collect(),
        interface: None,
        port: None,
        timeout_s: None,
        order: None,
        mdns: false,
        reachable: Some(true),
    }
}

fn snapshot() -> LocalSnapshot {
    LocalSnapshot {
        os: "macos",
        os_version: None,
        taken_at_unix_ms: 0,
        interfaces: Section::Unsupported,
        default_route: Section::Ok {
            value: Some(DefaultRoute {
                interface: "en9".into(),
                kind: InterfaceKind::Ethernet,
                ipv4_gateways: vec![Ipv4Addr::new(192, 168, 50, 1)],
                ipv6_gateways: vec!["2001:db8::1".parse().unwrap()],
                gateway_mac: Some("00:00:5e:00:53:01".into()),
            }),
        },
        other_default_routes: Section::Unsupported,
        routes: Section::Unsupported,
        dns: Section::Ok {
            value: DnsConfig {
                source: DnsSource::ScutilDns,
                resolvers: vec![
                    resolver(ResolverScope::Supplemental, &["192.0.2.53"]),
                    resolver(
                        ResolverScope::Default,
                        &["192.168.50.1", &testnet::link_local_dns()],
                    ),
                ],
            },
        },
        proxy: Section::Ok {
            value: ProxyConfig {
                http: None,
                https: None,
                socks: None,
                pac_url: None,
                auto_discovery: false,
                exceptions: Vec::new(),
                exclude_simple_hostnames: false,
            },
        },
        vpn: Section::Ok {
            value: VpnState {
                tunnels: vec![Tunnel {
                    interface: "utun9".into(),
                    addresses: vec![ip("198.51.100.20")],
                    routes: Some(2),
                    full_tunnel: false,
                }],
                full_tunnel: false,
                services: Section::Unsupported,
            },
        },
        counters: Section::Unsupported,
        stack: Section::Unsupported,
        permissions: Permissions {
            in_app_bundle: false,
            location: PermissionState::NotDetermined,
            local_network: None,
            local_network_state: PermissionState::Denied,
            icmp: PermissionState::Granted,
            firewall: Section::Unsupported,
            notices: Vec::new(),
        },
    }
}

#[test]
fn local_fingerprint_from_a_snapshot() {
    let dhcp = Section::Ok {
        value: Some(ip("192.168.50.1")),
    };
    let f = LocalFingerprint::from_snapshot(&snapshot(), &dhcp);
    let interface = f.interface.as_ref().unwrap();
    assert_eq!(
        (interface.name.as_str(), interface.kind),
        ("en9", InterfaceKind::Ethernet)
    );
    assert_eq!(f.gateways, [ip("192.168.50.1"), ip("2001:db8::1")]);
    assert_eq!(f.gateway(), Some(ip("192.168.50.1")));
    assert_eq!(f.gateway_mac.as_deref(), Some("00:00:5e:00:53:01"));
    assert_eq!(
        f.dhcp,
        Dhcp::Server {
            address: ip("192.168.50.1")
        }
    );
    // The default resolver's servers, not the supplemental one's.
    assert_eq!(
        f.dns_servers,
        ["192.168.50.1".to_string(), testnet::link_local_dns()]
    );
    // The scoped link-local server cannot be probed by address alone.
    assert_eq!(f.dns_addresses(), [ip("192.168.50.1")]);
    assert_eq!(
        f.vpn,
        Some(Vpn {
            active: true,
            full_tunnel: false
        })
    );
    assert_eq!(f.proxy, Some(false));
    assert_eq!(f.local_network, PermissionState::Denied);

    // Offline, no DHCP lease, sections not read.
    let mut s = snapshot();
    s.default_route = Section::Ok { value: None };
    s.vpn = Section::Unsupported;
    s.proxy = Section::Unsupported;
    let f = LocalFingerprint::from_snapshot(&s, &Section::Ok { value: None });
    assert_eq!(f.interface, None);
    assert!(f.gateways.is_empty() && f.gateway().is_none());
    assert_eq!(f.dhcp, Dhcp::NoLease);
    assert_eq!((f.vpn, f.proxy), (None, None));
    let f = LocalFingerprint::from_snapshot(&s, &Section::Unsupported);
    assert_eq!(f.dhcp, Dhcp::Unknown);
}

#[test]
fn only_known_values_count_as_changes() {
    let a = testnet::local(PermissionState::Granted);
    assert!(compare(&a, &a.clone()).is_empty());

    // A MAC that disappears (neighbor table) or a DHCP state that cannot be read: no change.
    let mut b = a.clone();
    b.gateway_mac = None;
    b.dhcp = Dhcp::Unknown;
    b.vpn = None;
    assert!(compare(&a, &b).is_empty());
    assert!(compare(&b, &a).is_empty());
    // Neither DNS servers, the proxy nor the permission decide the network.
    b.dns_servers = vec!["192.0.2.53".into()];
    b.proxy = Some(true);
    b.local_network = PermissionState::Denied;
    assert!(compare(&a, &b).is_empty());

    let mut c = a.clone();
    c.gateway_mac = Some("00:00:5E:00:53:01".into());
    assert!(compare(&a, &c).is_empty(), "MAC case does not matter");
    c.gateway_mac = Some("00:00:5e:00:53:02".into());
    c.dhcp = Dhcp::Server {
        address: ip("10.44.0.1"),
    };
    c.vpn = Some(Vpn {
        active: true,
        full_tunnel: true,
    });
    assert_eq!(
        compare(&a, &c),
        [
            FingerprintField::GatewayMac,
            FingerprintField::DhcpServer,
            FingerprintField::Vpn
        ]
    );

    let mut d = a.clone();
    d.interface.as_mut().unwrap().name = "en10".into();
    d.gateways = vec![ip("10.44.0.1")];
    assert_eq!(
        compare(&a, &d),
        [FingerprintField::Interface, FingerprintField::Gateway]
    );
}

#[test]
fn cymru_names() {
    // Reversed octets of 203.0.113.7.
    let name = cymru_origin_name(ip("203.0.113.7"));
    let reversed: Vec<&str> = "203.0.113.7".split('.').rev().collect();
    assert_eq!(name, format!("{}.origin.asn.cymru.com", reversed.join(".")));
    assert_eq!(
        cymru_origin_name(ip("2001:db8::1")),
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com"
    );
}

#[test]
fn cymru_answers_are_parsed() {
    let one = ["64496 | 203.0.113.0/24 | ZZ | ripencc | 2001-01-01".to_string()];
    let origin = parse_cymru_origin(&one).unwrap();
    assert_eq!(origin.asn, 64496);
    assert!(origin.other_asns.is_empty());
    assert_eq!(origin.prefix, "203.0.113.0/24");
    assert_eq!(
        (origin.country.as_str(), origin.registry.as_str()),
        ("ZZ", "ripencc")
    );
    assert_eq!(origin.name, None);

    // Several announcements: the most specific prefix wins; multi-origin ASes are kept.
    let several = [
        "64497 | 203.0.113.0/24 | ZZ | arin | 2001-01-01".to_string(),
        "64496 64498 | 203.0.113.0/25 | ZZ | ripencc | 2002-02-02".to_string(),
    ];
    let origin = parse_cymru_origin(&several).unwrap();
    assert_eq!(
        (origin.asn, origin.other_asns.clone()),
        (64496, vec![64498])
    );
    assert_eq!(origin.prefix, "203.0.113.0/25");

    assert_eq!(parse_cymru_origin(&[]), None);
    assert_eq!(parse_cymru_origin(&["no pipes here".to_string()]), None);
    assert_eq!(
        parse_cymru_origin(&["AS64496 | 203.0.113.0/24 | ZZ | ripencc".to_string()]),
        None
    );

    let names = ["64496 | ZZ | ripencc | 2001-01-01 | EXAMPLENET - ExampleNet, ZZ".to_string()];
    assert_eq!(
        parse_cymru_as_name(&names, 64496).as_deref(),
        Some("EXAMPLENET - ExampleNet, ZZ")
    );
    assert_eq!(parse_cymru_as_name(&names, 64497), None);
    assert_eq!(
        parse_cymru_as_name(&["64496 | ZZ".to_string()], 64496),
        None
    );

    assert_eq!(
        parse_whoami(&["203.0.113.7".to_string()]),
        Some(ip("203.0.113.7"))
    );
    assert_eq!(
        parse_whoami(&["2001:db8::7".to_string()]),
        Some(ip("2001:db8::7"))
    );
    assert_eq!(parse_whoami(&["nonsense".to_string()]), None);
}

#[test]
fn public_and_private_addresses() {
    // Documentation ranges, the repository's synthetic LAN placeholders and the synthetic range
    // boundaries listed in `.privacy-allowlist` (ADR 007, ADR 013).
    for private in [
        "10.44.0.1",
        "192.168.50.1",
        "172.16.0.1",
        "172.31.255.254",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.1.1",
        "fc00::1",
        "fdff::1",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "::",
    ] {
        assert!(!is_public(ip(private)), "{private}");
    }
    // Just outside the private, shared (CGNAT) and link-local ranges.
    for outside in [
        "172.15.255.254",
        "172.32.0.1",
        "100.63.255.254",
        "100.128.0.1",
        "169.255.0.1",
    ] {
        assert!(is_public(ip(outside)), "{outside}");
    }
    let link_local = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdb8, 1);
    assert!(!is_public(IpAddr::V6(link_local)));
    for public in [
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "1.1.1.1",
        "2001:db8::1",
    ] {
        assert!(is_public(ip(public)), "{public}");
    }
}

fn hop(ttl: u8, answer: HopAnswer) -> HopRecord {
    HopRecord {
        ttl,
        samples: (0..3)
            .map(|round| HopSample {
                round,
                answer,
                rtt: Some(std::time::Duration::from_millis(u64::from(ttl))),
            })
            .collect(),
    }
}

#[test]
fn first_public_hop_skips_private_and_silent_hops() {
    let path = analyze(&[
        hop(1, HopAnswer::Hop(Some(ip("192.168.50.1")))),
        hop(2, HopAnswer::NoAnswer),
        hop(3, HopAnswer::Hop(Some(ip("10.44.0.1")))),
        hop(4, HopAnswer::Hop(None)),
        hop(5, HopAnswer::Hop(Some(ip("198.51.100.1")))),
        hop(6, HopAnswer::Hop(Some(ip("203.0.113.1")))),
        hop(7, HopAnswer::Destination),
    ]);
    assert_eq!(first_public_hop(&path), Some(ip("198.51.100.1")));

    // Only private routers before the destination: none (the destination does not count).
    let path = analyze(&[
        hop(1, HopAnswer::Hop(Some(ip("192.168.50.1")))),
        hop(2, HopAnswer::Destination),
    ]);
    assert_eq!(first_public_hop(&path), None);
}

#[tokio::test(start_paused = true)]
async fn public_lookup_on_the_fake_network() {
    let net = FakeNet::new(Model::default());
    let public = lookup_public(&net, &CancellationToken::new()).await;
    assert_eq!(
        public.address,
        Lookup::Found {
            value: ip(testnet::PUBLIC_ADDRESS)
        }
    );
    let origin = public.origin.value().unwrap();
    assert_eq!(
        (origin.asn, origin.prefix.as_str()),
        (64496, "203.0.113.0/24")
    );
    assert_eq!(origin.name.as_deref(), Some("EXAMPLENET - ExampleNet, ZZ"));
    assert_eq!(public.first_public_hop, None);
    // whoami, origin, AS name.
    assert_eq!(net.sent.load(std::sync::atomic::Ordering::Relaxed), 3);
}

#[tokio::test(start_paused = true)]
async fn a_server_failure_moves_on_to_the_next_resolver() {
    let net = FakeNet::new(Model {
        cymru_servfail_at: [CLOUDFLARE_DNS].into(),
        ..Model::default()
    });
    let public = lookup_public(&net, &CancellationToken::new()).await;
    let origin = public.origin.value().unwrap();
    assert_eq!(origin.asn, 64496);
    assert!(origin.name.is_some());
    // whoami, origin at both resolvers, AS name at both resolvers.
    assert_eq!(net.sent.load(std::sync::atomic::Ordering::Relaxed), 5);

    // Both resolvers fail: the service gave no usable answer.
    let net = FakeNet::new(Model {
        cymru_servfail_at: [CLOUDFLARE_DNS, QUAD9_DNS].into(),
        ..Model::default()
    });
    let public = lookup_public(&net, &CancellationToken::new()).await;
    assert_eq!(public.origin, Lookup::NotFound);
}

#[tokio::test(start_paused = true)]
async fn public_lookup_without_an_answer() {
    let net = FakeNet::new(Model {
        silent_targets: [CLOUDFLARE_DNS].into(),
        ..Model::default()
    });
    let start = tokio::time::Instant::now();
    let public = lookup_public(&net, &CancellationToken::new()).await;
    assert_eq!(
        public.address,
        Lookup::Failed {
            status: ProbeStatus::Timeout
        }
    );
    assert_eq!(public.origin, Lookup::Skipped);
    // Two tries of LOOKUP_TIMEOUT each.
    assert!(start.elapsed() <= LOOKUP_TIMEOUT * 2 + std::time::Duration::from_millis(10));

    let cancel = CancellationToken::new();
    cancel.cancel();
    let public = lookup_public(&net, &cancel).await;
    assert_eq!(
        public.address,
        Lookup::Failed {
            status: ProbeStatus::Skipped(lagtrail_probe::SkipReason::Cancelled)
        }
    );
}
