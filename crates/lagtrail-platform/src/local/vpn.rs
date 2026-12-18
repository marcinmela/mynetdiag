//! VPNs and tunnels (DESIGN §7 A5).
//!
//! A tunnel counts as active when a tunnel or PPP interface is up and has an address beyond
//! IPv6 link-local, or routes other than link-local and multicast point at it. macOS keeps
//! several `utun` interfaces up with only a link-local address for its own services, so a bare
//! `utun` is not a VPN. Whether the tunnel carries all traffic is read from the default route
//! and from the two half-default routes (`0/1` and `128/1`) that many VPN clients install instead.
//!
//! macOS also lists the VPN services configured in System Settings with their status
//! (`scutil --nc list`). Content filters and other network extensions belong to A6.

use std::net::IpAddr;

use serde::Serialize;

use super::Section;
use super::interfaces::{DefaultRoute, Interface, InterfaceKind};
use super::routes::Route;

/// An active tunnel interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tunnel {
    pub interface: String,
    /// Addresses other than IPv6 link-local.
    pub addresses: Vec<IpAddr>,
    /// Routes pointing at the tunnel, other than defaults, link-local and multicast. `None`
    /// when the routing table is not available on this OS.
    pub routes: Option<usize>,
    /// All traffic goes through the tunnel (default route or the `/1` pair).
    pub full_tunnel: bool,
}

/// A VPN service configured in the system settings (macOS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VpnService {
    pub name: String,
    /// For example `PPP:L2TP`, `IPSec` or `VPN:com.example.vpn`.
    pub kind: String,
    /// As the system reports it, for example `Connected` or `Disconnected`.
    pub status: String,
    pub connected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VpnState {
    pub tunnels: Vec<Tunnel>,
    /// Some tunnel carries all traffic.
    pub full_tunnel: bool,
    pub services: Section<Vec<VpnService>>,
}

fn special(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local() || a.is_multicast(),
        IpAddr::V6(a) => (a.segments()[0] & 0xffc0) == 0xfe80 || a.is_multicast(),
    }
}

/// Finds the active tunnels. `routes` is `None` where the routing table is not read.
pub fn detect(
    interfaces: &[Interface],
    routes: Option<&[Route]>,
    default: Option<&DefaultRoute>,
) -> Vec<Tunnel> {
    interfaces
        .iter()
        .filter(|i| matches!(i.kind, InterfaceKind::Tunnel | InterfaceKind::Ppp) && i.up)
        .filter_map(|i| {
            let addresses: Vec<IpAddr> = i
                .ipv4
                .iter()
                .map(|a| IpAddr::V4(a.address))
                .chain(
                    i.ipv6
                        .iter()
                        .filter(|a| !a.link_local)
                        .map(|a| IpAddr::V6(a.address)),
                )
                .collect();
            let via: Vec<&Route> = routes
                .unwrap_or_default()
                .iter()
                .filter(|r| r.interface.as_deref() == Some(i.name.as_str()) && !r.scoped)
                .collect();
            let route_count = via
                .iter()
                .filter(|r| !r.default && !special(&r.destination))
                .count();
            let half_default = |first: [u8; 4]| {
                via.iter()
                    .any(|r| r.prefix_len == 1 && r.destination == IpAddr::from(first))
            };
            let full_tunnel = default.is_some_and(|d| d.interface == i.name)
                || via.iter().any(|r| r.default)
                || (half_default([0, 0, 0, 0]) && half_default([128, 0, 0, 0]));
            if addresses.is_empty() && route_count == 0 && !full_tunnel {
                return None;
            }
            Some(Tunnel {
                interface: i.name.clone(),
                addresses,
                routes: routes.map(|_| route_count),
                full_tunnel,
            })
        })
        .collect()
}

/// Parses `scutil --nc list`. A line looks like
/// `* (Connected)      <UUID> VPN (com.example.vpn) "Office" [VPN:com.example.vpn]`.
pub fn parse_scutil_nc_list(text: &str) -> Vec<VpnService> {
    text.lines()
        .filter_map(|line| {
            let open = line.find('(')?;
            let close = open + line[open..].find(')')?;
            // The status comes right after the enabled marker.
            if !line[..open]
                .trim()
                .trim_start_matches('*')
                .trim()
                .is_empty()
            {
                return None;
            }
            let status = line[open + 1..close].trim().to_owned();
            let name_start = line.find('"')?;
            let name_end = line.rfind('"')?;
            if name_end <= name_start {
                return None;
            }
            let name = line[name_start + 1..name_end].to_owned();
            let kind = line[name_end..]
                .rfind('[')
                .and_then(|s| {
                    let rest = &line[name_end + s + 1..];
                    rest.find(']').map(|e| rest[..e].to_owned())
                })
                .unwrap_or_default();
            Some(VpnService {
                connected: status == "Connected",
                name,
                kind,
                status,
            })
        })
        .collect()
}

/// Reads the configured VPN services (macOS).
#[cfg(target_os = "macos")]
pub fn read_services() -> Section<Vec<VpnService>> {
    crate::process::run(
        "/usr/sbin/scutil",
        &["--nc", "list"],
        crate::process::TOOL_TIMEOUT,
    )
    .map(|text| parse_scutil_nc_list(&text))
    .map_err(|e| format!("scutil --nc list: {e}"))
    .into()
}

#[cfg(not(target_os = "macos"))]
pub fn read_services() -> Section<Vec<VpnService>> {
    Section::Unsupported
}

#[cfg(test)]
mod tests {
    use super::super::interfaces::{Ipv4Net, Ipv6Net, Link};
    use super::super::routes::NextHop;
    use super::*;

    fn iface(name: &str, kind: InterfaceKind, v4: &[&str], v6: &[&str]) -> Interface {
        Interface {
            index: 1,
            name: name.into(),
            display_name: None,
            kind,
            mac: None,
            ipv4: v4
                .iter()
                .map(|a| Ipv4Net {
                    address: a.parse().unwrap(),
                    prefix_len: 32,
                })
                .collect(),
            ipv6: v6
                .iter()
                .map(|a| {
                    let address: std::net::Ipv6Addr = a.parse().unwrap();
                    Ipv6Net {
                        address,
                        prefix_len: 64,
                        link_local: special(&IpAddr::V6(address)),
                    }
                })
                .collect(),
            up: true,
            running: true,
            mtu: Some(1400),
            default: false,
            dhcp_v4: None,
            link: Link::default(),
        }
    }

    fn route(dst: &str, prefix: u8, interface: &str) -> Route {
        Route {
            destination: dst.parse().unwrap(),
            prefix_len: prefix,
            next_hop: NextHop::Link,
            interface: Some(interface.into()),
            default: prefix == 0,
            scoped: false,
            host: false,
            static_route: false,
            dynamic: false,
            reject: false,
        }
    }

    /// A link-local address, built rather than written out (ADR 007).
    fn link_local(n: u16) -> String {
        std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdb8, n).to_string()
    }

    /// A route given as octets: the upper half-default is built, not written out.
    fn route_to(octets: [u8; 4], prefix: u8, interface: &str) -> Route {
        Route {
            destination: IpAddr::from(octets),
            ..route("0.0.0.0", prefix, interface)
        }
    }

    #[test]
    fn idle_system_utun_is_not_a_vpn() {
        let ll = link_local(1);
        let ifaces = [iface("utun0", InterfaceKind::Tunnel, &[], &[&ll])];
        let routes = [route("fe80::", 64, "utun0"), route("ff00::", 8, "utun0")];
        assert!(detect(&ifaces, Some(&routes), None).is_empty());
        assert!(detect(&ifaces, None, None).is_empty());
    }

    #[test]
    fn split_and_full_tunnels() {
        let ifaces = [
            iface(
                "utun4",
                InterfaceKind::Tunnel,
                &["198.51.100.10"],
                &[&link_local(2)],
            ),
            iface("utun5", InterfaceKind::Tunnel, &[], &["2001:db8::10"]),
            iface("en0", InterfaceKind::WiFi, &["192.0.2.10"], &[]),
        ];
        let routes = [
            route("198.51.100.0", 24, "utun4"),
            route("0.0.0.0", 1, "utun5"),
            route_to([128, 0, 0, 0], 1, "utun5"),
            route("0.0.0.0", 0, "en0"),
        ];
        let t = detect(&ifaces, Some(&routes), None);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].interface, "utun4");
        assert_eq!(t[0].routes, Some(1));
        assert!(!t[0].full_tunnel, "split tunnel");
        assert_eq!(t[0].addresses, ["198.51.100.10".parse::<IpAddr>().unwrap()]);
        assert!(t[1].full_tunnel, "0/1 + 128/1");
        // Without a routing table: found by address, route count unknown.
        let t = detect(&ifaces, None, None);
        assert_eq!(t[0].routes, None);
    }

    #[test]
    fn tunnel_carrying_the_default_route() {
        let ifaces = [iface("wg0", InterfaceKind::Tunnel, &["203.0.113.2"], &[])];
        let default = DefaultRoute {
            interface: "wg0".into(),
            kind: InterfaceKind::Tunnel,
            ipv4_gateways: vec![],
            ipv6_gateways: vec![],
            gateway_mac: None,
        };
        let t = detect(&ifaces, None, Some(&default));
        assert!(t[0].full_tunnel);
    }

    #[test]
    fn nc_list() {
        let text = "\
Available network connection services in the current set (*=enabled):
* (Connected)      00000000-0000-0000-0000-000000000001 VPN (com.example.vpn) \"Office VPN\"   [VPN:com.example.vpn]
  (Disconnected)   00000000-0000-0000-0000-000000000002 PPP --> L2TP          \"Old \\\"L2TP\\\"\" [PPP:L2TP]
";
        let s = parse_scutil_nc_list(text);
        assert_eq!(s.len(), 2, "{s:?}");
        assert_eq!(s[0].name, "Office VPN");
        assert_eq!(s[0].kind, "VPN:com.example.vpn");
        assert!(s[0].connected);
        assert_eq!(s[1].status, "Disconnected");
        assert_eq!(s[1].kind, "PPP:L2TP");
        assert!(!s[1].connected);
        assert!(parse_scutil_nc_list("").is_empty());
    }
}
