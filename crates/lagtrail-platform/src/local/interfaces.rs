//! Interfaces, addresses and the default route (DESIGN §7 A1) and wired link parameters (A2).
//!
//! Every OS: `netdev` (interfaces, addresses, flags, MTU, link speed, default interface and
//! gateway). macOS adds the duplex and media state from `SIOCGIFMEDIA`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// What kind of link an interface is. Coarser than `netdev`'s type on purpose: this is what the
/// diagnosis and the UI need ("Wi-Fi or cable?").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceKind {
    Ethernet,
    #[serde(rename = "wifi")]
    WiFi,
    Cellular,
    /// VPN and other tunnels (`utun`, `ipsec`, WireGuard, TUN/TAP).
    Tunnel,
    Ppp,
    Bridge,
    Loopback,
    /// AWDL, Wi-Fi Direct and similar peer-to-peer links.
    PeerToPeer,
    Other,
}

impl InterfaceKind {
    pub fn from_netdev(t: netdev::prelude::InterfaceType) -> Self {
        use netdev::prelude::InterfaceType as T;
        match t {
            T::Ethernet
            | T::Ethernet3Megabit
            | T::FastEthernetT
            | T::FastEthernetFx
            | T::GigabitEthernet => InterfaceKind::Ethernet,
            T::Wireless80211 => InterfaceKind::WiFi,
            T::Wwan | T::Wwanpp | T::Wwanpp2 | T::Wman => InterfaceKind::Cellular,
            T::Tunnel => InterfaceKind::Tunnel,
            T::Ppp => InterfaceKind::Ppp,
            T::Bridge => InterfaceKind::Bridge,
            T::Loopback => InterfaceKind::Loopback,
            T::PeerToPeerWireless => InterfaceKind::PeerToPeer,
            _ => InterfaceKind::Other,
        }
    }

    /// Kind from the interface name, for names whose type the OS reports vaguely.
    pub fn from_name(name: &str) -> Option<Self> {
        let starts = |p: &str| {
            name.strip_prefix(p).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit())
            })
        };
        if ["utun", "ipsec", "tun", "tap", "wg", "gif", "stf", "zt"]
            .iter()
            .any(|p| starts(p))
        {
            Some(InterfaceKind::Tunnel)
        } else if starts("ppp") {
            Some(InterfaceKind::Ppp)
        } else if starts("awdl") || starts("llw") {
            Some(InterfaceKind::PeerToPeer)
        } else {
            None
        }
    }
}

/// An IPv4 address with its prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ipv4Net {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
}

/// An IPv6 address with its prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ipv6Net {
    pub address: Ipv6Addr,
    pub prefix_len: u8,
    pub link_local: bool,
}

/// Duplex of a wired link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Duplex {
    Full,
    Half,
}

/// Link parameters (A2). Speeds in bits per second.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Link {
    pub transmit_bps: Option<u64>,
    pub receive_bps: Option<u64>,
    /// macOS, Ethernet only.
    pub duplex: Option<Duplex>,
    /// The media reports an active link (cable plugged in, associated). macOS only.
    pub media_active: Option<bool>,
}

/// One network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interface {
    pub index: u32,
    pub name: String,
    /// The OS's display name (for example "Wi-Fi" or "USB 10/100/1000 LAN").
    pub display_name: Option<String>,
    pub kind: InterfaceKind,
    pub mac: Option<String>,
    pub ipv4: Vec<Ipv4Net>,
    pub ipv6: Vec<Ipv6Net>,
    /// Administratively up.
    pub up: bool,
    /// Up and the driver reports a working link.
    pub running: bool,
    pub mtu: Option<u32>,
    /// Carries the default route.
    pub default: bool,
    pub dhcp_v4: Option<bool>,
    pub link: Link,
}

impl Interface {
    /// Has an address other than IPv6 link-local: usable for traffic beyond the link.
    pub fn has_routable_address(&self) -> bool {
        !self.ipv4.is_empty() || self.ipv6.iter().any(|a| !a.link_local)
    }

    /// The link works: running, and the media (where the OS reports it) is active. On macOS
    /// idle ports (Thunderbolt, `anpi`) are "running" but their media is inactive.
    pub fn link_up(&self) -> bool {
        self.running && self.link.media_active != Some(false)
    }

    /// An interface that carries, or could carry, the connection: not loopback, bridge or
    /// peer-to-peer, and either it has a routable address or it is a physical link that is up
    /// (a cable plugged in without an address is worth showing).
    pub fn is_relevant(&self) -> bool {
        match self.kind {
            InterfaceKind::Loopback | InterfaceKind::PeerToPeer | InterfaceKind::Bridge => false,
            InterfaceKind::Ethernet | InterfaceKind::WiFi | InterfaceKind::Cellular => {
                self.has_routable_address() || self.link_up()
            }
            _ => self.link_up() && self.has_routable_address(),
        }
    }
}

fn is_link_local_v6(a: &Ipv6Addr) -> bool {
    (a.segments()[0] & 0xffc0) == 0xfe80
}

/// Converts one `netdev` interface. `media` is `(ifm_status, ifm_active)` from `SIOCGIFMEDIA`.
pub fn from_netdev(i: &netdev::Interface, media: Option<(i32, i32)>) -> Interface {
    // Tunnel and peer-to-peer names are reliable; the OS reports some of them as Ethernet or
    // Wi-Fi (macOS `llw0`, Linux TAP devices).
    let kind =
        InterfaceKind::from_name(&i.name).unwrap_or_else(|| InterfaceKind::from_netdev(i.if_type));
    let mac = i
        .mac_addr
        .filter(|m| *m != netdev::MacAddr::zero())
        .map(|m| m.to_string());
    let (duplex, media_active) = media.map_or((None, None), |(status, active)| {
        decode_media(status, active)
    });
    Interface {
        index: i.index,
        name: i.name.clone(),
        display_name: i.friendly_name.clone().filter(|n| *n != i.name),
        kind,
        mac,
        ipv4: i
            .ipv4
            .iter()
            .map(|n| Ipv4Net {
                address: n.addr(),
                prefix_len: n.prefix_len(),
            })
            .collect(),
        ipv6: i
            .ipv6
            .iter()
            .map(|n| Ipv6Net {
                address: n.addr(),
                prefix_len: n.prefix_len(),
                link_local: is_link_local_v6(&n.addr()),
            })
            .collect(),
        up: i.is_up(),
        running: i.is_up() && i.is_running(),
        mtu: i.mtu,
        default: i.default,
        dhcp_v4: i.dhcp_v4_enabled,
        link: Link {
            transmit_bps: i.transmit_speed.filter(|s| *s > 0),
            receive_bps: i.receive_speed.filter(|s| *s > 0),
            duplex,
            media_active,
        },
    }
}

const IFM_AVALID: i32 = 0x1;
const IFM_ACTIVE: i32 = 0x2;
const IFM_NMASK: i32 = 0xe0;
const IFM_ETHER: i32 = 0x20;
const IFM_FDX: i32 = 0x0010_0000;
const IFM_HDX: i32 = 0x0020_0000;

/// Decodes `ifm_status` and `ifm_active` (`<net/if_media.h>`) into duplex (Ethernet only) and
/// whether the link is active.
pub fn decode_media(status: i32, active: i32) -> (Option<Duplex>, Option<bool>) {
    let media_active = (status & IFM_AVALID != 0).then_some(status & IFM_ACTIVE != 0);
    let duplex = if active & IFM_NMASK != IFM_ETHER || media_active == Some(false) {
        None
    } else if active & IFM_FDX != 0 {
        Some(Duplex::Full)
    } else if active & IFM_HDX != 0 {
        Some(Duplex::Half)
    } else {
        None
    };
    (duplex, media_active)
}

/// The interface and gateway of the default route. The gateway lists are empty when the route
/// has no next hop, as with many VPN tunnels and PPP links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DefaultRoute {
    pub interface: String,
    pub kind: InterfaceKind,
    pub ipv4_gateways: Vec<Ipv4Addr>,
    pub ipv6_gateways: Vec<Ipv6Addr>,
    /// The gateway's MAC as `netdev` read it from the neighbor (ARP) table. Informational only:
    /// on macOS the table is not reliably visible to the process, so nothing is decided from it
    /// (ADR 005, decision 4).
    pub gateway_mac: Option<String>,
}

/// Reads all interfaces and the default route.
pub fn read() -> (Vec<Interface>, Option<DefaultRoute>, Vec<netdev::Interface>) {
    let raw = netdev::get_interfaces();
    let interfaces: Vec<Interface> = raw.iter().map(|i| from_netdev(i, media_of(i))).collect();
    let default = raw.iter().find(|i| i.default).map(|i| {
        let kind = interfaces
            .iter()
            .find(|x| x.index == i.index)
            .map_or(InterfaceKind::Other, |x| x.kind);
        default_route(&i.name, kind, i.gateway.as_ref())
    });
    (interfaces, default, raw)
}

/// The default route of the interface `netdev` marks as default. `netdev` records a gateway only
/// for routes with a next hop, so a default route without one keeps empty gateway lists instead
/// of disappearing.
pub fn default_route(
    interface: &str,
    kind: InterfaceKind,
    gateway: Option<&netdev::NetworkDevice>,
) -> DefaultRoute {
    DefaultRoute {
        interface: interface.to_owned(),
        kind,
        ipv4_gateways: gateway.map(|g| g.ipv4.clone()).unwrap_or_default(),
        ipv6_gateways: gateway.map(|g| g.ipv6.clone()).unwrap_or_default(),
        gateway_mac: gateway
            .map(|g| g.mac_addr)
            .filter(|m| *m != netdev::MacAddr::zero())
            .map(|m| m.to_string()),
    }
}

#[cfg(target_os = "macos")]
fn media_of(i: &netdev::Interface) -> Option<(i32, i32)> {
    if i.is_loopback() {
        return None;
    }
    super::macos::media(&i.name).ok()
}

#[cfg(not(target_os = "macos"))]
fn media_of(_: &netdev::Interface) -> Option<(i32, i32)> {
    None
}

/// Every address of an interface list, for checks such as "is this our own address".
pub fn all_addresses(interfaces: &[Interface]) -> Vec<IpAddr> {
    interfaces
        .iter()
        .flat_map(|i| {
            i.ipv4
                .iter()
                .map(|a| IpAddr::V4(a.address))
                .chain(i.ipv6.iter().map(|a| IpAddr::V6(a.address)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_from_names() {
        assert_eq!(
            InterfaceKind::from_name("utun3"),
            Some(InterfaceKind::Tunnel)
        );
        assert_eq!(InterfaceKind::from_name("wg0"), Some(InterfaceKind::Tunnel));
        assert_eq!(
            InterfaceKind::from_name("ipsec0"),
            Some(InterfaceKind::Tunnel)
        );
        assert_eq!(InterfaceKind::from_name("ppp0"), Some(InterfaceKind::Ppp));
        assert_eq!(
            InterfaceKind::from_name("awdl0"),
            Some(InterfaceKind::PeerToPeer)
        );
        assert_eq!(
            InterfaceKind::from_name("llw0"),
            Some(InterfaceKind::PeerToPeer)
        );
        assert_eq!(InterfaceKind::from_name("en0"), None);
        // A prefix followed by letters is a different name.
        assert_eq!(InterfaceKind::from_name("tunnelbroker"), None);
        assert_eq!(InterfaceKind::from_name("wlan0"), None);
    }

    #[test]
    fn media_decoding() {
        let ether_1g_fdx = IFM_ETHER | 0x10 | IFM_FDX;
        assert_eq!(
            decode_media(IFM_AVALID | IFM_ACTIVE, ether_1g_fdx),
            (Some(Duplex::Full), Some(true))
        );
        assert_eq!(
            decode_media(IFM_AVALID | IFM_ACTIVE, IFM_ETHER | IFM_HDX),
            (Some(Duplex::Half), Some(true))
        );
        // Cable unplugged: no duplex.
        assert_eq!(decode_media(IFM_AVALID, ether_1g_fdx), (None, Some(false)));
        // Wi-Fi media (IFM_IEEE80211 = 0x80) has no duplex.
        assert_eq!(
            decode_media(IFM_AVALID | IFM_ACTIVE, 0x80),
            (None, Some(true))
        );
        // Status not valid: unknown.
        assert_eq!(decode_media(0, IFM_ETHER), (None, None));
    }

    #[test]
    fn link_local_detection() {
        assert!(is_link_local_v6(&Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0xdb8, 1
        )));
        assert!(is_link_local_v6(&"febf::1".parse().unwrap()));
        assert!(!is_link_local_v6(&"2001:db8::1".parse().unwrap()));
        assert!(!is_link_local_v6(&"fec0::1".parse().unwrap()));
    }

    #[test]
    fn default_route_with_and_without_a_gateway() {
        // A full-tunnel VPN: default route on the tunnel, no next hop.
        let tunnel = default_route("utun4", InterfaceKind::Tunnel, None);
        assert_eq!(tunnel.interface, "utun4");
        assert!(tunnel.ipv4_gateways.is_empty() && tunnel.ipv6_gateways.is_empty());
        assert_eq!(tunnel.gateway_mac, None);

        let gateway = netdev::NetworkDevice {
            mac_addr: netdev::MacAddr::zero(),
            ipv4: vec![Ipv4Addr::new(192, 0, 2, 1)],
            ipv6: vec![],
        };
        let wired = default_route("en8", InterfaceKind::Ethernet, Some(&gateway));
        assert_eq!(wired.ipv4_gateways, [Ipv4Addr::new(192, 0, 2, 1)]);
        // An unresolved MAC (all zero) is reported as missing.
        assert_eq!(wired.gateway_mac, None);
    }

    #[test]
    fn reads_without_panicking() {
        // Real interfaces are never asserted on: runners and machines differ.
        let (interfaces, _, raw) = read();
        assert_eq!(interfaces.len(), raw.len());
    }
}
