//! Routing table (DESIGN §7 A1): which interface and gateway each destination uses, scoped
//! default routes of other active interfaces, VPN routes.
//!
//! macOS: `sysctl(NET_RT_DUMP2)`, parsed by [`super::rtmsg`]. Windows and Linux: not
//! implemented (S23, S24); the default route comes from `netdev` on every OS.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::Serialize;

use super::rtmsg::{
    self, RTF_BLACKHOLE, RTF_DYNAMIC, RTF_GATEWAY, RTF_HOST, RTF_IFSCOPE, RTF_REJECT, RTF_STATIC,
    RawGateway, RawRoute,
};

/// Next hop of a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "value")]
pub enum NextHop {
    Address(IpAddr),
    /// Directly connected through the route's interface.
    Link,
    None,
}

/// One route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub next_hop: NextHop,
    pub interface: Option<String>,
    /// A default route (`0.0.0.0/0` or `::/0`).
    pub default: bool,
    /// Bound to its interface (`RTF_IFSCOPE`): used only for traffic bound to that interface.
    /// Every active interface on macOS has a scoped default route.
    pub scoped: bool,
    pub host: bool,
    pub static_route: bool,
    /// Created by a redirect (`RTF_DYNAMIC`).
    pub dynamic: bool,
    /// Rejects (`RTF_REJECT`) or silently drops (`RTF_BLACKHOLE`) traffic.
    pub reject: bool,
}

/// Turns parsed entries into routes, resolving interface indexes with `names`.
pub fn from_raw(raw: Vec<RawRoute>, names: &HashMap<u32, String>) -> Vec<Route> {
    raw.into_iter()
        .map(|r| {
            let interface = names.get(&u32::from(r.interface_index)).cloned();
            Route {
                default: r.prefix_len == 0 && r.destination.is_unspecified(),
                scoped: r.flags & RTF_IFSCOPE != 0,
                host: r.flags & RTF_HOST != 0,
                static_route: r.flags & RTF_STATIC != 0,
                dynamic: r.flags & RTF_DYNAMIC != 0,
                reject: r.flags & (RTF_REJECT | RTF_BLACKHOLE) != 0,
                next_hop: match r.gateway {
                    RawGateway::Address(ip)
                        if r.flags & RTF_GATEWAY != 0 || !ip.is_unspecified() =>
                    {
                        NextHop::Address(ip)
                    }
                    RawGateway::Address(_) | RawGateway::None => NextHop::None,
                    RawGateway::Link(_) => NextHop::Link,
                },
                destination: r.destination,
                prefix_len: r.prefix_len,
                interface,
            }
        })
        .collect()
}

/// Reads the routing table (macOS).
#[cfg(target_os = "macos")]
pub fn read(names: &HashMap<u32, String>) -> Result<Vec<Route>, String> {
    let buf = super::macos::route_dump().map_err(|e| format!("sysctl NET_RT_DUMP2: {e}"))?;
    Ok(from_raw(rtmsg::parse_route_dump(&buf), names))
}

/// Parses a dump without an OS (used by tests on every OS).
pub fn parse(buf: &[u8], names: &HashMap<u32, String>) -> Vec<Route> {
    from_raw(rtmsg::parse_route_dump(buf), names)
}

/// Unscoped default routes, in table order: the ones the system uses for ordinary traffic.
pub fn primary_defaults(routes: &[Route]) -> impl Iterator<Item = &Route> {
    routes
        .iter()
        .filter(|r| r.default && !r.scoped && !r.reject)
}

#[cfg(test)]
mod tests {
    use super::super::rtmsg::build::*;
    use super::super::rtmsg::{RTA_DST, RTA_GATEWAY, RTA_NETMASK, RTF_UP};
    use super::*;

    #[test]
    fn routes_with_names_and_flags() {
        let mut buf = Vec::new();
        buf.extend(route(
            7,
            RTF_UP | RTF_GATEWAY | RTF_STATIC,
            &[
                (RTA_DST, sockaddr_in([0, 0, 0, 0])),
                (RTA_GATEWAY, sockaddr_in([192, 0, 2, 1])),
                (RTA_NETMASK, short_mask_v4(0)),
            ],
        ));
        buf.extend(route(
            4,
            RTF_UP | RTF_GATEWAY | RTF_IFSCOPE,
            &[
                (RTA_DST, sockaddr_in([0, 0, 0, 0])),
                (RTA_GATEWAY, sockaddr_in([198, 51, 100, 1])),
                (RTA_NETMASK, short_mask_v4(0)),
            ],
        ));
        buf.extend(route(
            7,
            RTF_UP,
            &[
                (RTA_DST, sockaddr_in([192, 0, 2, 0])),
                (RTA_GATEWAY, sockaddr_dl(7, "")),
                (RTA_NETMASK, short_mask_v4(24)),
            ],
        ));
        buf.extend(route(
            9,
            RTF_UP | RTF_REJECT | RTF_HOST,
            &[(RTA_DST, sockaddr_in([203, 0, 113, 9]))],
        ));
        let names = HashMap::from([(7, "en0".to_string()), (4, "en1".to_string())]);
        let routes = parse(&buf, &names);
        assert_eq!(routes.len(), 4);

        assert!(routes[0].default && !routes[0].scoped && routes[0].static_route);
        assert_eq!(routes[0].interface.as_deref(), Some("en0"));
        assert_eq!(
            routes[0].next_hop,
            NextHop::Address("192.0.2.1".parse().unwrap())
        );
        assert!(routes[1].default && routes[1].scoped);
        assert_eq!(routes[2].next_hop, NextHop::Link);
        assert!(!routes[2].default);
        assert!(routes[3].reject && routes[3].host);
        assert_eq!(routes[3].interface, None, "unknown index");
        assert_eq!(routes[3].next_hop, NextHop::None);

        let primary: Vec<_> = primary_defaults(&routes).collect();
        assert_eq!(primary.len(), 1);
        assert_eq!(primary[0].interface.as_deref(), Some("en0"));
    }
}
