//! Parsers for the macOS routing messages (`<net/route.h>`, `<net/if.h>`).
//!
//! The bytes come from `sysctl(NET_RT_DUMP2)` (routing table), `sysctl(NET_RT_IFLIST2)`
//! (interface counters) and the `PF_ROUTE` socket (change events). The parsers are pure and use
//! explicit offsets instead of the `libc` structs, so they are unit-tested on every OS with
//! hand-built buffers. The offsets were taken from the macOS 27 SDK headers with `offsetof`; the
//! layouts are part of the kernel ABI (`RTM_VERSION` 5) and have not changed for many releases.
//! Integers are in native byte order (little-endian on every Mac).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const RTM_VERSION: u8 = 5;
pub const RTM_ADD: u8 = 1;
pub const RTM_DELETE: u8 = 2;
pub const RTM_CHANGE: u8 = 3;
pub const RTM_NEWADDR: u8 = 12;
pub const RTM_DELADDR: u8 = 13;
pub const RTM_IFINFO: u8 = 14;
pub const RTM_IFINFO2: u8 = 18;
pub const RTM_GET2: u8 = 20;

pub const RTF_UP: u32 = 0x1;
pub const RTF_GATEWAY: u32 = 0x2;
pub const RTF_HOST: u32 = 0x4;
pub const RTF_REJECT: u32 = 0x8;
pub const RTF_DYNAMIC: u32 = 0x10;
pub const RTF_LLINFO: u32 = 0x400;
pub const RTF_STATIC: u32 = 0x800;
pub const RTF_BLACKHOLE: u32 = 0x1000;
pub const RTF_WASCLONED: u32 = 0x20000;
pub const RTF_IFSCOPE: u32 = 0x100_0000;

pub const RTA_DST: u32 = 0x1;
pub const RTA_GATEWAY: u32 = 0x2;
pub const RTA_NETMASK: u32 = 0x4;
/// Number of `RTA_*` sockaddr slots (`RTAX_MAX`).
const RTAX_MAX: usize = 8;

pub const AF_INET: u8 = 2;
pub const AF_LINK: u8 = 18;
pub const AF_INET6: u8 = 30;

/// `sizeof(struct rt_msghdr2)`; the sockaddrs follow.
pub const RT_MSGHDR2_LEN: usize = 92;
/// `sizeof(struct if_msghdr2)`; a `sockaddr_dl` follows.
pub const IF_MSGHDR2_LEN: usize = 160;
/// Offset of `ifm_data` (`struct if_data64`) in `if_msghdr2`.
const IFM_DATA: usize = 32;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Splits a sysctl or socket buffer into messages (`msglen`, `version`, `type` start each one).
/// Stops at a truncated or zero-length message.
pub fn messages(buf: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = buf;
    std::iter::from_fn(move || {
        let len = usize::from(u16_at(rest, 0)?);
        if len < 4 || len > rest.len() {
            return None;
        }
        let (msg, tail) = rest.split_at(len);
        rest = tail;
        Some((msg[3], msg))
    })
    .filter(|(_, msg)| msg[2] == RTM_VERSION)
}

/// Space a sockaddr takes in a routing message: its length rounded up to 4, and 4 when the
/// length is 0 (`ROUNDUP` in the kernel).
fn sockaddr_space(sa_len: u8) -> usize {
    if sa_len == 0 {
        4
    } else {
        (usize::from(sa_len) + 3) & !3
    }
}

/// One sockaddr as it appears in a routing message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SockAddr {
    Ip(IpAddr),
    /// `sockaddr_dl`: interface index and name (the name may be empty).
    Link {
        index: u16,
        name: String,
    },
    /// A netmask or another sockaddr kept as raw bytes after the 2-byte header.
    Raw(Vec<u8>),
    /// Length 0: an all-zero netmask.
    Empty,
}

fn parse_sockaddr(sa: &[u8]) -> SockAddr {
    let len = usize::from(sa[0]).min(sa.len());
    if len == 0 {
        return SockAddr::Empty;
    }
    let family = sa.get(1).copied().unwrap_or(0);
    match family {
        AF_INET if len >= 8 => {
            let o: [u8; 4] = sa[4..8].try_into().expect("4 bytes");
            SockAddr::Ip(IpAddr::V4(Ipv4Addr::from(o)))
        }
        AF_INET6 if len >= 24 => {
            let mut o: [u8; 16] = sa[8..24].try_into().expect("16 bytes");
            clear_embedded_scope(&mut o);
            SockAddr::Ip(IpAddr::V6(Ipv6Addr::from(o)))
        }
        AF_LINK if len >= 8 => {
            let index = u16_at(sa, 2).unwrap_or(0);
            let nlen = usize::from(sa[5]);
            let name = sa
                .get(8..8 + nlen)
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .unwrap_or_default();
            SockAddr::Link { index, name }
        }
        _ => SockAddr::Raw(sa[2.min(len)..len].to_vec()),
    }
}

/// The kernel stores the scope (interface index) of link-local IPv6 addresses in bytes 2–3 of
/// the address ("embedded scope"). Clears it, so the address compares equal to the one the user
/// sees.
fn clear_embedded_scope(o: &mut [u8; 16]) {
    let link_local_unicast = o[0] == 0xfe && (o[1] & 0xc0) == 0x80;
    let link_local_multicast = o[0] == 0xff && (o[1] & 0x0f) == 0x02;
    if link_local_unicast || link_local_multicast {
        o[2] = 0;
        o[3] = 0;
    }
}

/// The sockaddrs present in `addrs` (bitmask of `RTA_*`), indexed by `RTAX_*`.
fn sockaddrs(mut body: &[u8], addrs: u32) -> [Option<SockAddr>; RTAX_MAX] {
    let mut out: [Option<SockAddr>; RTAX_MAX] = Default::default();
    for (i, slot) in out.iter_mut().enumerate() {
        if addrs & (1 << i) == 0 {
            continue;
        }
        let Some(&sa_len) = body.first() else { break };
        let space = sockaddr_space(sa_len).min(body.len());
        *slot = Some(parse_sockaddr(&body[..space]));
        body = &body[space..];
    }
    out
}

/// Prefix length of a netmask sockaddr for a destination of the given family. The kernel
/// shortens netmasks: missing trailing bytes are zero, and length 0 means `/0`.
fn prefix_len(mask: &SockAddr, v6: bool) -> Option<u8> {
    let bytes: Vec<u8> = match mask {
        SockAddr::Empty => return Some(0),
        // A full-length mask is parsed as an address.
        SockAddr::Ip(IpAddr::V4(a)) => a.octets().to_vec(),
        SockAddr::Ip(IpAddr::V6(a)) => a.octets().to_vec(),
        // Raw bytes start after `sa_len` and `sa_family`; the address starts at offset 4
        // (`sin_addr`) or 8 (`sin6_addr`).
        SockAddr::Raw(raw) => {
            let skip = if v6 { 6 } else { 2 };
            raw.get(skip..).unwrap_or_default().to_vec()
        }
        SockAddr::Link { .. } => return None,
    };
    let max = if v6 { 128 } else { 32 };
    let mut bits = 0u32;
    for b in bytes.iter().take(max / 8) {
        if *b == 0xff {
            bits += 8;
        } else {
            bits += b.leading_ones();
            break;
        }
    }
    u8::try_from(bits).ok()
}

/// Next hop of a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawGateway {
    Address(IpAddr),
    /// Directly connected through the interface with this index (`link#N` in `netstat`).
    Link(u16),
    None,
}

/// One entry of the routing table, before interface names are resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRoute {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub gateway: RawGateway,
    pub interface_index: u16,
    pub flags: u32,
}

/// Parses the output of `sysctl(NET_RT_DUMP2)`. Skips ARP and NDP entries and cloned host
/// routes (`RTF_LLINFO`, `RTF_WASCLONED`): they form the neighbor cache, not the routing table,
/// and the neighbor cache is not used (ADR 005).
pub fn parse_route_dump(buf: &[u8]) -> Vec<RawRoute> {
    messages(buf)
        .filter(|(t, msg)| *t == RTM_GET2 && msg.len() >= RT_MSGHDR2_LEN)
        .filter_map(|(_, msg)| {
            let index = u16_at(msg, 4)?;
            let flags = u32_at(msg, 8)?;
            let addrs = u32_at(msg, 12)?;
            if flags & (RTF_LLINFO | RTF_WASCLONED) != 0 {
                return None;
            }
            let [dst, gw, mask, ..] = sockaddrs(&msg[RT_MSGHDR2_LEN..], addrs);
            let Some(SockAddr::Ip(destination)) = dst else {
                return None;
            };
            let v6 = destination.is_ipv6();
            let full = if v6 { 128 } else { 32 };
            let prefix_len = match mask {
                Some(m) => prefix_len(&m, v6)?,
                None if flags & RTF_HOST != 0 => full,
                // No netmask and not a host route: classful leftovers; treat as host.
                None => full,
            };
            let gateway = match gw {
                Some(SockAddr::Ip(ip)) => RawGateway::Address(ip),
                Some(SockAddr::Link { index, .. }) => RawGateway::Link(index),
                _ => RawGateway::None,
            };
            Some(RawRoute {
                destination,
                prefix_len,
                gateway,
                interface_index: index,
                flags,
            })
        })
        .collect()
}

/// 64-bit counters of one interface (`struct if_data64`, `ifm_snd_drops`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCounters {
    pub index: u16,
    pub name: String,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub collisions: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_drops: u64,
    pub no_proto: u64,
    pub tx_drops: u64,
}

/// Parses the output of `sysctl(NET_RT_IFLIST2)`: one `RTM_IFINFO2` message per interface,
/// followed by its addresses (skipped).
pub fn parse_iflist2(buf: &[u8]) -> Vec<RawCounters> {
    messages(buf)
        .filter(|(t, msg)| *t == RTM_IFINFO2 && msg.len() >= IF_MSGHDR2_LEN)
        .filter_map(|(_, msg)| {
            let index = u16_at(msg, 12)?;
            let tx_drops = u32_at(msg, 24)?;
            let d = IFM_DATA;
            let addrs = u32_at(msg, 4)?;
            // The interface's own `sockaddr_dl` (RTA_IFP) carries its name.
            let name = sockaddrs(&msg[IF_MSGHDR2_LEN..], addrs)
                .into_iter()
                .flatten()
                .find_map(|sa| match sa {
                    SockAddr::Link { name, .. } if !name.is_empty() => Some(name),
                    _ => None,
                })
                .unwrap_or_default();
            Some(RawCounters {
                index,
                name,
                rx_packets: u64_at(msg, d + 24)?,
                rx_errors: u64_at(msg, d + 32)?,
                tx_packets: u64_at(msg, d + 40)?,
                tx_errors: u64_at(msg, d + 48)?,
                collisions: u64_at(msg, d + 56)?,
                rx_bytes: u64_at(msg, d + 64)?,
                tx_bytes: u64_at(msg, d + 72)?,
                rx_drops: u64_at(msg, d + 96)?,
                no_proto: u64_at(msg, d + 104)?,
                tx_drops: u64::from(tx_drops),
            })
        })
        .collect()
}

/// Whether a message read from the `PF_ROUTE` socket may change the connection state: link
/// changes, address changes and route changes. ARP/NDP churn (`RTF_LLINFO`, `RTF_WASCLONED`)
/// and lookups are ignored, so a busy LAN does not keep re-reading the state.
pub fn is_relevant_event(msg: &[u8]) -> bool {
    if msg.len() < 12 || msg[2] != RTM_VERSION {
        return false;
    }
    match msg[3] {
        RTM_IFINFO | RTM_NEWADDR | RTM_DELADDR => true,
        RTM_ADD | RTM_DELETE | RTM_CHANGE => {
            u32_at(msg, 8).is_some_and(|flags| flags & (RTF_LLINFO | RTF_WASCLONED) == 0)
        }
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! Builders for hand-made routing messages (test data only, documentation addresses).

    use super::*;

    pub fn sockaddr_in(ip: [u8; 4]) -> Vec<u8> {
        let mut sa = vec![16, AF_INET, 0, 0];
        sa.extend_from_slice(&ip);
        sa.extend_from_slice(&[0; 8]);
        sa
    }

    pub fn sockaddr_in6(ip: Ipv6Addr) -> Vec<u8> {
        let mut sa = vec![28, AF_INET6, 0, 0, 0, 0, 0, 0];
        sa.extend_from_slice(&ip.octets());
        sa.extend_from_slice(&[0; 4]);
        sa
    }

    /// A shortened netmask as the kernel writes it: `sa_len` covers only the non-zero bytes.
    pub fn short_mask_v4(prefix: u8) -> Vec<u8> {
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        let bytes = mask.to_be_bytes();
        let used = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        if used == 0 {
            return vec![0, 0, 0, 0];
        }
        let mut sa = vec![(4 + used) as u8, 0xff, 0, 0];
        sa.extend_from_slice(&bytes[..used]);
        while sa.len() % 4 != 0 {
            sa.push(0);
        }
        sa
    }

    pub fn sockaddr_dl(index: u16, name: &str) -> Vec<u8> {
        let mut sa = vec![0, AF_LINK];
        sa.extend_from_slice(&index.to_ne_bytes());
        sa.extend_from_slice(&[6, name.len() as u8, 0, 0]);
        sa.extend_from_slice(name.as_bytes());
        while sa.len() < 20 {
            sa.push(0);
        }
        sa[0] = sa.len() as u8;
        while sa.len() % 4 != 0 {
            sa.push(0);
        }
        sa
    }

    fn header(len: usize, kind: u8) -> Vec<u8> {
        let mut msg = vec![0u8; len];
        msg[2] = RTM_VERSION;
        msg[3] = kind;
        msg
    }

    fn finish(mut msg: Vec<u8>) -> Vec<u8> {
        let len = msg.len() as u16;
        msg[0..2].copy_from_slice(&len.to_ne_bytes());
        msg
    }

    pub fn route(index: u16, flags: u32, sockaddrs: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut msg = header(RT_MSGHDR2_LEN, RTM_GET2);
        msg[4..6].copy_from_slice(&index.to_ne_bytes());
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        let addrs = sockaddrs.iter().fold(0, |a, (bit, _)| a | bit);
        msg[12..16].copy_from_slice(&addrs.to_ne_bytes());
        for (_, sa) in sockaddrs {
            msg.extend_from_slice(sa);
        }
        finish(msg)
    }

    pub fn ifinfo2(index: u16, name: &str, counters: [u64; 9], tx_drops: u32) -> Vec<u8> {
        let mut msg = header(IF_MSGHDR2_LEN, RTM_IFINFO2);
        msg[4..8].copy_from_slice(&0x10u32.to_ne_bytes()); // RTA_IFP
        msg[12..14].copy_from_slice(&index.to_ne_bytes());
        msg[24..28].copy_from_slice(&tx_drops.to_ne_bytes());
        let offsets = [24, 32, 40, 48, 56, 64, 72, 96, 104];
        for (value, off) in counters.iter().zip(offsets) {
            let at = IFM_DATA + off;
            msg[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
        msg.extend_from_slice(&sockaddr_dl(index, name));
        finish(msg)
    }

    pub fn event(kind: u8, flags: u32) -> Vec<u8> {
        let mut msg = header(RT_MSGHDR2_LEN, kind);
        msg[8..12].copy_from_slice(&flags.to_ne_bytes());
        finish(msg)
    }

    pub fn newaddr(index: u16) -> Vec<u8> {
        let mut msg = header(20, RTM_NEWADDR);
        msg[12..14].copy_from_slice(&index.to_ne_bytes());
        finish(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_a_routing_table() {
        let mut buf = Vec::new();
        // default via 192.0.2.1 on index 7, and a scoped default on index 4.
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
            RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_IFSCOPE,
            &[
                (RTA_DST, sockaddr_in([0, 0, 0, 0])),
                (RTA_GATEWAY, sockaddr_in([198, 51, 100, 1])),
                (RTA_NETMASK, short_mask_v4(0)),
            ],
        ));
        // 192.0.2.0/24 directly connected (link#7).
        buf.extend(route(
            7,
            RTF_UP,
            &[
                (RTA_DST, sockaddr_in([192, 0, 2, 0])),
                (RTA_GATEWAY, sockaddr_dl(7, "")),
                (RTA_NETMASK, short_mask_v4(24)),
            ],
        ));
        // An ARP entry: skipped.
        buf.extend(route(
            7,
            RTF_UP | RTF_HOST | RTF_LLINFO,
            &[
                (RTA_DST, sockaddr_in([192, 0, 2, 1])),
                (RTA_GATEWAY, sockaddr_dl(7, "")),
            ],
        ));
        // An IPv6 default route through a link-local router with an embedded scope.
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdb8, 1);
        let mut router = link_local.octets();
        router[3] = 7;
        buf.extend(route(
            7,
            RTF_UP | RTF_GATEWAY,
            &[
                (RTA_DST, sockaddr_in6(Ipv6Addr::UNSPECIFIED)),
                (RTA_GATEWAY, sockaddr_in6(Ipv6Addr::from(router))),
                (RTA_NETMASK, vec![0, 0, 0, 0]),
            ],
        ));
        // A host route without a netmask.
        buf.extend(route(
            7,
            RTF_UP | RTF_HOST | RTF_GATEWAY,
            &[
                (RTA_DST, sockaddr_in([203, 0, 113, 7])),
                (RTA_GATEWAY, sockaddr_in([192, 0, 2, 1])),
            ],
        ));

        let routes = parse_route_dump(&buf);
        assert_eq!(routes.len(), 5, "{routes:#?}");
        assert_eq!(routes[0].destination, v4("0.0.0.0"));
        assert_eq!(routes[0].prefix_len, 0);
        assert_eq!(routes[0].gateway, RawGateway::Address(v4("192.0.2.1")));
        assert_eq!(routes[0].interface_index, 7);
        assert_eq!(routes[1].flags & RTF_IFSCOPE, RTF_IFSCOPE);
        assert_eq!(routes[2].prefix_len, 24);
        assert_eq!(routes[2].gateway, RawGateway::Link(7));
        assert_eq!(routes[3].destination, v4("::"));
        assert_eq!(routes[3].prefix_len, 0);
        assert_eq!(
            routes[3].gateway,
            RawGateway::Address(IpAddr::V6(link_local))
        );
        assert_eq!(routes[4].prefix_len, 32);
    }

    #[test]
    fn netmask_shapes() {
        for prefix in [0, 1, 8, 12, 16, 23, 24, 25, 31, 32] {
            let mask = parse_sockaddr(&short_mask_v4(prefix));
            assert_eq!(prefix_len(&mask, false), Some(prefix), "/{prefix}");
        }
        // A full IPv6 /64 mask, parsed as an address.
        let mask = parse_sockaddr(&sockaddr_in6("ffff:ffff:ffff:ffff::".parse().unwrap()));
        assert_eq!(prefix_len(&mask, true), Some(64));
        // A shortened IPv6 /48 mask: 8 header bytes + 6 mask bytes.
        let mut short = vec![
            14, 0xff, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        short.extend([0, 0]);
        assert_eq!(prefix_len(&parse_sockaddr(&short), true), Some(48));
    }

    #[test]
    fn truncated_buffers_do_not_panic() {
        let msg = route(
            7,
            RTF_UP,
            &[
                (RTA_DST, sockaddr_in([192, 0, 2, 0])),
                (RTA_NETMASK, short_mask_v4(24)),
            ],
        );
        for cut in 0..msg.len() {
            let _ = parse_route_dump(&msg[..cut]);
            let _ = parse_iflist2(&msg[..cut]);
        }
        // A message whose sockaddrs claim more than is there.
        let mut bad = msg.clone();
        bad[RT_MSGHDR2_LEN] = 200;
        let _ = parse_route_dump(&bad);
        assert!(parse_route_dump(&[]).is_empty());
    }

    #[test]
    fn parses_interface_counters() {
        let mut buf = ifinfo2(7, "en0", [10, 1, 20, 2, 3, 1000, 2000, 4, 5], 6);
        buf.extend(newaddr(7)); // address messages are skipped
        buf.extend(ifinfo2(1, "lo0", [0; 9], 0));
        let c = parse_iflist2(&buf);
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[0],
            RawCounters {
                index: 7,
                name: "en0".into(),
                rx_packets: 10,
                rx_errors: 1,
                tx_packets: 20,
                tx_errors: 2,
                collisions: 3,
                rx_bytes: 1000,
                tx_bytes: 2000,
                rx_drops: 4,
                no_proto: 5,
                tx_drops: 6,
            }
        );
        assert_eq!(c[1].name, "lo0");
    }

    #[test]
    fn event_filter() {
        assert!(is_relevant_event(&event(RTM_IFINFO, 0)));
        assert!(is_relevant_event(&newaddr(4)));
        assert!(is_relevant_event(&event(RTM_ADD, RTF_UP | RTF_GATEWAY)));
        assert!(is_relevant_event(&event(RTM_DELETE, RTF_UP | RTF_STATIC)));
        // ARP churn and other message types are ignored.
        assert!(!is_relevant_event(&event(RTM_ADD, RTF_UP | RTF_LLINFO)));
        assert!(!is_relevant_event(&event(
            RTM_DELETE,
            RTF_UP | RTF_WASCLONED
        )));
        assert!(!is_relevant_event(&event(RTM_GET2, 0)));
        assert!(!is_relevant_event(&[1, 2, 3]));
    }
}
