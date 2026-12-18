//! Building ICMP echo requests and DNS queries, and parsing the ICMP messages that come back.
//!
//! An ICMP error (Time Exceeded, Destination Unreachable) quotes the IPv4 header and the first
//! 8 bytes of the packet that caused it. For UDP and TCP those 8 bytes hold the source and
//! destination ports, which is what lets a probe attribute a hop's answer to one flow.
//!
//! Written for the S02 spike (`examples/capabilities`) and moved here in S05, so that the
//! probes and the spike share one parser. [`dns_query`] stays for the spike; the DNS probe
//! builds its queries with `hickory-proto`.

use std::net::{Ipv4Addr, SocketAddrV4};

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_DEST_UNREACHABLE: u8 = 3;
pub const ICMP_ECHO_REQUEST: u8 = 8;
pub const ICMP_TIME_EXCEEDED: u8 = 11;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// The Internet checksum (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = match chunk {
            [hi, lo] => u16::from_be_bytes([*hi, *lo]),
            [hi] => u16::from_be_bytes([*hi, 0]),
            _ => unreachable!(),
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP echo request (type 8) with a valid checksum.
pub fn echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![ICMP_ECHO_REQUEST, 0, 0, 0];
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(payload);
    let sum = checksum(&packet);
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// A minimal DNS query for `example.com. IN A` with recursion desired.
pub fn dns_query(id: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(29);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in ["example", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

/// The start of the packet quoted inside an ICMP error message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quoted {
    Udp {
        src: SocketAddrV4,
        dst: SocketAddrV4,
    },
    Tcp {
        src: SocketAddrV4,
        dst: SocketAddrV4,
    },
    IcmpEcho {
        dst: Ipv4Addr,
        id: u16,
        seq: u16,
    },
    Other {
        protocol: u8,
        dst: Ipv4Addr,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpKind {
    EchoReply { id: u16, seq: u16 },
    TimeExceeded(Quoted),
    Unreachable { code: u8, quoted: Quoted },
    Other { icmp_type: u8 },
}

/// One ICMP message read from an ICMP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// The sender, if the socket delivered the IPv4 header (macOS does, Linux ping sockets do not).
    pub from: Option<Ipv4Addr>,
    pub kind: IcmpKind,
}

fn ipv4_at(buf: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(buf[at], buf[at + 1], buf[at + 2], buf[at + 3])
}

fn u16_at(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

/// Length of the IPv4 header at the start of `buf`, if `buf` starts with one.
fn ipv4_header_len(buf: &[u8]) -> Option<usize> {
    let first = *buf.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let len = usize::from(first & 0x0f) * 4;
    (len >= 20 && buf.len() >= len).then_some(len)
}

/// Parses the IPv4 header + first 8 bytes quoted in an ICMP error.
fn parse_quoted(inner: &[u8]) -> Option<Quoted> {
    let hlen = ipv4_header_len(inner)?;
    let l4 = inner.get(hlen..hlen + 8)?;
    let protocol = inner[9];
    let src_ip = ipv4_at(inner, 12);
    let dst_ip = ipv4_at(inner, 16);
    let ports = || {
        (
            SocketAddrV4::new(src_ip, u16_at(l4, 0)),
            SocketAddrV4::new(dst_ip, u16_at(l4, 2)),
        )
    };
    Some(match protocol {
        PROTO_UDP => {
            let (src, dst) = ports();
            Quoted::Udp { src, dst }
        }
        PROTO_TCP => {
            let (src, dst) = ports();
            Quoted::Tcp { src, dst }
        }
        PROTO_ICMP if l4[0] == ICMP_ECHO_REQUEST => Quoted::IcmpEcho {
            dst: dst_ip,
            id: u16_at(l4, 4),
            seq: u16_at(l4, 6),
        },
        _ => Quoted::Other {
            protocol,
            dst: dst_ip,
        },
    })
}

/// Parses an ICMP message as an ICMP socket delivers it: with a leading IPv4 header (macOS) or
/// without one (Linux ping sockets). Returns `None` for truncated or malformed input.
pub fn parse_icmp(buf: &[u8]) -> Option<Received> {
    let (from, icmp) = match ipv4_header_len(buf) {
        Some(hlen) => (Some(ipv4_at(buf, 12)), &buf[hlen..]),
        None => (None, buf),
    };
    let header = icmp.get(..8)?;
    let kind = match header[0] {
        ICMP_ECHO_REPLY => IcmpKind::EchoReply {
            id: u16_at(header, 4),
            seq: u16_at(header, 6),
        },
        ICMP_TIME_EXCEEDED => IcmpKind::TimeExceeded(parse_quoted(&icmp[8..])?),
        ICMP_DEST_UNREACHABLE => IcmpKind::Unreachable {
            code: header[1],
            quoted: parse_quoted(&icmp[8..])?,
        },
        icmp_type => IcmpKind::Other { icmp_type },
    };
    Some(Received { from, kind })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const TARGET: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 53);

    fn ipv4_header(protocol: u8, src: Ipv4Addr, dst: Ipv4Addr, ttl: u8) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, ttl, protocol, 0, 0];
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h
    }

    fn icmp_error(icmp_type: u8, code: u8, quoted_proto: u8, l4: [u8; 8]) -> Vec<u8> {
        let mut msg = vec![icmp_type, code, 0, 0, 0, 0, 0, 0];
        msg.extend(ipv4_header(quoted_proto, HOST, TARGET, 1));
        msg.extend_from_slice(&l4);
        msg
    }

    #[test]
    fn checksum_of_echo_request_verifies_to_zero() {
        let packet = echo_request(0x1234, 7, b"lagtrail");
        assert_eq!(checksum(&packet), 0);
        assert_eq!(&packet[..2], &[ICMP_ECHO_REQUEST, 0]);
        assert_eq!(&packet[4..8], &[0x12, 0x34, 0, 7]);
    }

    #[test]
    fn checksum_handles_odd_length() {
        // RFC 1071 example words 0x0001 0xf203 0xf4f5 0xf6f7 sum to 0xddf2 (complement 0x220d).
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        assert_eq!(checksum(&[0xff]), !0xff00);
    }

    #[test]
    fn dns_query_is_well_formed() {
        let q = dns_query(0xabcd);
        assert_eq!(q.len(), 29);
        assert_eq!(&q[..2], &[0xab, 0xcd]);
        assert_eq!(&q[12..20], b"\x07example");
    }

    #[test]
    fn time_exceeded_for_udp_without_ip_header() {
        let msg = icmp_error(
            ICMP_TIME_EXCEEDED,
            0,
            PROTO_UDP,
            [0x8a, 0x2b, 0, 53, 0, 37, 0, 0],
        );
        let parsed = parse_icmp(&msg).unwrap();
        assert_eq!(parsed.from, None);
        assert_eq!(
            parsed.kind,
            IcmpKind::TimeExceeded(Quoted::Udp {
                src: SocketAddrV4::new(HOST, 0x8a2b),
                dst: SocketAddrV4::new(TARGET, 53),
            })
        );
    }

    #[test]
    fn time_exceeded_for_tcp_with_ip_header() {
        let mut packet = ipv4_header(PROTO_ICMP, ROUTER, HOST, 64);
        packet.extend(icmp_error(
            ICMP_TIME_EXCEEDED,
            0,
            PROTO_TCP,
            [0x8a, 0x2c, 0x01, 0xbb, 1, 2, 3, 4],
        ));
        let parsed = parse_icmp(&packet).unwrap();
        assert_eq!(parsed.from, Some(ROUTER));
        assert_eq!(
            parsed.kind,
            IcmpKind::TimeExceeded(Quoted::Tcp {
                src: SocketAddrV4::new(HOST, 0x8a2c),
                dst: SocketAddrV4::new(TARGET, 443),
            })
        );
    }

    #[test]
    fn time_exceeded_for_icmp_echo() {
        let msg = icmp_error(
            ICMP_TIME_EXCEEDED,
            0,
            PROTO_ICMP,
            [ICMP_ECHO_REQUEST, 0, 0, 0, 0x12, 0x34, 0, 9],
        );
        assert_eq!(
            parse_icmp(&msg).unwrap().kind,
            IcmpKind::TimeExceeded(Quoted::IcmpEcho {
                dst: TARGET,
                id: 0x1234,
                seq: 9
            })
        );
    }

    #[test]
    fn port_unreachable_keeps_code() {
        let msg = icmp_error(
            ICMP_DEST_UNREACHABLE,
            3,
            PROTO_UDP,
            [0, 1, 0, 53, 0, 0, 0, 0],
        );
        assert!(matches!(
            parse_icmp(&msg).unwrap().kind,
            IcmpKind::Unreachable { code: 3, .. }
        ));
    }

    #[test]
    fn echo_reply_with_and_without_ip_header() {
        let reply = [ICMP_ECHO_REPLY, 0, 0, 0, 0xbe, 0xef, 0, 1];
        assert_eq!(
            parse_icmp(&reply).unwrap().kind,
            IcmpKind::EchoReply { id: 0xbeef, seq: 1 }
        );
        let mut with_header = ipv4_header(PROTO_ICMP, TARGET, HOST, 57);
        with_header.extend_from_slice(&reply);
        assert_eq!(parse_icmp(&with_header).unwrap().from, Some(TARGET));
    }

    #[test]
    fn truncated_input_is_rejected() {
        assert_eq!(parse_icmp(&[]), None);
        assert_eq!(parse_icmp(&[ICMP_ECHO_REPLY, 0, 0]), None);
        let msg = icmp_error(ICMP_TIME_EXCEEDED, 0, PROTO_UDP, [0; 8]);
        assert_eq!(parse_icmp(&msg[..msg.len() - 1]), None);
    }
}
