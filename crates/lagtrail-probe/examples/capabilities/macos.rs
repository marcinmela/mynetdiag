//! macOS: an unprivileged ICMP datagram socket receives ICMP errors (with the IPv4 header in
//! front) for packets sent from other sockets of the same host, so Time Exceeded for a UDP or
//! TCP probe is matched to the flow by the ports quoted in it.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::Command;
use std::time::Instant;

use socket2::{Protocol, SockAddr, Socket, Type};

use crate::packet::{self, IcmpKind, Quoted};
use crate::portable::{bound_socket, recv_some, tcp_port, udp_port};
use crate::report::Row;
use crate::unix::{effective_uid, icmp_dgram, read_until};
use crate::{Ctx, Hop, TCP_PORT, UDP_PORT, ttl_sweep};

pub use crate::unix::icmp_echo;

pub fn environment() -> Vec<(&'static str, String)> {
    let version = Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|err| format!("unknown ({err})"));
    vec![
        ("OS", format!("macOS {version}")),
        ("user", effective_uid()),
    ]
}

fn quoted_dst(msg: &packet::Received) -> Option<Ipv4Addr> {
    let quoted = match msg.kind {
        IcmpKind::TimeExceeded(q) | IcmpKind::Unreachable { quoted: q, .. } => q,
        _ => return None,
    };
    Some(match quoted {
        Quoted::Udp { dst, .. } | Quoted::Tcp { dst, .. } => *dst.ip(),
        Quoted::IcmpEcho { dst, .. } | Quoted::Other { dst, .. } => dst,
    })
}

fn describe_other(msg: &packet::Received) -> String {
    format!("{:?}", msg.kind)
}

/// ICMP echo with a set TTL; the Time Exceeded quotes our identifier and sequence number.
pub fn icmp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "icmp-ttl";
    let socket = match icmp_dgram() {
        Ok(s) => s,
        Err(err) => return Row::from_error(ID, "socket(SOCK_DGRAM, IPPROTO_ICMP)", &err),
    };
    let dst = SockAddr::from(SocketAddrV4::new(ctx.target, 0));
    ttl_sweep(ID, ctx, |ttl, seq| {
        if let Err(err) = socket.set_ttl_v4(u32::from(ttl)) {
            return Hop::Refused(Row::from_error(ID, "setsockopt(IP_TTL)", &err));
        }
        let sent = Instant::now();
        let request = packet::echo_request(ctx.id, seq, b"lagtrail-s02");
        if let Err(err) = socket.send_to(&request, &dst) {
            return Hop::Refused(Row::from_error(ID, "sendto", &err));
        }
        let got = read_until(&socket, sent + ctx.timeout, |msg| match msg.kind {
            IcmpKind::TimeExceeded(Quoted::IcmpEcho { dst, id, seq: s })
                if dst == ctx.target && id == ctx.id && s == seq =>
            {
                msg.from.map(|router| Hop::TimeExceeded {
                    router,
                    how: "quoted ICMP id/seq".into(),
                })
            }
            IcmpKind::EchoReply { id, seq: s } if id == ctx.id && s == seq => {
                Some(Hop::Reached("echo reply".into()))
            }
            _ => None,
        });
        finish(ID, ctx.target, got)
    })
}

/// Turns the result of `read_until` into a `Hop`. The ICMP socket also sees ICMP for other
/// sockets of the host: only rejected errors about packets to our target count as
/// unattributed, the rest is ignored as unrelated traffic.
fn finish(
    id: &'static str,
    target: Ipv4Addr,
    got: io::Result<Result<Hop, Vec<packet::Received>>>,
) -> Hop {
    match got {
        Ok(Ok(hop)) => hop,
        Ok(Err(rejected)) => rejected
            .iter()
            .find(|m| quoted_dst(m) == Some(target))
            .map_or(Hop::Silent, |m| Hop::Unattributed(describe_other(m))),
        Err(err) => Hop::Refused(Row::from_error(id, "recv on ICMP socket", &err)),
    }
}

/// UDP from a fixed source port with a set TTL; Time Exceeded is read from an ICMP socket.
pub fn udp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "udp-ttl";
    let listener = match icmp_dgram() {
        Ok(s) => s,
        Err(err) => return Row::from_error(ID, "socket(SOCK_DGRAM, IPPROTO_ICMP)", &err),
    };
    let port = match udp_port(ctx) {
        Ok(p) => p,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SocketAddrV4::new(ctx.target, UDP_PORT);
    ttl_sweep(ID, ctx, |ttl, seq| {
        let probe = (|| -> io::Result<Socket> {
            let socket = bound_socket(Type::DGRAM, Protocol::UDP, port, false)?;
            socket.connect(&SockAddr::from(dst))?;
            socket.set_ttl_v4(u32::from(ttl))?;
            socket.set_nonblocking(true)?;
            socket.send(&packet::dns_query(ctx.id.wrapping_add(seq)))?;
            Ok(socket)
        })();
        let socket = match probe {
            Ok(s) => s,
            Err(err) => return Hop::Refused(Row::from_error(ID, "UDP probe", &err)),
        };
        let sent = Instant::now();
        let got = read_until(&listener, sent + ctx.timeout, |msg| {
            let mut buf = [0u8; 512];
            if recv_some(&socket, &mut buf).is_ok() {
                return Some(Hop::Reached("DNS answer".into()));
            }
            match msg.kind {
                IcmpKind::TimeExceeded(Quoted::Udp { src, dst: d })
                    if src.port() == port && d == dst =>
                {
                    msg.from.map(|router| Hop::TimeExceeded {
                        router,
                        how: "quoted UDP ports on an ICMP socket".into(),
                    })
                }
                _ => None,
            }
        });
        match finish(ID, ctx.target, got) {
            Hop::Silent if has_answer(&socket) => Hop::Reached("DNS answer".into()),
            hop => hop,
        }
    })
}

fn has_answer(socket: &Socket) -> bool {
    let mut buf = [0u8; 512];
    recv_some(socket, &mut buf).is_ok()
}

/// TCP traceroute: a non-blocking `connect()` from a fixed source port with a set TTL. The
/// Time Exceeded for the SYN quotes both ports; macOS treats it as a soft error and keeps
/// retrying the SYN, so the connect itself only times out.
pub fn tcp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "tcp-ttl";
    let listener = match icmp_dgram() {
        Ok(s) => s,
        Err(err) => return Row::from_error(ID, "socket(SOCK_DGRAM, IPPROTO_ICMP)", &err),
    };
    let port = match tcp_port(ctx) {
        Ok(p) => p,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SocketAddrV4::new(ctx.target, TCP_PORT);
    ttl_sweep(ID, ctx, |ttl, _seq| {
        let probe = (|| -> io::Result<Socket> {
            let socket = bound_socket(Type::STREAM, Protocol::TCP, port, true)?;
            socket.set_ttl_v4(u32::from(ttl))?;
            socket.set_nonblocking(true)?;
            socket.set_linger(Some(std::time::Duration::ZERO))?;
            match socket.connect(&SockAddr::from(dst)) {
                Ok(()) => {}
                Err(err) if err.raw_os_error() == Some(nix::libc::EINPROGRESS) => {}
                Err(err) => return Err(err),
            }
            Ok(socket)
        })();
        let socket = match probe {
            Ok(s) => s,
            Err(err) => return Hop::Refused(Row::from_error(ID, "TCP probe", &err)),
        };
        let sent = Instant::now();
        let got = read_until(&listener, sent + ctx.timeout, |msg| {
            if let Some(reached) = tcp_reached(&socket) {
                return Some(reached);
            }
            match msg.kind {
                IcmpKind::TimeExceeded(Quoted::Tcp { src, dst: d })
                    if src.port() == port && d == dst =>
                {
                    msg.from.map(|router| Hop::TimeExceeded {
                        router,
                        how: "quoted TCP ports on an ICMP socket".into(),
                    })
                }
                _ => None,
            }
        });
        match finish(ID, ctx.target, got) {
            Hop::Silent => tcp_reached(&socket).unwrap_or(Hop::Silent),
            hop => hop,
        }
    })
}

/// `Some` once the connection was established or refused by the target.
fn tcp_reached(socket: &Socket) -> Option<Hop> {
    match socket.take_error() {
        Ok(Some(err)) if err.raw_os_error() == Some(nix::libc::ECONNREFUSED) => {
            return Some(Hop::Reached("RST".into()));
        }
        _ => {}
    }
    socket
        .peer_addr()
        .ok()
        .map(|_| Hop::Reached("connected".into()))
}
