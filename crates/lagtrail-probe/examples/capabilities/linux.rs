//! Linux: ICMP datagram ("ping") sockets only see echo replies for their own identifier, so ICMP
//! errors are read from the per-socket error queue instead: `IP_RECVERR` +
//! `recvmsg(MSG_ERRQUEUE)`, which works on ping, UDP and TCP sockets without privileges (the
//! way `tracepath` and `traceroute -M tcpconn` work). The error queue belongs to the probe's
//! own socket, so attribution to the flow is done by the kernel.

use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

use nix::libc;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn, recvmsg, setsockopt, sockopt};
use socket2::{Protocol, SockAddr, Socket, Type};

use crate::packet::{self, ICMP_DEST_UNREACHABLE, ICMP_ECHO_REQUEST, ICMP_TIME_EXCEEDED};
use crate::portable::{bound_socket, recv_some, remaining, tcp_port, udp_port};
use crate::report::Row;
use crate::unix::{effective_uid, icmp_dgram};
use crate::{Ctx, Hop, TCP_PORT, UDP_PORT, ttl_sweep};

pub use crate::unix::icmp_echo;

fn read_trimmed(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|err| format!("unreadable ({err})"))
}

pub fn environment() -> Vec<(&'static str, String)> {
    let distro = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_owned())
        })
        .unwrap_or_else(|| "unknown distribution".into());
    let cap_eff = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .map(|v| v.trim().to_owned())
        })
        .unwrap_or_default();
    vec![
        (
            "OS",
            format!(
                "{distro}, kernel {}",
                read_trimmed("/proc/sys/kernel/osrelease")
            ),
        ),
        ("user", format!("{}, CapEff {cap_eff}", effective_uid())),
        (
            "net.ipv4.ping_group_range",
            read_trimmed("/proc/sys/net/ipv4/ping_group_range").replace('\t', " "),
        ),
    ]
}

/// One entry of the socket error queue.
struct QueuedError {
    origin: u8,
    icmp_type: u8,
    icmp_code: u8,
    errno: u32,
    offender: Option<Ipv4Addr>,
    /// The start of the packet that caused the error, as the kernel returns it.
    payload: Vec<u8>,
}

fn enable_recverr(socket: &Socket) -> io::Result<()> {
    setsockopt(&socket.as_fd(), sockopt::Ipv4RecvErr, &true).map_err(io::Error::from)
}

/// Reads one entry from the error queue without blocking.
fn read_errqueue(socket: &Socket) -> io::Result<Option<QueuedError>> {
    let mut data = [0u8; 512];
    let mut iov = [IoSliceMut::new(&mut data)];
    let mut cmsg = nix::cmsg_space!(libc::sock_extended_err, libc::sockaddr_in);
    let msg = match recvmsg::<SockaddrIn>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT,
    ) {
        Ok(msg) => msg,
        Err(nix::errno::Errno::EAGAIN) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let len = msg.bytes;
    let mut found = None;
    for c in msg.cmsgs().map_err(io::Error::from)? {
        if let ControlMessageOwned::Ipv4RecvErr(ee, addr) = c {
            found = Some(QueuedError {
                origin: ee.ee_origin,
                icmp_type: ee.ee_type,
                icmp_code: ee.ee_code,
                errno: ee.ee_errno,
                offender: addr.map(|a| Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))),
                payload: Vec::new(),
            });
        }
    }
    Ok(found.map(|mut e| {
        e.payload = data[..len.min(data.len())].to_vec();
        e
    }))
}

/// Waits until the socket is readable, writable (`events`) or has a queued error.
fn wait(socket: &Socket, events: PollFlags, deadline: Instant) -> io::Result<PollFlags> {
    let Some(left) = remaining(deadline) else {
        return Ok(PollFlags::empty());
    };
    let ms = u16::try_from(left.as_millis().max(1)).unwrap_or(u16::MAX);
    let mut fds = [PollFd::new(socket.as_fd(), events)];
    poll(&mut fds, PollTimeout::from(ms)).map_err(io::Error::from)?;
    Ok(fds[0].revents().unwrap_or(PollFlags::empty()))
}

fn time_exceeded(e: &QueuedError, how: &str) -> Option<Hop> {
    (e.origin == libc::SO_EE_ORIGIN_ICMP && e.icmp_type == ICMP_TIME_EXCEEDED).then(|| {
        Hop::TimeExceeded {
            router: e.offender.unwrap_or(Ipv4Addr::UNSPECIFIED),
            how: how.into(),
        }
    })
}

fn other_error(e: &QueuedError) -> Hop {
    if e.origin == libc::SO_EE_ORIGIN_ICMP && e.icmp_type == ICMP_DEST_UNREACHABLE {
        return Hop::Reached(format!("ICMP unreachable code {}", e.icmp_code));
    }
    Hop::Unattributed(format!(
        "error queue origin {} type {} code {} errno {}",
        e.origin, e.icmp_type, e.icmp_code, e.errno
    ))
}

/// Polls `socket` until `deadline`, turning queued errors and readiness into a `Hop`.
/// `is_ours` checks the returned start of the offending packet.
fn collect(
    socket: &Socket,
    events: PollFlags,
    deadline: Instant,
    how: &str,
    is_ours: impl Fn(&[u8]) -> bool,
    on_ready: impl Fn(&Socket) -> Option<Hop>,
) -> io::Result<Hop> {
    loop {
        let revents = wait(socket, events, deadline)?;
        if revents.is_empty() {
            return Ok(Hop::Silent);
        }
        if revents.contains(PollFlags::POLLERR)
            && let Some(e) = read_errqueue(socket)?
        {
            if !is_ours(&e.payload) {
                return Ok(Hop::Unattributed(format!(
                    "error queue entry for another packet ({} bytes)",
                    e.payload.len()
                )));
            }
            return Ok(time_exceeded(&e, how).unwrap_or_else(|| other_error(&e)));
        }
        if let Some(hop) = on_ready(socket) {
            return Ok(hop);
        }
        if remaining(deadline).is_none() {
            return Ok(Hop::Silent);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// ICMP echo with a set TTL on a ping socket; Time Exceeded arrives in its error queue,
/// together with the echo request it was for.
pub fn icmp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "icmp-ttl";
    let socket = match icmp_dgram() {
        Ok(s) => s,
        Err(err) => return Row::from_error(ID, "socket(SOCK_DGRAM, IPPROTO_ICMP)", &err),
    };
    if let Err(err) = enable_recverr(&socket) {
        return Row::from_error(ID, "setsockopt(IP_RECVERR)", &err);
    }
    let dst = SockAddr::from(SocketAddrV4::new(ctx.target, 0));
    ttl_sweep(ID, ctx, |ttl, seq| {
        if let Err(err) = socket.set_ttl_v4(u32::from(ttl)) {
            return Hop::Refused(Row::from_error(ID, "setsockopt(IP_TTL)", &err));
        }
        let request = packet::echo_request(ctx.id, seq, b"lagtrail-s02");
        if let Err(err) = socket.send_to(&request, &dst) {
            return Hop::Refused(Row::from_error(ID, "sendto", &err));
        }
        let deadline = Instant::now() + ctx.timeout;
        // The error queue returns the echo request that expired: check its sequence number.
        let result = collect(
            &socket,
            PollFlags::POLLIN,
            deadline,
            "IP_RECVERR error queue of the ping socket",
            |sent| {
                sent.len() >= 8 && sent[0] == ICMP_ECHO_REQUEST && sent[6..8] == seq.to_be_bytes()
            },
            |s| {
                let mut buf = [0u8; 1500];
                let n = recv_some(s, &mut buf).ok()?;
                match packet::parse_icmp(&buf[..n])?.kind {
                    packet::IcmpKind::EchoReply { seq: got, .. } if got == seq => {
                        Some(Hop::Reached("echo reply".into()))
                    }
                    _ => None,
                }
            },
        );
        match result {
            Ok(hop) => hop,
            Err(err) => Hop::Refused(Row::from_error(ID, "poll/recvmsg", &err)),
        }
    })
}

/// UDP from a fixed source port with a set TTL; Time Exceeded arrives in the socket's own
/// error queue.
pub fn udp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "udp-ttl";
    let port = match udp_port(ctx) {
        Ok(p) => p,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SocketAddrV4::new(ctx.target, UDP_PORT);
    ttl_sweep(ID, ctx, |ttl, seq| {
        let probe = (|| -> io::Result<Socket> {
            let socket = bound_socket(Type::DGRAM, Protocol::UDP, port, false)?;
            enable_recverr(&socket)?;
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
        let deadline = Instant::now() + ctx.timeout;
        let hop = collect(
            &socket,
            PollFlags::POLLIN,
            deadline,
            "IP_RECVERR error queue of the UDP socket",
            |sent| sent.len() >= 2 && sent[..2] == ctx.id.wrapping_add(seq).to_be_bytes(),
            |s| {
                let mut buf = [0u8; 512];
                recv_some(s, &mut buf)
                    .ok()
                    .map(|_| Hop::Reached("DNS answer".into()))
            },
        );
        hop.unwrap_or_else(|err| Hop::Refused(Row::from_error(ID, "poll/recvmsg", &err)))
    })
}

/// TCP traceroute: non-blocking `connect()` from a fixed source port with a set TTL and
/// `IP_RECVERR`. With `IP_RECVERR` Linux aborts the connect on Time Exceeded (EHOSTUNREACH)
/// and queues the router's address.
pub fn tcp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "tcp-ttl";
    let port = match tcp_port(ctx) {
        Ok(p) => p,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SocketAddrV4::new(ctx.target, TCP_PORT);
    ttl_sweep(ID, ctx, |ttl, _seq| {
        let probe = (|| -> io::Result<Socket> {
            let socket = bound_socket(Type::STREAM, Protocol::TCP, port, true)?;
            enable_recverr(&socket)?;
            socket.set_ttl_v4(u32::from(ttl))?;
            socket.set_nonblocking(true)?;
            socket.set_linger(Some(Duration::ZERO))?;
            match socket.connect(&SockAddr::from(dst)) {
                Ok(()) => {}
                Err(err) if err.raw_os_error() == Some(libc::EINPROGRESS) => {}
                Err(err) => return Err(err),
            }
            Ok(socket)
        })();
        let socket = match probe {
            Ok(s) => s,
            Err(err) => return Hop::Refused(Row::from_error(ID, "TCP probe", &err)),
        };
        let deadline = Instant::now() + ctx.timeout;
        let hop = collect(
            &socket,
            PollFlags::POLLOUT,
            deadline,
            "IP_RECVERR error queue of the TCP socket",
            |_| true,
            |s| match s.take_error() {
                Ok(Some(err)) if err.raw_os_error() == Some(libc::ECONNREFUSED) => {
                    Some(Hop::Reached("RST".into()))
                }
                Ok(Some(err)) => Some(Hop::Unattributed(format!("connect error: {err}"))),
                _ => s.peer_addr().ok().map(|_| Hop::Reached("connected".into())),
            },
        );
        hop.unwrap_or_else(|err| Hop::Refused(Row::from_error(ID, "poll/recvmsg", &err)))
    })
}
