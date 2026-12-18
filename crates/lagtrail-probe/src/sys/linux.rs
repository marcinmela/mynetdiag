//! Linux (ADR 004): ICMP echo through an unprivileged **ping socket** (`SOCK_DGRAM` /
//! `IPPROTO_ICMP`), one per probe; it is refused with EACCES when the user's group is outside
//! `net.ipv4.ping_group_range`, which the probe reports as `blocked(icmp_socket)`. ICMP errors
//! for every probe socket (ping, UDP, TCP) come from its own **`IP_RECVERR` error queue**, so
//! the kernel does the attribution; no privileges are needed.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::sync::atomic::{AtomicU16, Ordering};

use nix::libc;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
};
use socket2::{Domain, Protocol as SockProtocol, SockAddr, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, sleep_until};

use super::UdpEvent;
use crate::packet::{self, IcmpKind};
use crate::probes::{Ctx, Outcome, Timeline};
use crate::result::{Attribution, IcmpReport, Permission, ProbeStatus, Reply};

pub(crate) const ICMP_ECHO: bool = true;
pub(crate) const TCP_CONNECT_INTEREST: Interest = Interest::WRITABLE.add(Interest::ERROR);

pub(crate) use super::no_icmp_watch as icmp_watch;

/// Linux needs no per-prober state.
#[derive(Default)]
pub(crate) struct Shared;

/// One entry of a socket's error queue.
#[derive(Debug)]
struct QueuedError {
    origin: u8,
    errno: u32,
    report: IcmpReport,
    /// The start of the packet that caused the error.
    payload: Vec<u8>,
}

fn enable_recverr(socket: &impl AsFd, target: IpAddr) -> io::Result<()> {
    match target {
        IpAddr::V4(_) => setsockopt(socket, sockopt::Ipv4RecvErr, &true),
        IpAddr::V6(_) => setsockopt(socket, sockopt::Ipv6RecvErr, &true),
    }
    .map_err(io::Error::from)
}

/// ICMPv6 error type/code in ICMPv4 numbering, so that one mapping to `ErrorCode` serves both.
fn v6_as_v4(icmp_type: u8, code: u8) -> (u8, u8) {
    const V6_DEST_UNREACHABLE: u8 = 1;
    const V6_TIME_EXCEEDED: u8 = 3;
    match (icmp_type, code) {
        (V6_TIME_EXCEEDED, _) => (packet::ICMP_TIME_EXCEEDED, 0),
        (V6_DEST_UNREACHABLE, 0) => (packet::ICMP_DEST_UNREACHABLE, 0),
        (V6_DEST_UNREACHABLE, 1) => (packet::ICMP_DEST_UNREACHABLE, 13),
        (V6_DEST_UNREACHABLE, 3) => (packet::ICMP_DEST_UNREACHABLE, 1),
        (V6_DEST_UNREACHABLE, 4) => (packet::ICMP_DEST_UNREACHABLE, 3),
        (t, c) => (t, c),
    }
}

/// Reads one entry from the error queue without blocking (`WouldBlock` when empty).
fn read_errqueue(fd: RawFd) -> io::Result<QueuedError> {
    let mut data = [0u8; 512];
    let mut iov = [IoSliceMut::new(&mut data)];
    let mut cmsg = nix::cmsg_space!(libc::sock_extended_err, libc::sockaddr_in6);
    let msg = recvmsg::<SockaddrStorage>(
        fd,
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT,
    )
    .map_err(io::Error::from)?;
    let len = msg.bytes;
    let mut found = None;
    for c in msg.cmsgs().map_err(io::Error::from)? {
        let (ee, from, v6) = match c {
            ControlMessageOwned::Ipv4RecvErr(ee, addr) => (
                ee,
                addr.map(|a| IpAddr::V4(u32::from_be(a.sin_addr.s_addr).into())),
                false,
            ),
            ControlMessageOwned::Ipv6RecvErr(ee, addr) => (
                ee,
                addr.map(|a| IpAddr::V6(a.sin6_addr.s6_addr.into())),
                true,
            ),
            _ => continue,
        };
        let (icmp_type, code) = if v6 {
            v6_as_v4(ee.ee_type, ee.ee_code)
        } else {
            (ee.ee_type, ee.ee_code)
        };
        found = Some(QueuedError {
            origin: ee.ee_origin,
            errno: ee.ee_errno,
            report: IcmpReport {
                from,
                icmp_type,
                code,
                via: Attribution::ErrorQueue,
            },
            payload: Vec::new(),
        });
    }
    let mut entry = found.ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))?;
    entry.payload = data[..len.min(data.len())].to_vec();
    Ok(entry)
}

fn is_icmp(entry: &QueuedError) -> bool {
    entry.origin == libc::SO_EE_ORIGIN_ICMP || entry.origin == libc::SO_EE_ORIGIN_ICMP6
}

pub(crate) fn prepare_udp(socket: &Socket, target: IpAddr) -> io::Result<()> {
    enable_recverr(socket, target)
}

pub(crate) fn prepare_tcp(socket: &Socket, target: IpAddr) -> io::Result<()> {
    enable_recverr(socket, target)
}

/// Waits for a datagram or an error-queue entry.
pub(crate) async fn udp_recv(socket: &UdpSocket, buf: &mut [u8]) -> UdpEvent {
    loop {
        let ready = match socket.ready(Interest::READABLE | Interest::ERROR).await {
            Ok(ready) => ready,
            Err(err) => return UdpEvent::Error(err),
        };
        if ready.is_error() {
            match socket.try_io(Interest::ERROR, || read_errqueue(socket.as_raw_fd())) {
                Ok(entry) if is_icmp(&entry) => {
                    return UdpEvent::Icmp {
                        report: entry.report,
                        quoted: entry.payload,
                    };
                }
                Ok(entry) => {
                    return UdpEvent::Error(io::Error::from_raw_os_error(entry.errno as i32));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return UdpEvent::Error(err),
            }
        }
        if ready.is_readable() {
            match socket.try_recv(buf) {
                Ok(n) => return UdpEvent::Data(n),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return UdpEvent::Error(err),
            }
        }
    }
}

/// After a failed connect: the ICMP error behind it (EHOSTUNREACH for Time Exceeded).
pub(crate) fn tcp_icmp_error(stream: &TcpStream, _err: &io::Error) -> Option<IcmpReport> {
    read_errqueue(stream.as_raw_fd())
        .ok()
        .filter(is_icmp)
        .map(|entry| entry.report)
}

/// Opens the ping socket for a probe. EACCES/EPERM here means ping sockets are not allowed
/// for this user (`ping_group_range`).
fn ping_socket(ctx: &Ctx<'_>) -> Result<Socket, ProbeStatus> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProtocol::ICMPV4)).map_err(
        |err| match err.raw_os_error() {
            Some(libc::EACCES | libc::EPERM) => ProbeStatus::Blocked(Permission::IcmpSocket),
            _ => crate::net::classify(&err, false),
        },
    )?;
    let setup = || -> io::Result<()> {
        socket.set_nonblocking(true)?;
        enable_recverr(&socket, ctx.spec.target)?;
        if let Some(id) = ctx.spec.source_port {
            // The "port" of a ping socket is the echo identifier.
            socket.bind(&SockAddr::from(SocketAddrV4::new(0.into(), id)))?;
        }
        if let Some(ttl) = ctx.spec.ttl {
            socket.set_ttl_v4(u32::from(ttl))?;
        }
        Ok(())
    };
    setup().map_err(|err| crate::net::classify(&err, false))?;
    Ok(socket)
}

/// Sequence numbers are unique per process, so a late reply to an earlier probe with the
/// same identifier is recognised.
static NEXT_SEQ: AtomicU16 = AtomicU16::new(0);

pub(crate) async fn icmp_echo(ctx: &Ctx<'_>, payload: &[u8]) -> Outcome {
    let IpAddr::V4(dst) = ctx.spec.target else {
        return Outcome::skipped(crate::result::Feature::IcmpV6Echo);
    };
    let socket = match ping_socket(ctx) {
        Ok(socket) => socket,
        Err(status) => return Outcome::failed(status),
    };
    // `tokio`'s `UdpSocket` only registers the descriptor and issues plain datagram calls,
    // which is all a ping socket needs; it keeps this module free of `unsafe` (ADR 004).
    let socket = match UdpSocket::from_std(socket.into()) {
        Ok(socket) => socket,
        Err(err) => return Outcome::local_error(&err, false),
    };
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    // The kernel replaces the identifier with the socket's.
    let request = packet::echo_request(0, seq, payload);
    let tl = Timeline::starting_now(ctx.spec);
    if let Err(err) = socket.send_to(&request, SocketAddrV4::new(dst, 0)).await {
        return Outcome::local_error(&err, false);
    }
    let local = socket.local_addr().ok();
    let mut stale: u16 = 0;
    let mut buf = vec![0u8; 2048];
    let outcome = loop {
        let ready = tokio::select! {
            ready = socket.ready(Interest::READABLE | Interest::ERROR) => match ready {
                Ok(ready) => ready,
                Err(err) => break Outcome::local_error(&err, false),
            },
            () = sleep_until(tl.hard_at) => break Outcome::timeout(),
        };
        let at = Instant::now();
        if ready.is_error() {
            match socket.try_io(Interest::ERROR, || read_errqueue(socket.as_raw_fd())) {
                Ok(entry) if is_icmp(&entry) => {
                    // The queue returns the echo request that failed: check it is this one.
                    let ours = entry.payload.len() >= 8
                        && entry.payload[0] == packet::ICMP_ECHO_REQUEST
                        && entry.payload[6..8] == seq.to_be_bytes();
                    if ours {
                        break Outcome::icmp(&tl, at, entry.report);
                    }
                    stale = stale.saturating_add(1);
                    continue;
                }
                Ok(entry) => {
                    let err = io::Error::from_raw_os_error(entry.errno as i32);
                    break Outcome::os_error(&tl, at, &err, false);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => break Outcome::local_error(&err, false),
            }
        }
        if ready.is_readable() {
            match socket.try_recv_from(&mut buf) {
                Ok((n, from)) => match packet::parse_icmp(&buf[..n]).map(|m| m.kind) {
                    Some(IcmpKind::EchoReply { seq: got, .. }) if got == seq => {
                        let reply = Reply::IcmpEcho {
                            from: from.ip(),
                            bytes: n,
                        };
                        break Outcome::answer(&tl, at, reply);
                    }
                    Some(IcmpKind::EchoReply { .. }) => stale = stale.saturating_add(1),
                    _ => {}
                },
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => break Outcome::os_error(&tl, at, &err, false),
            }
        }
    };
    outcome.with_local(local).with_stale(stale)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmpv6_errors_use_icmpv4_numbers() {
        assert_eq!(v6_as_v4(3, 0), (packet::ICMP_TIME_EXCEEDED, 0));
        assert_eq!(v6_as_v4(1, 4), (packet::ICMP_DEST_UNREACHABLE, 3));
        assert_eq!(v6_as_v4(1, 3), (packet::ICMP_DEST_UNREACHABLE, 1));
        assert_eq!(v6_as_v4(1, 1), (packet::ICMP_DEST_UNREACHABLE, 13));
    }

    #[test]
    fn empty_error_queue_would_block() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProtocol::UDP)).unwrap();
        let err = read_errqueue(socket.as_raw_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }
}
