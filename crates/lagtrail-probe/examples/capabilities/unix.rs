//! ICMP datagram ("ping") sockets, shared by macOS and Linux.

use std::io;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::packet::{self, IcmpKind};
use crate::portable::{is_timeout, recv_some, remaining};
use crate::report::{Row, Status};
use crate::{Ctx, PACE, REPEATS};

pub fn icmp_dgram() -> io::Result<Socket> {
    Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
}

pub fn effective_uid() -> String {
    let uid = nix::unistd::getuid();
    let euid = nix::unistd::geteuid();
    format!("uid {uid}, euid {euid}")
}

/// Reads from `socket` until `matches` accepts a message or `deadline` passes. Returns the
/// accepted value, or the messages that were read but rejected.
pub fn read_until<T>(
    socket: &Socket,
    deadline: Instant,
    mut matches: impl FnMut(&packet::Received) -> Option<T>,
) -> io::Result<Result<T, Vec<packet::Received>>> {
    let mut rejected = Vec::new();
    let mut buf = [0u8; 1500];
    while let Some(left) = remaining(deadline) {
        socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        let n = match recv_some(socket, &mut buf) {
            Ok(n) => n,
            Err(err) if is_timeout(&err) => break,
            Err(err) => return Err(err),
        };
        if let Some(msg) = packet::parse_icmp(&buf[..n]) {
            match matches(&msg) {
                Some(value) => return Ok(Ok(value)),
                None => rejected.push(msg),
            }
        }
    }
    Ok(Err(rejected))
}

/// ICMP echo through an unprivileged ICMP datagram socket. Linux rewrites the identifier to the
/// socket's "port", so replies are matched by sequence number (the kernel already filters
/// replies by identifier there).
pub fn icmp_echo(ctx: &Ctx) -> Row {
    const ID: &str = "icmp-echo";
    let socket = match icmp_dgram() {
        Ok(s) => s,
        Err(err) => return Row::from_error(ID, "socket(SOCK_DGRAM, IPPROTO_ICMP)", &err),
    };
    let dst = SockAddr::from(SocketAddrV4::new(ctx.target, 0));
    let mut replies = Vec::new();
    for seq in 1..=u16::from(REPEATS) {
        std::thread::sleep(PACE);
        let sent = Instant::now();
        let request = packet::echo_request(ctx.id, seq, b"lagtrail-s02");
        if let Err(err) = socket.send_to(&request, &dst) {
            return Row::from_error(ID, "sendto", &err);
        }
        let got = read_until(&socket, sent + ctx.timeout, |msg| match msg.kind {
            IcmpKind::EchoReply { seq: s, id } if s == seq && accept_id(ctx, id) => Some(()),
            _ => None,
        });
        match got {
            Ok(Ok(())) => replies.push(sent.elapsed()),
            Ok(Err(_)) => {}
            Err(err) => return Row::from_error(ID, "recv", &err),
        }
    }
    if replies.is_empty() {
        return Row::new(
            ID,
            Status::NoAnswer,
            format!("socket opened and {REPEATS} requests sent; no reply"),
        );
    }
    let best = replies.iter().min().copied().unwrap_or_default();
    Row::new(
        ID,
        Status::Works,
        format!(
            "{}/{REPEATS} replies via SOCK_DGRAM ICMP, best RTT {:.1} ms",
            replies.len(),
            best.as_secs_f64() * 1000.0
        ),
    )
}

fn accept_id(ctx: &Ctx, id: u16) -> bool {
    cfg!(target_os = "linux") || id == ctx.id
}
