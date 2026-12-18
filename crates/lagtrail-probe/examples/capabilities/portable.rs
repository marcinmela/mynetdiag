//! Checks that use only `socket2` and behave the same way on every OS.

use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::packet;
use crate::report::{Row, Status, describe};
use crate::{Ctx, PACE, REPEATS, TCP_PORT, UDP_PORT};

/// Reference row: a raw ICMP socket is what traceroute tools traditionally need. If it opens,
/// one echo request is sent through it, because an OS may check privileges at send time.
pub fn raw_icmp_socket(ctx: &Ctx) -> Row {
    const ID: &str = "raw-icmp-socket";
    let socket = match Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)) {
        Ok(socket) => socket,
        Err(err) => return Row::from_error(ID, "socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)", &err),
    };
    let request = packet::echo_request(ctx.id, 0, b"lagtrail-s02");
    let dst = SockAddr::from(SocketAddrV4::new(ctx.target, 0));
    match socket.send_to(&request, &dst) {
        Ok(_) => Row::new(ID, Status::Works, "socket opened, one echo request sent"),
        Err(err) => Row::from_error(ID, "socket opened; sendto", &err),
    }
}

/// Whether the OS offers unprivileged ICMP datagram ("ping") sockets.
pub fn icmp_dgram_socket() -> Row {
    const ID: &str = "icmp-dgram-socket";
    match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
        Ok(_) => Row::new(ID, Status::Works, "socket opened"),
        Err(err) => Row::from_error(ID, "socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)", &err),
    }
}

/// A free port number for `ty`, found by binding port 0. The checks then bind that number
/// explicitly, which is what the flow test does.
pub fn free_port(ty: Type, protocol: Protocol) -> io::Result<u16> {
    let socket = Socket::new(Domain::IPV4, ty, Some(protocol))?;
    socket.bind(&SockAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))?;
    local_port(&socket)
}

/// The source port for UDP checks: `--udp-port`, or a free one.
pub fn udp_port(ctx: &Ctx) -> io::Result<u16> {
    ctx.udp_port
        .map_or_else(|| free_port(Type::DGRAM, Protocol::UDP), Ok)
}

/// The source port for TCP checks: `--tcp-port`, or a free one.
pub fn tcp_port(ctx: &Ctx) -> io::Result<u16> {
    ctx.tcp_port
        .map_or_else(|| free_port(Type::STREAM, Protocol::TCP), Ok)
}

pub fn local_port(socket: &Socket) -> io::Result<u16> {
    socket
        .local_addr()?
        .as_socket()
        .map(|a| a.port())
        .ok_or_else(|| io::Error::other("local address is not an IP address"))
}

pub fn bound_socket(ty: Type, protocol: Protocol, port: u16, reuse: bool) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, ty, Some(protocol))?;
    if reuse {
        socket.set_reuse_address(true)?;
    }
    socket.bind(&SockAddr::from(SocketAddrV4::new(
        Ipv4Addr::UNSPECIFIED,
        port,
    )))?;
    Ok(socket)
}

/// Receives into an ordinary buffer; `socket2` implements `Read` for `&Socket`.
pub fn recv_some(socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
    let mut reader: &Socket = socket;
    reader.read(buf)
}

/// UDP from a fixed source port: three DNS queries, each from a new socket bound to the same
/// port, each answered.
pub fn udp_fixed_port(ctx: &Ctx) -> Row {
    const ID: &str = "udp-fixed-port";
    let port = match udp_port(ctx) {
        Ok(port) => port,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SockAddr::from(SocketAddrV4::new(ctx.target, UDP_PORT));
    let mut answered = 0;
    let mut last_error = None;
    for round in 0..REPEATS {
        std::thread::sleep(PACE);
        let result = (|| -> io::Result<bool> {
            let socket = bound_socket(Type::DGRAM, Protocol::UDP, port, false)?;
            socket.connect(&dst)?;
            socket.set_read_timeout(Some(ctx.timeout))?;
            let query_id = ctx.id.wrapping_add(u16::from(round));
            socket.send(&packet::dns_query(query_id))?;
            let mut buf = [0u8; 512];
            let n = match recv_some(&socket, &mut buf) {
                Ok(n) => n,
                Err(err) if is_timeout(&err) => return Ok(false),
                Err(err) => return Err(err),
            };
            Ok(n >= 2 && buf[..2] == query_id.to_be_bytes() && local_port(&socket)? == port)
        })();
        match result {
            Ok(true) => answered += 1,
            Ok(false) => {}
            Err(err) => last_error = Some(err),
        }
    }
    finish_repeats(ID, answered, last_error, "DNS answers", port)
}

/// TCP from a fixed source port: three connections, each from a new socket bound to the same
/// port (without `SO_REUSEADDR`), each closed with RST so that no TIME_WAIT is left behind.
pub fn tcp_fixed_port(ctx: &Ctx) -> Row {
    const ID: &str = "tcp-fixed-port";
    let port = match tcp_port(ctx) {
        Ok(port) => port,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SockAddr::from(SocketAddrV4::new(ctx.target, TCP_PORT));
    let mut connected = 0;
    let mut last_error = None;
    for _ in 0..REPEATS {
        std::thread::sleep(PACE);
        let result = (|| -> io::Result<()> {
            let socket = bound_socket(Type::STREAM, Protocol::TCP, port, false)?;
            socket.connect_timeout(&dst, ctx.timeout)?;
            if local_port(&socket)? != port {
                return Err(io::Error::other("source port changed"));
            }
            socket.set_linger(Some(Duration::ZERO))?;
            Ok(())
        })();
        match result {
            Ok(()) => connected += 1,
            Err(err) => last_error = Some(err),
        }
    }
    finish_repeats(ID, connected, last_error, "connections", port)
}

fn finish_repeats(
    id: &'static str,
    ok: u8,
    last_error: Option<io::Error>,
    what: &str,
    port: u16,
) -> Row {
    let detail = format!("{ok}/{REPEATS} {what} from fixed source port {port}");
    match (ok, last_error) {
        (_, None) if ok == REPEATS => Row::new(id, Status::Works, detail),
        (0, Some(err)) => {
            let mut row = Row::from_error(id, &detail, &err);
            if row.status == Status::Fails && is_timeout(&err) {
                row.status = Status::NoAnswer;
            }
            row
        }
        (_, Some(err)) => Row::new(
            id,
            Status::Fails,
            format!("{detail}; last error: {}", describe(&err)),
        ),
        (0, None) => Row::new(id, Status::NoAnswer, detail),
        (_, None) => Row::new(id, Status::Fails, detail),
    }
}

pub fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[cfg(unix)]
/// The time left until `deadline`, or `None` once it has passed.
pub fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}
