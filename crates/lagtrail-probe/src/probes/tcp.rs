//! TCP connect from a (fixed) source port (ADR 004): a non-blocking `connect()`, then wait for
//! the handshake, an RST or an ICMP error about the SYN. The socket is closed with RST
//! (`SO_LINGER` 0, set **before** `connect` so every path, including timeout and cancellation,
//! resets), which frees the source port at once without `SO_REUSEADDR` and leaves no
//! TIME_WAIT. TTL-limited probes set `SO_REUSEADDR`, as ADR 004 decided. On macOS the same
//! flow (same ports and addresses) is not reliably reusable right after the RST (ADR 009).
//!
//! The kernel may retransmit the SYN within a long timeout; the budget counts one packet.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{Protocol as SockProtocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

use super::{Ctx, Outcome, Timeline};
use crate::net::{bound_socket, connect_in_progress, local_addr, set_ttl};
use crate::result::Reply;
use crate::sys::{self, Flow};

fn open(ctx: &Ctx<'_>) -> io::Result<Socket> {
    let spec = ctx.spec;
    let socket = bound_socket(
        spec.target,
        Type::STREAM,
        SockProtocol::TCP,
        spec.source_port,
        spec.ttl.is_some(),
    )?;
    socket.set_linger(Some(Duration::ZERO))?;
    sys::prepare_tcp(&socket, spec.target)?;
    if let Some(ttl) = spec.ttl {
        set_ttl(&socket, spec.target, ttl)?;
    }
    Ok(socket)
}

pub(crate) async fn probe(ctx: &Ctx<'_>, port: u16) -> Outcome {
    let dst = SocketAddr::new(ctx.spec.target, port);
    let socket = match open(ctx) {
        Ok(socket) => socket,
        Err(err) => return Outcome::local_error(&err, false),
    };
    let local = local_addr(&socket);
    let mut icmp = sys::icmp_watch(ctx, Flow::Tcp, local, dst).await;
    let tl = Timeline::starting_now(ctx.spec);
    match socket.connect(&dst.into()) {
        Ok(()) => {
            return Outcome::answer(&tl, Instant::now(), Reply::TcpConnected).with_local(local);
        }
        Err(err) if connect_in_progress(&err) => {}
        Err(err) => return Outcome::local_error(&err, false).with_local(local),
    }
    let stream = match TcpStream::from_std(std::net::TcpStream::from(socket)) {
        Ok(stream) => stream,
        Err(err) => return Outcome::local_error(&err, false).with_local(local),
    };
    let outcome = loop {
        tokio::select! {
            ready = stream.ready(sys::TCP_CONNECT_INTEREST) => {
                let at = Instant::now();
                if let Err(err) = ready {
                    break Outcome::os_error(&tl, at, &err, false);
                }
                if let Some(outcome) = connect_result(&stream, &tl, at) {
                    break outcome;
                }
            }
            Some((report, at)) = icmp.next() => break Outcome::icmp(&tl, at, report),
            () = sleep_until(tl.hard_at) => break Outcome::timeout(),
        }
    };
    let outcome = outcome.prefer_icmp_report(&tl, &mut icmp).await;
    // Dropping the stream closes it with RST (SO_LINGER 0).
    outcome.with_local(local)
}

/// The state of a connecting socket that was reported ready; `None` if it is still
/// connecting (spurious wake-up).
fn connect_result(stream: &TcpStream, tl: &Timeline, at: Instant) -> Option<Outcome> {
    match stream.take_error() {
        Ok(Some(err)) => Some(match sys::tcp_icmp_error(stream, &err) {
            Some(report) => Outcome::icmp(tl, at, report),
            None => Outcome::os_error(tl, at, &err, false),
        }),
        Err(err) => Some(Outcome::os_error(tl, at, &err, false)),
        Ok(None) if stream.peer_addr().is_ok() => {
            Some(Outcome::answer(tl, at, Reply::TcpConnected))
        }
        Ok(None) => {
            // Clear the readiness so that the next `ready()` waits for a real event.
            let _ = stream.try_io(Interest::WRITABLE, || {
                Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock))
            });
            None
        }
    }
}
