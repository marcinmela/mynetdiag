//! UDP from a (fixed) source port: one datagram, then wait for an answer on the same flow or an
//! ICMP error about it. Also carries DNS queries ([`super::dns`]).

use std::io;
use std::net::SocketAddr;

use socket2::{Protocol as SockProtocol, Type};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

use super::{Ctx, Outcome, Timeline};
use crate::net::{bound_socket, set_ttl};
use crate::result::Reply;
use crate::sys::{self, Flow, UdpEvent};

/// How a datagram on the probe's flow relates to the probe.
pub(crate) enum Match {
    /// The answer to this probe.
    Answer(Reply),
    /// An answer to an earlier probe on the same flow (other id): a late reply, ignored.
    Stale,
    /// It claims to answer this probe but cannot be parsed.
    Malformed,
}

/// A plain UDP probe: any datagram on the flow is the answer.
pub(crate) async fn probe(ctx: &Ctx<'_>, port: u16, payload: &[u8]) -> Outcome {
    exchange(ctx, port, payload, |data| {
        Match::Answer(Reply::Udp { bytes: data.len() })
    })
    .await
}

fn open(ctx: &Ctx<'_>, dst: SocketAddr) -> io::Result<UdpSocket> {
    let spec = ctx.spec;
    let socket = bound_socket(
        spec.target,
        Type::DGRAM,
        SockProtocol::UDP,
        spec.source_port,
        false,
    )?;
    sys::prepare_udp(&socket, spec.target)?;
    if let Some(ttl) = spec.ttl {
        set_ttl(&socket, spec.target, ttl)?;
    }
    socket.connect(&dst.into())?;
    UdpSocket::from_std(socket.into())
}

/// Sends `payload` to `ctx.spec.target:port` and classifies what comes back with `classify`.
pub(crate) async fn exchange(
    ctx: &Ctx<'_>,
    port: u16,
    payload: &[u8],
    mut classify: impl FnMut(&[u8]) -> Match,
) -> Outcome {
    let dst = SocketAddr::new(ctx.spec.target, port);
    let socket = match open(ctx, dst) {
        Ok(socket) => socket,
        Err(err) => return Outcome::local_error(&err, true),
    };
    let local = socket.local_addr().ok();
    let mut icmp = sys::icmp_watch(ctx, Flow::Udp, local, dst).await;
    let tl = Timeline::starting_now(ctx.spec);
    if let Err(err) = socket.send(payload).await {
        return Outcome::local_error(&err, true).with_local(local);
    }
    let mut buf = vec![0u8; 4096];
    let mut stale: u16 = 0;
    let outcome = loop {
        let event = tokio::select! {
            event = sys::udp_recv(&socket, &mut buf) => event,
            Some((report, at)) = icmp.next() => break Outcome::icmp(&tl, at, report),
            () = sleep_until(tl.hard_at) => break Outcome::timeout(),
        };
        let at = Instant::now();
        match event {
            UdpEvent::Data(n) => match classify(&buf[..n]) {
                Match::Answer(reply) => break Outcome::answer(&tl, at, reply),
                Match::Stale => stale = stale.saturating_add(1),
                Match::Malformed => break Outcome::malformed(&tl, at),
            },
            // The error queue holds the start of the packet that caused the error; when it is
            // not our payload, it was caused by an earlier probe on the same flow.
            UdpEvent::Icmp { report, quoted } => {
                if quoted.is_empty() || payload.starts_with(&quoted) {
                    break Outcome::icmp(&tl, at, report);
                }
                stale = stale.saturating_add(1);
            }
            UdpEvent::Error(err) => break Outcome::os_error(&tl, at, &err, true),
        }
    };
    outcome
        .prefer_icmp_report(&tl, &mut icmp)
        .await
        .with_local(local)
        .with_stale(stale)
}
