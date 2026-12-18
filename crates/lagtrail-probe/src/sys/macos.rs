//! macOS (ADR 004): **one ICMP datagram socket per process**. Unprivileged, it receives the
//! host's ICMP messages with the IPv4 header in front: echo replies, and errors (Time
//! Exceeded, Destination Unreachable) for packets sent from any socket of the host. A reader
//! task parses each message with [`crate::packet`] and hands it to the probe that registered
//! the matching key: echo id + sequence number, or the quoted protocol, source port and
//! destination. Everything it cannot attribute (other applications' ICMP) is dropped.
//!
//! The same socket sends the echo requests, so the echo identifier is ours (macOS keeps it).
//! The listener belongs to a [`Prober`](crate::Prober) and is started on first use in that
//! prober's runtime; its reader task stops when the prober is dropped.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use socket2::{Domain, Protocol as SockProtocol, SockAddr, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{OnceCell, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

use super::{Flow, IcmpWatch};
use crate::packet::{self, IcmpKind, Quoted};
use crate::probes::{Ctx, Outcome, Timeline};
use crate::result::{Attribution, IcmpReport, Reply};

pub(crate) const ICMP_ECHO: bool = true;
pub(crate) const TCP_CONNECT_INTEREST: Interest = Interest::WRITABLE;

pub(crate) use super::plain_udp_recv as udp_recv;

/// Per-prober state: the ICMP listener, started on first use.
#[derive(Default)]
pub(crate) struct Shared {
    listener: OnceCell<Result<Listener, (io::ErrorKind, Option<i32>)>>,
}

impl Shared {
    async fn listener(&self) -> io::Result<&Listener> {
        let result = self
            .listener
            .get_or_init(|| async {
                Listener::start().map_err(|err| (err.kind(), err.raw_os_error()))
            })
            .await;
        match result {
            Ok(listener) => Ok(listener),
            Err((_, Some(raw))) => Err(io::Error::from_raw_os_error(*raw)),
            Err((kind, None)) => Err(io::Error::from(*kind)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Echo { dst: Ipv4Addr, id: u16, seq: u16 },
    Udp { src_port: u16, dst: SocketAddrV4 },
    Tcp { src_port: u16, dst: SocketAddrV4 },
}

#[derive(Debug, Clone, Copy)]
enum Event {
    EchoReply { from: Ipv4Addr, bytes: usize },
    Error(IcmpReport),
}

/// Where the reader task delivers a message: echo probes want replies and errors, UDP/TCP
/// probes only errors.
enum Sink {
    Echo(mpsc::UnboundedSender<(Event, Instant)>),
    Flow(mpsc::UnboundedSender<(IcmpReport, Instant)>),
}

type Waiters = Mutex<HashMap<Key, Sink>>;

struct Core {
    /// The ICMP datagram socket. `tokio`'s `UdpSocket` only registers the descriptor and
    /// issues plain datagram calls, which is all an ICMP datagram socket needs; it keeps this
    /// module free of `unsafe` (ADR 004).
    socket: UdpSocket,
    waiters: Waiters,
    /// The socket's TTL is shared by all echo requests: set and send under this lock.
    send_lock: Mutex<()>,
    default_ttl: u32,
}

struct Listener {
    core: Arc<Core>,
    reader: JoinHandle<()>,
    default_id: u16,
}

/// Echo sequence numbers are unique per **process**: every ICMP socket of the host sees every
/// echo reply, so two probers pinging the same target must not use the same id and sequence.
static NEXT_SEQ: AtomicU16 = AtomicU16::new(0);

impl Drop for Listener {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Removes a key from the listener when the probe is done.
struct Registration {
    core: Arc<Core>,
    key: Key,
}

impl Drop for Registration {
    fn drop(&mut self) {
        lock(&self.core.waiters).remove(&self.key);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Listener {
    fn start() -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProtocol::ICMPV4))?;
        socket.set_nonblocking(true)?;
        // Bursts of answers to many parallel probes must not overflow the queue.
        let _ = socket.set_recv_buffer_size(1 << 20);
        let default_ttl = socket.ttl_v4()?;
        let core = Arc::new(Core {
            socket: UdpSocket::from_std(socket.into())?,
            waiters: Mutex::new(HashMap::new()),
            send_lock: Mutex::new(()),
            default_ttl,
        });
        let reader = tokio::spawn(read_loop(core.clone()));
        Ok(Self {
            core,
            reader,
            default_id: (std::process::id() as u16) | 0x8000,
        })
    }

    fn register(&self, key: Key, sink: Sink) -> Registration {
        lock(&self.core.waiters).insert(key, sink);
        Registration {
            core: self.core.clone(),
            key,
        }
    }

    async fn send_echo(&self, dst: Ipv4Addr, packet: &[u8], ttl: Option<u8>) -> io::Result<()> {
        let to = SockAddr::from(SocketAddrV4::new(dst, 0));
        let ttl = ttl.map_or(self.core.default_ttl, u32::from);
        let socket = &self.core.socket;
        socket
            .async_io(Interest::WRITABLE, || {
                let _send = lock(&self.core.send_lock);
                let raw = SockRef::from(socket);
                raw.set_ttl_v4(ttl)?;
                raw.send_to(packet, &to)
            })
            .await
            .map(drop)
    }
}

async fn read_loop(core: Arc<Core>) {
    let mut buf = vec![0u8; 2048];
    loop {
        match core.socket.recv(&mut buf).await {
            Ok(n) => dispatch(&core.waiters, &buf[..n], Instant::now()),
            // A transient error (e.g. ENOBUFS) must not stop the listener.
            Err(_) => continue,
        }
    }
}

/// Hands one ICMP message to the probe it belongs to, if any.
fn dispatch(waiters: &Waiters, data: &[u8], at: Instant) {
    let Some((key, event)) = attribute(data) else {
        return;
    };
    // A send fails only when the probe has just finished; nothing to do then.
    match (lock(waiters).get(&key), event) {
        (Some(Sink::Echo(tx)), event) => {
            let _ = tx.send((event, at));
        }
        (Some(Sink::Flow(tx)), Event::Error(report)) => {
            let _ = tx.send((report, at));
        }
        _ => {}
    }
}

/// The key and event for one ICMP message as the macOS ICMP socket delivers it (with the
/// IPv4 header), or `None` when it cannot be attributed to any probe.
fn attribute(data: &[u8]) -> Option<(Key, Event)> {
    let msg = packet::parse_icmp(data)?;
    let from = msg.from?;
    let (icmp_type, code, quoted) = match msg.kind {
        IcmpKind::EchoReply { id, seq } => {
            let key = Key::Echo { dst: from, id, seq };
            let bytes = data.len();
            return Some((key, Event::EchoReply { from, bytes }));
        }
        IcmpKind::TimeExceeded(quoted) => (packet::ICMP_TIME_EXCEEDED, 0, quoted),
        IcmpKind::Unreachable { code, quoted } => (packet::ICMP_DEST_UNREACHABLE, code, quoted),
        IcmpKind::Other { .. } => return None,
    };
    let key = match quoted {
        Quoted::Udp { src, dst } => Key::Udp {
            src_port: src.port(),
            dst,
        },
        Quoted::Tcp { src, dst } => Key::Tcp {
            src_port: src.port(),
            dst,
        },
        Quoted::IcmpEcho { dst, id, seq } => Key::Echo { dst, id, seq },
        Quoted::Other { .. } => return None,
    };
    let report = IcmpReport {
        from: Some(IpAddr::V4(from)),
        icmp_type,
        code,
        via: Attribution::QuotedHeader,
    };
    Some((key, Event::Error(report)))
}

pub(crate) async fn icmp_echo(ctx: &Ctx<'_>, payload: &[u8]) -> Outcome {
    let IpAddr::V4(dst) = ctx.spec.target else {
        return Outcome::skipped(crate::result::Feature::IcmpV6Echo);
    };
    let listener = match ctx.sys.listener().await {
        Ok(listener) => listener,
        Err(err) => return Outcome::local_error(&err, false),
    };
    let id = ctx.spec.source_port.unwrap_or(listener.default_id);
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _registration = listener.register(Key::Echo { dst, id, seq }, Sink::Echo(tx));
    let request = packet::echo_request(id, seq, payload);
    let tl = Timeline::starting_now(ctx.spec);
    if let Err(err) = listener.send_echo(dst, &request, ctx.spec.ttl).await {
        return Outcome::local_error(&err, false);
    }
    tokio::select! {
        Some((event, at)) = rx.recv() => match event {
            Event::EchoReply { from, bytes } => Outcome::answer(
                &tl,
                at,
                Reply::IcmpEcho { from: IpAddr::V4(from), bytes },
            ),
            Event::Error(report) => Outcome::icmp(&tl, at, report),
        },
        () = sleep_until(tl.hard_at) => Outcome::timeout(),
    }
}

pub(crate) fn prepare_udp(_socket: &Socket, _target: IpAddr) -> io::Result<()> {
    Ok(())
}

pub(crate) fn prepare_tcp(_socket: &Socket, _target: IpAddr) -> io::Result<()> {
    Ok(())
}

pub(crate) fn tcp_icmp_error(_stream: &TcpStream, _err: &io::Error) -> Option<IcmpReport> {
    None
}

/// Registers the flow with the ICMP listener, so that Time Exceeded and Destination
/// Unreachable about it reach the probe. Without a listener (refused) the probe still works,
/// it only sees fewer ICMP errors.
pub(crate) async fn icmp_watch(
    ctx: &Ctx<'_>,
    flow: Flow,
    local: Option<SocketAddr>,
    dst: SocketAddr,
) -> IcmpWatch {
    let (Some(local), SocketAddr::V4(dst)) = (local, dst) else {
        return IcmpWatch::none();
    };
    let Ok(listener) = ctx.sys.listener().await else {
        return IcmpWatch::none();
    };
    let src_port = local.port();
    let key = match flow {
        Flow::Udp => Key::Udp { src_port, dst },
        Flow::Tcp => Key::Tcp { src_port, dst },
    };
    let (tx, rx) = mpsc::unbounded_channel();
    let registration = listener.register(key, Sink::Flow(tx));
    IcmpWatch::new(rx, Box::new(registration))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const TARGET: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 53);

    fn ipv4_header(protocol: u8, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h
    }

    fn time_exceeded_for_udp(src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut packet = ipv4_header(1, ROUTER, HOST);
        packet.extend_from_slice(&[packet::ICMP_TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
        packet.extend(ipv4_header(17, HOST, TARGET));
        packet.extend_from_slice(&src_port.to_be_bytes());
        packet.extend_from_slice(&dst_port.to_be_bytes());
        packet.extend_from_slice(&[0, 8, 0, 0]);
        packet
    }

    #[test]
    fn errors_are_keyed_by_quoted_ports() {
        let (key, event) = attribute(&time_exceeded_for_udp(40_000, 53)).unwrap();
        assert_eq!(
            key,
            Key::Udp {
                src_port: 40_000,
                dst: SocketAddrV4::new(TARGET, 53)
            }
        );
        let Event::Error(report) = event else {
            panic!("expected an error");
        };
        assert_eq!(report.from, Some(IpAddr::V4(ROUTER)));
        assert_eq!(report.icmp_type, packet::ICMP_TIME_EXCEEDED);
    }

    #[test]
    fn echo_replies_are_keyed_by_sender_id_and_seq() {
        let mut reply = ipv4_header(1, TARGET, HOST);
        reply.extend_from_slice(&[packet::ICMP_ECHO_REPLY, 0, 0, 0, 0x81, 0x02, 0, 5]);
        let (key, _) = attribute(&reply).unwrap();
        assert_eq!(
            key,
            Key::Echo {
                dst: TARGET,
                id: 0x8102,
                seq: 5
            }
        );
    }

    #[tokio::test]
    async fn dispatch_reaches_only_the_registered_flow() {
        let waiters: Waiters = Mutex::new(HashMap::new());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let key = Key::Udp {
            src_port: 40_000,
            dst: SocketAddrV4::new(TARGET, 53),
        };
        lock(&waiters).insert(key, Sink::Flow(tx));
        dispatch(&waiters, &time_exceeded_for_udp(40_001, 53), Instant::now());
        dispatch(&waiters, &[0xde, 0xad], Instant::now());
        assert!(
            rx.try_recv().is_err(),
            "other flows and garbage are dropped"
        );
        dispatch(&waiters, &time_exceeded_for_udp(40_000, 53), Instant::now());
        let (report, _) = rx.try_recv().unwrap();
        assert_eq!(report.via, Attribution::QuotedHeader);
    }
}
