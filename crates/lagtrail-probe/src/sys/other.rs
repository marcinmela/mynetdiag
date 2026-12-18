//! Other systems: UDP, TCP and DNS probes with plain sockets; no ICMP echo.

use std::io;
use std::net::IpAddr;

use socket2::Socket;
use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::probes::{Ctx, Outcome};
use crate::result::{Feature, IcmpReport};

pub(crate) const ICMP_ECHO: bool = false;
pub(crate) const TCP_CONNECT_INTEREST: Interest = Interest::WRITABLE;

pub(crate) use super::no_icmp_watch as icmp_watch;
pub(crate) use super::plain_udp_recv as udp_recv;

#[derive(Default)]
pub(crate) struct Shared;

pub(crate) async fn icmp_echo(_ctx: &Ctx<'_>, _payload: &[u8]) -> Outcome {
    Outcome::skipped(Feature::IcmpEcho)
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
