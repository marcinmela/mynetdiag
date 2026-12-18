//! Windows (ADR 004): ICMP echo through the IP Helper API (`IcmpSendEcho2`, permitted for a
//! standard user), run on a blocking thread with the API's own timeout as the hard limit. For
//! UDP and TCP probes, ICMP errors come through the newer Winsock options, **behind a
//! capability check** and marked experimental, because their delivery is still unverified
//! (R1): `IP_RECVERR` + `SIO_UDP_NETRESET` with `WSARecvMsg` for UDP, and
//! `TCP_FAIL_CONNECT_ON_ICMP_ERROR` + `TCP_ICMP_ERROR_INFO` for TCP. Without them the probes
//! still work and see what Winsock reports by default (e.g. WSAECONNRESET for a port
//! unreachable on UDP).
//!
//! This module needs `unsafe` for FFI; each block states why it is sound.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;

use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_DEST_HOST_UNREACHABLE, IP_DEST_NET_UNREACHABLE, IP_DEST_PORT_UNREACHABLE,
    IP_DEST_PROT_UNREACHABLE, IP_OPTION_INFORMATION, IP_REQ_TIMED_OUT, IP_SUCCESS,
    IP_TTL_EXPIRED_TRANSIT, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, CMSGHDR, ICMP_ERROR_INFO, IP_RECVERR, IPPROTO_IP, IPPROTO_TCP, LPFN_WSARECVMSG,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_UDP_NETRESET, SOCKET, SOCKET_ERROR,
    TCP_FAIL_CONNECT_ON_ICMP_ERROR, TCP_ICMP_ERROR_INFO, WSABUF, WSAEWOULDBLOCK, WSAGetLastError,
    WSAID_WSARECVMSG, WSAIoctl, WSAMSG, getsockopt, setsockopt,
};

use super::UdpEvent;
use crate::packet;
use crate::probes::{Ctx, Outcome, Timeline};
use crate::result::{Attribution, ErrorCode, IcmpReport, ProbeStatus, Reply};
use crate::spec::Protocol;

pub(crate) const ICMP_ECHO: bool = true;
pub(crate) const TCP_CONNECT_INTEREST: Interest = Interest::WRITABLE;

pub(crate) use super::no_icmp_watch as icmp_watch;

/// Windows needs no per-prober state; the Winsock capabilities are a property of the OS.
#[derive(Default)]
pub(crate) struct Shared;

/// Which experimental Winsock ICMP error options this Windows accepts (checked once).
#[derive(Debug, Clone, Copy)]
struct WinsockIcmp {
    udp: bool,
    tcp: bool,
}

fn winsock_icmp() -> WinsockIcmp {
    static CAPS: OnceLock<WinsockIcmp> = OnceLock::new();
    *CAPS.get_or_init(|| {
        let udp = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProtocol::UDP))
            .and_then(|s| enable_udp_errors(&s).map(|_| s))
            .and_then(|s| wsa_recvmsg_fn(&s))
            .is_ok();
        let tcp = Socket::new(Domain::IPV4, Type::STREAM, Some(SockProtocol::TCP))
            .and_then(|s| set_dword(raw(&s), IPPROTO_TCP, TCP_FAIL_CONNECT_ON_ICMP_ERROR, 1))
            .is_ok();
        WinsockIcmp { udp, tcp }
    })
}

fn raw(socket: &impl AsRawSocket) -> SOCKET {
    socket.as_raw_socket() as SOCKET
}

fn wsa_error() -> io::Error {
    // SAFETY: no arguments.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn set_dword(socket: SOCKET, level: i32, name: i32, value: u32) -> io::Result<()> {
    // SAFETY: `value` is a live DWORD and its size is passed.
    let rc = unsafe {
        setsockopt(
            socket,
            level,
            name,
            (&raw const value).cast(),
            size_of::<u32>() as i32,
        )
    };
    if rc == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

fn ioctl_dword(socket: SOCKET, code: u32, value: u32) -> io::Result<()> {
    let mut returned = 0u32;
    // SAFETY: input is a live DWORD with its size; no output buffer; synchronous call.
    let rc = unsafe {
        WSAIoctl(
            socket,
            code,
            (&raw const value).cast(),
            size_of::<u32>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

fn enable_udp_errors(socket: &Socket) -> io::Result<()> {
    set_dword(raw(socket), IPPROTO_IP, IP_RECVERR, 1)?;
    ioctl_dword(raw(socket), SIO_UDP_NETRESET, 1)
}

fn wsa_recvmsg_fn(socket: &impl AsRawSocket) -> io::Result<LPFN_WSARECVMSG> {
    let guid = WSAID_WSARECVMSG;
    let mut func: LPFN_WSARECVMSG = None;
    let mut returned = 0u32;
    // SAFETY: documented way to obtain WSARecvMsg: input is the GUID, output a function
    // pointer slot of the right size.
    let rc = unsafe {
        WSAIoctl(
            raw(socket),
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            size_of_val(&guid) as u32,
            (&raw mut func).cast(),
            size_of::<LPFN_WSARECVMSG>() as u32,
            &mut returned,
            null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR || func.is_none() {
        return Err(wsa_error());
    }
    Ok(func)
}

fn sockaddr_inet_v4(info: &ICMP_ERROR_INFO) -> Option<IpAddr> {
    // SAFETY: every variant of SOCKADDR_INET starts with the address family; read the IPv4
    // variant only when the family says so.
    unsafe {
        (info.srcaddress.si_family == AF_INET).then(|| {
            IpAddr::V4(Ipv4Addr::from(
                info.srcaddress.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))
        })
    }
}

fn report(info: &ICMP_ERROR_INFO) -> IcmpReport {
    IcmpReport {
        from: sockaddr_inet_v4(info),
        icmp_type: info.r#type,
        code: info.code,
        via: Attribution::Winsock,
    }
}

pub(crate) fn prepare_udp(socket: &Socket, target: IpAddr) -> io::Result<()> {
    if target.is_ipv4() && winsock_icmp().udp {
        enable_udp_errors(socket)?;
    }
    Ok(())
}

pub(crate) fn prepare_tcp(socket: &Socket, target: IpAddr) -> io::Result<()> {
    if target.is_ipv4() && winsock_icmp().tcp {
        set_dword(raw(socket), IPPROTO_TCP, TCP_FAIL_CONNECT_ON_ICMP_ERROR, 1)?;
    }
    Ok(())
}

/// One non-blocking `WSARecvMsg`: data, an `IP_RECVERR` control message, or an error
/// (`WouldBlock` when nothing is queued).
fn recv_with_errors(
    socket: SOCKET,
    recvmsg: LPFN_WSARECVMSG,
    data: &mut [u8],
) -> io::Result<UdpEvent> {
    let Some(recvmsg) = recvmsg else {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    };
    // u64 elements keep the control buffer aligned for CMSGHDR.
    let mut control = [0u64; 32];
    let mut buf = WSABUF {
        len: data.len() as u32,
        buf: data.as_mut_ptr(),
    };
    // SAFETY: an all-zero WSAMSG is valid (null pointers, zero lengths).
    let mut msg: WSAMSG = unsafe { zeroed() };
    msg.lpBuffers = &mut buf;
    msg.dwBufferCount = 1;
    msg.Control = WSABUF {
        len: size_of_val(&control) as u32,
        buf: control.as_mut_ptr().cast(),
    };
    let mut bytes = 0u32;
    // SAFETY: all buffers referenced by `msg` live until the call returns; no overlapped
    // structure, so the call completes (or fails with WSAEWOULDBLOCK) before returning.
    let rc = unsafe { recvmsg(socket, &mut msg, &mut bytes, null_mut(), None) };
    let error = (rc == SOCKET_ERROR).then(wsa_error);
    if let Some(err) = &error
        && err.raw_os_error() == Some(WSAEWOULDBLOCK)
    {
        return Err(io::Error::from(io::ErrorKind::WouldBlock));
    }
    let used = (msg.Control.len as usize).min(size_of_val(&control));
    let base = control.as_ptr().cast::<u8>();
    let header = size_of::<CMSGHDR>();
    let mut offset = 0usize;
    while offset + header <= used {
        // SAFETY: `offset + header <= used <= size_of_val(&control)`; read unaligned.
        let cmsg = unsafe { base.add(offset).cast::<CMSGHDR>().read_unaligned() };
        if cmsg.cmsg_len < header {
            break;
        }
        if cmsg.cmsg_level == IPPROTO_IP
            && cmsg.cmsg_type == IP_RECVERR
            && offset + header + size_of::<ICMP_ERROR_INFO>() <= used
        {
            // SAFETY: bounds checked above; WSA_CMSG_DATA follows the 8-byte-aligned header.
            let info = unsafe {
                base.add(offset + header)
                    .cast::<ICMP_ERROR_INFO>()
                    .read_unaligned()
            };
            return Ok(UdpEvent::Icmp {
                report: report(&info),
                quoted: Vec::new(),
            });
        }
        offset += cmsg.cmsg_len.next_multiple_of(8);
    }
    Ok(match error {
        Some(err) => UdpEvent::Error(err),
        None => UdpEvent::Data(bytes as usize),
    })
}

pub(crate) async fn udp_recv(socket: &UdpSocket, buf: &mut [u8]) -> UdpEvent {
    let recvmsg = match socket.local_addr() {
        Ok(SocketAddr::V4(_)) if winsock_icmp().udp => wsa_recvmsg_fn(socket).ok(),
        _ => None,
    };
    let Some(recvmsg) = recvmsg else {
        return super::plain_udp_recv(socket, buf).await;
    };
    loop {
        if let Err(err) = socket.readable().await {
            return UdpEvent::Error(err);
        }
        match socket.try_io(Interest::READABLE, || {
            recv_with_errors(raw(socket), recvmsg, buf)
        }) {
            Ok(event) => return event,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return UdpEvent::Error(err),
        }
    }
}

/// After a failed connect: `TCP_ICMP_ERROR_INFO` names the ICMP error behind it.
pub(crate) fn tcp_icmp_error(stream: &TcpStream, _err: &io::Error) -> Option<IcmpReport> {
    if !winsock_icmp().tcp {
        return None;
    }
    // SAFETY: an all-zero ICMP_ERROR_INFO is valid; `info` and `len` live for the call.
    let mut info: ICMP_ERROR_INFO = unsafe { zeroed() };
    let mut len = size_of::<ICMP_ERROR_INFO>() as i32;
    // SAFETY: `info` is a writable buffer of `len` bytes for the option value.
    let rc = unsafe {
        getsockopt(
            raw(stream),
            IPPROTO_TCP,
            TCP_ICMP_ERROR_INFO,
            (&raw mut info).cast::<c_void>().cast(),
            &mut len,
        )
    };
    (rc != SOCKET_ERROR && info.r#type != 0).then(|| report(&info))
}

/// An IP Helper ICMP handle, closed on drop.
struct IcmpHandle(HANDLE);

// SAFETY: an ICMP handle is a kernel handle usable from any thread.
unsafe impl Send for IcmpHandle {}

impl IcmpHandle {
    fn open() -> io::Result<Self> {
        // SAFETY: no arguments; the result is checked against INVALID_HANDLE_VALUE.
        let handle = unsafe { IcmpCreateFile() };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from IcmpCreateFile and is closed once.
        unsafe { IcmpCloseHandle(self.0) };
    }
}

/// What one synchronous `IcmpSendEcho2` returned.
enum Echo {
    Reply {
        status: u32,
        from: Ipv4Addr,
        bytes: usize,
    },
    TimedOut,
}

/// One synchronous echo; returns within `timeout` (the API's own limit).
fn send_echo(
    handle: &IcmpHandle,
    dst: Ipv4Addr,
    payload: &[u8],
    ttl: Option<u8>,
    timeout: Duration,
) -> io::Result<Echo> {
    let options = IP_OPTION_INFORMATION {
        Ttl: ttl.unwrap_or(128),
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: null_mut(),
    };
    // Room for one reply, the echoed data and an ICMP error's quoted header (docs: + 8).
    let mut reply = vec![0u8; size_of::<ICMP_ECHO_REPLY>() + payload.len() + 8 + 64];
    let millis = u32::try_from(timeout.as_millis().max(1)).unwrap_or(u32::MAX);
    // SAFETY: the handle is open; `payload`, `options` and `reply` outlive the call and the
    // sizes passed match them; with no event and no APC routine the call is synchronous.
    let count = unsafe {
        IcmpSendEcho2(
            handle.0,
            null_mut(),
            None,
            null(),
            u32::from_ne_bytes(dst.octets()),
            payload.as_ptr().cast(),
            payload.len() as u16,
            &options,
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            millis,
        )
    };
    if count == 0 {
        // SAFETY: no arguments.
        let code = unsafe { GetLastError() };
        if code == IP_REQ_TIMED_OUT {
            return Ok(Echo::TimedOut);
        }
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    // SAFETY: on success the buffer starts with an ICMP_ECHO_REPLY; read it unaligned.
    let first = unsafe { reply.as_ptr().cast::<ICMP_ECHO_REPLY>().read_unaligned() };
    Ok(Echo::Reply {
        status: first.Status,
        from: Ipv4Addr::from(first.Address.to_ne_bytes()),
        bytes: usize::from(first.DataSize),
    })
}

/// ICMPv4 type/code for an IP Helper status, or `None` when it is not an ICMP error.
fn status_as_icmp(status: u32) -> Option<(u8, u8)> {
    Some(match status {
        IP_TTL_EXPIRED_TRANSIT => (packet::ICMP_TIME_EXCEEDED, 0),
        IP_DEST_NET_UNREACHABLE => (packet::ICMP_DEST_UNREACHABLE, 0),
        IP_DEST_HOST_UNREACHABLE => (packet::ICMP_DEST_UNREACHABLE, 1),
        IP_DEST_PROT_UNREACHABLE => (packet::ICMP_DEST_UNREACHABLE, 2),
        IP_DEST_PORT_UNREACHABLE => (packet::ICMP_DEST_UNREACHABLE, 3),
        _ => return None,
    })
}

pub(crate) async fn icmp_echo(ctx: &Ctx<'_>, payload: &[u8]) -> Outcome {
    let IpAddr::V4(dst) = ctx.spec.target else {
        return Outcome::skipped(crate::result::Feature::IcmpV6Echo);
    };
    // The identifier cannot be chosen through IcmpSendEcho2; `source_port` is ignored here.
    let spec = ctx.spec.clone();
    let payload = payload.to_vec();
    let limit = spec.hard_limit();
    // The blocking thread stays registered until it returns, so the watchdog sees it even
    // if the probe was cancelled meanwhile.
    let guard = ctx
        .watchdog
        .watch(Protocol::IcmpEcho, ctx.granted + ctx.limit);
    let task = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let handle = IcmpHandle::open()?;
        let tl = Timeline::starting_now(&spec);
        let echo = send_echo(&handle, dst, &payload, spec.ttl, limit);
        Ok::<_, io::Error>((tl, echo, Instant::now()))
    });
    let (tl, echo, at) = match task.await {
        Ok(Ok(done)) => done,
        Ok(Err(err)) => return Outcome::local_error(&err, false),
        Err(_) => return Outcome::failed(ProbeStatus::Error(ErrorCode::Os(0))),
    };
    match echo {
        Ok(Echo::TimedOut) => Outcome::timeout(),
        Ok(Echo::Reply {
            status: IP_SUCCESS,
            from,
            bytes,
        }) => Outcome::answer(
            &tl,
            at,
            Reply::IcmpEcho {
                from: IpAddr::V4(from),
                bytes,
            },
        ),
        Ok(Echo::Reply {
            status: IP_REQ_TIMED_OUT,
            ..
        }) => Outcome::timeout(),
        Ok(Echo::Reply { status, from, .. }) => match status_as_icmp(status) {
            Some((icmp_type, code)) => Outcome::icmp(
                &tl,
                at,
                IcmpReport {
                    from: Some(IpAddr::V4(from)),
                    icmp_type,
                    code,
                    via: Attribution::IcmpApi,
                },
            ),
            None => {
                Outcome::network_error(&tl, at, ProbeStatus::Error(ErrorCode::Os(status as i32)))
            }
        },
        Err(err) => Outcome::os_error(&tl, at, &err, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_helper_statuses_map_to_icmp() {
        assert_eq!(
            status_as_icmp(IP_TTL_EXPIRED_TRANSIT),
            Some((packet::ICMP_TIME_EXCEEDED, 0))
        );
        assert_eq!(
            status_as_icmp(IP_DEST_PORT_UNREACHABLE),
            Some((packet::ICMP_DEST_UNREACHABLE, 3))
        );
        assert_eq!(status_as_icmp(IP_SUCCESS), None);
    }

    #[test]
    fn capability_check_does_not_fail() {
        // Whatever this Windows supports, the check itself must return.
        let _ = winsock_icmp();
    }
}
