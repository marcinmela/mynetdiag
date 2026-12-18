//! Windows: ICMP through the IP Helper API (`IcmpSendEcho2`, the API `tracert` uses), and for
//! UDP and TCP the newer Winsock options that report ICMP errors to unprivileged sockets:
//! `IP_RECVERR` with `WSARecvMsg` (UDP) and `TCP_FAIL_CONNECT_ON_ICMP_ERROR` with
//! `TCP_ICMP_ERROR_INFO` (TCP). The structures behind them (`ICMP_ERROR_INFO`) are documented
//! for Windows 10 build 20348 and later.
//!
//! This is the only module of the spike that needs `unsafe` (FFI); each block states why it
//! is sound.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::windows::io::AsRawSocket;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use socket2::{Protocol, SockAddr, Socket, Type};
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT, IcmpCloseHandle,
    IcmpCreateFile, IcmpSendEcho2,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, CMSGHDR, ICMP_ERROR_INFO, IP_RECVERR, IPPROTO_IP, IPPROTO_TCP, LPFN_WSARECVMSG,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_UDP_NETRESET, SOCKET, SOCKET_ERROR,
    TCP_FAIL_CONNECT_ON_ICMP_ERROR, TCP_ICMP_ERROR_INFO, WSABUF, WSAGetLastError, WSAID_WSARECVMSG,
    WSAIoctl, WSAMSG, getsockopt, setsockopt,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

use crate::packet;
use crate::portable::{bound_socket, tcp_port, udp_port};
use crate::report::{Row, Status};
use crate::{Ctx, Hop, PACE, REPEATS, TCP_PORT, UDP_PORT, ttl_sweep};

const IP_REQ_TIMED_OUT: u32 = 11010;

pub fn environment() -> Vec<(&'static str, String)> {
    let version = std::process::Command::new("cmd")
        .args(["/C", "ver"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|err| format!("unknown ({err})"));
    // SAFETY: no arguments; returns a BOOL.
    let admin = unsafe { IsUserAnAdmin() } != 0;
    let user = if admin {
        "elevated administrator"
    } else {
        "standard user (not elevated)"
    };
    vec![("OS", version), ("user", user.to_owned())]
}

/// An IP Helper ICMP handle, closed on drop.
struct IcmpHandle(HANDLE);

impl IcmpHandle {
    fn open() -> io::Result<Self> {
        // SAFETY: no arguments; the result is checked against INVALID_HANDLE_VALUE.
        let handle = unsafe { IcmpCreateFile() };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// One synchronous echo with `ttl`. Returns the reply status and the answering address.
    fn echo(&self, dst: Ipv4Addr, ttl: u8, timeout: Duration) -> io::Result<(u32, Ipv4Addr)> {
        let data = *b"lagtrail-s02";
        let options = IP_OPTION_INFORMATION {
            Ttl: ttl,
            Tos: 0,
            Flags: 0,
            OptionsSize: 0,
            OptionsData: null_mut(),
        };
        // Room for one reply, the echoed data and an ICMP error's quoted header (docs: + 8).
        let mut reply = vec![0u8; size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 64];
        // SAFETY: the handle is open; `data`, `options` and `reply` outlive the call and the
        // sizes passed match them; with no event and no APC routine the call is synchronous.
        let count = unsafe {
            IcmpSendEcho2(
                self.0,
                null_mut(),
                None,
                null(),
                u32::from_ne_bytes(dst.octets()),
                data.as_ptr().cast(),
                data.len() as u16,
                &options,
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                timeout.as_millis() as u32,
            )
        };
        if count == 0 {
            // SAFETY: no arguments.
            let code = unsafe { GetLastError() };
            if code == IP_REQ_TIMED_OUT {
                return Ok((IP_REQ_TIMED_OUT, Ipv4Addr::UNSPECIFIED));
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        // SAFETY: on success the buffer starts with an ICMP_ECHO_REPLY; read it unaligned.
        let first = unsafe { reply.as_ptr().cast::<ICMP_ECHO_REPLY>().read_unaligned() };
        Ok((first.Status, Ipv4Addr::from(first.Address.to_ne_bytes())))
    }
}

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from IcmpCreateFile and is closed once.
        unsafe { IcmpCloseHandle(self.0) };
    }
}

pub fn icmp_echo(ctx: &Ctx) -> Row {
    const ID: &str = "icmp-echo";
    let handle = match IcmpHandle::open() {
        Ok(h) => h,
        Err(err) => return Row::from_error(ID, "IcmpCreateFile", &err),
    };
    let mut replies = 0;
    let mut last = 0;
    for _ in 0..REPEATS {
        std::thread::sleep(PACE);
        match handle.echo(ctx.target, 128, ctx.timeout) {
            Ok((IP_SUCCESS, _)) => replies += 1,
            Ok((status, _)) => last = status,
            Err(err) => return Row::from_error(ID, "IcmpSendEcho2", &err),
        }
    }
    if replies == 0 {
        return Row::new(
            ID,
            Status::NoAnswer,
            format!("IcmpSendEcho2 permitted; no reply (last status {last})"),
        );
    }
    Row::new(
        ID,
        Status::Works,
        format!("{replies}/{REPEATS} replies via IcmpSendEcho2"),
    )
}

pub fn icmp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "icmp-ttl";
    let handle = match IcmpHandle::open() {
        Ok(h) => h,
        Err(err) => return Row::from_error(ID, "IcmpCreateFile", &err),
    };
    ttl_sweep(ID, ctx, |ttl, _| {
        match handle.echo(ctx.target, ttl, ctx.timeout) {
            Ok((IP_TTL_EXPIRED_TRANSIT, router)) => Hop::TimeExceeded {
                router,
                how: "IcmpSendEcho2 status IP_TTL_EXPIRED_TRANSIT".into(),
            },
            Ok((IP_SUCCESS, _)) => Hop::Reached("echo reply".into()),
            Ok((IP_REQ_TIMED_OUT, _)) => Hop::Silent,
            Ok((status, _)) => Hop::Unattributed(format!("IcmpSendEcho2 status {status}")),
            Err(err) => Hop::Refused(Row::from_error(ID, "IcmpSendEcho2", &err)),
        }
    })
}

fn raw(socket: &Socket) -> SOCKET {
    socket.as_raw_socket() as SOCKET
}

fn wsa_error() -> io::Error {
    // SAFETY: no arguments.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn set_dword(socket: &Socket, level: i32, name: i32, value: u32) -> io::Result<()> {
    // SAFETY: `value` is a live DWORD and its size is passed.
    let rc = unsafe {
        setsockopt(
            raw(socket),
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

fn ioctl_dword(socket: &Socket, code: u32, value: u32) -> io::Result<()> {
    let mut returned = 0u32;
    // SAFETY: input is a live DWORD with its size; no output buffer; synchronous call.
    let rc = unsafe {
        WSAIoctl(
            raw(socket),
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

fn wsa_recvmsg_fn(socket: &Socket) -> io::Result<LPFN_WSARECVMSG> {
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

fn sockaddr_inet_v4(info: &ICMP_ERROR_INFO) -> Ipv4Addr {
    // SAFETY: every variant of SOCKADDR_INET starts with the address family; read the IPv4
    // variant only when the family says so.
    unsafe {
        if info.srcaddress.si_family == AF_INET {
            Ipv4Addr::from(info.srcaddress.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
        } else {
            Ipv4Addr::UNSPECIFIED
        }
    }
}

/// The outcome of one `WSARecvMsg` with `IP_RECVERR` enabled.
struct RecvResult {
    error: Option<io::Error>,
    bytes: u32,
    icmp: Option<ICMP_ERROR_INFO>,
}

fn recv_with_errors(socket: &Socket, recvmsg: LPFN_WSARECVMSG) -> RecvResult {
    let Some(recvmsg) = recvmsg else {
        return RecvResult {
            error: Some(io::Error::other("no WSARecvMsg")),
            bytes: 0,
            icmp: None,
        };
    };
    let mut data = [0u8; 512];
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
    // SAFETY: all buffers referenced by `msg` live until the call returns; synchronous call.
    let rc = unsafe { recvmsg(raw(socket), &mut msg, &mut bytes, null_mut(), None) };
    let error = (rc == SOCKET_ERROR).then(wsa_error);
    // Walk the control messages that the call filled in.
    let mut icmp = None;
    let used = msg.Control.len as usize;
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
            icmp = Some(unsafe {
                base.add(offset + header)
                    .cast::<ICMP_ERROR_INFO>()
                    .read_unaligned()
            });
        }
        offset += cmsg.cmsg_len.next_multiple_of(8);
    }
    RecvResult { error, bytes, icmp }
}

/// UDP from a fixed source port with a set TTL; ICMP errors through `IP_RECVERR` (and
/// `SIO_UDP_NETRESET`, which makes Windows report TTL expiry on UDP sockets at all).
pub fn udp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "udp-ttl";
    let port = match udp_port(ctx) {
        Ok(p) => p,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SocketAddrV4::new(ctx.target, UDP_PORT);
    ttl_sweep(ID, ctx, |ttl, seq| {
        let setup = (|| -> io::Result<(Socket, LPFN_WSARECVMSG)> {
            let socket = bound_socket(Type::DGRAM, Protocol::UDP, port, false)?;
            set_dword(&socket, IPPROTO_IP, IP_RECVERR, 1)?;
            ioctl_dword(&socket, SIO_UDP_NETRESET, 1)?;
            socket.connect(&SockAddr::from(dst))?;
            socket.set_ttl_v4(u32::from(ttl))?;
            socket.set_read_timeout(Some(ctx.timeout))?;
            let recvmsg = wsa_recvmsg_fn(&socket)?;
            socket.send(&packet::dns_query(ctx.id.wrapping_add(seq)))?;
            Ok((socket, recvmsg))
        })();
        let (socket, recvmsg) = match setup {
            Ok(s) => s,
            Err(err) => return Hop::Refused(Row::from_error(ID, "UDP probe setup", &err)),
        };
        let started = Instant::now();
        let result = recv_with_errors(&socket, recvmsg);
        match (result.icmp, result.error) {
            (Some(info), err) if info.r#type == packet::ICMP_TIME_EXCEEDED => Hop::TimeExceeded {
                router: sockaddr_inet_v4(&info),
                how: format!(
                    "IP_RECVERR control message on WSARecvMsg ({})",
                    err.map_or("no error".into(), |e| e.to_string())
                ),
            },
            (Some(info), _) if info.r#type == packet::ICMP_DEST_UNREACHABLE => {
                Hop::Reached(format!("ICMP unreachable code {}", info.code))
            }
            (Some(info), _) => Hop::Unattributed(format!("ICMP type {}", info.r#type)),
            (None, None) => Hop::Reached(format!("{} bytes of DNS answer", result.bytes)),
            (None, Some(err)) if err.raw_os_error() == Some(10060) => Hop::Silent,
            (None, Some(err)) => Hop::Unattributed(format!(
                "WSARecvMsg failed after {} ms without a control message: {}",
                started.elapsed().as_millis(),
                crate::report::describe(&err)
            )),
        }
    })
}

/// TCP traceroute: `connect()` with a set TTL and `TCP_FAIL_CONNECT_ON_ICMP_ERROR`; after a
/// failed connect, `TCP_ICMP_ERROR_INFO` names the router.
pub fn tcp_ttl(ctx: &Ctx) -> Row {
    const ID: &str = "tcp-ttl";
    let port = match tcp_port(ctx) {
        Ok(p) => p,
        Err(err) => return Row::from_error(ID, "bind port 0", &err),
    };
    let dst = SockAddr::from(SocketAddrV4::new(ctx.target, TCP_PORT));
    ttl_sweep(ID, ctx, |ttl, _| {
        let setup = (|| -> io::Result<Socket> {
            let socket = bound_socket(Type::STREAM, Protocol::TCP, port, true)?;
            socket.set_ttl_v4(u32::from(ttl))?;
            set_dword(&socket, IPPROTO_TCP, TCP_FAIL_CONNECT_ON_ICMP_ERROR, 1)?;
            Ok(socket)
        })();
        let socket = match setup {
            Ok(s) => s,
            Err(err) => return Hop::Refused(Row::from_error(ID, "TCP probe setup", &err)),
        };
        let connect = socket.connect_timeout(&dst, ctx.timeout);
        let _ = socket.set_linger(Some(Duration::ZERO));
        let err = match connect {
            Ok(()) => return Hop::Reached("connected".into()),
            Err(err) if err.raw_os_error() == Some(10061) => return Hop::Reached("RST".into()),
            Err(err) => err,
        };
        // SAFETY: an all-zero ICMP_ERROR_INFO is valid; `info` and `len` live for the call.
        let mut info: ICMP_ERROR_INFO = unsafe { zeroed() };
        let mut len = size_of::<ICMP_ERROR_INFO>() as i32;
        let rc = unsafe {
            getsockopt(
                raw(&socket),
                IPPROTO_TCP,
                TCP_ICMP_ERROR_INFO,
                (&raw mut info).cast::<c_void>().cast(),
                &mut len,
            )
        };
        if rc == SOCKET_ERROR {
            let opt_err = wsa_error();
            if crate::portable::is_timeout(&err) {
                return Hop::Silent;
            }
            return Hop::Unattributed(format!(
                "connect: {}; TCP_ICMP_ERROR_INFO: {}",
                crate::report::describe(&err),
                crate::report::describe(&opt_err)
            ));
        }
        if info.r#type == packet::ICMP_TIME_EXCEEDED {
            return Hop::TimeExceeded {
                router: sockaddr_inet_v4(&info),
                how: format!(
                    "TCP_ICMP_ERROR_INFO after connect failed ({})",
                    crate::report::describe(&err)
                ),
            };
        }
        if crate::portable::is_timeout(&err) && info.r#type == 0 {
            return Hop::Silent;
        }
        Hop::Unattributed(format!(
            "connect: {}; ICMP type {} code {}",
            crate::report::describe(&err),
            info.r#type,
            info.code
        ))
    })
}
