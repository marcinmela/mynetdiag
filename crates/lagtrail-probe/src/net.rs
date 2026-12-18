//! Socket setup shared by the probes, and the mapping of OS errors to statuses.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol as SockProtocol, SockAddr, Socket, Type};

use crate::result::{ErrorCode, Permission, ProbeStatus};

/// A non-blocking socket of the target's address family, bound to `port` (0: any).
///
/// Fixed source ports are bound **without** `SO_REUSEADDR` (ADR 004), except when `reuse` is
/// set (TTL-limited TCP probes, which may leave a half-open connection behind).
pub(crate) fn bound_socket(
    target: IpAddr,
    ty: Type,
    protocol: SockProtocol,
    port: Option<u16>,
    reuse: bool,
) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(target_addr(target, 0)),
        ty,
        Some(protocol),
    )?;
    if reuse {
        socket.set_reuse_address(true)?;
    }
    if target.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(unspecified(target, port.unwrap_or(0))))?;
    Ok(socket)
}

/// Sets the TTL (IPv4) or unicast hop limit (IPv6).
pub(crate) fn set_ttl(socket: &Socket, target: IpAddr, ttl: u8) -> io::Result<()> {
    match target {
        IpAddr::V4(_) => socket.set_ttl_v4(u32::from(ttl)),
        IpAddr::V6(_) => socket.set_unicast_hops_v6(u32::from(ttl)),
    }
}

pub(crate) fn target_addr(ip: IpAddr, port: u16) -> SocketAddr {
    SocketAddr::new(ip, port)
}

fn unspecified(target: IpAddr, port: u16) -> SocketAddr {
    let ip = match target {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(ip, port)
}

pub(crate) fn local_addr(socket: &Socket) -> Option<SocketAddr> {
    socket.local_addr().ok()?.as_socket()
}

/// What an OS error means for a probe. `udp` decides how "connection refused/reset" reads:
/// for UDP it is the OS reporting an ICMP port unreachable.
pub(crate) fn classify(err: &io::Error, udp: bool) -> ProbeStatus {
    use io::ErrorKind as K;
    let raw = err.raw_os_error();
    let code = match err.kind() {
        K::PermissionDenied => {
            return ProbeStatus::Blocked(Permission::Os(raw.unwrap_or_default()));
        }
        K::TimedOut | K::WouldBlock => return ProbeStatus::Timeout,
        K::ConnectionRefused | K::ConnectionReset if udp => ErrorCode::PortUnreachable,
        K::ConnectionRefused => ErrorCode::ConnectionRefused,
        K::HostUnreachable => ErrorCode::HostUnreachable,
        K::NetworkUnreachable => ErrorCode::NetworkUnreachable,
        K::AddrInUse => ErrorCode::AddrInUse,
        K::AddrNotAvailable => ErrorCode::AddrNotAvailable,
        K::NetworkDown => ErrorCode::NetworkDown,
        _ => match raw {
            Some(code) if is_permission_errno(code) => {
                return ProbeStatus::Blocked(Permission::Os(code));
            }
            Some(code) => ErrorCode::Os(code),
            None => ErrorCode::Os(0),
        },
    };
    ProbeStatus::Error(code)
}

/// EPERM is reported as `PermissionDenied` by std on Unix, but some calls return EACCES/EPERM
/// in ways std leaves as `Other`; Windows uses WSAEACCES.
fn is_permission_errno(code: i32) -> bool {
    #[cfg(unix)]
    {
        code == nix::libc::EPERM || code == nix::libc::EACCES
    }
    #[cfg(windows)]
    {
        code == windows_sys::Win32::Networking::WinSock::WSAEACCES
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = code;
        false
    }
}

/// `true` for "the operation is in progress" after a non-blocking `connect`.
pub(crate) fn connect_in_progress(err: &io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(nix::libc::EINPROGRESS) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEWOULDBLOCK) {
        return true;
    }
    err.kind() == io::ErrorKind::WouldBlock
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_to_statuses() {
        let kind = |k| io::Error::from(k);
        assert_eq!(
            classify(&kind(io::ErrorKind::ConnectionRefused), false),
            ProbeStatus::Error(ErrorCode::ConnectionRefused)
        );
        assert_eq!(
            classify(&kind(io::ErrorKind::ConnectionRefused), true),
            ProbeStatus::Error(ErrorCode::PortUnreachable)
        );
        assert_eq!(
            classify(&kind(io::ErrorKind::ConnectionReset), true),
            ProbeStatus::Error(ErrorCode::PortUnreachable)
        );
        assert_eq!(
            classify(&kind(io::ErrorKind::HostUnreachable), false),
            ProbeStatus::Error(ErrorCode::HostUnreachable)
        );
        assert_eq!(
            classify(&kind(io::ErrorKind::AddrInUse), true),
            ProbeStatus::Error(ErrorCode::AddrInUse)
        );
        assert_eq!(
            classify(&kind(io::ErrorKind::TimedOut), false),
            ProbeStatus::Timeout
        );
        assert!(matches!(
            classify(&kind(io::ErrorKind::PermissionDenied), false),
            ProbeStatus::Blocked(Permission::Os(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn raw_errno_maps_like_the_kind() {
        use nix::libc;
        let raw = io::Error::from_raw_os_error;
        assert_eq!(
            classify(&raw(libc::EACCES), false),
            ProbeStatus::Blocked(Permission::Os(libc::EACCES))
        );
        assert_eq!(
            classify(&raw(libc::EHOSTUNREACH), false),
            ProbeStatus::Error(ErrorCode::HostUnreachable)
        );
        assert_eq!(
            classify(&raw(libc::ECONNREFUSED), true),
            ProbeStatus::Error(ErrorCode::PortUnreachable)
        );
        assert_eq!(
            classify(&raw(libc::EMSGSIZE), true),
            ProbeStatus::Error(ErrorCode::Os(libc::EMSGSIZE))
        );
    }

    #[test]
    fn fixed_source_port_is_bound_without_reuse() {
        let target = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let first = bound_socket(target, Type::DGRAM, SockProtocol::UDP, None, false).unwrap();
        let port = local_addr(&first).unwrap().port();
        let second = bound_socket(target, Type::DGRAM, SockProtocol::UDP, Some(port), false);
        assert_eq!(
            classify(&second.unwrap_err(), true),
            ProbeStatus::Error(ErrorCode::AddrInUse)
        );
        drop(first);
        let third =
            bound_socket(target, Type::DGRAM, SockProtocol::UDP, Some(port), false).unwrap();
        assert_eq!(local_addr(&third).unwrap().port(), port);
    }
}
