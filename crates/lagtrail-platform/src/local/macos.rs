//! macOS system calls for the local connection: `sysctl`, the `SIOCGIFMEDIA` ioctl and the
//! `PF_ROUTE` socket. Only raw reads live here; the bytes are parsed by pure, unit-tested
//! functions ([`super::rtmsg`], [`super::stack`]).

// FFI to libc; each block has a SAFETY comment (ADR 005, decision 7).
#![allow(unsafe_code)]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

/// Reads a sysctl given by its MIB into a buffer. Retries when the table grows between the size
/// query and the read.
pub fn sysctl(mib: &[libc::c_int]) -> io::Result<Vec<u8>> {
    let mut mib = mib.to_vec();
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: size query: null output buffer, valid MIB pointer and length, valid `len`.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // Headroom for entries added before the second call.
        let mut buf = vec![0u8; len + len / 8 + 512];
        let mut len = buf.len();
        // SAFETY: `buf` is writable for `len` bytes; the kernel writes at most `len` bytes and
        // stores the written size in `len`.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(len);
            return Ok(buf);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOMEM) {
            return Err(err);
        }
    }
    Err(io::Error::other("sysctl table kept growing"))
}

/// Reads a sysctl by name (for example `net.inet.udp.stats`).
pub fn sysctl_by_name(name: &str) -> io::Result<Vec<u8>> {
    let cname = CString::new(name).map_err(io::Error::other)?;
    let mut len: libc::size_t = 0;
    // SAFETY: size query with a NUL-terminated name and a null output buffer.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is writable for `len` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len);
    Ok(buf)
}

/// `sysctl(CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP2, 0)`: the routing table.
pub fn route_dump() -> io::Result<Vec<u8>> {
    sysctl(&[libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP2, 0])
}

/// `sysctl(CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0)`: interfaces with 64-bit counters.
pub fn iflist2() -> io::Result<Vec<u8>> {
    sysctl(&[libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0])
}

/// `struct ifmediareq` (`<net/if.h>`), 44 bytes, packed to 4 on macOS.
#[repr(C, packed(4))]
struct IfMediaReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    current: libc::c_int,
    mask: libc::c_int,
    status: libc::c_int,
    active: libc::c_int,
    count: libc::c_int,
    ulist: *mut libc::c_int,
}

/// `_IOWR('i', 56, struct ifmediareq)`.
const SIOCGIFMEDIA: libc::c_ulong = 0xC02C_6938;

/// `(ifm_status, ifm_active)` of an interface from `SIOCGIFMEDIA`.
pub fn media(interface: &str) -> io::Result<(i32, i32)> {
    const _: () = assert!(std::mem::size_of::<IfMediaReq>() == 44);
    let bytes = interface.as_bytes();
    if bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: plain socket creation; the descriptor is owned right away.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid descriptor that nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut req = IfMediaReq {
        name: [0; libc::IFNAMSIZ],
        current: 0,
        mask: 0,
        status: 0,
        active: 0,
        count: 0,
        ulist: std::ptr::null_mut(),
    };
    for (dst, src) in req.name.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    // SAFETY: `req` is a valid `ifmediareq` with a NUL-terminated name and `count = 0`, so the
    // kernel writes no media list.
    let rc = unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGIFMEDIA, &mut req) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((req.status, req.active))
}

/// A `PF_ROUTE` socket that receives routing messages (link, address and route changes).
pub struct RouteSocket {
    fd: OwnedFd,
}

impl RouteSocket {
    /// Opens the socket with a receive timeout, so a reader can check a stop flag.
    pub fn open(timeout: Duration) -> io::Result<Self> {
        // SAFETY: plain socket creation; the descriptor is owned right away.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh, valid descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: valid descriptor and a `timeval` of the right size.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(RouteSocket { fd })
    }

    /// Receives one message into `buf`. `Ok(None)` when the timeout passed without one.
    pub fn recv<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
        // SAFETY: `buf` is writable for `buf.len()` bytes.
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            return match err.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => Ok(None),
                _ => Err(err),
            };
        }
        Ok(Some(&buf[..n as usize]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kernel_tables() {
        // Loopback always exists, so both tables are non-empty and parse.
        let counters = super::super::rtmsg::parse_iflist2(&iflist2().unwrap());
        assert!(counters.iter().any(|c| c.name == "lo0"), "{counters:?}");
        let routes = super::super::rtmsg::parse_route_dump(&route_dump().unwrap());
        assert!(routes.iter().any(|r| r.destination.is_loopback()));
        assert!(sysctl_by_name("net.inet.udp.stats").unwrap().len() >= 40);
        assert!(sysctl_by_name("no.such.sysctl").is_err());
    }

    #[test]
    fn media_of_loopback_and_unknown() {
        // Loopback has no media; an unknown name fails. Neither may panic.
        let _ = media("lo0");
        assert!(media("nosuchif99").is_err());
        assert!(media(&"x".repeat(32)).is_err());
    }

    #[test]
    fn route_socket_times_out() {
        let socket = RouteSocket::open(Duration::from_millis(50)).unwrap();
        let mut buf = [0u8; 2048];
        let started = std::time::Instant::now();
        // Either a message arrives or the timeout passes; it must not block.
        let _ = socket.recv(&mut buf).unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
