//! Linux: nl80211 over a generic-netlink socket. Reading needs no privileges (ADR 005).
//!
//! Runtime behavior is unverified in S03 (no Linux machine with Wi-Fi); the parsing is
//! unit-tested in `nl80211.rs`.

// Raw libc socket calls.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use super::nl80211::{self as nl, Message};
use super::{ApiCall, WifiConnection, WifiError};

/// Per-receive timeout and the deadline for one whole dump.
const RECV_TIMEOUT: Duration = Duration::from_millis(500);
const DUMP_DEADLINE: Duration = Duration::from_secs(2);

struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    fn open() -> io::Result<Socket> {
        // SAFETY: plain socket(2) call; the result is checked before use.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_GENERIC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a freshly created descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: RECV_TIMEOUT.as_micros() as libc::suseconds_t,
        };
        // SAFETY: `tv` is a valid timeval and the length matches it.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Socket { fd, seq: 0 })
    }

    /// Sends one request and collects the payloads of all reply messages until `NLMSG_DONE`
    /// (dump) or the first reply (non-dump).
    fn request(
        &mut self,
        family: u16,
        flags: u16,
        cmd: u8,
        attrs: &[(u16, &[u8])],
    ) -> io::Result<Vec<Vec<u8>>> {
        self.seq += 1;
        let seq = self.seq;
        let req = nl::build_request(family, flags, seq, cmd, attrs);
        // SAFETY: zeroed sockaddr_nl with the family set is a valid "to the kernel" address.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: `req` and `addr` outlive the call; lengths match the buffers.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let dump = flags & nl::NLM_F_DUMP == nl::NLM_F_DUMP;
        let deadline = Instant::now() + DUMP_DEADLINE;
        let mut buf = vec![0u8; 32 * 1024];
        let mut out = Vec::new();
        loop {
            if Instant::now() > deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "netlink dump deadline",
                ));
            }
            // SAFETY: `buf` is a valid writable buffer of the given length.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let msgs = nl::split_messages(&buf[..n as usize])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            for msg in msgs.iter().filter(|m: &&Message<'_>| m.seq == seq) {
                match msg.kind {
                    nl::NLMSG_DONE => return Ok(out),
                    nl::NLMSG_ERROR => {
                        if let Err(e) = nl::error_code(msg) {
                            return Err(match e {
                                nl::ParseError::Kernel(code) => io::Error::from_raw_os_error(-code),
                                other => {
                                    io::Error::new(io::ErrorKind::InvalidData, other.to_string())
                                }
                            });
                        }
                        return Ok(out); // ACK
                    }
                    _ => {
                        out.push(msg.payload.to_vec());
                        if !dump {
                            return Ok(out);
                        }
                    }
                }
            }
        }
    }
}

fn err(api: &'static str, e: impl std::fmt::Display) -> WifiError {
    WifiError {
        api,
        message: e.to_string(),
    }
}

pub(super) fn read_current() -> Result<Option<WifiConnection>, WifiError> {
    let mut sock = Socket::open().map_err(|e| err("socket(NETLINK_GENERIC)", e))?;
    let family = sock
        .request(
            nl::GENL_ID_CTRL,
            0,
            nl::CTRL_CMD_GETFAMILY,
            &[(nl::CTRL_ATTR_FAMILY_NAME, b"nl80211\0")],
        )
        .map_err(|e| err("CTRL_CMD_GETFAMILY(nl80211)", e))?
        .first()
        .and_then(|p| nl::parse_family_id(p));
    // No nl80211 family: no cfg80211 driver loaded, so no Wi-Fi.
    let Some(family) = family else {
        return Ok(None);
    };

    let mut calls = vec![ApiCall::ok("CTRL_CMD_GETFAMILY(nl80211)")];
    let interfaces: Vec<nl::Interface> = sock
        .request(family, nl::NLM_F_DUMP, nl::NL80211_CMD_GET_INTERFACE, &[])
        .map_err(|e| err("NL80211_CMD_GET_INTERFACE", e))?
        .iter()
        .map(|p| nl::parse_interface(p))
        .collect();
    calls.push(ApiCall::ok("NL80211_CMD_GET_INTERFACE"));

    // Prefer a station interface that is associated (has a frequency), then any station.
    let Some(iface) = interfaces
        .iter()
        .filter(|i| i.iftype == Some(nl::NL80211_IFTYPE_STATION))
        .max_by_key(|i| (i.frequency_mhz.is_some(), i.ssid.is_some()))
    else {
        return Ok(None);
    };
    let ifindex = iface.ifindex.unwrap_or_default().to_ne_bytes();

    let station = match sock.request(
        family,
        nl::NLM_F_DUMP,
        nl::NL80211_CMD_GET_STATION,
        &[(nl::NL80211_ATTR_IFINDEX, &ifindex)],
    ) {
        Ok(payloads) => {
            calls.push(ApiCall::ok("NL80211_CMD_GET_STATION"));
            payloads.first().map(|p| nl::parse_station(p))
        }
        Err(e) => {
            calls.push(ApiCall::failed("NL80211_CMD_GET_STATION", e.to_string()));
            None
        }
    };
    let surveys: Vec<nl::Survey> = match sock.request(
        family,
        nl::NLM_F_DUMP,
        nl::NL80211_CMD_GET_SURVEY,
        &[(nl::NL80211_ATTR_IFINDEX, &ifindex)],
    ) {
        Ok(payloads) => {
            calls.push(ApiCall::ok("NL80211_CMD_GET_SURVEY"));
            payloads.iter().map(|p| nl::parse_survey(p)).collect()
        }
        // Some drivers do not implement surveys: noise stays unknown.
        Err(e) => {
            calls.push(ApiCall::failed("NL80211_CMD_GET_SURVEY", e.to_string()));
            Vec::new()
        }
    };

    Ok(Some(nl::to_connection(
        iface,
        station.as_ref(),
        &surveys,
        calls,
    )))
}
