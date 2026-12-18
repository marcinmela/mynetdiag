//! Per-OS parts of the probes, following ADR 004:
//!
//! | OS      | ICMP echo                               | ICMP errors for UDP/TCP probes                     |
//! | ------- | --------------------------------------- | -------------------------------------------------- |
//! | macOS   | the per-process ICMP datagram listener  | the same listener, matched by the quoted ports      |
//! | Linux   | a ping socket per probe (`blocked` when `ping_group_range` excludes the user) | `IP_RECVERR` error queue of the probe socket |
//! | Windows | `IcmpSendEcho2` on a blocking thread    | Winsock `IP_RECVERR` / `TCP_ICMP_ERROR_INFO` behind a capability check (experimental) |
//!
//! Each OS module provides `Shared` (per-[`Prober`](crate::Prober) state), `icmp_echo`,
//! `prepare_udp`, `prepare_tcp`, `udp_recv`, `tcp_icmp_error` and `icmp_watch`.

use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::result::IcmpReport;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod other;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use linux::*;
#[cfg(target_os = "macos")]
pub(crate) use macos::*;
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(crate) use other::*;
#[cfg(windows)]
pub(crate) use windows::*;

/// The transport of a flow whose ICMP errors a probe wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Flow {
    Udp,
    Tcp,
}

/// What a UDP probe socket delivered.
#[derive(Debug)]
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) enum UdpEvent {
    /// A datagram of this many bytes (in the buffer).
    Data(usize),
    /// An ICMP error about a packet of this flow; `quoted` is the start of that packet's
    /// payload when the OS returns it (Linux error queue), otherwise empty.
    Icmp { report: IcmpReport, quoted: Vec<u8> },
    /// A socket error (e.g. "connection refused" for an ICMP port unreachable).
    Error(io::Error),
}

/// ICMP errors for one flow from a listener (macOS), or nothing (other OSes, which report
/// them on the probe's own socket).
pub(crate) struct IcmpWatch {
    rx: Option<mpsc::UnboundedReceiver<(IcmpReport, Instant)>>,
    /// Unregisters the flow when dropped.
    _registration: Option<Box<dyn Send + Sync>>,
}

impl IcmpWatch {
    pub fn none() -> Self {
        Self {
            rx: None,
            _registration: None,
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn new(
        rx: mpsc::UnboundedReceiver<(IcmpReport, Instant)>,
        registration: Box<dyn Send + Sync>,
    ) -> Self {
        Self {
            rx: Some(rx),
            _registration: Some(registration),
        }
    }

    /// The next ICMP error and when it arrived; never resolves without a listener.
    pub async fn next(&mut self) -> Option<(IcmpReport, Instant)> {
        match &mut self.rx {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        }
    }

    /// After a socket error that an ICMP error can cause: the listener's report of that ICMP
    /// error, if it arrives within [`ICMP_REPORT_GRACE`] (and before `deadline`). `None` at once
    /// without a listener.
    ///
    /// macOS reports an ICMP error twice: as a socket error on the probe's socket (Time
    /// Exceeded becomes `EHOSTUNREACH` on a connected UDP socket and on a connecting TCP socket)
    /// and through the listener, with the type, code and sender. The socket error often wins
    /// the race; only the report says which router answered (ADR 011).
    pub async fn report_after_socket_error(
        &mut self,
        deadline: Instant,
    ) -> Option<(IcmpReport, Instant)> {
        self.rx.as_ref()?;
        let until = deadline.min(Instant::now() + ICMP_REPORT_GRACE);
        tokio::time::timeout_at(until, self.next())
            .await
            .ok()
            .flatten()
    }
}

/// How long a probe waits after a socket error for the listener's report of the ICMP error
/// behind it ([`IcmpWatch::report_after_socket_error`]).
pub(crate) const ICMP_REPORT_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

/// Plain receive, for OSes that report ICMP errors as socket errors only.
#[cfg_attr(any(target_os = "linux"), allow(dead_code))]
pub(crate) async fn plain_udp_recv(socket: &UdpSocket, buf: &mut [u8]) -> UdpEvent {
    match socket.recv(buf).await {
        Ok(n) => UdpEvent::Data(n),
        Err(err) => UdpEvent::Error(err),
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) async fn no_icmp_watch(
    _ctx: &crate::probes::Ctx<'_>,
    _flow: Flow,
    _local: Option<SocketAddr>,
    _dst: SocketAddr,
) -> IcmpWatch {
    IcmpWatch::none()
}
