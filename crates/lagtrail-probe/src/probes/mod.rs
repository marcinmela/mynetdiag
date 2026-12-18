//! The probe bodies. Each one sends exactly one packet (the engine has already taken its place
//! in the packet budget), waits until its hard deadline at most, and returns an [`Outcome`].

mod dns;
mod icmp;
mod tcp;
mod udp;

pub(crate) use dns::query_message_with;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::time::Instant;

use crate::result::{ErrorCode, Feature, IcmpReport, ProbeResult, ProbeStatus, Reply};
use crate::spec::{ProbeKind, ProbeSpec};
use crate::sys;
use crate::watchdog::Watchdog;

/// What a probe body needs from the engine. Some fields are used by one OS only (`sys` by
/// the macOS listener, the watchdog fields by Windows' blocking ICMP call).
#[allow(dead_code)]
pub(crate) struct Ctx<'a> {
    pub spec: &'a ProbeSpec,
    pub sys: &'a sys::Shared,
    pub watchdog: &'a Watchdog,
    /// When the packet budget granted this probe its packet.
    pub granted: Instant,
    /// The hard limit the engine enforces (deadline + grace), for blocking calls.
    pub limit: Duration,
}

/// The answer window of a probe, from the moment its packet left.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeline {
    pub sent: Instant,
    /// Answers up to here count (`ok`).
    pub timeout_at: Instant,
    /// Answers up to here are recorded as late; the probe stops here.
    pub hard_at: Instant,
}

impl Timeline {
    pub fn starting_now(spec: &ProbeSpec) -> Self {
        Self::new(Instant::now(), spec)
    }

    pub fn new(sent: Instant, spec: &ProbeSpec) -> Self {
        let timeout_at = sent + spec.timeout;
        Self {
            sent,
            timeout_at,
            hard_at: timeout_at + spec.late_window,
        }
    }

    fn rtt(&self, at: Instant) -> Duration {
        at.saturating_duration_since(self.sent)
    }

    fn on_time(&self, at: Instant) -> bool {
        at <= self.timeout_at
    }
}

/// What a probe body found; the engine turns it into a [`ProbeResult`].
#[derive(Debug, Clone)]
pub(crate) struct Outcome {
    pub status: ProbeStatus,
    pub local_addr: Option<SocketAddr>,
    pub rtt: Option<Duration>,
    pub reply: Option<Reply>,
    pub icmp: Option<IcmpReport>,
    pub late: Option<Duration>,
    pub stale_replies: u16,
}

impl Outcome {
    /// The probe could not send (no rtt).
    pub fn failed(status: ProbeStatus) -> Self {
        Self {
            status,
            local_addr: None,
            rtt: None,
            reply: None,
            icmp: None,
            late: None,
            stale_replies: 0,
        }
    }

    /// A local OS error before or while sending.
    pub fn local_error(err: &io::Error, udp: bool) -> Self {
        Self::failed(crate::net::classify(err, udp))
    }

    pub fn skipped(feature: Feature) -> Self {
        Self::failed(ProbeStatus::Skipped(
            crate::result::SkipReason::Unsupported(feature),
        ))
    }

    /// Nothing attributable arrived before the hard deadline.
    pub fn timeout() -> Self {
        Self::failed(ProbeStatus::Timeout)
    }

    /// The expected answer arrived at `at`.
    pub fn answer(tl: &Timeline, at: Instant, reply: Reply) -> Self {
        let rtt = tl.rtt(at);
        if tl.on_time(at) {
            Self {
                rtt: Some(rtt),
                reply: Some(reply),
                ..Self::failed(ProbeStatus::Ok)
            }
        } else {
            Self {
                late: Some(rtt),
                ..Self::timeout()
            }
        }
    }

    /// A negative answer from the network (RST, port unreachable reported as a socket error).
    pub fn network_error(tl: &Timeline, at: Instant, status: ProbeStatus) -> Self {
        let rtt = tl.rtt(at);
        if tl.on_time(at) {
            Self {
                rtt: Some(rtt),
                ..Self::failed(status)
            }
        } else {
            Self {
                late: Some(rtt),
                ..Self::timeout()
            }
        }
    }

    /// An OS error after sending: the network answered (refused, unreachable) or the OS
    /// failed. Either way it happened at `at`.
    pub fn os_error(tl: &Timeline, at: Instant, err: &io::Error, udp: bool) -> Self {
        match crate::net::classify(err, udp) {
            ProbeStatus::Timeout => Self::timeout(),
            status => Self::network_error(tl, at, status),
        }
    }

    /// An ICMP error attributed to the probe arrived at `at`.
    pub fn icmp(tl: &Timeline, at: Instant, report: IcmpReport) -> Self {
        let mut outcome = Self::network_error(tl, at, ProbeStatus::Error(report.error_code()));
        outcome.icmp = Some(report);
        outcome
    }

    /// For a socket error that an ICMP error can cause, the attributed ICMP report if the
    /// listener delivers it shortly ([`sys::IcmpWatch::report_after_socket_error`]); otherwise
    /// `self` unchanged.
    pub async fn prefer_icmp_report(self, tl: &Timeline, icmp: &mut sys::IcmpWatch) -> Self {
        let from_icmp = matches!(
            self.status,
            ProbeStatus::Error(
                ErrorCode::HostUnreachable
                    | ErrorCode::NetworkUnreachable
                    | ErrorCode::AdminProhibited
                    | ErrorCode::Unreachable(_)
                    | ErrorCode::PortUnreachable
                    | ErrorCode::TimeExceeded
            )
        );
        if !from_icmp || self.icmp.is_some() {
            return self;
        }
        match icmp.report_after_socket_error(tl.hard_at).await {
            Some((report, at)) => Self::icmp(tl, at, report),
            None => self,
        }
    }

    pub fn malformed(tl: &Timeline, at: Instant) -> Self {
        Self::network_error(tl, at, ProbeStatus::Error(ErrorCode::MalformedReply))
    }

    pub fn with_local(mut self, local: Option<SocketAddr>) -> Self {
        self.local_addr = local;
        self
    }

    pub fn with_stale(mut self, stale: u16) -> Self {
        self.stale_replies = stale;
        self
    }

    pub(crate) fn fill(self, result: &mut ProbeResult) {
        result.status = self.status;
        result.local_addr = self.local_addr;
        result.rtt = self.rtt;
        result.reply = self.reply;
        result.icmp = self.icmp;
        result.late = self.late;
        result.stale_replies = self.stale_replies;
    }
}

/// A feature this build or address family does not offer, checked before any budget is used.
pub(crate) fn unsupported(spec: &ProbeSpec) -> Option<Feature> {
    match (&spec.kind, spec.target) {
        (ProbeKind::IcmpEcho { .. }, IpAddr::V6(_)) => Some(Feature::IcmpV6Echo),
        (ProbeKind::IcmpEcho { .. }, _) if !sys::ICMP_ECHO => Some(Feature::IcmpEcho),
        _ => None,
    }
}

/// Runs the probe body for `ctx.spec`.
pub(crate) async fn run(ctx: &Ctx<'_>) -> Outcome {
    match &ctx.spec.kind {
        ProbeKind::IcmpEcho { payload_len } => icmp::probe(ctx, *payload_len).await,
        ProbeKind::Udp { port, payload } => udp::probe(ctx, *port, payload).await,
        ProbeKind::TcpConnect { port } => tcp::probe(ctx, *port).await,
        ProbeKind::Dns {
            port,
            name,
            record_type,
            class,
        } => dns::probe(ctx, *port, name, *record_type, *class).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::Attribution;
    use std::net::Ipv4Addr;

    fn spec() -> ProbeSpec {
        ProbeSpec::udp(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 9, b"x".to_vec())
            .with_timeout(Duration::from_millis(100))
            .with_late_window(Duration::from_millis(100))
    }

    #[tokio::test(start_paused = true)]
    async fn answers_after_the_timeout_are_late_not_ok() {
        let tl = Timeline::starting_now(&spec());
        let ms = |m| tl.sent + Duration::from_millis(m);
        let on_time = Outcome::answer(&tl, ms(80), Reply::Udp { bytes: 1 });
        assert_eq!(on_time.status, ProbeStatus::Ok);
        assert_eq!(on_time.rtt, Some(Duration::from_millis(80)));
        assert_eq!(on_time.late, None);

        let late = Outcome::answer(&tl, ms(150), Reply::Udp { bytes: 1 });
        assert_eq!(late.status, ProbeStatus::Timeout);
        assert_eq!(late.rtt, None);
        assert_eq!(late.reply, None);
        assert_eq!(late.late, Some(Duration::from_millis(150)));

        let report = IcmpReport {
            from: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            icmp_type: 11,
            code: 0,
            via: Attribution::QuotedHeader,
        };
        let hop = Outcome::icmp(&tl, ms(20), report);
        assert_eq!(hop.status, ProbeStatus::Error(ErrorCode::TimeExceeded));
        assert_eq!(hop.icmp, Some(report));
        let late_hop = Outcome::icmp(&tl, ms(120), report);
        assert_eq!(late_hop.status, ProbeStatus::Timeout);
        assert_eq!(late_hop.late, Some(Duration::from_millis(120)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_socket_error_gives_way_to_the_listeners_report() {
        let tl = Timeline::starting_now(&spec());
        let socket_error = || {
            Outcome::network_error(
                &tl,
                tl.sent + Duration::from_millis(9),
                ProbeStatus::Error(ErrorCode::HostUnreachable),
            )
        };
        let report = IcmpReport {
            from: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            icmp_type: 11,
            code: 0,
            via: Attribution::QuotedHeader,
        };
        // The report follows the socket error (macOS): it wins.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut watch = sys::IcmpWatch::new(rx, Box::new(()));
        tx.send((report, tl.sent + Duration::from_millis(10)))
            .unwrap();
        let outcome = socket_error().prefer_icmp_report(&tl, &mut watch).await;
        assert_eq!(outcome.status, ProbeStatus::Error(ErrorCode::TimeExceeded));
        assert_eq!(outcome.icmp, Some(report));
        // No report within the grace: the socket error stands, after at most the grace.
        let started = Instant::now();
        let outcome = socket_error().prefer_icmp_report(&tl, &mut watch).await;
        assert_eq!(
            outcome.status,
            ProbeStatus::Error(ErrorCode::HostUnreachable)
        );
        assert!(started.elapsed() <= sys::ICMP_REPORT_GRACE);
        // No listener (Linux, Windows): no wait at all.
        let started = Instant::now();
        let outcome = socket_error()
            .prefer_icmp_report(&tl, &mut sys::IcmpWatch::none())
            .await;
        assert_eq!(
            outcome.status,
            ProbeStatus::Error(ErrorCode::HostUnreachable)
        );
        assert_eq!(started.elapsed(), Duration::ZERO);
        // A TCP RST is not an ICMP error: no wait either.
        let refused = Outcome::network_error(
            &tl,
            tl.sent,
            ProbeStatus::Error(ErrorCode::ConnectionRefused),
        );
        let started = Instant::now();
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let outcome = refused
            .prefer_icmp_report(&tl, &mut sys::IcmpWatch::new(rx, Box::new(())))
            .await;
        assert_eq!(
            outcome.status,
            ProbeStatus::Error(ErrorCode::ConnectionRefused)
        );
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[test]
    fn icmp_over_ipv6_is_unsupported_for_now() {
        let v6 = ProbeSpec::icmp_echo("2001:db8::1".parse().unwrap());
        assert_eq!(unsupported(&v6), Some(Feature::IcmpV6Echo));
        assert_eq!(unsupported(&spec()), None);
    }
}
