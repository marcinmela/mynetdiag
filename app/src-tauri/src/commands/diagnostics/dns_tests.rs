//! The DNS tests card of the Diagnostics tab (S21, ADR 026): what the Full diagnostics measured
//! on each resolver, shaped for the screen. The findings themselves come from the diagnosis.

use lagtrail_core::scan::{ScanReport, StepResult};
use lagtrail_probe::dig::Transport;
use lagtrail_probe::dns_checks::{
    DnsCheckReport, DnssecVerdict, IdentityVerdict, LargeVerdict, ServerReport, ServerRole,
};
use serde::Serialize;

/// One transport of one server (E2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportView {
    pub transport: Transport,
    /// `None`: not measured, or a mixed result.
    pub works: Option<bool>,
    pub answered: u16,
    pub attempts: u16,
    pub rtt_ms: Option<u64>,
}

/// What the tests found on one server; `None` where a test was not measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerView {
    pub address: String,
    pub role: ServerRole,
    pub transports: Vec<TransportView>,
    pub cached_ms: Option<u64>,
    pub uncached_ms: Option<u64>,
    /// E4: answers after the timeout, of `late_sent`.
    pub late: Option<u16>,
    pub late_sent: Option<u16>,
    pub identity: Option<IdentityVerdict>,
    /// E6: nonexistent names answered with an address, of `nxdomain_queries`.
    pub nxdomain_rewritten: Option<u16>,
    pub nxdomain_queries: Option<u16>,
    pub dnssec: Option<DnssecVerdict>,
    pub large: Option<LargeVerdict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsTestsView {
    pub servers: Vec<ServerView>,
}

fn ms(d: Option<std::time::Duration>) -> Option<u64> {
    d.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn server(s: &ServerReport) -> ServerView {
    ServerView {
        address: s.address.to_string(),
        role: s.role,
        transports: s
            .transports
            .iter()
            .map(|t| TransportView {
                transport: t.transport,
                works: t.works(),
                answered: t.answered,
                attempts: t.attempts,
                rtt_ms: ms(t.rtt),
            })
            .collect(),
        cached_ms: s.cache.as_ref().and_then(|c| ms(c.cached)),
        uncached_ms: s.cache.as_ref().and_then(|c| ms(c.uncached)),
        late: s.late.as_ref().map(|l| l.late),
        late_sent: s.late.as_ref().map(|l| l.sent),
        identity: s.identity.as_ref().map(|i| i.verdict),
        nxdomain_rewritten: s.nxdomain.as_ref().map(|n| n.rewritten),
        nxdomain_queries: s.nxdomain.as_ref().map(|n| n.queries),
        dnssec: s.dnssec.as_ref().map(|d| d.verdict),
        large: s.large.as_ref().map(|l| l.verdict),
    }
}

/// The card's view of `checks`.
pub fn of_checks(checks: &DnsCheckReport) -> DnsTestsView {
    DnsTestsView {
        servers: checks.servers.iter().map(server).collect(),
    }
}

/// The card of a run: only the Full diagnostics have one.
pub fn of(report: &ScanReport) -> Option<DnsTestsView> {
    report.steps.iter().find_map(|s| match &s.result {
        Some(StepResult::DnsChecks { report }) => Some(of_checks(report)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use lagtrail_probe::ProbeStatus;
    use lagtrail_probe::dns_checks::{CacheResult, LargeResult, TransportResult};

    use super::*;

    #[test]
    fn a_server_is_shown_with_what_was_measured() {
        let report = DnsCheckReport {
            servers: vec![ServerReport {
                address: "192.0.2.53".parse().unwrap(),
                role: ServerRole::System,
                gateway: false,
                transports: vec![TransportResult {
                    transport: Transport::Udp,
                    attempts: 2,
                    answered: 2,
                    rtt: Some(Duration::from_millis(12)),
                    handshake: None,
                    failure: None,
                    detail: None,
                    not_measured: 0,
                }],
                cache: Some(CacheResult {
                    cached: Some(Duration::from_millis(3)),
                    uncached: Some(Duration::from_millis(80)),
                    cached_answered: 3,
                    uncached_answered: 3,
                    queries: 3,
                }),
                late: None,
                identity: None,
                nxdomain: None,
                dnssec: None,
                large: Some(LargeResult {
                    udp_edns: exchange(),
                    udp_plain: exchange(),
                    tcp: exchange(),
                    verdict: LargeVerdict::Ok,
                }),
            }],
        };
        let view = of_checks(&report);
        let s = &view.servers[0];
        assert_eq!(s.address, "192.0.2.53");
        assert_eq!(s.transports[0].works, Some(true));
        assert_eq!(s.transports[0].rtt_ms, Some(12));
        assert_eq!((s.cached_ms, s.uncached_ms), (Some(3), Some(80)));
        assert_eq!(s.large, Some(LargeVerdict::Ok));
        assert!(s.late.is_none() && s.dnssec.is_none());
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["servers"][0]["role"], "system");
        assert_eq!(json["servers"][0]["transports"][0]["transport"], "udp");
    }

    fn exchange() -> lagtrail_probe::dns_checks::Exchange {
        lagtrail_probe::dns_checks::Exchange {
            status: ProbeStatus::Ok,
            bytes: 1139,
            truncated: false,
            rcode: Some(0),
        }
    }
}
