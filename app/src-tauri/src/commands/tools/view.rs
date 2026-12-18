//! Results of the tools as the UI receives them (`app/ui/src/tabs/tools/types.ts`): camelCase,
//! durations in milliseconds. Statuses keep the probe engine's names (ADR 009).

use std::net::IpAddr;
use std::time::Duration;

use lagtrail_core::fingerprint::{Lookup, PublicFingerprint};
use lagtrail_probe::dig::{DigFlags, DigRecord, DigResult, Transport};
use lagtrail_probe::http_timing::{HttpError, HttpResult};
use lagtrail_probe::trace::{HopVerdict, PathTrace};
use lagtrail_probe::{ProbeResult, ProbeStatus};
use serde::Serialize;

pub fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn opt_ms(d: Option<Duration>) -> Option<f64> {
    d.map(ms)
}

/// The latest result of a run, by tool.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(
    tag = "tool",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ToolResult {
    Ping(PingResult),
    Trace(TraceResult),
    Dns(DnsResult),
    Tcp(TcpResult),
    Http(HttpView),
    Whoami(WhoamiResult),
    Speed(Box<crate::speed::SpeedView>),
}

/// One probe of a series (ping, TCP).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    /// From 1, in the order sent.
    pub seq: u32,
    #[serde(flatten)]
    pub status: ProbeStatus,
    /// Within the timeout.
    pub rtt_ms: Option<f64>,
    /// An answer after the timeout (counted as late, not as loss).
    pub late_ms: Option<f64>,
    /// Who answered (ICMP).
    pub from: Option<IpAddr>,
}

impl Sample {
    pub fn of(seq: u32, result: &ProbeResult) -> Sample {
        let from = match &result.reply {
            Some(lagtrail_probe::Reply::IcmpEcho { from, .. }) => Some(*from),
            _ => result.icmp.and_then(|i| i.from),
        };
        Sample {
            seq,
            status: result.status,
            rtt_ms: opt_ms(result.rtt),
            late_ms: opt_ms(result.late),
            from,
        }
    }
}

/// Counts and round-trip times of a series.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub sent: u32,
    pub answered: u32,
    pub late: u32,
    pub lost: u32,
    pub errors: u32,
    /// Skipped or blocked: nothing was measured (not loss).
    pub not_measured: u32,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub stdev_ms: Option<f64>,
    /// Mean difference between consecutive round-trip times.
    pub jitter_ms: Option<f64>,
}

impl Summary {
    pub fn of(samples: &[Sample]) -> Summary {
        let mut s = Summary::default();
        let mut rtts = Vec::new();
        for sample in samples {
            match sample.status {
                ProbeStatus::Ok => {
                    s.answered += 1;
                    rtts.extend(sample.rtt_ms);
                }
                ProbeStatus::Timeout if sample.late_ms.is_some() => s.late += 1,
                ProbeStatus::Timeout => s.lost += 1,
                ProbeStatus::Error(_) => s.errors += 1,
                ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_) => s.not_measured += 1,
            }
            if !matches!(
                sample.status,
                ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_)
            ) {
                s.sent += 1;
            }
        }
        if !rtts.is_empty() {
            let n = rtts.len() as f64;
            let avg = rtts.iter().sum::<f64>() / n;
            let var = rtts.iter().map(|r| (r - avg).powi(2)).sum::<f64>() / n;
            s.min_ms = rtts.iter().copied().reduce(f64::min);
            s.max_ms = rtts.iter().copied().reduce(f64::max);
            s.avg_ms = Some(avg);
            s.stdev_ms = Some(var.sqrt());
            if rtts.len() > 1 {
                let diffs: f64 = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
                s.jitter_ms = Some(diffs / (n - 1.0));
            }
        }
        s
    }
}

/// The most samples kept for display; the summary counts all of them.
pub const MAX_SAMPLES: usize = 600;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingResult {
    pub address: IpAddr,
    /// Probes planned.
    pub count: u32,
    pub summary: Summary,
    /// The last [`MAX_SAMPLES`] probes.
    pub samples: Vec<Sample>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpResult {
    pub address: IpAddr,
    pub port: u16,
    pub count: u32,
    pub summary: Summary,
    pub samples: Vec<Sample>,
}

/// One hop of a traceroute or MTR.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HopView {
    pub ttl: u8,
    pub sent: u16,
    pub answered: u16,
    /// Share of probes without an answer, 0–1. Loss only when `verdict` says so (§8.4).
    pub missing: f64,
    /// Routers that answered, most answers first.
    pub responders: Vec<IpAddr>,
    pub last_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub stdev_ms: Option<f64>,
    pub verdict: HopVerdict,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceResult {
    pub address: IpAddr,
    pub rounds: u16,
    pub planned_rounds: u16,
    pub hops: Vec<HopView>,
    pub destination_ttl: Option<u8>,
    /// Share of the destination's answers missing: the path's real loss.
    pub destination_loss: Option<f64>,
    /// Where the loss toward the destination starts.
    pub loss_from_ttl: Option<u8>,
    /// Why the sweep could not go on (blocked, unsupported), if so.
    pub stopped: Option<ProbeStatus>,
}

impl TraceResult {
    pub fn of(address: IpAddr, planned_rounds: u16, trace: &PathTrace) -> TraceResult {
        let analysis = &trace.analysis;
        let hops = analysis
            .hops
            .iter()
            .map(|h| HopView {
                ttl: h.ttl,
                sent: h.sent,
                answered: h.answered,
                missing: h.missing,
                responders: h.responders.iter().map(|r| r.addr).collect(),
                last_ms: h.rtt.map(|r| ms(r.last)),
                avg_ms: h.rtt.map(|r| ms(r.avg)),
                min_ms: h.rtt.map(|r| ms(r.min)),
                max_ms: h.rtt.map(|r| ms(r.max)),
                stdev_ms: h.rtt.map(|r| ms(r.stdev)),
                verdict: h.verdict,
            })
            .collect();
        TraceResult {
            address,
            rounds: trace.rounds,
            planned_rounds,
            hops,
            destination_ttl: analysis.destination_ttl,
            destination_loss: analysis.destination_loss,
            loss_from_ttl: analysis.loss_from_ttl,
            stopped: trace.stopped,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordView {
    pub name: String,
    pub ttl: u32,
    pub class: String,
    pub record_type: String,
    pub data: String,
}

impl From<&DigRecord> for RecordView {
    fn from(r: &DigRecord) -> Self {
        RecordView {
            name: r.name.clone(),
            ttl: r.ttl,
            class: r.class.clone(),
            record_type: r.record_type.clone(),
            data: r.data.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagsView {
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub authentic_data: bool,
    pub checking_disabled: bool,
}

impl From<DigFlags> for FlagsView {
    fn from(f: DigFlags) -> Self {
        FlagsView {
            authoritative: f.authoritative,
            truncated: f.truncated,
            recursion_desired: f.recursion_desired,
            recursion_available: f.recursion_available,
            authentic_data: f.authentic_data,
            checking_disabled: f.checking_disabled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsResult {
    pub server: IpAddr,
    /// The name asked (a reverse name for a PTR query of an address).
    pub name: String,
    pub protocol: Transport,
    #[serde(flatten)]
    pub status: ProbeStatus,
    pub rtt_ms: Option<f64>,
    pub connect_ms: Option<f64>,
    pub rcode: Option<u16>,
    pub rcode_name: Option<String>,
    pub flags: FlagsView,
    pub answers: Vec<RecordView>,
    pub authority: Vec<RecordView>,
    pub additional: Vec<RecordView>,
    pub bytes: usize,
    /// Encrypted transports (S21): the TLS or QUIC handshake, and the session.
    pub handshake_ms: Option<f64>,
    pub tls_version: Option<String>,
    pub tls_cipher: Option<String>,
    /// A technical detail of a failure (not translated; `detail` is the status's).
    pub error_detail: Option<String>,
}

impl DnsResult {
    pub fn of(server: IpAddr, name: String, r: &DigResult) -> DnsResult {
        DnsResult {
            server,
            name,
            protocol: r.transport,
            status: r.status,
            rtt_ms: opt_ms(r.rtt),
            connect_ms: opt_ms(r.connect),
            rcode: r.rcode,
            rcode_name: r.rcode_name.clone(),
            flags: r.flags.into(),
            answers: r.answers.iter().map(Into::into).collect(),
            authority: r.authority.iter().map(Into::into).collect(),
            additional: r.additional.iter().map(Into::into).collect(),
            bytes: r.bytes,
            handshake_ms: opt_ms(r.handshake),
            tls_version: r.tls.as_ref().and_then(|t| t.version.clone()),
            tls_cipher: r.tls.as_ref().and_then(|t| t.cipher.clone()),
            error_detail: r.detail.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpView {
    pub url: String,
    pub error: Option<HttpError>,
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
    pub dns_ms: Option<f64>,
    pub connect_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub first_byte_ms: Option<f64>,
    pub body_ms: Option<f64>,
    pub total_ms: f64,
    pub tls_version: Option<String>,
    pub tls_cipher: Option<String>,
    pub status: Option<u16>,
    pub version: Option<String>,
    pub location: Option<String>,
    pub server: Option<String>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
    pub body_bytes: u64,
    pub body_truncated: bool,
}

impl HttpView {
    pub fn of(url: String, r: HttpResult) -> HttpView {
        let t = r.timings;
        HttpView {
            url,
            error: r.error,
            address: r.address.map(|a| a.ip()),
            port: r.address.map(|a| a.port()),
            dns_ms: opt_ms(t.dns),
            connect_ms: opt_ms(t.connect),
            tls_ms: opt_ms(t.tls),
            first_byte_ms: opt_ms(t.first_byte),
            body_ms: opt_ms(t.body),
            total_ms: ms(t.total),
            tls_version: r.tls.as_ref().and_then(|t| t.version.clone()),
            tls_cipher: r.tls.and_then(|t| t.cipher),
            status: r.status,
            version: r.version,
            location: r.location,
            server: r.server,
            content_type: r.content_type,
            content_length: r.content_length,
            body_bytes: r.body_bytes,
            body_truncated: r.body_truncated,
        }
    }
}

/// How a lookup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LookupState {
    Found,
    NotFound,
    Failed,
    Skipped,
}

fn state<T>(lookup: &Lookup<T>) -> (LookupState, Option<ProbeStatus>) {
    match lookup {
        Lookup::Found { .. } => (LookupState::Found, None),
        Lookup::NotFound => (LookupState::NotFound, None),
        Lookup::Failed { status } => (LookupState::Failed, Some(*status)),
        Lookup::Skipped | Lookup::Disabled => (LookupState::Skipped, None),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginView {
    pub asn: u32,
    pub name: Option<String>,
    pub prefix: String,
    pub country: String,
    pub registry: String,
    pub other_asns: Vec<u32>,
}

/// "Who is answering me": the public address as Cloudflare's resolver sees it and its origin AS
/// from Team Cymru (ADR 013).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WhoamiResult {
    pub address: Option<IpAddr>,
    pub address_lookup: LookupState,
    pub address_status: Option<ProbeStatus>,
    pub origin: Option<OriginView>,
    pub origin_lookup: LookupState,
    pub origin_status: Option<ProbeStatus>,
}

impl WhoamiResult {
    pub fn of(public: &PublicFingerprint) -> WhoamiResult {
        let (address_lookup, address_status) = state(&public.address);
        let (origin_lookup, origin_status) = state(&public.origin);
        WhoamiResult {
            address: public.address.value().copied(),
            address_lookup,
            address_status,
            origin: public.origin.value().map(|o| OriginView {
                asn: o.asn,
                name: o.name.clone(),
                prefix: o.prefix.clone(),
                country: o.country.clone(),
                registry: o.registry.clone(),
                other_asns: o.other_asns.clone(),
            }),
            origin_lookup,
            origin_status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lagtrail_probe::{ErrorCode, SkipReason};

    fn sample(seq: u32, status: ProbeStatus, rtt: Option<f64>, late: Option<f64>) -> Sample {
        Sample {
            seq,
            status,
            rtt_ms: rtt,
            late_ms: late,
            from: None,
        }
    }

    #[test]
    fn summaries_tell_late_lost_and_not_measured_apart() {
        let samples = [
            sample(1, ProbeStatus::Ok, Some(10.0), None),
            sample(2, ProbeStatus::Ok, Some(14.0), None),
            sample(3, ProbeStatus::Ok, Some(12.0), None),
            sample(4, ProbeStatus::Timeout, None, Some(2300.0)),
            sample(5, ProbeStatus::Timeout, None, None),
            sample(
                6,
                ProbeStatus::Error(ErrorCode::HostUnreachable),
                None,
                None,
            ),
            sample(7, ProbeStatus::Skipped(SkipReason::Cancelled), None, None),
        ];
        let s = Summary::of(&samples);
        assert_eq!(
            (s.sent, s.answered, s.late, s.lost, s.errors, s.not_measured),
            (6, 3, 1, 1, 1, 1)
        );
        assert_eq!(s.min_ms, Some(10.0));
        assert_eq!(s.max_ms, Some(14.0));
        assert_eq!(s.avg_ms, Some(12.0));
        assert_eq!(s.jitter_ms, Some(3.0));
    }

    #[test]
    fn samples_serialize_with_the_engine_status_names() {
        let json = serde_json::to_value(sample(
            1,
            ProbeStatus::Error(ErrorCode::PortUnreachable),
            None,
            None,
        ))
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"seq": 1, "status": "error", "detail": {"code": "port_unreachable"},
                "rttMs": null, "lateMs": null, "from": null})
        );
    }
}
