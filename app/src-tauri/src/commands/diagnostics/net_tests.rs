//! The network tests card of the Diagnostics tab (S21 part 2, ADR 026): what the Full
//! diagnostics measured on the router and the services, shaped for the screen. The findings
//! come from the diagnosis.

use lagtrail_core::scan::{ScanReport, StepResult};
use lagtrail_probe::http_timing::HttpErrorKind;
use lagtrail_probe::net_checks::{CaptiveVerdict, NetCheckReport, PortState, TransferVerdict};
use serde::Serialize;

fn ms(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// C5/C6: what the router said about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouterView {
    /// Manufacturer and model, as the router names itself (UPnP).
    pub model: Option<String>,
    pub upnp: bool,
    pub natpmp: bool,
    pub pcp: bool,
    /// `public`, `shared` (100.64.0.0/10) or `private`; `None` when it gave none.
    pub wan: Option<&'static str>,
    pub uptime_s: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpsView {
    pub url: String,
    pub ok: bool,
    pub certificate_rejected: bool,
    pub total_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuicView {
    pub target: String,
    pub ok: bool,
    pub handshake_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortView {
    pub target: String,
    pub state: PortState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv6View {
    pub sent: u16,
    pub v4_answered: u16,
    pub v6_answered: u16,
    pub v4_ms: Option<u64>,
    pub v6_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetTestsView {
    pub router: Option<RouterView>,
    pub https: Vec<HttpsView>,
    pub large_transfer: Option<TransferVerdict>,
    pub captive: Option<CaptiveVerdict>,
    pub quic: Vec<QuicView>,
    pub ports: Vec<PortView>,
    /// `false`: no IPv6 route, nothing was tried.
    pub ipv6_route: Option<bool>,
    pub ipv6: Option<Ipv6View>,
}

fn wan_kind(ip: std::net::IpAddr) -> &'static str {
    match ip {
        std::net::IpAddr::V4(v4)
            if v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]) =>
        {
            "shared"
        }
        std::net::IpAddr::V4(v4) if v4.is_private() => "private",
        _ => "public",
    }
}

/// The card's view of `net`.
pub fn of_checks(net: &NetCheckReport) -> NetTestsView {
    let router = net.gateway.as_ref().map(|g| {
        let upnp = g.upnp.as_ref();
        let model = upnp.and_then(|u| {
            let parts: Vec<&str> = [u.manufacturer.as_deref(), u.model_name.as_deref()]
                .into_iter()
                .flatten()
                .collect();
            (!parts.is_empty()).then(|| parts.join(" "))
        });
        RouterView {
            model,
            upnp: upnp.is_some(),
            natpmp: g.natpmp.is_some(),
            pcp: g.pcp.is_some(),
            wan: g.wan_address().map(wan_kind),
            uptime_s: upnp
                .and_then(|u| u.uptime_s)
                .or_else(|| g.natpmp.as_ref().map(|n| u64::from(n.epoch_s))),
        }
    });
    NetTestsView {
        router,
        https: net
            .https
            .iter()
            .map(|h| HttpsView {
                url: h.url.clone(),
                ok: h.ok(),
                certificate_rejected: h
                    .error
                    .as_ref()
                    .is_some_and(|e| e.kind == HttpErrorKind::Certificate),
                total_ms: ms(h.timings.total),
            })
            .collect(),
        large_transfer: net.large.as_ref().map(|l| l.verdict),
        captive: net.captive.as_ref().map(|c| c.verdict),
        quic: net
            .quic
            .iter()
            .map(|q| QuicView {
                target: format!("{}:{}", q.target.server_name, q.target.port),
                ok: q.result.status == lagtrail_probe::ProbeStatus::Ok,
                handshake_ms: q.result.handshake.map(ms),
            })
            .collect(),
        ports: net
            .ports
            .iter()
            .map(|p| PortView {
                target: std::net::SocketAddr::new(p.target.address, p.target.port).to_string(),
                state: p.state,
            })
            .collect(),
        ipv6_route: net.ipv6_route,
        ipv6: net.ipv6.map(|f| Ipv6View {
            sent: f.v4.sent.max(f.v6.sent),
            v4_answered: f.v4.answered,
            v6_answered: f.v6.answered,
            v4_ms: f.v4.median.map(ms),
            v6_ms: f.v6.median.map(ms),
        }),
    }
}

/// The card of a run: only the Full diagnostics have one.
pub fn of(report: &ScanReport) -> Option<NetTestsView> {
    report.steps.iter().find_map(|s| match &s.result {
        Some(StepResult::NetChecks { report }) => Some(of_checks(report)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use lagtrail_probe::net_checks::{GatewayReport, NatPmp, PortCheck, PortTarget, Upnp};

    use super::*;

    #[test]
    fn the_router_and_ports_are_shown_with_what_was_measured() {
        let net = NetCheckReport {
            gateway: Some(GatewayReport {
                natpmp: Some(NatPmp {
                    result: 0,
                    epoch_s: 60,
                    external: Some("100.64.0.1".parse().unwrap()),
                }),
                pcp: None,
                upnp: Some(Upnp {
                    manufacturer: Some("ExampleNet".into()),
                    model_name: Some("EX-1000".into()),
                    uptime_s: Some(3600),
                    ..Upnp::default()
                }),
            }),
            ports: vec![PortCheck {
                target: PortTarget {
                    address: "192.0.2.10".parse().unwrap(),
                    port: 853,
                },
                state: PortState::Filtered,
                rtt: None,
            }],
            ipv6_route: Some(false),
            ..NetCheckReport::default()
        };
        let view = of_checks(&net);
        let router = view.router.unwrap();
        assert_eq!(router.model.as_deref(), Some("ExampleNet EX-1000"));
        assert_eq!(router.wan, Some("shared"));
        assert_eq!(router.uptime_s, Some(3600));
        assert!(router.upnp && router.natpmp && !router.pcp);
        assert_eq!(view.ports[0].target, "192.0.2.10:853");
        let json = serde_json::to_value(of_checks(&net)).unwrap();
        assert_eq!(json["ports"][0]["state"], "filtered");
        assert_eq!(json["ipv6Route"], false);
    }

    /// The shape `app/ui/src/tabs/diagnostics/types.ts` (`NetTests`) reads.
    #[test]
    fn the_view_serializes_with_the_names_the_ui_reads() {
        let view = NetTestsView {
            router: Some(RouterView {
                model: Some("ExampleNet EX-1000".into()),
                upnp: true,
                natpmp: true,
                pcp: false,
                wan: Some("public"),
                uptime_s: Some(60),
            }),
            https: vec![HttpsView {
                url: "https://example.com/".into(),
                ok: false,
                certificate_rejected: true,
                total_ms: 12,
            }],
            large_transfer: Some(TransferVerdict::Stalled),
            captive: Some(CaptiveVerdict::Portal),
            quic: vec![QuicView {
                target: "example.com:443".into(),
                ok: true,
                handshake_ms: Some(20),
            }],
            ports: vec![PortView {
                target: "192.0.2.10:853".into(),
                state: PortState::NotMeasured,
            }],
            ipv6_route: Some(true),
            ipv6: Some(Ipv6View {
                sent: 3,
                v4_answered: 3,
                v6_answered: 0,
                v4_ms: Some(10),
                v6_ms: None,
            }),
        };
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "router": {
                    "model": "ExampleNet EX-1000",
                    "upnp": true,
                    "natpmp": true,
                    "pcp": false,
                    "wan": "public",
                    "uptimeS": 60,
                },
                "https": [{
                    "url": "https://example.com/",
                    "ok": false,
                    "certificateRejected": true,
                    "totalMs": 12,
                }],
                "largeTransfer": "stalled",
                "captive": "portal",
                "quic": [{ "target": "example.com:443", "ok": true, "handshakeMs": 20 }],
                "ports": [{ "target": "192.0.2.10:853", "state": "not_measured" }],
                "ipv6Route": true,
                "ipv6": {
                    "sent": 3,
                    "v4Answered": 3,
                    "v6Answered": 0,
                    "v4Ms": 10,
                    "v6Ms": null,
                },
            })
        );
    }
}
