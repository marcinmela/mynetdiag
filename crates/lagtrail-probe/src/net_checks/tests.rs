//! The network tests' parsing and verdicts, and a run on a fake network. Every value is
//! synthetic (documentation addresses, `ExampleNet`).

use std::sync::Arc;
use std::time::SystemTime;

use super::*;
use crate::result::ProbeResult;
use crate::spec::{ProbeKind, Protocol};

const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 50, 1);

/// A hand-written IGD description, shaped like miniupnpd's.
const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>ExampleNet Router</friendlyName><manufacturer>ExampleNet</manufacturer>
<modelName>EX-1000</modelName><modelNumber>1.0</modelNumber>
<deviceList><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<controlURL>/ctl/CmnIfCfg</controlURL></service>
</serviceList><deviceList><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>/ctl/IPConn</controlURL></service>
</serviceList></device></deviceList></device></deviceList></device></root>"#;

#[test]
fn natpmp_and_pcp_answers_are_parsed() {
    let answer = [0, 128, 0, 0, 0, 0, 0x0e, 0x10, 100, 64, 0, 1];
    assert_eq!(
        parse_natpmp(&answer),
        Some(NatPmp {
            result: 0,
            epoch_s: 3600,
            external: Some(Ipv4Addr::new(100, 64, 0, 1)),
        })
    );
    assert_eq!(parse_natpmp(&answer[..8]), None);
    assert_eq!(parse_natpmp(&[2, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), None);

    let request = pcp_announce(Ipv4Addr::new(192, 168, 50, 10).to_ipv6_mapped());
    assert_eq!(request.len(), 24);
    assert_eq!(&request[..2], &[2, 0]);
    let mut answer = vec![2, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x58];
    answer.resize(24, 0);
    assert_eq!(
        parse_pcp(&answer),
        Some(Pcp {
            result: 0,
            epoch_s: 600
        })
    );
}

#[test]
fn only_a_description_on_the_gateway_is_followed() {
    let answer = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\n\
                  Location: http://192.168.50.1:5000/rootDesc.xml\r\nST: x\r\n\r\n";
    assert_eq!(
        ssdp_location(answer, GW).as_deref(),
        Some("http://192.168.50.1:5000/rootDesc.xml")
    );
    let elsewhere = answer.replace("192.168.50.1", "198.51.100.7");
    assert_eq!(ssdp_location(&elsewhere, GW), None);
    let https = answer.replace("http://", "https://");
    assert_eq!(ssdp_location(&https, GW), None);
}

#[test]
fn the_description_names_the_device_and_its_services() {
    let upnp = parse_description(DESCRIPTION);
    assert_eq!(upnp.friendly_name.as_deref(), Some("ExampleNet Router"));
    assert_eq!(upnp.model_name.as_deref(), Some("EX-1000"));
    let services = description_services(DESCRIPTION);
    assert_eq!(
        services.connection,
        Some((
            "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
            "/ctl/IPConn".into()
        ))
    );
    assert_eq!(services.counters.unwrap().1, "/ctl/CmnIfCfg");
    let soap = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"x\">\
                <NewExternalIPAddress>198.51.100.2</NewExternalIPAddress>\
                </u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
    assert_eq!(
        tag(soap, "NewExternalIPAddress").as_deref(),
        Some("198.51.100.2")
    );
    assert_eq!(tag(soap, "Missing"), None);
    assert_eq!(
        join_url("http://192.168.50.1:5000", "/ctl/IPConn"),
        "http://192.168.50.1:5000/ctl/IPConn"
    );
}

#[test]
fn the_wan_address_comes_from_upnp_then_nat_pmp() {
    let mut report = GatewayReport {
        natpmp: Some(NatPmp {
            result: 0,
            epoch_s: 1,
            external: Some(Ipv4Addr::new(10, 44, 0, 1)),
        }),
        ..GatewayReport::default()
    };
    assert_eq!(report.wan_address(), Some("10.44.0.1".parse().unwrap()));
    report.upnp = Some(Upnp {
        external: Some("100.64.0.1".parse().unwrap()),
        ..Upnp::default()
    });
    assert_eq!(report.wan_address(), Some("100.64.0.1".parse().unwrap()));
    // 0.0.0.0 is what a disconnected router reports.
    report.upnp = Some(Upnp {
        external: Some("0.0.0.0".parse().unwrap()),
        ..Upnp::default()
    });
    assert_eq!(report.wan_address(), None);
}

fn check(status: Option<u16>, error: Option<(HttpPhase, HttpErrorKind)>, body: u64) -> HttpCheck {
    HttpCheck {
        url: "http://192.0.2.10/".into(),
        status,
        location: None,
        error: error.map(|(phase, kind)| HttpError {
            phase,
            kind,
            detail: None,
        }),
        timings: HttpTimings::default(),
        body_bytes: body,
    }
}

#[test]
fn a_large_download_that_stalls_after_the_small_one_worked_is_a_black_hole() {
    let small = check(Some(200), None, 25);
    let whole = check(Some(200), None, 262_144);
    assert_eq!(
        transfer_verdict(&small, &whole, 262_144),
        TransferVerdict::Ok
    );
    let stalled = check(
        Some(200),
        Some((HttpPhase::Body, HttpErrorKind::Timeout)),
        1_400,
    );
    assert_eq!(
        transfer_verdict(&small, &stalled, 262_144),
        TransferVerdict::Stalled
    );
    let in_tls = check(None, Some((HttpPhase::Tls, HttpErrorKind::Timeout)), 0);
    assert_eq!(
        transfer_verdict(&small, &in_tls, 262_144),
        TransferVerdict::Stalled
    );
    // A connect that never opens is not a black hole.
    let connect = check(None, Some((HttpPhase::Connect, HttpErrorKind::Timeout)), 0);
    assert_eq!(
        transfer_verdict(&small, &connect, 262_144),
        TransferVerdict::Undetermined
    );
    let failed_small = check(None, Some((HttpPhase::Connect, HttpErrorKind::Timeout)), 0);
    assert_eq!(
        transfer_verdict(&failed_small, &stalled, 262_144),
        TransferVerdict::Undetermined
    );
}

#[test]
fn a_connectivity_check_that_answers_otherwise_is_a_portal() {
    assert_eq!(
        captive_verdict(&check(Some(204), None, 0), 204),
        CaptiveVerdict::Open
    );
    assert_eq!(
        captive_verdict(&check(Some(302), None, 0), 204),
        CaptiveVerdict::Portal
    );
    assert_eq!(
        captive_verdict(&check(Some(200), None, 900), 204),
        CaptiveVerdict::Portal
    );
    let failed = check(
        None,
        Some((HttpPhase::Connect, HttpErrorKind::ConnectionReset)),
        0,
    );
    assert_eq!(captive_verdict(&failed, 204), CaptiveVerdict::Undetermined);
}

#[test]
fn ports_are_open_closed_or_filtered() {
    use ProbeStatus::*;
    assert_eq!(port_state(&[Timeout, Ok]), PortState::Open);
    assert_eq!(
        port_state(&[Error(ErrorCode::ConnectionRefused)]),
        PortState::Closed
    );
    assert_eq!(port_state(&[Timeout, Timeout]), PortState::Filtered);
    assert_eq!(
        port_state(&[Error(ErrorCode::AdminProhibited)]),
        PortState::Filtered
    );
    assert_eq!(
        port_state(&[Skipped(crate::SkipReason::Cancelled)]),
        PortState::NotMeasured
    );
}

type NetFn = dyn Fn(&NetRequest) -> NetResponse + Send + Sync;
type RunFn = dyn Fn(&ProbeSpec) -> ProbeStatus + Send + Sync;

#[derive(Clone)]
struct Fake {
    net: Arc<NetFn>,
    run: Arc<RunFn>,
}

impl ProbeRunner for Fake {
    fn run(
        &self,
        spec: &ProbeSpec,
        _cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = ProbeResult> + Send {
        let mut r = ProbeResult::new(Protocol::TcpConnect, SystemTime::now());
        r.status = (self.run)(spec);
        if r.status == ProbeStatus::Ok {
            r.rtt = Some(if spec.target.is_ipv6() {
                Duration::from_millis(30)
            } else {
                Duration::from_millis(10)
            });
        }
        async move { r }
    }

    fn net(
        &self,
        request: &NetRequest,
        _cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = NetResponse> + Send {
        let response = (self.net)(request);
        async move { response }
    }
}

#[tokio::test]
async fn a_run_puts_each_test_in_its_place() {
    let fake = Fake {
        net: Arc::new(|request| match request {
            NetRequest::Gateway { .. } => NetResponse::Gateway {
                report: GatewayReport {
                    upnp: Some(Upnp {
                        external: Some("100.64.0.1".parse().unwrap()),
                        ..Upnp::default()
                    }),
                    ..GatewayReport::default()
                },
            },
            NetRequest::Quic { .. } => NetResponse::Quic {
                result: QuicResult {
                    status: ProbeStatus::Timeout,
                    handshake: None,
                    detail: None,
                },
            },
            NetRequest::Http { spec } => {
                let mut result = HttpResult::default_for_tests();
                result.status = Some(if spec.url.ends_with("generate_204") {
                    204
                } else {
                    200
                });
                result.body_bytes = spec.max_body;
                NetResponse::Http { result }
            }
        }),
        run: Arc::new(|spec| match (spec.target.is_ipv6(), &spec.kind) {
            (true, _) => ProbeStatus::Timeout,
            (false, ProbeKind::TcpConnect { port: 853 }) => ProbeStatus::Timeout,
            _ => ProbeStatus::Ok,
        }),
    };
    let web: IpAddr = "192.0.2.10".parse().unwrap();
    let config = NetCheckConfig {
        gateway: Some(GW),
        https: vec!["https://www.lab.example/small".into()],
        large: Some(LargeTransfer {
            small: "http://192.0.2.10/small".into(),
            large: "http://192.0.2.10/big".into(),
            min_bytes: 262_144,
        }),
        captive: Some(CaptiveCheck {
            url: "http://192.0.2.10/generate_204".into(),
            expect_status: 204,
        }),
        quic: vec![QuicTarget {
            address: web,
            port: 443,
            server_name: "www.lab.example".into(),
        }],
        ports: vec![
            PortTarget {
                address: web,
                port: 443,
            },
            PortTarget {
                address: web,
                port: 853,
            },
        ],
        ipv6: Some(FamilyPair {
            v4: "192.0.2.10:443".parse().unwrap(),
            v6: "[2001:db8:f::10]:443".parse().unwrap(),
        }),
    };
    let report = run(&fake, &config, &CancellationToken::new()).await;
    assert_eq!(
        report.gateway.unwrap().wan_address(),
        Some("100.64.0.1".parse().unwrap())
    );
    assert_eq!(report.https.len(), 1);
    assert_eq!(report.large.unwrap().verdict, TransferVerdict::Ok);
    assert_eq!(report.captive.unwrap().verdict, CaptiveVerdict::Open);
    assert_eq!(report.quic[0].tcp_answers, Some(true));
    assert_eq!(report.quic[0].result.status, ProbeStatus::Timeout);
    assert_eq!(report.ports[0].state, PortState::Open);
    assert_eq!(report.ports[1].state, PortState::Filtered);
    let ipv6 = report.ipv6.unwrap();
    assert_eq!((ipv6.v4.answered, ipv6.v6.answered), (5, 0));
}

#[tokio::test]
async fn a_runner_without_net_requests_measures_probes_only() {
    #[derive(Clone)]
    struct ProbesOnly;
    impl ProbeRunner for ProbesOnly {
        fn run(
            &self,
            _spec: &ProbeSpec,
            _cancel: &CancellationToken,
        ) -> impl std::future::Future<Output = ProbeResult> + Send {
            let mut r = ProbeResult::new(Protocol::TcpConnect, SystemTime::now());
            r.status = ProbeStatus::Ok;
            async move { r }
        }
    }
    let config = NetCheckConfig {
        gateway: Some(GW),
        https: vec!["https://example.com/".into()],
        ..NetCheckConfig::default()
    };
    let report = run(&ProbesOnly, &config, &CancellationToken::new()).await;
    assert!(report.gateway.is_none() && report.https.is_empty());
}
