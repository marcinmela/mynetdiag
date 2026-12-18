//! Integration tests of the fault lab's network scenarios (S21 part 2, ADR 026; DESIGN §7 C5–C7,
//! D7, D9, F5–F7, G4).
//!
//! Each test builds a fresh lab, applies one scenario and runs the network tests on the lab's
//! computer (`lab-net`), next to a control (the baseline test, or what the scenario leaves
//! alone). The diagnosis on these scenarios is checked in `tests/diagnosis.rs`. Every value is
//! synthetic: the router's model (`ExampleNet EX-1000`) does not exist.
//!
//! They need Linux, passwordless sudo and the tools in `lab/README.md`, so they are ignored by
//! default. Run them with `lab/run-tests.sh`.

use std::net::Ipv4Addr;
use std::time::Duration;

use lagtrail_lab::addr::*;
use lagtrail_lab::{Lab, Node, Scenario, lab_net_targets};
use lagtrail_probe::dig::{DigQuery, Transport};
use lagtrail_probe::http_timing::HttpErrorKind;
use lagtrail_probe::net_checks::{
    CaptiveVerdict, NetCheckConfig, NetCheckReport, PortState, TransferVerdict,
};
use lagtrail_probe::{DnsRecordType, ProbeStatus};

const NET_BIN: &str = env!("CARGO_BIN_EXE_lab-net");
const DIG_BIN: &str = env!("CARGO_BIN_EXE_lab-dig");

fn start(scenario: Scenario) -> Lab {
    Lab::start(&scenario).unwrap_or_else(|e| panic!("starting {scenario:?}: {e}"))
}

/// The lab's network tests as the scan would run them (the gateway and IPv6 resolved).
fn config() -> NetCheckConfig {
    let t = lab_net_targets();
    NetCheckConfig {
        gateway: Some(ROUTER_LAN4),
        https: t.https,
        large: t.large,
        captive: t.captive,
        quic: t.quic,
        ports: t.ports,
        ipv6: t.ipv6,
    }
}

fn run(lab: &Lab, config: &NetCheckConfig) -> NetCheckReport {
    lab.net(NET_BIN, config).expect("lab-net")
}

fn port_state(report: &NetCheckReport, port: u16) -> PortState {
    report
        .ports
        .iter()
        .find(|p| p.target.port == port)
        .unwrap_or_else(|| panic!("port {port}: {report:?}"))
        .state
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn baseline_network_tests_find_everything_working() {
    let lab = start(Scenario::Baseline);
    let r = run(&lab, &config());
    // The lab's router answers none of NAT-PMP, PCP and UPnP unless a scenario says so.
    let gateway = r.gateway.as_ref().expect("asked");
    assert!(
        gateway.natpmp.is_none() && gateway.pcp.is_none() && gateway.upnp.is_none(),
        "{r:?}"
    );
    for check in &r.https {
        assert_eq!(check.status, Some(200), "{check:?}");
        assert!(check.timings.tls.is_some(), "{check:?}");
    }
    assert_eq!(
        r.large.as_ref().unwrap().verdict,
        TransferVerdict::Ok,
        "{r:?}"
    );
    assert_eq!(
        r.captive.as_ref().unwrap().verdict,
        CaptiveVerdict::Open,
        "{r:?}"
    );
    assert_eq!(r.quic[0].result.status, ProbeStatus::Ok, "{r:?}");
    assert!(r.quic[0].result.handshake.is_some());
    for port in [HTTP_PORT, HTTPS_PORT, 853, ECHO_PORT] {
        assert_eq!(port_state(&r, port), PortState::Open, "{port}");
    }
    let ipv6 = r.ipv6.unwrap();
    assert_eq!((ipv6.v4.answered, ipv6.v6.answered), (5, 5), "{ipv6:?}");
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn the_router_tells_its_model_and_wan_address() {
    let cgnat = Ipv4Addr::new(100, 64, 0, 1);
    let lab = start(Scenario::RouterIgd { wan: cgnat });
    let only_gateway = NetCheckConfig {
        gateway: Some(ROUTER_LAN4),
        ..NetCheckConfig::default()
    };
    let gateway = run(&lab, &only_gateway).gateway.expect("asked");
    let upnp = gateway.upnp.as_ref().expect("UPnP answered");
    assert_eq!(upnp.manufacturer.as_deref(), Some("ExampleNet"));
    assert_eq!(upnp.model_name.as_deref(), Some("EX-1000"));
    assert_eq!(upnp.service.as_deref(), Some("WANIPConnection"));
    assert_eq!(upnp.external, Some(cgnat.into()));
    assert_eq!(upnp.connection_status.as_deref(), Some("Connected"));
    assert!(upnp.uptime_s.is_some_and(|u| u >= 3600));
    assert_eq!(
        (upnp.bytes_received, upnp.bytes_sent),
        (Some(123_456), Some(654_321))
    );
    let natpmp = gateway.natpmp.as_ref().expect("NAT-PMP answered");
    assert_eq!((natpmp.result, natpmp.external), (0, Some(cgnat)));
    assert!(gateway.pcp.as_ref().is_some_and(|p| p.epoch_s >= 3600));
    assert_eq!(gateway.wan_address(), Some(cgnat.into()));
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn the_routers_own_resolver_answers_slowly() {
    let lab = start(Scenario::RouterDns { delay_ms: 300 });
    let mut router = DigQuery::new(ROUTER_LAN4.into(), WWW_NAME, DnsRecordType::A);
    router.timeout = Duration::from_secs(2);
    let mut public = router.clone();
    public.server = WEB4.into();
    let r = lab
        .dig(
            DIG_BIN,
            &[router.clone(), router.over(Transport::Tcp), public],
        )
        .unwrap();
    for (what, r) in [("UDP", &r[0]), ("TCP", &r[1])] {
        assert_eq!(r.rcode, Some(0), "{what}: {r:?}");
        assert!(
            r.rtt.unwrap() >= Duration::from_millis(250),
            "{what}: {r:?}"
        );
    }
    assert!(
        r[2].rtt.unwrap() < Duration::from_millis(100),
        "public: {:?}",
        r[2]
    );
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn intercepted_https_has_a_certificate_the_computer_refuses() {
    let lab = start(Scenario::TlsIntercept);
    let r = run(&lab, &config());
    for check in &r.https {
        let error = check.error.as_ref().unwrap_or_else(|| panic!("{check:?}"));
        assert_eq!(error.kind, HttpErrorKind::Certificate, "{check:?}");
    }
    // Plain HTTP is not intercepted.
    assert_eq!(
        r.large.as_ref().unwrap().verdict,
        TransferVerdict::Ok,
        "{r:?}"
    );
    assert!(lab.counter(Node::Router, "tls_redirected").unwrap() >= 2);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn blocked_ports_are_filtered_and_quic_needs_udp_443() {
    let lab = start(Scenario::PortBlock {
        tcp: vec![853],
        udp: vec![HTTPS_PORT],
    });
    let r = run(&lab, &config());
    assert_eq!(port_state(&r, 853), PortState::Filtered);
    assert_eq!(port_state(&r, HTTPS_PORT), PortState::Open);
    assert_eq!(port_state(&r, HTTP_PORT), PortState::Open);
    let quic = &r.quic[0];
    assert_eq!(quic.result.status, ProbeStatus::Timeout, "{quic:?}");
    assert_eq!(quic.tcp_answers, Some(true), "{quic:?}");
    assert!(lab.counter(Node::Isp, "ports_blocked").unwrap() >= 2);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn broken_ipv6_fails_where_ipv4_works() {
    let lab = start(Scenario::Ipv6Broken);
    let r = run(&lab, &config());
    let ipv6 = r.ipv6.unwrap();
    assert_eq!((ipv6.v4.answered, ipv6.v6.answered), (5, 0), "{ipv6:?}");
    assert_eq!(ipv6.v6.sent, 5);
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn a_path_mtu_black_hole_stalls_the_large_download() {
    let lab = start(Scenario::MtuBlackhole {
        mtu: 1400,
        allow_icmp: false,
    });
    let large = run(&lab, &config()).large.unwrap();
    assert!(large.small.ok(), "{large:?}");
    assert_eq!(large.verdict, TransferVerdict::Stalled, "{large:?}");
    drop(lab);
    // The control: with "fragmentation needed" delivered, path MTU discovery recovers.
    let lab = start(Scenario::MtuBlackhole {
        mtu: 1400,
        allow_icmp: true,
    });
    let large = run(&lab, &config()).large.unwrap();
    assert_eq!(large.verdict, TransferVerdict::Ok, "{large:?}");
}

#[test]
#[ignore = "needs the Linux fault lab (lab/README.md)"]
fn a_captive_portal_answers_the_connectivity_check() {
    let lab = start(Scenario::CaptivePortal);
    let captive = run(&lab, &config()).captive.unwrap();
    assert_eq!(captive.verdict, CaptiveVerdict::Portal, "{captive:?}");
    assert_eq!(captive.check.status, Some(302));
    assert_eq!(captive.check.location.as_deref(), Some(PORTAL_URL));
    lab.portal_login().unwrap();
    let captive = run(&lab, &config()).captive.unwrap();
    assert_eq!(captive.verdict, CaptiveVerdict::Open, "{captive:?}");
}
