//! The extended network tests (S21 part 2, ADR 026; DESIGN §7 C5, C6, D7, D9, F5–F7, G4),
//! generic over [`ProbeRunner`].
//!
//! - **C5 the router:** NAT-PMP and PCP on UDP 5351 of the gateway (external address, uptime),
//!   and UPnP IGD: an SSDP search, the device description and three SOAP calls (external
//!   address, status and uptime, WAN counters). Only the gateway is asked: an SSDP answer from
//!   another address, or a description URL on another host, is ignored.
//! - **C6** is read from C5 (a private or shared WAN address) and from the traceroute.
//! - **D7 path MTU black hole:** a small and a large download from the same server. A black hole
//!   lets the connection open and the small answer through, and stalls the large one.
//! - **D9 IPv6:** TCP connects to the same service over IPv4 and IPv6.
//! - **F5 HTTPS:** timings of a few sites, and why one failed (a certificate the system does not
//!   accept points at a TLS-inspecting middlebox).
//! - **F6 QUIC:** a QUIC handshake (ALPN `h3`) next to a TCP connect to the same address.
//! - **F7 outbound ports:** TCP connects: open, closed (refused) or filtered (no answer).
//! - **G4 captive portal:** an HTTP connectivity-check URL must give its status (204).
//!
//! HTTP, TLS and QUIC use the crate's one stack ([`crate::http_timing`], [`crate::tls`]) on a
//! thread of their own ([`serve`]), as `dig`'s encrypted queries do.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::dns_checks::join_all;
use crate::engine::Prober;
use crate::http_timing::{
    self, HttpError, HttpErrorKind, HttpPhase, HttpResult, HttpSpec, HttpTimings, PostBody,
};
use crate::result::{ErrorCode, ProbeStatus};
use crate::runner::ProbeRunner;
use crate::spec::ProbeSpec;

// --- what a runner is asked ------------------------------------------------------------------

/// One request that is not a single probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum NetRequest {
    /// C5: what the gateway says about itself.
    Gateway {
        address: Ipv4Addr,
    },
    Http {
        spec: HttpSpec,
    },
    /// A QUIC handshake offering `alpn` (F6).
    Quic {
        address: SocketAddr,
        server_name: String,
        alpn: String,
        timeout: Duration,
    },
}

/// Its answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum NetResponse {
    /// The runner cannot do it (simulated runners) or it was cancelled.
    Skipped,
    Gateway {
        report: GatewayReport,
    },
    Http {
        result: HttpResult,
    },
    Quic {
        result: QuicResult,
    },
}

/// NAT-PMP (RFC 6886): the public address mapping service of the router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatPmp {
    /// 0: success.
    pub result: u16,
    /// Seconds since the router's mappings were reset (usually its uptime).
    pub epoch_s: u32,
    pub external: Option<Ipv4Addr>,
}

/// PCP (RFC 6887), asked with ANNOUNCE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pcp {
    pub result: u8,
    pub epoch_s: u32,
}

/// UPnP Internet Gateway Device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upnp {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    /// `WANIPConnection` or `WANPPPConnection` (the latter for PPPoE).
    pub service: Option<String>,
    pub external: Option<IpAddr>,
    pub connection_status: Option<String>,
    pub uptime_s: Option<u64>,
    pub bytes_received: Option<u64>,
    pub bytes_sent: Option<u64>,
}

/// C5: what the gateway answered; `None` where it did not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayReport {
    pub natpmp: Option<NatPmp>,
    pub pcp: Option<Pcp>,
    pub upnp: Option<Upnp>,
}

impl GatewayReport {
    /// The router's WAN address, from UPnP or NAT-PMP.
    pub fn wan_address(&self) -> Option<IpAddr> {
        self.upnp
            .as_ref()
            .and_then(|u| u.external)
            .or_else(|| {
                self.natpmp
                    .as_ref()
                    .filter(|n| n.result == 0)
                    .and_then(|n| n.external)
                    .map(IpAddr::V4)
            })
            .filter(|a| !a.is_unspecified())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicResult {
    pub status: ProbeStatus,
    pub handshake: Option<Duration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

// --- serving a request on the real engine -----------------------------------------------------

/// Runs `request` with `prober`'s budget on a thread of its own (the system's certificate
/// verifier may block; ADR 018). `Skipped` if cancelled.
pub async fn serve(
    prober: &Prober,
    request: &NetRequest,
    cancel: &CancellationToken,
) -> NetResponse {
    let prober = prober.clone();
    let request = request.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let stop = cancel.clone();
    let spawned = std::thread::Builder::new()
        .name("mnd-net-check".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let response = runtime.block_on(async {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => NetResponse::Skipped,
                    response = run_request(&prober, &request, &stop) => response,
                }
            });
            runtime.shutdown_background();
            let _ = tx.send(response);
        });
    if spawned.is_err() {
        return NetResponse::Skipped;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => NetResponse::Skipped,
        response = rx => response.unwrap_or(NetResponse::Skipped),
    }
}

async fn run_request(
    prober: &Prober,
    request: &NetRequest,
    cancel: &CancellationToken,
) -> NetResponse {
    match request {
        NetRequest::Gateway { address } => NetResponse::Gateway {
            report: gateway(prober, *address, cancel).await,
        },
        NetRequest::Http { spec } => NetResponse::Http {
            result: http_timing::request(prober.limiter(), spec, cancel).await,
        },
        NetRequest::Quic {
            address,
            server_name,
            alpn,
            timeout,
        } => {
            prober.limiter().acquire().await;
            let result = tokio::time::timeout(*timeout, quic(*address, server_name, alpn))
                .await
                .unwrap_or(QuicResult {
                    status: ProbeStatus::Timeout,
                    handshake: None,
                    detail: None,
                });
            NetResponse::Quic { result }
        }
    }
}

async fn quic(address: SocketAddr, server_name: &str, alpn: &str) -> QuicResult {
    use crate::dig::secure::{quic_endpoint, quic_status};
    let failed = |status, detail| QuicResult {
        status,
        handshake: None,
        detail,
    };
    let endpoint = match quic_endpoint(address, &[alpn.as_bytes()]) {
        Ok(endpoint) => endpoint,
        Err(status) => return failed(status, None),
    };
    let started = Instant::now();
    let connecting = match endpoint.connect(address, server_name) {
        Ok(connecting) => connecting,
        Err(err) => {
            return failed(
                ProbeStatus::Error(ErrorCode::InvalidSpec(crate::SpecError::DnsName)),
                Some(err.to_string()),
            );
        }
    };
    match connecting.await {
        Ok(connection) => {
            let handshake = started.elapsed();
            connection.close(0u32.into(), b"");
            QuicResult {
                status: ProbeStatus::Ok,
                handshake: Some(handshake),
                detail: None,
            }
        }
        Err(err) => failed(quic_status(&err), Some(err.to_string())),
    }
}

// --- C5: the gateway ---------------------------------------------------------------------------

const GATEWAY_WAIT: Duration = Duration::from_secs(2);
const SSDP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);

async fn gateway(prober: &Prober, address: Ipv4Addr, cancel: &CancellationToken) -> GatewayReport {
    prober.limiter().acquire().await;
    let natpmp = natpmp(address).await;
    prober.limiter().acquire().await;
    let pcp = pcp(address).await;
    let upnp = upnp(prober, address, cancel).await;
    GatewayReport { natpmp, pcp, upnp }
}

async fn udp_to(address: Ipv4Addr, port: u16) -> Option<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    socket.connect((address, port)).await.ok()?;
    Some(socket)
}

async fn exchange(socket: &UdpSocket, request: &[u8]) -> Option<Vec<u8>> {
    socket.send(request).await.ok()?;
    let mut buf = [0u8; 1100];
    let n = tokio::time::timeout(GATEWAY_WAIT, socket.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf[..n].to_vec())
}

async fn natpmp(address: Ipv4Addr) -> Option<NatPmp> {
    let socket = udp_to(address, 5351).await?;
    parse_natpmp(&exchange(&socket, &[0, 0]).await?)
}

/// A NAT-PMP answer to "external address" (version 0, opcode 128).
pub fn parse_natpmp(data: &[u8]) -> Option<NatPmp> {
    if data.len() < 12 || data[0] != 0 || data[1] != 128 {
        return None;
    }
    Some(NatPmp {
        result: u16::from_be_bytes([data[2], data[3]]),
        epoch_s: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        external: Some(Ipv4Addr::new(data[8], data[9], data[10], data[11])),
    })
}

async fn pcp(address: Ipv4Addr) -> Option<Pcp> {
    let socket = udp_to(address, 5351).await?;
    let local = match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    parse_pcp(&exchange(&socket, &pcp_announce(local)).await?)
}

/// PCP ANNOUNCE: version 2, opcode 0, lifetime 0, the client's address.
pub fn pcp_announce(client: std::net::Ipv6Addr) -> Vec<u8> {
    let mut request = vec![2, 0, 0, 0, 0, 0, 0, 0];
    request.extend_from_slice(&client.octets());
    request
}

/// A PCP answer to ANNOUNCE (version 2, R bit and opcode 0).
pub fn parse_pcp(data: &[u8]) -> Option<Pcp> {
    if data.len() < 24 || data[0] != 2 || data[1] != 0x80 {
        return None;
    }
    Some(Pcp {
        result: data[3],
        epoch_s: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
    })
}

/// The `LOCATION` of an SSDP answer, if it is on `gateway`.
pub fn ssdp_location(answer: &str, gateway: Ipv4Addr) -> Option<String> {
    let location = answer.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("location")
            .then(|| value.trim().to_owned())
    })?;
    let target = http_timing::parse_url(&location)?;
    (!target.https && target.host == gateway.to_string()).then_some(location)
}

async fn upnp(prober: &Prober, gateway: Ipv4Addr, cancel: &CancellationToken) -> Option<Upnp> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    let _ = socket.set_multicast_ttl_v4(2);
    let search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
                  MX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    prober.limiter().acquire().await;
    // Multicast as the protocol asks, and unicast to the gateway, which many routers answer too.
    let sent_multicast = socket.send_to(search.as_bytes(), SSDP).await.is_ok();
    let sent_unicast = socket
        .send_to(search.as_bytes(), (gateway, 1900))
        .await
        .is_ok();
    if !sent_multicast && !sent_unicast {
        return None;
    }
    let deadline = Instant::now() + GATEWAY_WAIT;
    let mut buf = vec![0u8; 2048];
    let location = loop {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
        let Ok(Ok((n, from))) = received else {
            return None;
        };
        if from.ip() != IpAddr::V4(gateway) {
            continue;
        }
        if let Some(location) = ssdp_location(&String::from_utf8_lossy(&buf[..n]), gateway) {
            break location;
        }
    };
    let description = fetch(prober, HttpSpec::get(location.clone()), cancel).await?;
    let mut upnp = parse_description(&description);
    let base = base_url(&location)?;
    let service = description_services(&description);
    if let Some((service_type, control)) = &service.connection {
        let url = join_url(&base, control);
        upnp.service = service_type.rsplit(':').nth(1).map(str::to_owned);
        if let Some(body) = soap(prober, &url, service_type, "GetExternalIPAddress", cancel).await {
            upnp.external = tag(&body, "NewExternalIPAddress").and_then(|a| a.parse().ok());
        }
        if let Some(body) = soap(prober, &url, service_type, "GetStatusInfo", cancel).await {
            upnp.connection_status = tag(&body, "NewConnectionStatus");
            upnp.uptime_s = tag(&body, "NewUptime").and_then(|u| u.parse().ok());
        }
    }
    if let Some((service_type, control)) = &service.counters {
        let url = join_url(&base, control);
        if let Some(body) = soap(prober, &url, service_type, "GetTotalBytesReceived", cancel).await
        {
            upnp.bytes_received = tag(&body, "NewTotalBytesReceived").and_then(|b| b.parse().ok());
        }
        if let Some(body) = soap(prober, &url, service_type, "GetTotalBytesSent", cancel).await {
            upnp.bytes_sent = tag(&body, "NewTotalBytesSent").and_then(|b| b.parse().ok());
        }
    }
    Some(upnp)
}

const UPNP_TIMEOUT: Duration = Duration::from_secs(3);
const UPNP_MAX_BODY: u64 = 64 * 1024;

async fn fetch(prober: &Prober, spec: HttpSpec, cancel: &CancellationToken) -> Option<String> {
    let spec = HttpSpec {
        timeout: UPNP_TIMEOUT,
        max_body: UPNP_MAX_BODY,
        keep_body: true,
        ..spec
    };
    let result = http_timing::request(prober.limiter(), &spec, cancel).await;
    if result.error.is_some() || result.status.is_none_or(|s| !(200..300).contains(&s)) {
        return None;
    }
    String::from_utf8(result.body?).ok()
}

async fn soap(
    prober: &Prober,
    url: &str,
    service_type: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Option<String> {
    let envelope = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service_type}\"></u:{action}></s:Body></s:Envelope>"
    );
    let spec = HttpSpec {
        post: Some(PostBody {
            content_type: "text/xml; charset=\"utf-8\"".into(),
            headers: vec![("SOAPAction".into(), format!("\"{service_type}#{action}\""))],
            data: envelope.into_bytes(),
        }),
        ..HttpSpec::get(url)
    };
    fetch(prober, spec, cancel).await
}

/// The text of the first `<name>…</name>` (any namespace prefix), XML entities kept as sent.
pub fn tag(xml: &str, name: &str) -> Option<String> {
    let mut rest = xml;
    loop {
        let open = rest.find('<')?;
        rest = &rest[open + 1..];
        let end = rest.find('>')?;
        let head = &rest[..end];
        let local = head.split_whitespace().next()?.rsplit(':').next()?;
        if local == name && !head.ends_with('/') {
            let body = &rest[end + 1..];
            let close = body.find("</")?;
            let text = body[..close].trim();
            return (!text.is_empty()).then(|| text.to_owned());
        }
        rest = &rest[end + 1..];
    }
}

/// The device's names from its description.
pub fn parse_description(xml: &str) -> Upnp {
    Upnp {
        friendly_name: tag(xml, "friendlyName"),
        manufacturer: tag(xml, "manufacturer"),
        model_name: tag(xml, "modelName"),
        model_number: tag(xml, "modelNumber"),
        ..Upnp::default()
    }
}

/// The WAN connection service and the WAN counters service: (service type, control URL).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Services {
    pub connection: Option<(String, String)>,
    pub counters: Option<(String, String)>,
}

pub fn description_services(xml: &str) -> Services {
    let mut services = Services::default();
    for block in xml.split("<service>").skip(1) {
        let block = block.split("</service>").next().unwrap_or(block);
        let (Some(service_type), Some(control)) =
            (tag(block, "serviceType"), tag(block, "controlURL"))
        else {
            continue;
        };
        if service_type.contains(":WANIPConnection:") || service_type.contains(":WANPPPConnection:")
        {
            services.connection.get_or_insert((service_type, control));
        } else if service_type.contains(":WANCommonInterfaceConfig:") {
            services.counters.get_or_insert((service_type, control));
        }
    }
    services
}

/// `http://host:port` of `url`.
fn base_url(url: &str) -> Option<String> {
    let target = http_timing::parse_url(url)?;
    Some(format!("http://{}", target.authority))
}

fn join_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") {
        path.to_owned()
    } else if path.starts_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    }
}

// --- the tests ---------------------------------------------------------------------------------

/// D7: a small and a large download from one server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeTransfer {
    pub small: String,
    pub large: String,
    /// The large one counts as complete from this many body bytes.
    pub min_bytes: u64,
}

/// G4: a connectivity-check URL and the status it gives without a portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptiveCheck {
    pub url: String,
    pub expect_status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicTarget {
    pub address: IpAddr,
    pub port: u16,
    pub server_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortTarget {
    pub address: IpAddr,
    pub port: u16,
}

/// D9: the same service over IPv4 and IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyPair {
    pub v4: SocketAddr,
    pub v6: SocketAddr,
}

/// What to test. The scan fills in the gateway and leaves IPv6 out without an IPv6 route.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetCheckConfig {
    pub gateway: Option<Ipv4Addr>,
    pub https: Vec<String>,
    pub large: Option<LargeTransfer>,
    pub captive: Option<CaptiveCheck>,
    pub quic: Vec<QuicTarget>,
    pub ports: Vec<PortTarget>,
    pub ipv6: Option<FamilyPair>,
}

/// An HTTP request's outcome, without its body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpCheck {
    pub url: String,
    pub status: Option<u16>,
    pub location: Option<String>,
    pub error: Option<HttpError>,
    pub timings: HttpTimings,
    pub body_bytes: u64,
}

impl HttpCheck {
    fn of(url: &str, r: &HttpResult) -> Self {
        HttpCheck {
            url: url.to_owned(),
            status: r.status,
            location: r.location.clone(),
            error: r.error.clone(),
            timings: r.timings,
            body_bytes: r.body_bytes,
        }
    }

    pub fn ok(&self) -> bool {
        self.error.is_none() && self.status.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferVerdict {
    /// The large answer arrived.
    Ok,
    /// The connection opened and the small answer arrived, but the large one stalled.
    Stalled,
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResult {
    pub small: HttpCheck,
    pub large: HttpCheck,
    pub verdict: TransferVerdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptiveVerdict {
    /// The expected status: no portal.
    Open,
    /// Another answer (a redirect, a login page): a portal.
    Portal,
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptiveResult {
    pub check: HttpCheck,
    pub verdict: CaptiveVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicCheck {
    pub target: QuicTarget,
    pub result: QuicResult,
    /// A TCP connect to the same address and port: `Some(true)` when it opened or was refused.
    pub tcp_answers: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    /// Refused: the network let the connect through.
    Closed,
    /// No answer, or "administratively prohibited".
    Filtered,
    NotMeasured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortCheck {
    pub target: PortTarget,
    pub state: PortState,
    pub rtt: Option<Duration>,
}

/// TCP connects of one address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectStats {
    pub sent: u16,
    pub answered: u16,
    pub median: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyResult {
    pub v4: ConnectStats,
    pub v6: ConnectStats,
}

/// Everything measured.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetCheckReport {
    pub gateway: Option<GatewayReport>,
    pub https: Vec<HttpCheck>,
    pub large: Option<TransferResult>,
    pub captive: Option<CaptiveResult>,
    pub quic: Vec<QuicCheck>,
    pub ports: Vec<PortCheck>,
    /// Whether the computer has an IPv6 default route (set by the scan).
    pub ipv6_route: Option<bool>,
    pub ipv6: Option<FamilyResult>,
}

/// HTTP requests' time limit.
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// The large download's limit.
pub const LARGE_TIMEOUT: Duration = Duration::from_secs(15);
/// TCP connects per address family (D9) and per port (F7).
const IPV6_CONNECTS: u16 = 5;
const PORT_ATTEMPTS: u16 = 2;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs the tests of `config`; groups run at the same time.
pub async fn run<R: ProbeRunner>(
    runner: &R,
    config: &NetCheckConfig,
    cancel: &CancellationToken,
) -> NetCheckReport {
    let gateway = async {
        match config.gateway {
            Some(address) => match runner.net(&NetRequest::Gateway { address }, cancel).await {
                NetResponse::Gateway { report } => Some(report),
                _ => None,
            },
            None => None,
        }
    };
    let https = join_all(config.https.iter().map(|url| async move {
        http(runner, url, HTTP_TIMEOUT, 256 * 1024, cancel)
            .await
            .map(|r| HttpCheck::of(url, &r))
    }));
    let large = async {
        let l = config.large.as_ref()?;
        let small = HttpCheck::of(
            &l.small,
            &http(runner, &l.small, HTTP_TIMEOUT, 1 << 20, cancel).await?,
        );
        let large = HttpCheck::of(
            &l.large,
            &http(runner, &l.large, LARGE_TIMEOUT, l.min_bytes, cancel).await?,
        );
        let verdict = transfer_verdict(&small, &large, l.min_bytes);
        Some(TransferResult {
            small,
            large,
            verdict,
        })
    };
    let captive = async {
        let c = config.captive.as_ref()?;
        let check = HttpCheck::of(
            &c.url,
            &http(runner, &c.url, HTTP_TIMEOUT, 64 * 1024, cancel).await?,
        );
        let verdict = captive_verdict(&check, c.expect_status);
        Some(CaptiveResult { check, verdict })
    };
    let quic = join_all(config.quic.iter().map(|t| quic_check(runner, t, cancel)));
    let ports = join_all(config.ports.iter().map(|t| port(runner, *t, cancel)));
    let ipv6 = async {
        let pair = config.ipv6?;
        let (v4, v6) = futures_pair(
            connects(runner, pair.v4, cancel),
            connects(runner, pair.v6, cancel),
        )
        .await;
        Some(FamilyResult { v4, v6 })
    };
    let (gateway, (https, (large, (captive, (quic, (ports, ipv6)))))) = futures_pair(
        gateway,
        futures_pair(
            https,
            futures_pair(
                large,
                futures_pair(captive, futures_pair(quic, futures_pair(ports, ipv6))),
            ),
        ),
    )
    .await;
    NetCheckReport {
        gateway,
        https: https.into_iter().flatten().collect(),
        large,
        captive,
        quic,
        ports,
        ipv6_route: None,
        ipv6,
    }
}

/// Two futures at the same time.
async fn futures_pair<A: std::future::Future, B: std::future::Future>(
    a: A,
    b: B,
) -> (A::Output, B::Output) {
    let mut a = std::pin::pin!(a);
    let mut b = std::pin::pin!(b);
    let (mut ra, mut rb) = (None, None);
    std::future::poll_fn(|cx| {
        if ra.is_none()
            && let std::task::Poll::Ready(v) = a.as_mut().poll(cx)
        {
            ra = Some(v);
        }
        if rb.is_none()
            && let std::task::Poll::Ready(v) = b.as_mut().poll(cx)
        {
            rb = Some(v);
        }
        if ra.is_some() && rb.is_some() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    (ra.expect("ready"), rb.expect("ready"))
}

async fn http<R: ProbeRunner>(
    runner: &R,
    url: &str,
    timeout: Duration,
    max_body: u64,
    cancel: &CancellationToken,
) -> Option<HttpResult> {
    let spec = HttpSpec {
        timeout,
        max_body,
        ..HttpSpec::get(url)
    };
    match runner.net(&NetRequest::Http { spec }, cancel).await {
        NetResponse::Http { result } => Some(result),
        _ => None,
    }
}

/// D7's verdict.
pub fn transfer_verdict(small: &HttpCheck, large: &HttpCheck, min_bytes: u64) -> TransferVerdict {
    if large.ok() && (large.body_bytes >= min_bytes || large.error.is_none()) {
        return TransferVerdict::Ok;
    }
    let stalled_after_connect = large.error.as_ref().is_some_and(|e| {
        e.kind == HttpErrorKind::Timeout
            && matches!(
                e.phase,
                HttpPhase::Tls | HttpPhase::Request | HttpPhase::Response | HttpPhase::Body
            )
    });
    if small.ok() && stalled_after_connect {
        TransferVerdict::Stalled
    } else {
        TransferVerdict::Undetermined
    }
}

/// G4's verdict.
pub fn captive_verdict(check: &HttpCheck, expect_status: u16) -> CaptiveVerdict {
    match check.status {
        Some(s) if s == expect_status => CaptiveVerdict::Open,
        Some(_) => CaptiveVerdict::Portal,
        None => CaptiveVerdict::Undetermined,
    }
}

async fn quic_check<R: ProbeRunner>(
    runner: &R,
    target: &QuicTarget,
    cancel: &CancellationToken,
) -> QuicCheck {
    let request = NetRequest::Quic {
        address: SocketAddr::new(target.address, target.port),
        server_name: target.server_name.clone(),
        alpn: "h3".into(),
        timeout: Duration::from_secs(3),
    };
    let result = match runner.net(&request, cancel).await {
        NetResponse::Quic { result } => result,
        _ => QuicResult {
            status: ProbeStatus::Skipped(crate::SkipReason::Unsupported(
                crate::Feature::DnsMessage,
            )),
            handshake: None,
            detail: None,
        },
    };
    let tcp = runner
        .run(
            &ProbeSpec::tcp_connect(target.address, target.port).with_timeout(CONNECT_TIMEOUT),
            cancel,
        )
        .await;
    let tcp_answers = match tcp.status {
        ProbeStatus::Ok | ProbeStatus::Error(ErrorCode::ConnectionRefused) => Some(true),
        ProbeStatus::Timeout => Some(false),
        _ => None,
    };
    QuicCheck {
        target: target.clone(),
        result,
        tcp_answers,
    }
}

async fn port<R: ProbeRunner>(
    runner: &R,
    target: PortTarget,
    cancel: &CancellationToken,
) -> PortCheck {
    let spec = ProbeSpec::tcp_connect(target.address, target.port).with_timeout(CONNECT_TIMEOUT);
    let mut statuses = Vec::new();
    let mut rtt = None;
    for _ in 0..PORT_ATTEMPTS {
        let r = runner.run(&spec, cancel).await;
        if r.status == ProbeStatus::Ok {
            rtt = r.rtt;
        }
        statuses.push(r.status);
        if r.status == ProbeStatus::Ok {
            break;
        }
    }
    PortCheck {
        target,
        state: port_state(&statuses),
        rtt,
    }
}

/// F7: open if any connect opened, closed if refused, filtered if every measured one got no
/// answer or was prohibited.
pub fn port_state(statuses: &[ProbeStatus]) -> PortState {
    if statuses.contains(&ProbeStatus::Ok) {
        return PortState::Open;
    }
    if statuses.contains(&ProbeStatus::Error(ErrorCode::ConnectionRefused)) {
        return PortState::Closed;
    }
    let measured: Vec<_> = statuses
        .iter()
        .filter(|s| !matches!(s, ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_)))
        .collect();
    if !measured.is_empty()
        && measured.iter().all(|s| {
            matches!(
                s,
                ProbeStatus::Timeout
                    | ProbeStatus::Error(ErrorCode::AdminProhibited | ErrorCode::HostUnreachable)
            )
        })
    {
        PortState::Filtered
    } else {
        PortState::NotMeasured
    }
}

async fn connects<R: ProbeRunner>(
    runner: &R,
    address: SocketAddr,
    cancel: &CancellationToken,
) -> ConnectStats {
    let spec = ProbeSpec::tcp_connect(address.ip(), address.port()).with_timeout(CONNECT_TIMEOUT);
    let mut rtts = Vec::new();
    let mut sent = 0;
    for _ in 0..IPV6_CONNECTS {
        let r = runner.run(&spec, cancel).await;
        if matches!(r.status, ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_)) {
            continue;
        }
        sent += 1;
        if let (ProbeStatus::Ok, Some(rtt)) = (r.status, r.rtt) {
            rtts.push(rtt);
        }
    }
    rtts.sort();
    ConnectStats {
        sent,
        answered: rtts.len() as u16,
        median: rtts.get(rtts.len() / 2).copied(),
    }
}

#[cfg(test)]
mod tests;
