//! The tools themselves, on the probe engine (ADR 009, 011, 018). Each one reports its
//! partial result through `publish` as it goes and stops when `cancel` fires, keeping what it
//! measured. Ping, TCP, the traceroute and "who is answering me" are generic over
//! [`ProbeRunner`], so tests run them on a fake network.

use std::net::IpAddr;
use std::time::Duration;

use lagtrail_core::fingerprint;
use lagtrail_probe::dig::{self, DigQuery, Transport};
use lagtrail_probe::http_timing::{self as http, HttpSpec};
use lagtrail_probe::trace::{self, HopPacer, TraceConfig};
use lagtrail_probe::{
    CancellationToken, DnsRecordType, ProbeRunner, ProbeSpec, ProbeStatus, Prober, SkipReason,
};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::request::{
    RESOLVE_TIMEOUT, TCP_SPACING, TRACE_LATE_WINDOW, ToolRequest, TraceProtocol, normalize_url,
};
use super::view::{
    DnsResult, HttpView, MAX_SAMPLES, PingResult, Sample, Summary, TcpResult, ToolResult,
    TraceResult, WhoamiResult,
};

/// Why a run could not measure anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The host name has no address (or the system resolver failed).
    NotResolved(String),
    /// The address family is not supported by this tool (ICMP over IPv6 for now).
    Unsupported,
}

/// The address of `host`: itself if it is one, else the system resolver's first IPv4 address
/// (ICMPv6 echo is not supported yet, ADR 004), else its first IPv6 address.
pub async fn resolve(host: &str, cancel: &CancellationToken) -> Result<IpAddr, Failure> {
    let host = host.trim();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse() {
        return Ok(ip);
    }
    let lookup = tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((bare, 0)));
    let found = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(Failure::NotResolved("cancelled".into())),
        found = lookup => found,
    };
    match found {
        Err(_) => Err(Failure::NotResolved("timeout".into())),
        Ok(Err(err)) => Err(Failure::NotResolved(err.to_string())),
        Ok(Ok(addrs)) => {
            let addrs: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or_else(|| addrs.first())
                .copied()
                .ok_or_else(|| Failure::NotResolved(String::new()))
        }
    }
}

/// Keeps the last [`MAX_SAMPLES`] samples and the counts of all of them.
#[derive(Default)]
struct Series {
    kept: Vec<Sample>,
    all: Vec<Sample>,
}

impl Series {
    fn push(&mut self, sample: Sample) {
        // Results of probes in flight may finish out of order.
        let at = self.all.partition_point(|s| s.seq < sample.seq);
        self.all.insert(at, sample);
        let from = self.all.len().saturating_sub(MAX_SAMPLES);
        self.kept = self.all[from..].to_vec();
    }

    fn summary(&self) -> Summary {
        Summary::of(&self.all)
    }
}

/// Ping: one ICMP echo every `interval`, `count` times; a probe does not wait for the one
/// before it. Cancelled probes are dropped, not counted.
pub async fn ping<R: ProbeRunner>(
    runner: &R,
    address: IpAddr,
    count: u32,
    interval: Duration,
    spec: ProbeSpec,
    cancel: &CancellationToken,
    mut publish: impl FnMut(ToolResult),
) {
    let mut series = Series::default();
    let view = |series: &Series| {
        ToolResult::Ping(PingResult {
            address,
            count,
            summary: series.summary(),
            samples: series.kept.clone(),
        })
    };
    publish(view(&series));
    let mut in_flight: JoinSet<(u32, lagtrail_probe::ProbeResult)> = JoinSet::new();
    let start = Instant::now();
    let mut next = 0u32;
    loop {
        let due = start + interval * next;
        tokio::select! {
            biased;
            () = cancel.cancelled(), if next < count => next = count,
            Some(done) = in_flight.join_next() => {
                if let Ok((seq, result)) = done
                    && result.status != ProbeStatus::Skipped(SkipReason::Cancelled)
                {
                    series.push(Sample::of(seq, &result));
                    publish(view(&series));
                }
            }
            () = tokio::time::sleep_until(due), if next < count => {
                next += 1;
                let (runner, spec, cancel, seq) = (runner.clone(), spec.clone(), cancel.clone(), next);
                in_flight.spawn(async move { (seq, runner.run(&spec, &cancel).await) });
            }
            else => break,
        }
    }
    publish(view(&series));
}

/// TCP connects to one port, one at a time, at least [`TCP_SPACING`] apart.
pub async fn tcp<R: ProbeRunner>(
    runner: &R,
    address: IpAddr,
    port: u16,
    count: u32,
    timeout: Duration,
    cancel: &CancellationToken,
    mut publish: impl FnMut(ToolResult),
) {
    let mut series = Series::default();
    let view = |series: &Series| {
        ToolResult::Tcp(TcpResult {
            address,
            port,
            count,
            summary: series.summary(),
            samples: series.kept.clone(),
        })
    };
    publish(view(&series));
    let spec = ProbeSpec::tcp_connect(address, port).with_timeout(timeout);
    for seq in 1..=count {
        let started = Instant::now();
        let result = runner.run(&spec, cancel).await;
        if result.status == ProbeStatus::Skipped(SkipReason::Cancelled) {
            break;
        }
        series.push(Sample::of(seq, &result));
        publish(view(&series));
        if seq < count {
            let wait = tokio::time::sleep_until(started + TCP_SPACING);
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                () = wait => {}
            }
        }
    }
}

/// The probe of a traceroute's flow.
pub fn trace_flow(address: IpAddr, protocol: TraceProtocol, port: u16) -> ProbeSpec {
    match protocol {
        TraceProtocol::Icmp => ProbeSpec::icmp_echo(address),
        TraceProtocol::Udp => ProbeSpec::udp(address, port, Vec::new()),
        TraceProtocol::Tcp => ProbeSpec::tcp_connect(address, port),
    }
}

/// Traceroute or MTR (S07's sweep, ADR 011), reporting after every round.
#[allow(clippy::too_many_arguments)]
pub async fn trace<R: ProbeRunner>(
    runner: &R,
    address: IpAddr,
    protocol: TraceProtocol,
    port: u16,
    max_hops: u8,
    rounds: u16,
    timeout: Duration,
    cancel: &CancellationToken,
    publish: impl FnMut(ToolResult) + Send,
) {
    let flow = trace_flow(address, protocol, port);
    let config = TraceConfig {
        max_hops,
        rounds,
        timeout,
        late_window: TRACE_LATE_WINDOW,
        ..TraceConfig::default()
    };
    let publish = std::sync::Mutex::new(publish);
    let report = |path: &trace::PathTrace| {
        let mut publish = publish.lock().unwrap_or_else(|e| e.into_inner());
        publish(ToolResult::Trace(TraceResult::of(address, rounds, path)));
    };
    let path = trace::mtr(runner, &flow, &config, &HopPacer::default(), cancel, report).await;
    report(&path);
}

/// The reverse name of `address` for a PTR query (`in-addr.arpa`, `ip6.arpa`).
pub fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(a) => {
            let mut name = String::new();
            for byte in a.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0xf, byte >> 4));
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// A DNS server as `host`, `address`, `host:port`, `v4:port` or `[v6]:port`: the host, and the
/// port if one was given (the protocol's own port otherwise).
pub fn split_server_port(server: &str) -> (&str, Option<u16>) {
    let server = server.trim();
    if let Some(rest) = server.strip_prefix('[')
        && let Some((host, port)) = rest.split_once("]:")
        && let Ok(port) = port.parse()
    {
        return (host, Some(port));
    }
    if let Some((host, port)) = server.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port.parse()
    {
        return (host, Some(port));
    }
    (server.trim_start_matches('[').trim_end_matches(']'), None)
}

/// The name to ask: an address in a PTR query becomes its reverse name.
pub fn query_name(name: &str, record_type: DnsRecordType) -> String {
    match (record_type, name.parse::<IpAddr>()) {
        (DnsRecordType::Ptr, Ok(ip)) => reverse_name(ip),
        _ => name.to_owned(),
    }
}

/// One DNS query with every record of the answer.
pub async fn dns(
    prober: &Prober,
    server: IpAddr,
    query: DigQuery,
    cancel: &CancellationToken,
    mut publish: impl FnMut(ToolResult),
) {
    let result = dig::query(prober, &query, cancel).await;
    if result.status != ProbeStatus::Skipped(SkipReason::Cancelled) {
        publish(ToolResult::Dns(DnsResult::of(server, query.name, &result)));
    }
}

/// One HTTP(S) request. Runs on a thread of its own with its own runtime: the system's
/// certificate verifier may block (ADR 018), and the engine thread must not. The connect still
/// takes its packet from the shared budget.
pub async fn http_request(
    prober: Prober,
    spec: HttpSpec,
    cancel: CancellationToken,
    mut publish: impl FnMut(ToolResult),
) {
    let url = spec.url.clone();
    let result = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        let result = runtime.block_on(http::request(prober.limiter(), &spec, &cancel));
        // Dropping a runtime waits for its blocking tasks, and a stuck `getaddrinfo` is one:
        // leave it behind so Stop and the time limit end the run at once.
        runtime.shutdown_background();
        Some(result)
    })
    .await;
    if let Ok(Some(result)) = result {
        publish(ToolResult::Http(HttpView::of(url, result)));
    }
}

/// The public address and its AS (ADR 013's lookups).
pub async fn whoami<R: ProbeRunner>(
    runner: &R,
    cancel: &CancellationToken,
    mut publish: impl FnMut(ToolResult),
) {
    let public = fingerprint::lookup_public(runner, cancel).await;
    publish(ToolResult::Whoami(WhoamiResult::of(&public)));
}

/// Runs `request` on the engine's prober. `Err` when nothing could be measured.
pub async fn run(
    prober: &Prober,
    request: &ToolRequest,
    cancel: &CancellationToken,
    mut resolved: impl FnMut(IpAddr),
    publish: impl FnMut(ToolResult) + Send,
) -> Result<(), Failure> {
    let ms = Duration::from_millis;
    match request {
        ToolRequest::Ping {
            target,
            count,
            interval_ms,
            timeout_ms,
            payload,
        } => {
            let address = resolve(target, cancel).await?;
            resolved(address);
            if address.is_ipv6() {
                return Err(Failure::Unsupported);
            }
            let mut spec = ProbeSpec::icmp_echo(address).with_timeout(ms(*timeout_ms));
            spec.kind = lagtrail_probe::ProbeKind::IcmpEcho {
                payload_len: *payload,
            };
            ping(
                prober,
                address,
                *count,
                ms(*interval_ms),
                spec,
                cancel,
                publish,
            )
            .await;
        }
        ToolRequest::Trace {
            target,
            protocol,
            port,
            max_hops,
            rounds,
            timeout_ms,
        } => {
            let address = resolve(target, cancel).await?;
            resolved(address);
            if address.is_ipv6() && *protocol == TraceProtocol::Icmp {
                return Err(Failure::Unsupported);
            }
            trace(
                prober,
                address,
                *protocol,
                *port,
                *max_hops,
                *rounds,
                ms(*timeout_ms),
                cancel,
                publish,
            )
            .await;
        }
        ToolRequest::Dns {
            server,
            protocol,
            name,
            record_type,
            timeout_ms,
            tls_name,
            doh_path,
        } => {
            let (host, port) = split_server_port(server);
            let address = resolve(host, cancel).await?;
            resolved(address);
            // An encrypted query checks the certificate against the name given, else the
            // server's own name (`dns.google`), else its address.
            let tls_name = tls_name
                .clone()
                .or_else(|| host.parse::<IpAddr>().is_err().then(|| host.to_owned()));
            let query = DigQuery {
                port: port.unwrap_or(protocol.default_port()),
                timeout: ms(*timeout_ms),
                tls_name: tls_name.filter(|_| protocol.encrypted()),
                doh_path: doh_path.clone().filter(|_| *protocol == Transport::Doh),
                ..DigQuery::new(address, query_name(name, *record_type), *record_type)
                    .over(*protocol)
            };
            dns(prober, address, query, cancel, publish).await;
        }
        ToolRequest::Tcp {
            target,
            port,
            count,
            timeout_ms,
        } => {
            let address = resolve(target, cancel).await?;
            resolved(address);
            tcp(
                prober,
                address,
                *port,
                *count,
                ms(*timeout_ms),
                cancel,
                publish,
            )
            .await;
        }
        ToolRequest::Http {
            url,
            method,
            timeout_ms,
        } => {
            let spec = HttpSpec {
                method: *method,
                timeout: ms(*timeout_ms),
                ..HttpSpec::get(normalize_url(url))
            };
            http_request(prober.clone(), spec, cancel.clone(), publish).await;
        }
        ToolRequest::Whoami => whoami(prober, cancel, publish).await,
        // Started by `tools_speed_start` only (its policy check comes first).
        ToolRequest::Speed { .. } => {}
    }
    Ok(())
}
