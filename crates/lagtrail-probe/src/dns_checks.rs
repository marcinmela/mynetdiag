//! The extended DNS tests (DESIGN §7 E2–E8; S21, ADR 026), generic over [`ProbeRunner`].
//!
//! For each server, one after another so the timings do not disturb each other:
//!
//! - **E2 protocols:** the same question over every transport the server is expected to speak
//!   (UDP and TCP for the system's resolver; also DoT, DoH and, where offered, DoQ for a public
//!   one), two rounds.
//! - **E3 cache:** a popular name, asked once to warm the cache and then three times, against
//!   three random subdomains that no cache can hold.
//! - **E4 late answers:** five probe-engine queries with a short timeout and a late window, so
//!   an answer after the timeout counts as late, not lost.
//! - **E5 interception:** an identity question (an answer that names who asked or who answered)
//!   over plain DNS and over an encrypted transport to the same address. A middlebox can answer
//!   port 53 in the server's name but cannot do so inside TLS without the server's key.
//! - **E6 NXDOMAIN rewriting:** random names that cannot exist must give NXDOMAIN.
//! - **E7 DNSSEC:** a name with a deliberately broken signature must fail (SERVFAIL) on a
//!   validating resolver, and a signed name must come back with the AD bit.
//! - **E8 large answers:** a large answer over UDP with EDNS, the same without EDNS (it must be
//!   truncated) and over TCP.
//!
//! The module measures and classifies; thresholds that make a finding live in the diagnosis
//! rules (ADR 014). Everything is `Option`: what was not measured is absent (DESIGN §5.3).

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dig::{DigQuery, DigResult, Edns, Transport};
use crate::result::ProbeStatus;
use crate::runner::ProbeRunner;
use crate::spec::{DnsClass, DnsRecordType, ProbeSpec};

/// What the server is to the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerRole {
    /// One of the system's resolvers (often the router, or the ISP's).
    System,
    /// A public resolver, the reference.
    Public,
    /// The gateway's own resolver, when the system does not use it (C7, S21).
    Router,
}

/// A question whose answer says who is on the other end (E5), e.g. Cloudflare's
/// `whoami.cloudflare` TXT in class CH, which returns the asker's address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityQuery {
    pub name: String,
    pub record_type: DnsRecordType,
    #[serde(default)]
    pub class: DnsClass,
}

/// A server to test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServer {
    pub address: IpAddr,
    pub role: ServerRole,
    /// The transports to compare (E2). The first is the reference for "works at all".
    pub transports: Vec<Transport>,
    /// The certificate's name for the encrypted transports (none: the address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh_path: Option<String>,
    /// E5's question for this server, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityQuery>,
    /// The server is the gateway (C7: the router's resolver, whatever its role).
    #[serde(default)]
    pub gateway: bool,
}

/// A large answer to ask for (E8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeQuery {
    pub name: String,
    pub record_type: DnsRecordType,
    /// The EDNS buffer offered over UDP.
    pub udp_size: u16,
}

/// The names the tests ask for. [`DnsCheckNames::public`] for the internet; the fault lab
/// passes its own zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCheckNames {
    /// A popular name, held by every cache (E2, E3, E4).
    pub popular: String,
    /// Random labels under it are never cached (E3).
    pub random_parent: String,
    /// Random labels under these cannot exist (E6).
    pub nonexistent_parents: Vec<String>,
    /// A signed name (E7: AD bit).
    pub dnssec_signed: String,
    /// A name whose signature is deliberately broken (E7: SERVFAIL when validated).
    pub dnssec_bogus: String,
    pub large: LargeQuery,
}

impl DnsCheckNames {
    /// IANA's `example.com`, Comcast's `dnssec-failed.org` test domain and the root's keys.
    /// Nonexistent names are `mnd-<random>.invalid` (RFC 6761) and `mnd-<random>.com` (a
    /// second-level domain nobody registered, what rewriting resolvers target): random labels
    /// under `example.com` get NOERROR without records, not NXDOMAIN.
    pub fn public() -> Self {
        DnsCheckNames {
            popular: "example.com".into(),
            random_parent: "example.com".into(),
            nonexistent_parents: vec!["invalid".into(), "com".into()],
            dnssec_signed: "example.com".into(),
            dnssec_bogus: "dnssec-failed.org".into(),
            large: LargeQuery {
                name: ".".into(),
                record_type: DnsRecordType::Dnskey,
                udp_size: 1232,
            },
        }
    }
}

/// The tests to run and their limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCheckConfig {
    pub servers: Vec<DnsServer>,
    pub names: DnsCheckNames,
    /// Per query of E2, E3 and E5–E8.
    pub timeout: Duration,
    /// E4: the timeout of each query, and how long after it a late answer is still recorded.
    pub late_timeout: Duration,
    pub late_window: Duration,
    /// E4: queries per server.
    pub late_queries: u16,
    /// E2: rounds over every transport.
    pub rounds: u16,
    /// E3: popular and random queries each.
    pub cache_queries: u16,
}

impl DnsCheckConfig {
    pub fn new(servers: Vec<DnsServer>, names: DnsCheckNames) -> Self {
        DnsCheckConfig {
            servers,
            names,
            timeout: Duration::from_secs(2),
            late_timeout: Duration::from_secs(1),
            late_window: Duration::from_secs(2),
            late_queries: 5,
            rounds: 2,
            cache_queries: 3,
        }
    }

    /// The most queries one server can get (for the packet bound of a suite).
    pub fn queries_per_server(&self, transports: usize) -> u64 {
        u64::from(self.rounds) * transports as u64
            + 1
            + 2 * u64::from(self.cache_queries)
            + u64::from(self.late_queries)
            + 2
            + self.names.nonexistent_parents.len() as u64
            + 2
            + 3
    }

    /// The longest one server can take (each query to its timeout, nothing in parallel but
    /// the transports of a round and the E4 queries).
    pub fn worst_case_per_server(&self) -> Duration {
        let sequential = u32::from(self.rounds)
            + 1
            + 2 * u32::from(self.cache_queries)
            + 2
            + self.names.nonexistent_parents.len() as u32
            + 2
            + 3;
        self.timeout * sequential + self.late_timeout + self.late_window + Duration::from_secs(1)
    }
}

/// E2: one transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportResult {
    pub transport: Transport,
    pub attempts: u16,
    pub answered: u16,
    /// Median time to the answer (encrypted: with the handshake).
    pub rtt: Option<Duration>,
    pub handshake: Option<Duration>,
    /// The status of the last attempt that did not answer.
    pub failure: Option<ProbeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Attempts that were not measured (skipped, blocked).
    pub not_measured: u16,
}

impl TransportResult {
    /// `Some(true)` if every measured attempt answered, `Some(false)` if none did, `None` if
    /// nothing was measured or the result is mixed.
    pub fn works(&self) -> Option<bool> {
        let measured = self.attempts - self.not_measured;
        if measured == 0 {
            None
        } else if self.answered == measured {
            Some(true)
        } else if self.answered == 0 {
            Some(false)
        } else {
            None
        }
    }
}

/// E3: medians of cached and uncached lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheResult {
    pub cached: Option<Duration>,
    pub uncached: Option<Duration>,
    pub cached_answered: u16,
    pub uncached_answered: u16,
    pub queries: u16,
}

/// E4: answers within the timeout, late, or never.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LateResult {
    /// Measured queries; those neither answered, late nor lost got an error.
    pub sent: u16,
    pub answered: u16,
    pub late: u16,
    pub lost: u16,
    /// Median arrival of the late answers.
    pub late_after: Option<Duration>,
    pub timeout: Duration,
}

/// E5's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityVerdict {
    /// Plain and encrypted answers agree: the query reached the server.
    Same,
    /// They differ: someone else answered port 53.
    Different,
    /// The encrypted query answered, the plain one did not (or with an error): port 53 is
    /// answered or dropped by someone else.
    PlainFailed,
    /// No encrypted answer to compare with.
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResult {
    pub plain: Vec<String>,
    pub plain_rcode: Option<u16>,
    pub encrypted: Vec<String>,
    pub encrypted_transport: Option<Transport>,
    pub verdict: IdentityVerdict,
}

/// E6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxdomainResult {
    pub queries: u16,
    pub nxdomain: u16,
    /// Answered with addresses instead.
    pub rewritten: u16,
    pub addresses: Vec<IpAddr>,
}

/// E7's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnssecVerdict {
    /// The broken name fails and the signed one resolves.
    Validating,
    /// The broken name resolves.
    NotValidating,
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnssecResult {
    pub bogus_rcode: Option<u16>,
    pub bogus_answers: u16,
    pub signed_rcode: Option<u16>,
    pub signed_authentic: Option<bool>,
    pub verdict: DnssecVerdict,
}

/// E8's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LargeVerdict {
    /// The large answer arrives (over UDP, or over TCP after truncation).
    Ok,
    /// Small UDP answers arrive and TCP brings the large one, but the large UDP answer is
    /// lost: fragments (or large datagrams) are dropped on the way.
    UdpLost,
    /// The server truncates, and the answer cannot be fetched over TCP.
    TcpFallbackBroken,
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    pub status: ProbeStatus,
    pub bytes: usize,
    pub truncated: bool,
    pub rcode: Option<u16>,
}

impl From<&DigResult> for Exchange {
    fn from(r: &DigResult) -> Self {
        Exchange {
            status: r.status,
            bytes: r.bytes,
            truncated: r.flags.truncated,
            rcode: r.rcode,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeResult {
    pub udp_edns: Exchange,
    pub udp_plain: Exchange,
    pub tcp: Exchange,
    pub verdict: LargeVerdict,
}

/// Everything measured on one server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerReport {
    pub address: IpAddr,
    pub role: ServerRole,
    /// The server is the gateway (C7).
    #[serde(default)]
    pub gateway: bool,
    pub transports: Vec<TransportResult>,
    pub cache: Option<CacheResult>,
    pub late: Option<LateResult>,
    pub identity: Option<IdentityResult>,
    pub nxdomain: Option<NxdomainResult>,
    pub dnssec: Option<DnssecResult>,
    pub large: Option<LargeResult>,
}

impl ServerReport {
    pub fn transport(&self, transport: Transport) -> Option<&TransportResult> {
        self.transports.iter().find(|t| t.transport == transport)
    }

    /// Whether plain UDP works for small answers (E2's first transport).
    pub fn udp_works(&self) -> Option<bool> {
        self.transport(Transport::Udp)
            .and_then(TransportResult::works)
    }
}

/// The result of all servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCheckReport {
    pub servers: Vec<ServerReport>,
}

/// Runs the tests on every server (servers in parallel, the tests of one server in turn).
pub async fn run<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    cancel: &CancellationToken,
) -> DnsCheckReport {
    let all = config
        .servers
        .iter()
        .map(|server| run_server(runner, config, server, cancel));
    DnsCheckReport {
        servers: join_all(all).await,
    }
}

pub(crate) async fn join_all<F: std::future::Future>(
    futures: impl IntoIterator<Item = F>,
) -> Vec<F::Output> {
    let futures: Vec<_> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    let mut pending: Vec<_> = futures.into_iter().enumerate().collect();
    std::future::poll_fn(|cx| {
        pending.retain_mut(|(i, f)| match f.as_mut().poll(cx) {
            std::task::Poll::Ready(out) => {
                outputs[*i] = Some(out);
                false
            }
            std::task::Poll::Pending => true,
        });
        if pending.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

/// A query of `server` with the config's timeout.
fn base(config: &DnsCheckConfig, server: &DnsServer, name: &str, rt: DnsRecordType) -> DigQuery {
    let mut q = DigQuery::new(server.address, name, rt);
    q.timeout = config.timeout;
    q.tls_name = server.tls_name.clone();
    q.doh_path = server.doh_path.clone();
    q
}

async fn run_server<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    cancel: &CancellationToken,
) -> ServerReport {
    let names = &config.names;
    let transports = protocols(runner, config, server, cancel).await;
    let cache = cache(runner, config, server, cancel).await;
    let late = late(runner, config, server, cancel).await;
    let identity = match &server.identity {
        Some(q) => identity(runner, config, server, q, &transports, cancel).await,
        None => None,
    };
    let nxdomain = nxdomain(runner, config, server, cancel).await;
    let dnssec = dnssec(runner, config, server, cancel).await;
    let large = large(runner, config, server, &names.large, cancel).await;
    let mut report = ServerReport {
        address: server.address,
        role: server.role,
        gateway: server.gateway,
        transports,
        cache,
        late,
        identity,
        nxdomain,
        dnssec,
        large: None,
    };
    report.large = large.map(|mut l| {
        l.verdict = large_verdict(&l, report.udp_works());
        l
    });
    report
}

fn measured(status: ProbeStatus) -> bool {
    !matches!(status, ProbeStatus::Skipped(_) | ProbeStatus::Blocked(_))
}

fn median(mut values: Vec<Duration>) -> Option<Duration> {
    if values.is_empty() {
        return None;
    }
    values.sort();
    Some(values[values.len() / 2])
}

/// E2.
async fn protocols<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    cancel: &CancellationToken,
) -> Vec<TransportResult> {
    let mut results: Vec<Vec<DigResult>> = vec![Vec::new(); server.transports.len()];
    for _ in 0..config.rounds {
        let round = server.transports.iter().map(|t| {
            let q = base(config, server, &config.names.popular, DnsRecordType::A).over(*t);
            async move { runner.dig(&q, cancel).await }
        });
        for (i, r) in join_all(round).await.into_iter().enumerate() {
            results[i].push(r);
        }
        if cancel.is_cancelled() {
            break;
        }
    }
    server
        .transports
        .iter()
        .zip(results)
        .map(|(t, rs)| summarize(*t, &rs))
        .collect()
}

fn summarize(transport: Transport, results: &[DigResult]) -> TransportResult {
    let answered: Vec<&DigResult> = results.iter().filter(|r| r.answered()).collect();
    let failure = results
        .iter()
        .rev()
        .find(|r| !r.answered() && measured(r.status));
    TransportResult {
        transport,
        attempts: results.len() as u16,
        answered: answered.len() as u16,
        rtt: median(answered.iter().filter_map(|r| r.rtt).collect()),
        handshake: median(answered.iter().filter_map(|r| r.handshake).collect()),
        failure: failure.map(|r| r.status),
        detail: failure.and_then(|r| r.detail.clone()),
        not_measured: results.iter().filter(|r| !measured(r.status)).count() as u16,
    }
}

/// A random DNS label (12 lowercase letters and digits).
pub fn random_label() -> String {
    use std::hash::{BuildHasher, RandomState};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut n = RandomState::new().hash_one(COUNTER.fetch_add(1, Ordering::Relaxed));
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..12)
        .map(|_| {
            let c = ALPHABET[(n % ALPHABET.len() as u64) as usize] as char;
            n /= ALPHABET.len() as u64;
            c
        })
        .collect()
}

fn child(label: &str, parent: &str) -> String {
    let parent = parent.trim_end_matches('.');
    if parent.is_empty() {
        label.to_owned()
    } else {
        format!("{label}.{parent}")
    }
}

/// E3, over UDP.
async fn cache<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    cancel: &CancellationToken,
) -> Option<CacheResult> {
    let popular = base(config, server, &config.names.popular, DnsRecordType::A);
    // Warm the cache; this one is not counted.
    let warm = runner.dig(&popular, cancel).await;
    if !measured(warm.status) {
        return None;
    }
    let mut cached = Vec::new();
    let mut uncached = Vec::new();
    for _ in 0..config.cache_queries {
        let r = runner.dig(&popular, cancel).await;
        if let (true, Some(rtt)) = (r.answered(), r.rtt) {
            cached.push(rtt);
        }
        let name = child(&random_label(), &config.names.random_parent);
        let r = runner
            .dig(&base(config, server, &name, DnsRecordType::A), cancel)
            .await;
        if let (true, Some(rtt)) = (r.answered(), r.rtt) {
            uncached.push(rtt);
        }
    }
    Some(CacheResult {
        cached_answered: cached.len() as u16,
        uncached_answered: uncached.len() as u16,
        cached: median(cached),
        uncached: median(uncached),
        queries: config.cache_queries,
    })
}

/// E4, through the probe engine (fixed timeout and late window).
async fn late<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    cancel: &CancellationToken,
) -> Option<LateResult> {
    let spec = ProbeSpec::dns(
        server.address,
        config.names.popular.clone(),
        DnsRecordType::A,
    )
    .with_timeout(config.late_timeout)
    .with_late_window(config.late_window);
    let probes = (0..config.late_queries).map(|i| {
        let spec = spec.clone();
        async move {
            // 200 ms apart, as a stub resolver retrying would not be.
            tokio::time::sleep(Duration::from_millis(200) * u32::from(i)).await;
            runner.run(&spec, cancel).await
        }
    });
    let results = join_all(probes).await;
    let measured_results: Vec<_> = results.iter().filter(|r| measured(r.status)).collect();
    if measured_results.is_empty() {
        return None;
    }
    // An answer is `ok`; an error (port unreachable, refused) is neither an answer nor loss.
    let answered = measured_results
        .iter()
        .filter(|r| r.status == ProbeStatus::Ok)
        .count() as u16;
    let late_rtts: Vec<Duration> = measured_results
        .iter()
        .filter(|r| r.status == ProbeStatus::Timeout)
        .filter_map(|r| r.late)
        .collect();
    let late = late_rtts.len() as u16;
    let lost = measured_results
        .iter()
        .filter(|r| r.status == ProbeStatus::Timeout && r.late.is_none())
        .count() as u16;
    Some(LateResult {
        sent: measured_results.len() as u16,
        answered,
        late,
        lost,
        late_after: median(late_rtts),
        timeout: config.late_timeout,
    })
}

fn answer_data(r: &DigResult) -> Vec<String> {
    let mut data: Vec<String> = r.answers.iter().map(|a| a.data.clone()).collect();
    data.sort();
    data
}

/// E5: the identity question over plain UDP and over the first encrypted transport that works.
async fn identity<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    query: &IdentityQuery,
    transports: &[TransportResult],
    cancel: &CancellationToken,
) -> Option<IdentityResult> {
    let mut q = base(config, server, &query.name, query.record_type);
    q.class = query.class;
    let plain = runner.dig(&q, cancel).await;
    if !measured(plain.status) {
        return None;
    }
    let encrypted_transport = transports
        .iter()
        .find(|t| t.transport.encrypted() && t.works() == Some(true))
        .map(|t| t.transport);
    let encrypted = match encrypted_transport {
        Some(t) => Some(runner.dig(&q.clone().over(t), cancel).await),
        None => None,
    };
    let plain_data = answer_data(&plain);
    let plain_ok = plain.answered() && plain.rcode == Some(0) && !plain_data.is_empty();
    let encrypted_data = encrypted
        .as_ref()
        .filter(|r| r.answered() && r.rcode == Some(0))
        .map(answer_data)
        .filter(|d| !d.is_empty());
    let verdict = match (&encrypted_data, plain_ok) {
        (None, _) => IdentityVerdict::Undetermined,
        (Some(_), false) => IdentityVerdict::PlainFailed,
        (Some(e), true) if *e == plain_data => IdentityVerdict::Same,
        (Some(_), true) => IdentityVerdict::Different,
    };
    Some(IdentityResult {
        plain: plain_data,
        plain_rcode: plain.rcode,
        encrypted: encrypted_data.unwrap_or_default(),
        encrypted_transport,
        verdict,
    })
}

/// E6.
async fn nxdomain<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    cancel: &CancellationToken,
) -> Option<NxdomainResult> {
    let mut result = NxdomainResult {
        queries: 0,
        nxdomain: 0,
        rewritten: 0,
        addresses: Vec::new(),
    };
    for parent in &config.names.nonexistent_parents {
        let name = child(&format!("mnd-{}", random_label()), parent);
        let r = runner
            .dig(&base(config, server, &name, DnsRecordType::A), cancel)
            .await;
        if !r.answered() {
            continue;
        }
        result.queries += 1;
        if r.rcode == Some(3) {
            result.nxdomain += 1;
        }
        let addresses: Vec<IpAddr> = r
            .answers
            .iter()
            .filter(|a| a.record_type == "A" || a.record_type == "AAAA")
            .filter_map(|a| a.data.parse().ok())
            .collect();
        if !addresses.is_empty() {
            result.rewritten += 1;
            for a in addresses {
                if !result.addresses.contains(&a) {
                    result.addresses.push(a);
                }
            }
        }
    }
    (result.queries > 0).then_some(result)
}

/// E7.
async fn dnssec<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    cancel: &CancellationToken,
) -> Option<DnssecResult> {
    let edns = Some(Edns {
        udp_size: 1232,
        dnssec_ok: true,
    });
    let mut bogus = base(config, server, &config.names.dnssec_bogus, DnsRecordType::A);
    bogus.edns = edns;
    let mut signed = base(
        config,
        server,
        &config.names.dnssec_signed,
        DnsRecordType::A,
    );
    signed.edns = edns;
    let bogus = runner.dig(&bogus, cancel).await;
    let signed = runner.dig(&signed, cancel).await;
    if !bogus.answered() && !signed.answered() {
        return None;
    }
    let bogus_answers = bogus
        .answers
        .iter()
        .filter(|a| a.record_type == "A")
        .count() as u16;
    let signed_ok = signed.answered() && signed.rcode == Some(0);
    let verdict = if !bogus.answered() || !signed_ok {
        DnssecVerdict::Undetermined
    } else if bogus.rcode == Some(2) {
        DnssecVerdict::Validating
    } else if bogus.rcode == Some(0) && bogus_answers > 0 {
        DnssecVerdict::NotValidating
    } else {
        DnssecVerdict::Undetermined
    };
    Some(DnssecResult {
        bogus_rcode: bogus.rcode,
        bogus_answers,
        signed_rcode: signed.rcode,
        signed_authentic: signed.answered().then_some(signed.flags.authentic_data),
        verdict,
    })
}

/// E8 (the verdict is set by the caller, which knows whether small UDP answers arrive).
async fn large<R: ProbeRunner>(
    runner: &R,
    config: &DnsCheckConfig,
    server: &DnsServer,
    large: &LargeQuery,
    cancel: &CancellationToken,
) -> Option<LargeResult> {
    let plain = base(config, server, &large.name, large.record_type);
    let mut with_edns = plain.clone();
    with_edns.edns = Some(Edns {
        udp_size: large.udp_size,
        dnssec_ok: true,
    });
    let mut tcp = with_edns.clone().over(Transport::Tcp);
    tcp.edns = with_edns.edns;
    let udp_edns = runner.dig(&with_edns, cancel).await;
    let udp_plain = runner.dig(&plain, cancel).await;
    let tcp = runner.dig(&tcp, cancel).await;
    if !measured(udp_edns.status) && !measured(tcp.status) {
        return None;
    }
    Some(LargeResult {
        udp_edns: (&udp_edns).into(),
        udp_plain: (&udp_plain).into(),
        tcp: (&tcp).into(),
        verdict: LargeVerdict::Undetermined,
    })
}

/// E8's verdict, given whether small UDP answers arrive.
pub fn large_verdict(l: &LargeResult, udp_works: Option<bool>) -> LargeVerdict {
    let tcp_ok = l.tcp.status == ProbeStatus::Ok && l.tcp.rcode == Some(0) && !l.tcp.truncated;
    let tcp_failed = measured(l.tcp.status) && l.tcp.status != ProbeStatus::Ok;
    let edns_full = l.udp_edns.status == ProbeStatus::Ok && !l.udp_edns.truncated;
    let edns_truncated = l.udp_edns.status == ProbeStatus::Ok && l.udp_edns.truncated;
    let edns_lost = l.udp_edns.status == ProbeStatus::Timeout;
    let plain_truncated = l.udp_plain.status == ProbeStatus::Ok && l.udp_plain.truncated;
    if (edns_truncated || plain_truncated) && tcp_failed {
        LargeVerdict::TcpFallbackBroken
    } else if edns_lost && udp_works == Some(true) && tcp_ok {
        LargeVerdict::UdpLost
    } else if edns_full || ((edns_truncated || plain_truncated) && tcp_ok) {
        LargeVerdict::Ok
    } else {
        LargeVerdict::Undetermined
    }
}

#[cfg(test)]
mod tests;
