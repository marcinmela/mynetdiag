//! A simulated network for the S07 tests: a chain of routers to one destination, with silent
//! routers, ICMP rate limits, random loss, dead flows (dropped on the way out, on the way back,
//! or on this computer) and an interface receive counter with background traffic. It runs on
//! tokio's paused clock, so sweeps of many seconds take no real time. Addresses are from the
//! documentation ranges.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::direction::{RxCounter, RxReading};
use crate::result::{
    Attribution, IcmpReport, Permission, ProbeResult, ProbeStatus, Reply, SkipReason,
};
use crate::runner::ProbeRunner;
use crate::spec::{ProbeKind, ProbeSpec};

/// A small deterministic PRNG (SplitMix64).
#[derive(Debug, Clone)]
pub(crate) struct SplitMix(pub u64);

impl SplitMix {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    pub fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            items.swap(i, j);
        }
    }
}

/// Where a dead flow's packets are dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeadDrop {
    /// When forwarded past the router at `after_ttl`.
    Forward { after_ttl: u8 },
    /// The destination's answers are dropped on the way back (ICMP from routers passes).
    Return,
    /// The answers reach this computer's interface and are dropped there.
    Local,
}

#[derive(Debug, Clone)]
struct Config {
    target: IpAddr,
    hops: u8,
    silent: HashSet<u8>,
    silent_from: Option<u8>,
    /// Per TTL: burst and the time to earn one more answer.
    rate_limits: HashMap<u8, (u32, Duration)>,
    dead_ports: HashSet<u16>,
    /// Destinations that never answer (on any flow).
    dead_targets: HashSet<IpAddr>,
    dead_drop: DeadDrop,
    random_loss: f64,
    loss_after: Option<(u8, f64)>,
    blocked: bool,
    /// Background traffic on the interface: packets per second, and up to this much jitter
    /// per counter read.
    background: (f64, u64),
}

struct Sent {
    start: Instant,
    end: Instant,
    ttl: Option<u8>,
    port: u16,
}

struct State {
    rng: SplitMix,
    buckets: HashMap<u8, (f64, Instant)>,
    log: Vec<Sent>,
    rx: u64,
    born: Instant,
}

#[derive(Clone)]
pub(crate) struct SimNet {
    config: Arc<Config>,
    state: Arc<Mutex<State>>,
}

pub(crate) struct Builder {
    config: Config,
    seed: u64,
}

impl Builder {
    /// Routers at TTL 1..=n; the destination is at TTL n + 1.
    pub fn hops(mut self, n: u8) -> Self {
        self.config.hops = n;
        self
    }

    pub fn silent(mut self, ttl: u8) -> Self {
        self.config.silent.insert(ttl);
        self
    }

    /// Every router from `ttl` on is silent.
    pub fn silent_from(mut self, ttl: u8) -> Self {
        self.config.silent_from = Some(ttl);
        self
    }

    /// The router at `ttl` answers a burst of `burst`, then one per `every`.
    pub fn rate_limit(mut self, ttl: u8, burst: u32, every: Duration) -> Self {
        self.config.rate_limits.insert(ttl, (burst, every));
        self
    }

    pub fn dead_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.config.dead_ports.extend(ports);
        self
    }

    /// Probes to `target` reach it but are never answered.
    pub fn dead_target(mut self, target: IpAddr) -> Self {
        self.config.dead_targets.insert(target);
        self
    }

    pub fn dead_drop(mut self, drop: DeadDrop) -> Self {
        self.config.dead_drop = drop;
        self
    }

    /// Every probe that reaches the destination is lost with probability `p`.
    pub fn random_loss(mut self, p: f64) -> Self {
        self.config.random_loss = p;
        self
    }

    /// Packets forwarded by the router at `ttl` (one lossy link) are lost with probability `p`.
    pub fn loss_after(mut self, ttl: u8, p: f64) -> Self {
        self.config.loss_after = Some((ttl, p));
        self
    }

    pub fn blocked(mut self) -> Self {
        self.config.blocked = true;
        self
    }

    pub fn background(mut self, per_second: f64, jitter: u64) -> Self {
        self.config.background = (per_second, jitter);
        self
    }

    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    pub fn build(self) -> SimNet {
        SimNet {
            config: Arc::new(self.config),
            state: Arc::new(Mutex::new(State {
                rng: SplitMix(self.seed),
                buckets: HashMap::new(),
                log: Vec::new(),
                rx: 0,
                born: Instant::now(),
            })),
        }
    }
}

fn router(ttl: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, ttl))
}

/// A result for `spec` with `status` and nothing else filled in.
pub(crate) fn result_for(spec: &ProbeSpec, status: ProbeStatus) -> ProbeResult {
    ProbeResult {
        protocol: spec.protocol(),
        status,
        started_at: SystemTime::UNIX_EPOCH,
        queued: Duration::ZERO,
        rtt: None,
        elapsed: Duration::ZERO,
        local_addr: spec
            .source_port
            .map(|p| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p)),
        reply: None,
        icmp: None,
        late: None,
        stale_replies: 0,
        watchdog_fired: false,
    }
}

enum Fate {
    Lost,
    TimeExceeded(u8),
    Answer,
}

impl SimNet {
    pub fn builder(target: IpAddr) -> Builder {
        Builder {
            config: Config {
                target,
                hops: 3,
                silent: HashSet::new(),
                silent_from: None,
                rate_limits: HashMap::new(),
                dead_ports: HashSet::new(),
                dead_targets: HashSet::new(),
                dead_drop: DeadDrop::Return,
                random_loss: 0.0,
                loss_after: None,
                blocked: false,
                background: (0.0, 0),
            },
            seed: 1,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Decides what happens to one probe, and counts answers that reach the interface.
    fn fate(&self, spec: &ProbeSpec, now: Instant) -> Fate {
        let c = &*self.config;
        let mut s = self.lock();
        let dead = spec.source_port.is_some_and(|p| c.dead_ports.contains(&p));
        let dest_ttl = c.hops + 1;
        let reach = spec.ttl.unwrap_or(u8::MAX).min(dest_ttl);
        for passed in 1..reach {
            if dead && matches!(c.dead_drop, DeadDrop::Forward { after_ttl } if passed >= after_ttl)
            {
                return Fate::Lost;
            }
            if let Some((after, p)) = c.loss_after
                && passed == after
                && s.rng.chance(p)
            {
                return Fate::Lost;
            }
        }
        if reach < dest_ttl {
            if c.silent.contains(&reach) || c.silent_from.is_some_and(|f| reach >= f) {
                return Fate::Lost;
            }
            if let Some(&(burst, every)) = c.rate_limits.get(&reach) {
                let (tokens, last) = s.buckets.entry(reach).or_insert((f64::from(burst), now));
                let earned =
                    now.saturating_duration_since(*last).as_secs_f64() / every.as_secs_f64();
                *tokens = (*tokens + earned).min(f64::from(burst));
                *last = now;
                if *tokens < 1.0 {
                    return Fate::Lost;
                }
                *tokens -= 1.0;
            }
            s.rx += 1;
            return Fate::TimeExceeded(reach);
        }
        if s.rng.chance(c.random_loss) || c.dead_targets.contains(&spec.target) {
            return Fate::Lost;
        }
        if dead {
            if c.dead_drop == DeadDrop::Local {
                s.rx += 1;
            }
            return Fate::Lost;
        }
        s.rx += 1;
        Fate::Answer
    }

    /// Probes sent so far.
    pub fn sent(&self) -> usize {
        self.lock().log.len()
    }

    /// Per source port: the pause between the end of one probe and the start of the next.
    pub fn gaps_per_flow(&self) -> BTreeMap<u16, Vec<Duration>> {
        let s = self.lock();
        let mut by_port: BTreeMap<u16, Vec<(Instant, Instant)>> = BTreeMap::new();
        for e in s.log.iter().filter(|e| e.ttl.is_none()) {
            by_port.entry(e.port).or_default().push((e.start, e.end));
        }
        by_port
            .into_iter()
            .map(|(port, mut v)| {
                v.sort();
                let gaps = v
                    .windows(2)
                    .map(|w| w[1].0.saturating_duration_since(w[0].1))
                    .collect();
                (port, gaps)
            })
            .collect()
    }

    /// Per TTL: the time between the starts of consecutive probes.
    pub fn gaps_per_ttl(&self) -> BTreeMap<u8, Vec<Duration>> {
        let s = self.lock();
        let mut by_ttl: BTreeMap<u8, Vec<Instant>> = BTreeMap::new();
        for e in &s.log {
            if let Some(ttl) = e.ttl {
                by_ttl.entry(ttl).or_default().push(e.start);
            }
        }
        by_ttl
            .into_iter()
            .map(|(ttl, mut v)| {
                v.sort();
                (ttl, v.windows(2).map(|w| w[1] - w[0]).collect())
            })
            .collect()
    }

    pub fn ttls_sent(&self) -> Vec<u8> {
        self.lock().log.iter().filter_map(|e| e.ttl).collect()
    }

    pub fn source_ports(&self) -> BTreeSet<u16> {
        self.lock().log.iter().map(|e| e.port).collect()
    }

    async fn probe(&self, spec: &ProbeSpec, cancel: &CancellationToken) -> ProbeResult {
        if self.config.blocked {
            return result_for(spec, ProbeStatus::Blocked(Permission::Os(1)));
        }
        let start = Instant::now();
        let fate = self.fate(spec, start);
        let per_hop = Duration::from_millis(5);
        let (delay, mut result) = match fate {
            Fate::Lost => (spec.hard_limit(), result_for(spec, ProbeStatus::Timeout)),
            Fate::TimeExceeded(ttl) => {
                let rtt = per_hop * u32::from(ttl);
                let mut r = result_for(spec, ProbeStatus::Error(crate::ErrorCode::TimeExceeded));
                r.icmp = Some(IcmpReport {
                    from: Some(router(ttl)),
                    icmp_type: 11,
                    code: 0,
                    via: Attribution::QuotedHeader,
                });
                r.rtt = Some(rtt);
                (rtt, r)
            }
            Fate::Answer => {
                let rtt = per_hop * (u32::from(self.config.hops) + 1);
                let mut r = result_for(spec, ProbeStatus::Ok);
                r.reply = Some(match spec.kind {
                    ProbeKind::TcpConnect { .. } => Reply::TcpConnected,
                    ProbeKind::IcmpEcho { payload_len } => Reply::IcmpEcho {
                        from: self.config.target,
                        bytes: usize::from(payload_len),
                    },
                    _ => Reply::Udp { bytes: 60 },
                });
                r.rtt = Some(rtt);
                (rtt, r)
            }
        };
        self.lock().log.push(Sent {
            start,
            end: start + delay,
            ttl: spec.ttl,
            port: spec.source_port.unwrap_or(0),
        });
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                result.status = ProbeStatus::Skipped(SkipReason::Cancelled);
            }
            () = tokio::time::sleep(delay) => {}
        }
        result.elapsed = start.elapsed();
        result
    }
}

impl ProbeRunner for SimNet {
    fn run(
        &self,
        spec: &ProbeSpec,
        cancel: &CancellationToken,
    ) -> impl Future<Output = ProbeResult> + Send {
        let (net, spec, cancel) = (self.clone(), spec.clone(), cancel.clone());
        async move { net.probe(&spec, &cancel).await }
    }
}

impl RxCounter for SimNet {
    fn read(&mut self) -> Option<RxReading> {
        let (per_second, jitter) = self.config.background;
        let mut s = self.lock();
        let background = (s.born.elapsed().as_secs_f64() * per_second) as u64;
        let noise = s.rng.below(jitter + 1);
        Some(RxReading {
            packets: Some(s.rx + background + noise),
            bytes: None,
        })
    }
}
