//! A fake network for the core's unit tests: a [`ProbeRunner`] that answers from a small model on
//! tokio's paused clock, and a [`ScanEnv`] with hand-written local fingerprints. No packet is
//! sent. Addresses are documentation ranges and the repository's synthetic LAN placeholders
//! (ADR 007); the AS is from the documentation range.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use lagtrail_platform::local::events::InterfaceRef;
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_platform::permissions::PermissionState;
use lagtrail_probe::direction::{RxCounter, RxReading};
use lagtrail_probe::{
    Attribution, CancellationToken, DnsAnswer, ErrorCode, IcmpReport, ProbeKind, ProbeResult,
    ProbeRunner, ProbeSpec, ProbeStatus, Reply, SkipReason,
};

use crate::fingerprint::{Dhcp, LocalFingerprint, Vpn};
use crate::scan::ScanEnv;

pub const GATEWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1));
pub const LAN_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1));
pub const CGNAT_HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 1));
pub const FIRST_PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
pub const CORE_HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
pub const PUBLIC_ADDRESS: &str = "203.0.113.7";

/// Routers in TTL order before the destination (TTL 5).
pub const PATH: [IpAddr; 4] = [GATEWAY, CGNAT_HOP, FIRST_PUBLIC, CORE_HOP];

/// The model's settings.
#[derive(Debug, Clone, Default)]
pub struct Model {
    /// Flows (by source port) whose packets are dropped after TTL 3.
    pub dead_ports: HashSet<u16>,
    /// Every second new source port of a DNS or TCP flow (per protocol, in the order they are
    /// first used without a TTL) is dead: exactly half of each flow-test group.
    pub half_of_flows_dead: bool,
    /// Targets that never answer anything.
    pub silent_targets: HashSet<IpAddr>,
    /// DNS servers that answer Team Cymru names with SERVFAIL.
    pub cymru_servfail_at: HashSet<IpAddr>,
    /// The local fingerprint cannot be read (the read panics, as a stuck tool would time out).
    pub local_unreadable: bool,
    /// Every probe takes this long before it answers (the clock is paused, so it is free).
    pub extra_delay: Duration,
}

/// A fake network. Cloning shares the counters.
#[derive(Clone)]
pub struct FakeNet {
    model: Arc<Model>,
    /// Per source port: dead or not (for `half_of_flows_dead`).
    flows: Arc<Mutex<HashMap<u16, bool>>>,
    /// Ports seen per protocol.
    seen: Arc<Mutex<HashMap<&'static str, u32>>>,
    pub sent: Arc<AtomicU64>,
    /// Every DNS name asked, in order.
    pub asked: Arc<Mutex<Vec<String>>>,
    /// Answers that "arrived at the interface" (for the fake receive counter).
    pub received: Arc<AtomicU64>,
}

impl FakeNet {
    pub fn new(model: Model) -> Self {
        FakeNet {
            model: Arc::new(model),
            flows: Arc::default(),
            seen: Arc::default(),
            sent: Arc::default(),
            asked: Arc::default(),
            received: Arc::default(),
        }
    }

    fn dead(&self, spec: &ProbeSpec) -> bool {
        let Some(port) = spec.source_port else {
            return false;
        };
        if self.model.dead_ports.contains(&port) {
            return true;
        }
        let protocol = match spec.kind {
            ProbeKind::Dns { .. } => "dns",
            ProbeKind::TcpConnect { .. } => "tcp",
            _ => return false,
        };
        if !self.model.half_of_flows_dead {
            return false;
        }
        let mut flows = self.flows.lock().unwrap();
        if let Some(dead) = flows.get(&port) {
            return *dead;
        }
        if spec.ttl.is_some() {
            return false;
        }
        let mut seen = self.seen.lock().unwrap();
        let n = seen.entry(protocol).or_default();
        let dead = *n % 2 == 1;
        *n += 1;
        flows.insert(port, dead);
        dead
    }

    /// The status, reply, ICMP report and round-trip time of `spec`; `None` rtt: no answer.
    fn answer(
        &self,
        spec: &ProbeSpec,
    ) -> (
        ProbeStatus,
        Option<Reply>,
        Option<IcmpReport>,
        Option<Duration>,
    ) {
        let ms = Duration::from_millis;
        let dead = self.dead(spec) || self.model.silent_targets.contains(&spec.target);
        if let Some(ttl) = spec.ttl
            && usize::from(ttl) <= PATH.len()
        {
            if dead && ttl > 3 {
                return (ProbeStatus::Timeout, None, None, None);
            }
            let report = IcmpReport {
                from: Some(PATH[usize::from(ttl) - 1]),
                icmp_type: 11,
                code: 0,
                via: Attribution::QuotedHeader,
            };
            return (
                ProbeStatus::Error(ErrorCode::TimeExceeded),
                None,
                Some(report),
                Some(ms(u64::from(ttl) * 3)),
            );
        }
        if dead {
            return (ProbeStatus::Timeout, None, None, None);
        }
        let rtt = if spec.target == GATEWAY {
            ms(2)
        } else {
            ms(15)
        };
        let reply = match &spec.kind {
            ProbeKind::IcmpEcho { .. } => Reply::IcmpEcho {
                from: spec.target,
                bytes: 32,
            },
            ProbeKind::TcpConnect { .. } => Reply::TcpConnected,
            ProbeKind::Udp { .. } => Reply::Udp { bytes: 8 },
            ProbeKind::Dns { name, .. } => {
                let mut answer = dns_answer(name);
                if name.ends_with("cymru.com")
                    && self.model.cymru_servfail_at.contains(&spec.target)
                {
                    answer.rcode = 2;
                    answer.txt.clear();
                }
                Reply::Dns(answer)
            }
        };
        (ProbeStatus::Ok, Some(reply), None, Some(rtt))
    }
}

fn dns_answer(name: &str) -> DnsAnswer {
    let origin = crate::fingerprint::cymru_origin_name(PUBLIC_ADDRESS.parse().unwrap());
    let txt: Vec<String> = match name {
        "whoami.cloudflare" => vec![PUBLIC_ADDRESS.into()],
        _ if name == origin => {
            vec!["64496 | 203.0.113.0/24 | ZZ | ripencc | 2001-01-01".into()]
        }
        "AS64496.asn.cymru.com" => {
            vec!["64496 | ZZ | ripencc | 2001-01-01 | EXAMPLENET - ExampleNet, ZZ".into()]
        }
        _ => Vec::new(),
    };
    DnsAnswer {
        rcode: 0,
        authoritative: false,
        truncated: false,
        recursion_available: true,
        answer_count: txt.len().max(1) as u16,
        addresses: if txt.is_empty() {
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 80))]
        } else {
            Vec::new()
        },
        txt,
        bytes: 60,
    }
}

pub fn result(spec: &ProbeSpec, status: ProbeStatus) -> ProbeResult {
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

impl ProbeRunner for FakeNet {
    fn run(
        &self,
        spec: &ProbeSpec,
        cancel: &CancellationToken,
    ) -> impl Future<Output = ProbeResult> + Send {
        let net = self.clone();
        let spec = spec.clone();
        let cancel = cancel.clone();
        async move {
            if cancel.is_cancelled() {
                return result(&spec, ProbeStatus::Skipped(SkipReason::Cancelled));
            }
            net.sent.fetch_add(1, Ordering::Relaxed);
            if let ProbeKind::Dns { name, .. } = &spec.kind {
                net.asked.lock().unwrap().push(name.clone());
            }
            let (status, reply, icmp, rtt) = net.answer(&spec);
            let wait = rtt.unwrap_or(spec.hard_limit()) + net.model.extra_delay;
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return result(&spec, ProbeStatus::Skipped(SkipReason::Cancelled));
                }
                () = tokio::time::sleep(wait) => {}
            }
            if rtt.is_some() {
                net.received.fetch_add(1, Ordering::Relaxed);
            }
            let mut r = result(&spec, status);
            r.reply = reply;
            r.icmp = icmp;
            r.rtt = rtt;
            r.elapsed = wait;
            r
        }
    }
}

/// A scoped IPv6 link-local DNS server (documentation interface id), as `scutil` lists one.
pub fn link_local_dns() -> String {
    let address = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdb8, 0x53);
    format!("{address}%en9")
}

/// A hand-written local fingerprint: Ethernet, the synthetic LAN gateway and DNS server.
pub fn local(local_network: PermissionState) -> LocalFingerprint {
    LocalFingerprint {
        interface: Some(InterfaceRef {
            name: "en9".into(),
            kind: InterfaceKind::Ethernet,
        }),
        gateways: vec![GATEWAY],
        gateway_mac: Some("00:00:5e:00:53:01".into()),
        dhcp: Dhcp::Server { address: GATEWAY },
        dns_servers: vec![LAN_DNS.to_string(), link_local_dns()],
        vpn: Some(Vpn {
            active: false,
            full_tunnel: false,
        }),
        proxy: Some(false),
        local_network,
        ssids: Vec::new(),
        bssid: None,
    }
}

/// A [`ScanEnv`] that returns the given local fingerprints in turn (the last one repeats) and a
/// receive counter fed by the fake network.
#[derive(Clone)]
pub struct FakeEnv {
    fingerprints: Arc<Mutex<Vec<LocalFingerprint>>>,
    /// Wi-Fi readings, in turn like the fingerprints; empty: no Wi-Fi.
    pub wifi: Arc<Mutex<Vec<crate::wifi::WifiRead>>>,
    unreadable: bool,
    pub reads: Arc<AtomicU64>,
    received: Arc<AtomicU64>,
}

impl FakeEnv {
    pub fn new(net: &FakeNet, fingerprints: Vec<LocalFingerprint>) -> Self {
        FakeEnv {
            fingerprints: Arc::new(Mutex::new(fingerprints)),
            wifi: Arc::default(),
            unreadable: net.model.local_unreadable,
            reads: Arc::default(),
            received: net.received.clone(),
        }
    }
}

struct FakeCounter(Arc<AtomicU64>);

impl RxCounter for FakeCounter {
    fn read(&mut self) -> Option<RxReading> {
        Some(RxReading {
            packets: Some(self.0.load(Ordering::Relaxed)),
            bytes: None,
        })
    }
}

impl ScanEnv for FakeEnv {
    fn local_fingerprint(&self, _local_network_check: bool) -> LocalFingerprint {
        self.reads.fetch_add(1, Ordering::Relaxed);
        assert!(!self.unreadable, "the local state cannot be read (test)");
        let mut list = self.fingerprints.lock().unwrap();
        if list.len() > 1 {
            list.remove(0)
        } else {
            list[0].clone()
        }
    }

    fn rx_counter(&self, _interface: &str) -> Option<Box<dyn RxCounter>> {
        Some(Box::new(FakeCounter(self.received.clone())))
    }

    fn wifi(&self) -> crate::wifi::WifiRead {
        let mut list = self.wifi.lock().unwrap();
        match list.len() {
            0 => crate::wifi::WifiRead::NoInterface,
            1 => list[0].clone(),
            _ => list.remove(0),
        }
    }
}
