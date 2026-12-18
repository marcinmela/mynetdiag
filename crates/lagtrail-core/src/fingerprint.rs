//! Network fingerprint (DESIGN §9.1, §7 D8; ADR 013).
//!
//! Two parts:
//!
//! - [`LocalFingerprint`]: what the computer knows without sending anything, read from
//!   `lagtrail-platform::local::snapshot()` (S06) plus the DHCP server: the primary interface,
//!   the gateway and its MAC, the DHCP server, the DNS servers, VPN and proxy state.
//! - [`PublicFingerprint`]: what needs the network: the public IPv4 address (Cloudflare's
//!   `whoami.cloudflare` in DNS class CH, asked at 1.1.1.1), its origin AS through Team Cymru's
//!   DNS service, and the first public hop of a traceroute.
//!
//! Only the local part decides whether a run is still valid ([`compare`]): a public address
//! from a carrier-grade NAT pool may change without the network changing.
//!
//! The values are the user's real identifiers. They are shown to the user and never sent
//! anywhere, except the public address, which the Team Cymru query necessarily contains
//! (DESIGN §15 lists the service). Tests use documentation addresses only (ADR 007).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use lagtrail_platform::local::events::InterfaceRef;
use lagtrail_platform::local::{LocalSnapshot, Section};
use lagtrail_platform::permissions::PermissionState;
use lagtrail_probe::trace::{HopVerdict, PathAnalysis};
use lagtrail_probe::{
    CancellationToken, DnsClass, DnsRecordType, ProbeRunner, ProbeSpec, ProbeStatus, Reply,
    SkipReason,
};
use serde::{Deserialize, Serialize};

/// Cloudflare's public resolver: answers `whoami.cloudflare` (class CH) with the address it
/// sees, and resolves the Team Cymru names.
pub const CLOUDFLARE_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
/// Quad9: the second resolver for the Team Cymru names.
pub const QUAD9_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
/// Timeout of each lookup query.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// The DHCP state of the primary interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Dhcp {
    /// The current lease came from this server.
    Server { address: IpAddr },
    /// No DHCP lease (a static address, a tunnel).
    NoLease,
    /// Not read on this OS, or the read failed.
    Unknown,
}

/// VPN state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vpn {
    /// A VPN tunnel is up.
    pub active: bool,
    /// Some tunnel carries all traffic.
    pub full_tunnel: bool,
}

/// What the computer knows about the network without sending anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalFingerprint {
    /// Interface of the default route; `None` when offline.
    pub interface: Option<InterfaceRef>,
    /// Gateways of the default route (IPv4 first).
    pub gateways: Vec<IpAddr>,
    /// The gateway's MAC from the neighbor table: informational, often missing on macOS
    /// (ADR 005, decision 4).
    pub gateway_mac: Option<String>,
    pub dhcp: Dhcp,
    /// Servers of the default resolver, as the system lists them.
    pub dns_servers: Vec<String>,
    /// `None` when not read.
    pub vpn: Option<Vpn>,
    /// A proxy, PAC file or proxy auto-discovery is configured; `None` when not read.
    pub proxy: Option<bool>,
    /// macOS Local Network permission (`not-required` elsewhere, `unknown` when not checked).
    pub local_network: PermissionState,
    /// Wi-Fi network names (SSIDs; S20, ADR 025). A reading has at most one: the network of the
    /// default route's interface when that interface is Wi-Fi. A stored network collects every
    /// name seen on it (its bands, a guest network) through [`crate::network::merge`]. Empty:
    /// not on Wi-Fi, or the name is hidden (macOS without Location, ADR 005).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssids: Vec<String>,
    /// The access point (BSSID) of that connection, `aa:bb:…` in lower case. Informational: it
    /// changes when the computer roams between access points of one network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
}

impl LocalFingerprint {
    /// Builds the local part from a snapshot and the primary interface's DHCP state.
    pub fn from_snapshot(snapshot: &LocalSnapshot, dhcp: &Section<Option<IpAddr>>) -> Self {
        let default = snapshot.default_route.ok().and_then(Option::as_ref);
        let gateways = default
            .map(|d| {
                d.ipv4_gateways
                    .iter()
                    .copied()
                    .map(IpAddr::V4)
                    .chain(d.ipv6_gateways.iter().copied().map(IpAddr::V6))
                    .collect()
            })
            .unwrap_or_default();
        LocalFingerprint {
            interface: default.map(|d| InterfaceRef {
                name: d.interface.clone(),
                kind: d.kind,
            }),
            gateways,
            gateway_mac: default.and_then(|d| d.gateway_mac.clone()),
            dhcp: match dhcp {
                Section::Ok {
                    value: Some(address),
                } => Dhcp::Server { address: *address },
                Section::Ok { value: None } => Dhcp::NoLease,
                _ => Dhcp::Unknown,
            },
            dns_servers: snapshot
                .dns
                .ok()
                .map(|d| d.default_servers().to_vec())
                .unwrap_or_default(),
            vpn: snapshot.vpn.ok().map(|v| Vpn {
                active: !v.tunnels.is_empty(),
                full_tunnel: v.full_tunnel,
            }),
            proxy: snapshot.proxy.ok().map(|p| p.any()),
            local_network: snapshot.permissions.local_network_state,
            ssids: Vec::new(),
            bssid: None,
        }
    }

    /// Adds the Wi-Fi network's name and access point, when `wifi` is the interface of the
    /// default route. A Wi-Fi radio associated while the route goes over a cable says nothing
    /// about the network being measured (ADR 005's own setup was like that).
    pub fn add_wifi(&mut self, wifi: Option<&lagtrail_platform::wifi::WifiConnection>) {
        let Some(wifi) = wifi.filter(|w| w.associated()) else {
            return;
        };
        let on_route = match (&self.interface, &wifi.interface) {
            (Some(route), Some(radio)) => route.name == *radio,
            _ => false,
        };
        if !on_route {
            return;
        }
        if let Some(ssid) = wifi.ssid_text() {
            self.ssids = vec![ssid];
        }
        self.bssid = wifi.bssid.map(lagtrail_platform::wifi::format_mac);
    }

    /// The current Wi-Fi network's name: the first one known.
    pub fn ssid(&self) -> Option<&str> {
        self.ssids.first().map(String::as_str)
    }

    /// The gateway to probe: the first IPv4 gateway, else the first one.
    pub fn gateway(&self) -> Option<IpAddr> {
        self.gateways
            .iter()
            .find(|g| g.is_ipv4())
            .or_else(|| self.gateways.first())
            .copied()
    }

    /// The default resolver's servers that can be probed: plain addresses, without IPv6
    /// link-local servers (they need a scope).
    pub fn dns_addresses(&self) -> Vec<IpAddr> {
        self.dns_servers
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .filter(|a| !is_link_local(a))
            .collect()
    }
}

/// A part of the fingerprint that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintField {
    Interface,
    Gateway,
    GatewayMac,
    DhcpServer,
    Vpn,
    /// The Wi-Fi network's name (S20). A new access point of the same network (roaming) is
    /// not a change.
    WifiNetwork,
}

/// The fields that differ between two local fingerprints, counting only values known on both
/// sides: a gateway MAC that appears or disappears (the neighbor table is not reliably
/// visible) or a DHCP state that could not be read is not a change. DNS servers, the proxy and
/// the Local Network permission are left out: they change without the network changing
/// (ADR 010 treats a DNS-only change the same way).
pub fn compare(before: &LocalFingerprint, after: &LocalFingerprint) -> Vec<FingerprintField> {
    let mut changed = Vec::new();
    if before.interface != after.interface {
        changed.push(FingerprintField::Interface);
    }
    if before.gateways != after.gateways {
        changed.push(FingerprintField::Gateway);
    }
    if let (Some(a), Some(b)) = (&before.gateway_mac, &after.gateway_mac)
        && !a.eq_ignore_ascii_case(b)
    {
        changed.push(FingerprintField::GatewayMac);
    }
    if let (Dhcp::Server { address: a }, Dhcp::Server { address: b }) = (before.dhcp, after.dhcp)
        && a != b
    {
        changed.push(FingerprintField::DhcpServer);
    }
    if let (Some(a), Some(b)) = (before.vpn, after.vpn)
        && a != b
    {
        changed.push(FingerprintField::Vpn);
    }
    if !before.ssids.is_empty()
        && !after.ssids.is_empty()
        && !before.ssids.iter().any(|s| after.ssids.contains(s))
    {
        changed.push(FingerprintField::WifiNetwork);
    }
    changed
}

/// The result of one lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "lookup", rename_all = "snake_case")]
pub enum Lookup<T> {
    Found {
        value: T,
    },
    /// The service answered without a usable value (NXDOMAIN, no record, unparsable text).
    NotFound,
    /// No answer: the last query's status.
    Failed {
        status: ProbeStatus,
    },
    /// Not attempted (an earlier lookup failed, or the run was cancelled).
    Skipped,
    /// Turned off by the user (`lagtrail scan --no-public-lookup`): nothing was sent to the
    /// lookup services (DESIGN §15).
    Disabled,
}

impl<T> Lookup<T> {
    pub fn value(&self) -> Option<&T> {
        match self {
            Lookup::Found { value } => Some(value),
            _ => None,
        }
    }
}

/// The origin AS of an address, from Team Cymru.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsOrigin {
    pub asn: u32,
    /// Further origin ASes of the same prefix (multi-origin announcements).
    pub other_asns: Vec<u32>,
    /// The announced prefix that contains the address.
    pub prefix: String,
    /// Country code of the allocation.
    pub country: String,
    /// Regional registry.
    pub registry: String,
    /// The AS's name (second query); `None` if that query failed.
    pub name: Option<String>,
}

/// What needs the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicFingerprint {
    /// The public IPv4 address, as Cloudflare's resolver sees it.
    pub address: Lookup<IpAddr>,
    pub origin: Lookup<AsOrigin>,
    /// The first router of a traceroute outside private, shared (CGNAT) and link-local
    /// ranges; set from the suite's traceroute, `None` when none answered.
    pub first_public_hop: Option<IpAddr>,
}

impl Default for PublicFingerprint {
    fn default() -> Self {
        PublicFingerprint {
            address: Lookup::Skipped,
            origin: Lookup::Skipped,
            first_public_hop: None,
        }
    }
}

/// The network a run was made on (DESIGN §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub local: LocalFingerprint,
    pub public: PublicFingerprint,
}

/// The Team Cymru origin name of `address`: reversed octets under `origin.asn.cymru.com`, or
/// reversed nibbles under `origin6.asn.cymru.com`.
pub fn cymru_origin_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.origin.asn.cymru.com")
        }
        IpAddr::V6(a) => {
            let mut name = String::new();
            for byte in a.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0xf, byte >> 4));
            }
            name.push_str("origin6.asn.cymru.com");
            name
        }
    }
}

/// Parses Team Cymru origin answers (`ASN [ASN…] | prefix | CC | registry | allocated`), one
/// per announced prefix, and keeps the most specific prefix.
pub fn parse_cymru_origin(records: &[String]) -> Option<AsOrigin> {
    records
        .iter()
        .filter_map(|record| {
            let fields: Vec<&str> = record.split('|').map(str::trim).collect();
            let [asns, prefix, country, registry, ..] = fields.as_slice() else {
                return None;
            };
            let mut asns = asns.split_whitespace().map(str::parse::<u32>);
            let asn = asns.next()?.ok()?;
            let other_asns = asns.collect::<Result<Vec<_>, _>>().ok()?;
            let length: u8 = prefix.split_once('/')?.1.parse().ok()?;
            Some((
                length,
                AsOrigin {
                    asn,
                    other_asns,
                    prefix: (*prefix).to_owned(),
                    country: (*country).to_owned(),
                    registry: (*registry).to_owned(),
                    name: None,
                },
            ))
        })
        .max_by_key(|(length, _)| *length)
        .map(|(_, origin)| origin)
}

/// Parses a Team Cymru AS answer (`ASN | CC | registry | allocated | name`) for `asn`.
pub fn parse_cymru_as_name(records: &[String], asn: u32) -> Option<String> {
    records.iter().find_map(|record| {
        let fields: Vec<&str> = record.split('|').map(str::trim).collect();
        let [number, _, _, _, name, ..] = fields.as_slice() else {
            return None;
        };
        (number.parse() == Ok(asn) && !name.is_empty()).then(|| (*name).to_owned())
    })
}

/// Parses the answer to `whoami.cloudflare` (class CH): the address the server sees.
pub fn parse_whoami(records: &[String]) -> Option<IpAddr> {
    records.iter().find_map(|r| r.trim().parse().ok())
}

/// One TXT query: up to one try per server in `servers`, in order, until one answers with
/// NOERROR or NXDOMAIN. A server failure (SERVFAIL, REFUSED) moves on to the next server; if
/// every server answered that way, the result is an empty answer (not found).
async fn txt<R: ProbeRunner>(
    runner: &R,
    servers: &[IpAddr],
    name: &str,
    class: DnsClass,
    cancel: &CancellationToken,
) -> Result<Vec<String>, ProbeStatus> {
    let mut last = ProbeStatus::Timeout;
    let mut answered = false;
    for server in servers {
        if cancel.is_cancelled() {
            last = ProbeStatus::Skipped(SkipReason::Cancelled);
            break;
        }
        let spec = ProbeSpec::dns(*server, name, DnsRecordType::Txt)
            .with_dns_class(class)
            .with_timeout(LOOKUP_TIMEOUT);
        let result = runner.run(&spec, cancel).await;
        match (&result.status, &result.reply) {
            // NOERROR or NXDOMAIN: the name's answer.
            (ProbeStatus::Ok, Some(Reply::Dns(answer))) if matches!(answer.rcode, 0 | 3) => {
                return Ok(answer.txt.clone());
            }
            (ProbeStatus::Ok, _) => answered = true,
            (status, _) => last = *status,
        }
    }
    if answered { Ok(Vec::new()) } else { Err(last) }
}

fn lookup<T>(
    answer: Result<Vec<String>, ProbeStatus>,
    parse: impl Fn(&[String]) -> Option<T>,
) -> Lookup<T> {
    match answer {
        Ok(records) => parse(&records).map_or(Lookup::NotFound, |value| Lookup::Found { value }),
        Err(status) => Lookup::Failed { status },
    }
}

/// Looks up the public address and its origin AS: at most 2 + 2 + 2 DNS queries, each with
/// [`LOOKUP_TIMEOUT`]. The first public hop is filled in later from a traceroute.
pub async fn lookup_public<R: ProbeRunner>(
    runner: &R,
    cancel: &CancellationToken,
) -> PublicFingerprint {
    let mut public = PublicFingerprint::default();
    // Two tries at the one server that answers `whoami.cloudflare`.
    let whoami = [CLOUDFLARE_DNS, CLOUDFLARE_DNS];
    public.address = lookup(
        txt(runner, &whoami, "whoami.cloudflare", DnsClass::Ch, cancel).await,
        parse_whoami,
    );
    let Some(&address) = public.address.value() else {
        return public;
    };
    let resolvers = [CLOUDFLARE_DNS, QUAD9_DNS];
    let name = cymru_origin_name(address);
    public.origin = lookup(
        txt(runner, &resolvers, &name, DnsClass::In, cancel).await,
        parse_cymru_origin,
    );
    if let Lookup::Found { value: origin } = &mut public.origin {
        let name = format!("AS{}.asn.cymru.com", origin.asn);
        if let Ok(records) = txt(runner, &resolvers, &name, DnsClass::In, cancel).await {
            origin.name = parse_cymru_as_name(&records, origin.asn);
        }
    }
    public
}

fn is_link_local(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => (a.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Whether `address` can be a public hop: not private (RFC 1918), shared (RFC 6598, carrier-grade
/// NAT), link-local, loopback, unique-local (IPv6), multicast or unspecified. Documentation
/// ranges count as public, so synthetic paths can contain public hops.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => {
            let [first, second, ..] = a.octets();
            let shared = first == 100 && (64..128).contains(&second);
            !(a.is_private()
                || shared
                || a.is_link_local()
                || a.is_loopback()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified()
                || first == 0)
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            let unique_local = (first & 0xfe00) == 0xfc00;
            !(unique_local
                || is_link_local(&IpAddr::V6(a))
                || a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || a == Ipv6Addr::UNSPECIFIED)
        }
    }
}

/// The first router of a path, in TTL order, whose most frequent responder is public. The
/// destination itself does not count.
pub fn first_public_hop(path: &PathAnalysis) -> Option<IpAddr> {
    path.hops
        .iter()
        .filter(|h| h.verdict != HopVerdict::Destination)
        .filter_map(|h| {
            h.responders
                .iter()
                .max_by_key(|r| r.answers)
                .map(|r| r.addr)
        })
        .find(|a| is_public(*a))
}

#[cfg(test)]
mod tests;
