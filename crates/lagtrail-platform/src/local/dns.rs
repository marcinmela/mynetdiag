//! System DNS configuration (DESIGN §7 A4): servers, search domains and per-domain resolvers.
//!
//! macOS: the resolver configuration the system actually uses (`dnsinfo`), read with
//! `scutil --dns`. It lists the default resolver, the supplemental per-domain resolvers (VPN
//! split DNS, `/etc/resolver/*`, mDNS) and the per-interface scoped resolvers. The
//! `State:/Network/Global/DNS` key of the dynamic store would show only the default one.
//! Windows and Linux: the DNS servers `netdev` reports for the default interface (Linux reads
//! `/etc/resolv.conf`); search domains, NRPT and `resolvectl` come in S23 and S24.

use serde::Serialize;

/// Where a resolver applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolverScope {
    /// Used for names no other resolver claims.
    Default,
    /// Used only for names under `domain` (split DNS).
    Supplemental,
    /// Used for queries bound to one interface.
    Scoped,
}

/// One resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resolver {
    pub scope: ResolverScope,
    pub domain: Option<String>,
    pub search_domains: Vec<String>,
    /// As the system prints them; IPv6 link-local servers keep their `%interface` suffix.
    pub nameservers: Vec<String>,
    pub interface: Option<String>,
    pub port: Option<u16>,
    pub timeout_s: Option<u32>,
    /// Lower is tried first among supplemental resolvers.
    pub order: Option<u32>,
    /// Multicast DNS (`.local` and the link-local reverse zones), answered on the LAN.
    pub mdns: bool,
    /// The system's reachability flag for the servers.
    pub reachable: Option<bool>,
}

/// Where the configuration was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsSource {
    /// macOS `scutil --dns`.
    ScutilDns,
    /// `netdev`: the default interface's servers only.
    Netdev,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsConfig {
    pub source: DnsSource,
    pub resolvers: Vec<Resolver>,
}

impl DnsConfig {
    /// The servers of the first default resolver.
    pub fn default_servers(&self) -> &[String] {
        self.resolvers
            .iter()
            .find(|r| r.scope == ResolverScope::Default)
            .map_or(&[], |r| &r.nameservers)
    }
}

impl Resolver {
    fn new(scope: ResolverScope) -> Self {
        Resolver {
            scope,
            domain: None,
            search_domains: Vec::new(),
            nameservers: Vec::new(),
            interface: None,
            port: None,
            timeout_s: None,
            order: None,
            mdns: false,
            reachable: None,
        }
    }
}

/// Parses `scutil --dns`.
pub fn parse_scutil_dns(text: &str) -> Vec<Resolver> {
    let mut resolvers: Vec<Resolver> = Vec::new();
    let mut scoped_section = false;
    let mut current: Option<Resolver> = None;
    let finish = |current: &mut Option<Resolver>, out: &mut Vec<Resolver>| {
        if let Some(mut r) = current.take() {
            if r.scope == ResolverScope::Default && r.domain.is_some() {
                r.scope = ResolverScope::Supplemental;
            }
            out.push(r);
        }
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("DNS configuration") {
            finish(&mut current, &mut resolvers);
            scoped_section = trimmed.contains("scoped");
            continue;
        }
        if trimmed.starts_with("resolver #") {
            finish(&mut current, &mut resolvers);
            current = Some(Resolver::new(if scoped_section {
                ResolverScope::Scoped
            } else {
                ResolverScope::Default
            }));
            continue;
        }
        let (Some(r), Some((key, value))) = (current.as_mut(), trimmed.split_once(':')) else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "domain" => r.domain = Some(value.to_owned()),
            "options" => r.mdns = value.split_whitespace().any(|o| o == "mdns"),
            "port" => r.port = value.parse().ok(),
            "timeout" => r.timeout_s = value.parse().ok(),
            "order" => r.order = value.parse().ok(),
            "if_index" => {
                r.interface = value
                    .split_once('(')
                    .and_then(|(_, rest)| rest.strip_suffix(')'))
                    .map(str::to_owned);
            }
            "reach" => {
                r.reachable = if value.contains("Not Reachable") {
                    Some(false)
                } else if value.contains("Reachable") {
                    Some(true)
                } else {
                    None
                };
            }
            k if k.starts_with("nameserver[") => r.nameservers.push(value.to_owned()),
            k if k.starts_with("search domain[") => r.search_domains.push(value.to_owned()),
            _ => {}
        }
    }
    finish(&mut current, &mut resolvers);
    resolvers
}

/// Reads the configuration (macOS).
#[cfg(target_os = "macos")]
pub fn read() -> Result<DnsConfig, String> {
    let text = crate::process::run("/usr/sbin/scutil", &["--dns"], crate::process::TOOL_TIMEOUT)
        .map_err(|e| format!("scutil --dns: {e}"))?;
    Ok(DnsConfig {
        source: DnsSource::ScutilDns,
        resolvers: parse_scutil_dns(&text),
    })
}

/// Builds the configuration from `netdev`'s default-interface servers (Windows, Linux).
pub fn from_netdev(default: Option<&netdev::Interface>) -> DnsConfig {
    let resolvers = default
        .filter(|i| !i.dns_servers.is_empty())
        .map(|i| Resolver {
            nameservers: i.dns_servers.iter().map(ToString::to_string).collect(),
            interface: Some(i.name.clone()),
            ..Resolver::new(ResolverScope::Default)
        })
        .into_iter()
        .collect();
    DnsConfig {
        source: DnsSource::Netdev,
        resolvers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shape of `scutil --dns` on macOS 27, written by hand with documentation values.
    const SAMPLE: &str = "\
DNS configuration

resolver #1
  search domain[0] : example.com
  nameserver[0] : 192.0.2.53
  nameserver[1] : 2001:db8::53
  if_index : 13 (en8)
  flags    : Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : corp.example
  nameserver[0] : 198.51.100.53
  flags    : Supplemental, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
  order    : 102400

resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : example.com
  nameserver[0] : 192.0.2.53
  nameserver[1] : LINK-LOCAL%en8
  if_index : 13 (en8)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
";

    #[test]
    fn parses_default_supplemental_and_scoped_resolvers() {
        // Link-local addresses are built, not written out (ADR 007).
        let link_local = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xdb8, 0x53).to_string();
        let r = parse_scutil_dns(&SAMPLE.replace("LINK-LOCAL", &link_local));
        assert_eq!(r.len(), 4);

        assert_eq!(r[0].scope, ResolverScope::Default);
        assert_eq!(r[0].nameservers, ["192.0.2.53", "2001:db8::53"]);
        assert_eq!(r[0].search_domains, ["example.com"]);
        assert_eq!(r[0].interface.as_deref(), Some("en8"));
        assert_eq!(r[0].reachable, Some(true));

        assert_eq!(r[1].scope, ResolverScope::Supplemental);
        assert_eq!(r[1].domain.as_deref(), Some("corp.example"));
        assert_eq!(r[1].order, Some(102400));
        assert!(!r[1].mdns);

        assert_eq!(r[2].domain.as_deref(), Some("local"));
        assert!(r[2].mdns);
        assert_eq!(r[2].timeout_s, Some(5));
        assert_eq!(r[2].reachable, Some(false));

        assert_eq!(r[3].scope, ResolverScope::Scoped);
        assert_eq!(r[3].nameservers[1], format!("{link_local}%en8"));

        let config = DnsConfig {
            source: DnsSource::ScutilDns,
            resolvers: r,
        };
        assert_eq!(config.default_servers(), ["192.0.2.53", "2001:db8::53"]);
    }

    #[test]
    fn empty_and_odd_input() {
        assert!(parse_scutil_dns("").is_empty());
        assert!(parse_scutil_dns("No DNS configuration available\n").is_empty());
        // Key-value lines before any resolver are ignored.
        let r = parse_scutil_dns("nameserver[0] : 192.0.2.1\nresolver #1\n  port : 5353\n");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].port, Some(5353));
        assert!(r[0].nameservers.is_empty());
    }

    #[test]
    fn from_netdev_without_interface() {
        let c = from_netdev(None);
        assert!(c.resolvers.is_empty());
        assert!(c.default_servers().is_empty());
    }
}
