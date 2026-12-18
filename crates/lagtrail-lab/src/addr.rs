//! The lab's addresses and services (`lab/lab.sh`, which a unit test keeps in step).
//!
//! Only documentation ranges (RFC 5737, RFC 3849) and the synthetic LAN placeholder from
//! `.privacy-allowlist` are used.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The computer.
pub const HOST4: Ipv4Addr = Ipv4Addr::new(192, 168, 50, 10);
pub const HOST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x50, 0, 0, 0, 0, 0x10);
/// The home router on the LAN (the computer's gateway).
pub const ROUTER_LAN4: Ipv4Addr = Ipv4Addr::new(192, 168, 50, 1);
pub const ROUTER_LAN6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x50, 0, 0, 0, 0, 1);
/// The home router's WAN address (the computer's public IPv4 address after NAT).
pub const ROUTER_WAN4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
pub const ROUTER_WAN6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2);
/// The ISP's router facing the customer (the second hop).
pub const ISP_CPE4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
pub const ISP_CPE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
/// The ISP's router facing the internet.
pub const ISP_UP4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
pub const ISP_UP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1);
/// The internet's side of the upstream link.
pub const INET4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
pub const INET6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2);
/// The web and echo server (the third hop).
pub const WEB4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
pub const WEB6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xf, 0, 0, 0, 0, 0x10);
/// The public resolver.
pub const RESOLVER4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
pub const RESOLVER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xf, 0, 0, 0, 0, 0x53);
/// An internet address where nothing answers.
pub const SILENT4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 99);

/// UDP and TCP echo on the web server.
pub const ECHO_PORT: u16 = 7;
/// A closed port on the web server (UDP: port unreachable; TCP: reset).
pub const CLOSED_PORT: u16 = 9;
/// HTTP on the web server: `/small`, `/big` ([`BIG_BODY_LEN`] bytes), `POST /upload`.
pub const HTTP_PORT: u16 = 80;
/// TCP on the web server that accepts and closes.
pub const HTTPS_PORT: u16 = 443;
/// The size of `GET /big`.
pub const BIG_BODY_LEN: usize = 256 * 1024;

/// A name with A ([`WEB4`]) and AAAA ([`WEB6`]) records.
pub const WWW_NAME: &str = "www.lab.example";
/// A name whose A record is the address of the DNS server that answered.
pub const RESOLVER_NAME: &str = "resolver.lab.example";
/// The public resolver's TLS name (DoT, DoH, DoQ on the web server; the lab's CA signs it).
pub const DNS_TLS_NAME: &str = "dns.lab.example";
/// The public resolver's identity question (TXT, class CH, like Cloudflare's
/// `whoami.cloudflare`): the asker's address. Scenario resolvers refuse it.
pub const WHOAMI_NAME: &str = "whoami.lab.example";
/// A signed name: a validating resolver sets the AD bit.
pub const SIGNED_NAME: &str = "signed.lab.example";
/// A name with a broken signature: a validating resolver answers SERVFAIL.
pub const BOGUS_NAME: &str = "bogus.lab.example";
/// A TXT answer of about 3.2 kB (12 records of 250 bytes).
pub const BIG_NAME: &str = "big.lab.example";
pub const BIG_TXT_RECORDS: usize = 12;
/// The address the `nxdomain-hijack` scenario gives for nonexistent names.
pub const HIJACK4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 80);

/// The captive portal's login page.
pub const PORTAL_URL: &str = "http://portal.lab.example/login";
