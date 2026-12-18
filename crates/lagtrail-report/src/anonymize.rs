//! Per-field anonymisation (DESIGN §13, ADR 023): which values identify the user's network, and
//! how they are replaced consistently within one report.
//!
//! - [`IdentifierKind`] names the four classes the report options turn on one by one: local
//!   addresses, MAC addresses, Wi-Fi names (SSID) and the public address.
//! - [`find`] finds identifiers in any text: private and link-local addresses and MAC addresses
//!   by their shape, and the values a caller [registered](Anonymizer::register) (the public
//!   address, an SSID) by their text. It needs no options, so a screenshot can blur what it
//!   finds (S17).
//! - [`Anonymizer`] replaces the identifiers of the enabled classes with placeholders such as
//!   `[local-1]` or `[mac-2]`. The same value gets the same placeholder everywhere in one report,
//!   so "the gateway" stays recognisable, and a placeholder never looks like an address itself.
//!
//! Typed values go through [`Anonymizer::ip`]; every text that leaves the report goes through
//! [`Anonymizer::text`] as well, as a safety net for addresses inside free text.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use lagtrail_core::fingerprint::Fingerprint;
use serde::{Deserialize, Serialize};

/// A class of identifiers, switched on and off separately in the report options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IdentifierKind {
    /// Addresses of the local network: RFC 1918, link-local, CGNAT (100.64/10), IPv6 ULA and
    /// link-local.
    LocalAddress,
    /// MAC addresses (`aa:bb:cc:dd:ee:ff`, `aa-bb-…`, `aabb.ccdd.eeff`).
    MacAddress,
    /// Wi-Fi network names. Found only when registered: an SSID has no shape.
    Ssid,
    /// The user's public address(es): found when registered (from the fingerprint).
    PublicAddress,
}

impl IdentifierKind {
    pub const ALL: [IdentifierKind; 4] = [
        IdentifierKind::LocalAddress,
        IdentifierKind::MacAddress,
        IdentifierKind::Ssid,
        IdentifierKind::PublicAddress,
    ];

    /// The word inside the placeholder (`[local-1]`). Language-neutral on purpose: the same
    /// value has the same placeholder in the English and the Polish report.
    fn token(self) -> &'static str {
        match self {
            IdentifierKind::LocalAddress => "local",
            IdentifierKind::MacAddress => "mac",
            IdentifierKind::Ssid => "wifi",
            IdentifierKind::PublicAddress => "public",
        }
    }
}

/// Which classes to replace. Each one is separate (DESIGN §13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnonymizeOptions {
    pub local_addresses: bool,
    pub mac_addresses: bool,
    pub ssid: bool,
    pub public_address: bool,
}

impl AnonymizeOptions {
    /// Everything replaced.
    pub const ALL: AnonymizeOptions = AnonymizeOptions {
        local_addresses: true,
        mac_addresses: true,
        ssid: true,
        public_address: true,
    };
    /// Nothing replaced.
    pub const NONE: AnonymizeOptions = AnonymizeOptions {
        local_addresses: false,
        mac_addresses: false,
        ssid: false,
        public_address: false,
    };

    pub fn enabled(&self, kind: IdentifierKind) -> bool {
        match kind {
            IdentifierKind::LocalAddress => self.local_addresses,
            IdentifierKind::MacAddress => self.mac_addresses,
            IdentifierKind::Ssid => self.ssid,
            IdentifierKind::PublicAddress => self.public_address,
        }
    }

    pub fn any(&self) -> bool {
        IdentifierKind::ALL.iter().any(|&k| self.enabled(k))
    }
}

/// An identifier found in a text: byte offsets and its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: IdentifierKind,
}

/// The class of an address by its range alone: `LocalAddress` for the ranges of a local
/// network, `None` for everything else (a public address is only known as the user's when it is
/// registered).
pub fn classify_ip(ip: IpAddr) -> Option<IdentifierKind> {
    let local = match ip {
        IpAddr::V4(v4) => local_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => local_v4(v4),
            None => {
                let first = v6.segments()[0];
                // fe80::/10 link-local, fc00::/7 unique local.
                (first & 0xffc0) == 0xfe80 || (first & 0xfe00) == 0xfc00
            }
        },
    };
    local.then_some(IdentifierKind::LocalAddress)
}

fn local_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || ip.is_link_local() || (a == 100 && (64..128).contains(&b))
}

/// Values known to identify the user, found by their text.
#[derive(Debug, Clone, Default)]
struct Known {
    /// (text, class), longest first.
    literals: Vec<(String, IdentifierKind)>,
    /// Addresses registered as public.
    public: Vec<IpAddr>,
}

impl Known {
    fn kind_of(&self, ip: IpAddr) -> Option<IdentifierKind> {
        if self.public.contains(&ip) {
            return Some(IdentifierKind::PublicAddress);
        }
        classify_ip(ip)
    }
}

/// Finds identifiers in `text` with nothing registered: local addresses and MAC addresses.
pub fn find(text: &str) -> Vec<Span> {
    find_with(&Known::default(), text)
}

fn find_with(known: &Known, text: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for (literal, kind) in &known.literals {
        let mut from = 0;
        while let Some(at) = text[from..].find(literal.as_str()) {
            let start = from + at;
            spans.push(Span {
                start,
                end: start + literal.len(),
                kind: *kind,
            });
            from = start + literal.len();
        }
    }
    for (start, end) in candidate_runs(text) {
        analyze(known, text, start, end, &mut spans);
    }
    // Earliest first, the longest of those starting together; drop overlaps.
    spans.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let mut out: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if out.last().is_none_or(|last| span.start >= last.end) {
            out.push(span);
        }
    }
    out
}

fn is_candidate(c: u8) -> bool {
    c.is_ascii_hexdigit() || matches!(c, b'.' | b':' | b'-')
}

/// Maximal runs of characters an address or a MAC is made of.
fn candidate_runs(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut runs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if is_candidate(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_candidate(bytes[i]) {
                i += 1;
            }
            // Something worth parsing: a separator and a digit.
            let run = &bytes[start..i];
            if run.iter().any(u8::is_ascii_digit) && run.iter().any(|c| matches!(c, b'.' | b':'))
                || run.contains(&b'-')
            {
                runs.push((start, i));
            }
        } else {
            i += 1;
        }
    }
    runs
}

enum Parsed {
    Ip(IpAddr),
    Mac,
}

fn parse_token(token: &str) -> Option<Parsed> {
    if is_mac(token) {
        return Some(Parsed::Mac);
    }
    if token.contains('.') && !token.contains(':') {
        return token
            .parse::<Ipv4Addr>()
            .ok()
            .map(|ip| Parsed::Ip(ip.into()));
    }
    if token.matches(':').count() >= 2 {
        return token
            .parse::<Ipv6Addr>()
            .ok()
            .map(|ip| Parsed::Ip(ip.into()));
    }
    None
}

fn is_mac(token: &str) -> bool {
    let hex =
        |part: &str, len: usize| part.len() == len && part.bytes().all(|c| c.is_ascii_hexdigit());
    for sep in [':', '-'] {
        let parts: Vec<&str> = token.split(sep).collect();
        if parts.len() == 6 && parts.iter().all(|p| hex(p, 2)) {
            return true;
        }
    }
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| hex(p, 4))
}

fn push_parsed(known: &Known, text: &str, start: usize, end: usize, spans: &mut Vec<Span>) -> bool {
    let Some(parsed) = parse_token(&text[start..end]) else {
        return false;
    };
    match parsed {
        Parsed::Mac => spans.push(Span {
            start,
            end,
            kind: IdentifierKind::MacAddress,
        }),
        Parsed::Ip(ip) => {
            let mut end = end;
            // An IPv6 zone (`%en0` after a link-local address) belongs to the address.
            if ip.is_ipv6() && text.as_bytes().get(end) == Some(&b'%') {
                end += 1;
                while text
                    .as_bytes()
                    .get(end)
                    .is_some_and(u8::is_ascii_alphanumeric)
                {
                    end += 1;
                }
            }
            if let Some(kind) = known.kind_of(ip) {
                spans.push(Span { start, end, kind });
            }
        }
    }
    true
}

/// Finds the addresses and MACs inside one candidate run.
fn analyze(known: &Known, text: &str, start: usize, end: usize, spans: &mut Vec<Span>) {
    let bytes = text.as_bytes();
    // Trim punctuation around it ("…192.168.50.1." at the end of a sentence), keeping a leading
    // "::" of an IPv6 address.
    let (mut s, mut e) = (start, end);
    while e > s && matches!(bytes[e - 1], b'.' | b'-') {
        e -= 1;
    }
    while s < e && matches!(bytes[s], b'.' | b'-') {
        s += 1;
    }
    if s >= e {
        return;
    }
    if push_parsed(known, text, s, e, spans) {
        return;
    }
    if e > s && bytes[e - 1] == b':' && push_parsed(known, text, s, e - 1, spans) {
        return;
    }
    // address:port
    if let Some(colon) = text[s..e].rfind(':') {
        let left = &text[s..s + colon];
        if left.parse::<Ipv4Addr>().is_ok() && push_parsed(known, text, s, s + colon, spans) {
            return;
        }
    }
    // A range or a list joined by hyphens: each piece.
    if text[s..e].contains('-') {
        let mut piece = s;
        for (i, c) in text[s..e].char_indices() {
            if c == '-' {
                analyze(known, text, piece, s + i, spans);
                piece = s + i + 1;
            }
        }
        analyze(known, text, piece, e, spans);
        return;
    }
    // Last resort: dotted quads inside a longer run (`a192.168.1.1`).
    let run = &text[s..e];
    let rb = run.as_bytes();
    let mut i = 0;
    while i < rb.len() {
        if rb[i].is_ascii_digit() && (i == 0 || !rb[i - 1].is_ascii_digit()) {
            let mut j = i;
            while j < rb.len() && (rb[j].is_ascii_digit() || rb[j] == b'.') {
                j += 1;
            }
            let mut k = j;
            while k > i && rb[k - 1] == b'.' {
                k -= 1;
            }
            if run[i..k].parse::<Ipv4Addr>().is_ok() {
                push_parsed(known, text, s + i, s + k, spans);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
}

/// Replaces identifiers with placeholders, consistently within one report.
#[derive(Debug, Clone)]
pub struct Anonymizer {
    options: AnonymizeOptions,
    known: Known,
    /// (class, canonical value) → placeholder.
    placeholders: HashMap<(IdentifierKind, String), String>,
    counts: BTreeMap<IdentifierKind, usize>,
}

impl Anonymizer {
    pub fn new(options: AnonymizeOptions) -> Self {
        Anonymizer {
            options,
            known: Known::default(),
            placeholders: HashMap::new(),
            counts: BTreeMap::new(),
        }
    }

    pub fn options(&self) -> AnonymizeOptions {
        self.options
    }

    /// Registers a value known to identify the user, found later by its text (an SSID, a host
    /// name). Public addresses are also found in their dashed form (`203-0-113-7`), which reverse
    /// DNS names often contain. Values shorter than three characters are ignored: they would
    /// match everywhere.
    pub fn register(&mut self, kind: IdentifierKind, value: &str) {
        let value = value.trim();
        if value.chars().count() < 3 {
            return;
        }
        if kind == IdentifierKind::PublicAddress
            && let Ok(ip) = value.parse::<IpAddr>()
        {
            if !self.known.public.contains(&ip) {
                self.known.public.push(ip);
            }
            if let IpAddr::V4(v4) = ip {
                let [a, b, c, d] = v4.octets();
                self.add_literal(format!("{a}-{b}-{c}-{d}"), kind);
            }
            return;
        }
        self.add_literal(value.to_owned(), kind);
    }

    fn add_literal(&mut self, value: String, kind: IdentifierKind) {
        if !self.known.literals.iter().any(|(v, _)| *v == value) {
            self.known.literals.push((value, kind));
            self.known
                .literals
                .sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        }
    }

    /// Registers what a fingerprint knows about the user: the public address and the Wi-Fi
    /// network names (S20). Local addresses and MACs, the access point's BSSID among them, are
    /// found by their shape. Call it for every run's fingerprint: an experiment's runs may be on
    /// different networks.
    pub fn learn_fingerprint(&mut self, fp: &Fingerprint) {
        if let Some(ip) = fp.public.address.value() {
            self.register(IdentifierKind::PublicAddress, &ip.to_string());
        }
        let Fingerprint { local: lan, .. } = fp;
        for ssid in &lan.ssids {
            self.register(IdentifierKind::Ssid, ssid);
        }
    }

    /// A Wi-Fi network name as the report shows it: its placeholder when SSIDs are hidden, even a
    /// name too short to be found in free text.
    pub fn ssid(&mut self, ssid: &str) -> String {
        if self.options.ssid {
            self.placeholder(IdentifierKind::Ssid, ssid.to_owned())
        } else {
            ssid.to_owned()
        }
    }

    /// Registers this computer's own global addresses (the `local_addr` of probes in a serialized
    /// report) as public: an IPv6 address of the computer identifies the user like the NAT's
    /// public IPv4 does.
    pub fn learn_own_addresses(&mut self, report: &serde_json::Value) {
        let mut found = Vec::new();
        collect_local_addrs(report, &mut found);
        for ip in found {
            if classify_ip(ip).is_none() && !ip.is_loopback() && !ip.is_unspecified() {
                self.register(IdentifierKind::PublicAddress, &ip.to_string());
            }
        }
    }

    /// Every identifier in `text`, whether or not its class is enabled.
    pub fn find(&self, text: &str) -> Vec<Span> {
        find_with(&self.known, text)
    }

    fn placeholder(&mut self, kind: IdentifierKind, canonical: String) -> String {
        if let Some(p) = self.placeholders.get(&(kind, canonical.clone())) {
            return p.clone();
        }
        let n = self.counts.entry(kind).or_insert(0);
        *n += 1;
        let p = format!("[{}-{}]", kind.token(), n);
        self.placeholders.insert((kind, canonical), p.clone());
        p
    }

    fn canonical(kind: IdentifierKind, value: &str) -> String {
        match kind {
            IdentifierKind::MacAddress => {
                // Octets without their leading zero (`0:0:5e:…`, as CoreWLAN may write a BSSID)
                // are padded, so both forms get one placeholder.
                let parts: Vec<&str> = value.split([':', '-']).collect();
                if parts.len() == 6 {
                    parts
                        .iter()
                        .map(|p| format!("{:0>2}", p.to_ascii_lowercase()))
                        .collect()
                } else {
                    value
                        .chars()
                        .filter(char::is_ascii_hexdigit)
                        .map(|c| c.to_ascii_lowercase())
                        .collect()
                }
            }
            IdentifierKind::LocalAddress | IdentifierKind::PublicAddress => {
                let bare = value.split('%').next().unwrap_or(value);
                match bare.parse::<IpAddr>() {
                    Ok(ip) => ip.to_string(),
                    // The dashed form of a public address.
                    Err(_) => bare.replace('-', "."),
                }
            }
            IdentifierKind::Ssid => value.to_owned(),
        }
    }

    /// An address as the report shows it.
    pub fn ip(&mut self, ip: IpAddr) -> String {
        match self.known.kind_of(ip) {
            Some(kind) if self.options.enabled(kind) => self.placeholder(kind, ip.to_string()),
            _ => ip.to_string(),
        }
    }

    /// `text` with the identifiers of every enabled class replaced.
    pub fn text(&mut self, text: &str) -> String {
        if !self.options.any() {
            return text.to_owned();
        }
        let spans = self.find(text);
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for span in spans {
            if !self.options.enabled(span.kind) {
                continue;
            }
            out.push_str(&text[at..span.start]);
            let canonical = Self::canonical(span.kind, &text[span.start..span.end]);
            out.push_str(&self.placeholder(span.kind, canonical));
            at = span.end;
        }
        out.push_str(&text[at..]);
        out
    }

    /// Replaces identifiers in every string and object key of a JSON value (raw data). The
    /// values of `ssid` and `ssids` fields are replaced whole, whatever their length, and those
    /// of `bssid` fields as MAC addresses (S20).
    pub fn json(&mut self, value: &mut serde_json::Value) {
        use serde_json::Value;
        match value {
            Value::String(s) => *s = self.text(s),
            Value::Array(items) => items.iter_mut().for_each(|v| self.json(v)),
            Value::Object(map) => {
                let old = std::mem::take(map);
                for (key, mut v) in old {
                    match key.as_str() {
                        "ssid" | "ssids" => self.whole(&mut v, IdentifierKind::Ssid),
                        "bssid" => self.whole(&mut v, IdentifierKind::MacAddress),
                        _ => self.json(&mut v),
                    }
                    map.insert(self.text(&key), v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Replaces every string in `value` as one identifier of `kind`, when that class is on.
    fn whole(&mut self, value: &mut serde_json::Value, kind: IdentifierKind) {
        use serde_json::Value;
        match value {
            Value::String(s) if self.options.enabled(kind) && !s.is_empty() => {
                let canonical = Self::canonical(kind, s);
                *s = self.placeholder(kind, canonical);
            }
            Value::Array(items) => items.iter_mut().for_each(|v| self.whole(v, kind)),
            _ => self.json(value),
        }
    }

    /// How many different values of each class were replaced (for the bundle's manifest; the
    /// values themselves are never kept anywhere).
    pub fn counts(&self) -> BTreeMap<IdentifierKind, usize> {
        self.counts.clone()
    }
}

fn collect_local_addrs(value: &serde_json::Value, out: &mut Vec<IpAddr>) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                if key == "local_addr"
                    && let Value::String(s) = v
                {
                    if let Ok(sa) = s.parse::<SocketAddr>() {
                        out.push(sa.ip());
                    } else if let Ok(ip) = s.parse::<IpAddr>() {
                        out.push(ip);
                    }
                }
                collect_local_addrs(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| collect_local_addrs(v, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<(&str, IdentifierKind)> {
        find(text)
            .into_iter()
            .map(|s| (&text[s.start..s.end], s.kind))
            .collect()
    }

    use IdentifierKind::*;

    /// A synthetic IPv6 link-local address (fe80::/10 with a made-up interface id), built in code
    /// because the usual text example is the loopback address of every Mac.
    fn link_local() -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x5e, 0x53)
    }

    #[test]
    fn classifies_local_ranges() {
        for local in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.50.1",
            "169.254.1.1",
            "100.64.0.1",
            "fc00::1",
            "fdff::1",
            "::ffff:192.168.50.1",
        ] {
            assert_eq!(
                classify_ip(local.parse().unwrap()),
                Some(LocalAddress),
                "{local}"
            );
        }
        assert_eq!(classify_ip(link_local().into()), Some(LocalAddress));
        for other in [
            "192.0.2.1",
            "172.32.0.1",
            "100.128.0.1",
            "1.1.1.1",
            "2001:db8::1",
            "127.0.0.1",
        ] {
            assert_eq!(classify_ip(other.parse().unwrap()), None, "{other}");
        }
    }

    #[test]
    fn finds_addresses_and_macs_in_text() {
        assert_eq!(
            kinds("Gateway 192.168.50.1 (00:00:5e:00:53:01), DNS 192.0.2.53."),
            vec![
                ("192.168.50.1", LocalAddress),
                ("00:00:5e:00:53:01", MacAddress)
            ]
        );
        assert_eq!(
            kinds("end of sentence 10.44.0.1."),
            vec![("10.44.0.1", LocalAddress)]
        );
        assert_eq!(kinds("udp 10.1.2.3:53"), vec![("10.1.2.3", LocalAddress)]);
        assert_eq!(
            kinds("range 192.168.50.2-192.168.50.9"),
            vec![
                ("192.168.50.2", LocalAddress),
                ("192.168.50.9", LocalAddress)
            ]
        );
        let zoned = format!("{}%en0", link_local());
        assert_eq!(
            kinds(&format!("{zoned} is up")),
            vec![(zoned.as_str(), LocalAddress)]
        );
        assert_eq!(
            kinds("cisco 0000.5e00.5301"),
            vec![("0000.5e00.5301", MacAddress)]
        );
        assert_eq!(
            kinds("dash 00-00-5E-00-53-01"),
            vec![("00-00-5E-00-53-01", MacAddress)]
        );
        assert_eq!(kinds("x192.168.50.7"), vec![("192.168.50.7", LocalAddress)]);
        assert_eq!(
            kinds("192.168.50.0/24"),
            vec![("192.168.50.0", LocalAddress)]
        );
        // Not identifiers: public and documentation addresses, versions, times, words.
        assert!(
            kinds("1.1.1.1 198.51.100.1 v1.2.3 12:30:00 decade face-to-face 2026-12-15").is_empty()
        );
    }

    #[test]
    fn replaces_consistently_and_per_class() {
        let mut a = Anonymizer::new(AnonymizeOptions::ALL);
        let first = a.text("gw 192.168.50.1 mac 00:00:5e:00:53:01 client 192.168.50.24");
        let second = a.text("again 192.168.50.1, MAC 00-00-5E-00-53-01");
        assert_eq!(first, "gw [local-1] mac [mac-1] client [local-2]");
        assert_eq!(second, "again [local-1], MAC [mac-1]");
        assert_eq!(a.ip("192.168.50.24".parse().unwrap()), "[local-2]");
        assert_eq!(a.counts()[&LocalAddress], 2);

        let mut only_mac = Anonymizer::new(AnonymizeOptions {
            mac_addresses: true,
            ..AnonymizeOptions::NONE
        });
        assert_eq!(
            only_mac.text("gw 192.168.50.1 mac 00:00:5e:00:53:01"),
            "gw 192.168.50.1 mac [mac-1]"
        );
        let mut none = Anonymizer::new(AnonymizeOptions::NONE);
        assert_eq!(none.text("gw 192.168.50.1"), "gw 192.168.50.1");
    }

    #[test]
    fn placeholders_are_not_identifiers() {
        let mut a = Anonymizer::new(AnonymizeOptions::ALL);
        a.register(Ssid, "ExampleNet");
        a.register(PublicAddress, "203.0.113.7");
        let out = a.text(
            "ExampleNet 203.0.113.7 host-203-0-113-7.example.com 192.168.50.1 00:00:5e:00:53:01",
        );
        assert_eq!(
            out,
            "[wifi-1] [public-1] host-[public-1].example.com [local-1] [mac-1]"
        );
        assert!(a.find(&out).is_empty());
    }

    #[test]
    fn public_address_only_when_enabled() {
        let mut a = Anonymizer::new(AnonymizeOptions {
            local_addresses: true,
            ..AnonymizeOptions::NONE
        });
        a.register(PublicAddress, "203.0.113.7");
        assert_eq!(a.ip("203.0.113.7".parse().unwrap()), "203.0.113.7");
        assert_eq!(
            a.text("203.0.113.7 and 10.1.2.3"),
            "203.0.113.7 and [local-1]"
        );
        let spans = a.find("203.0.113.7");
        assert_eq!(spans[0].kind, PublicAddress);
    }

    #[test]
    fn learns_own_global_addresses() {
        let mut a = Anonymizer::new(AnonymizeOptions::ALL);
        let report = serde_json::json!({"x": [{"local_addr": "[2001:db8::42]:5353"}, {"local_addr": "192.168.50.24:1234"}]});
        a.learn_own_addresses(&report);
        assert_eq!(a.text("from 2001:db8::42"), "from [public-1]");
    }

    #[test]
    fn wifi_names_and_access_points_are_replaced_whole() {
        let mut a = Anonymizer::new(AnonymizeOptions::ALL);
        let mut v = serde_json::json!({
            "local": {"ssids": ["ExampleNet-5G", "AB"], "bssid": "0:0:5e:0:53:a"},
            "note": "joined ExampleNet-5G at 00:00:5e:00:53:0a"
        });
        // Registered from the fingerprint, the name is also found in free text; a name too short
        // to search for is still replaced where its field is known.
        a.register(Ssid, "ExampleNet-5G");
        a.json(&mut v);
        assert_eq!(
            v,
            serde_json::json!({
                "local": {"ssids": ["[wifi-1]", "[wifi-2]"], "bssid": "[mac-1]"},
                "note": "joined [wifi-1] at [mac-1]"
            })
        );
        assert_eq!(a.ssid("AB"), "[wifi-2]");
        let mut keep = Anonymizer::new(AnonymizeOptions {
            ssid: false,
            ..AnonymizeOptions::ALL
        });
        assert_eq!(keep.ssid("ExampleNet-5G"), "ExampleNet-5G");
    }

    #[test]
    fn scrubs_json_strings_and_keys() {
        let mut a = Anonymizer::new(AnonymizeOptions::ALL);
        let mut v = serde_json::json!({"192.168.50.1": {"mac": "00:00:5e:00:53:01", "n": 3}, "list": ["10.1.2.3:53"]});
        a.json(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"[local-1]": {"mac": "[mac-1]", "n": 3}, "list": ["[local-2]:53"]})
        );
    }
}
