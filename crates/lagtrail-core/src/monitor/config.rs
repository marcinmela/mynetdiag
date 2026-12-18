//! What a monitor measures ([`MonitorConfig`], DESIGN §10.1) and its limits: intervals, packet
//! cost and the monitors' packet budget (DESIGN §10.2, ADR 019).

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use lagtrail_probe::DnsRecordType;
use lagtrail_probe::dig::Transport;

use crate::speed::ServerChoice;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;

/// The monitors' packet budget, packets per second on average (DESIGN §10.2). Scans and tools
/// share the prober's own 100 packets/s on top of it (ADR 015).
pub const BUDGET_PACKETS_PER_SECOND: f64 = 20.0;
/// The longest interval of any monitor.
pub const MAX_INTERVAL: Duration = Duration::from_millis(24 * HOUR);
/// Most ICMP echo requests per cycle.
pub const MAX_ICMP_COUNT: u8 = 10;
/// Longest timeout a monitor may set.
pub const MAX_MONITOR_TIMEOUT: Duration = Duration::from_secs(30);

/// Where a monitor sends its probes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    /// The gateway of the current network (resolved again after every network change).
    Gateway,
    /// The system's DNS servers (DNS monitors only).
    System,
    Address(IpAddr),
    /// A host name, resolved by the system resolver before each run.
    Host(String),
}

impl Target {
    /// Parses an address, a host name, `gateway` or `system`.
    pub fn parse_text(text: &str) -> Option<Target> {
        Target::parse(text).ok()
    }

    fn parse(text: &str) -> Result<Target, ConfigError> {
        let text = text.trim();
        match text {
            "gateway" => Ok(Target::Gateway),
            "system" => Ok(Target::System),
            _ => {
                if let Ok(address) = IpAddr::from_str(text) {
                    return Ok(Target::Address(address));
                }
                if is_host_name(text) {
                    Ok(Target::Host(text.to_ascii_lowercase()))
                } else {
                    Err(ConfigError::Target)
                }
            }
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Gateway => f.write_str("gateway"),
            Target::System => f.write_str("system"),
            Target::Address(a) => a.fmt(f),
            Target::Host(h) => f.write_str(h),
        }
    }
}

impl Serialize for Target {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Target::parse(&text).map_err(|_| serde::de::Error::custom("invalid target"))
    }
}

/// A DNS name a host may have: letters, digits, hyphens and dots, labels of 1–63 characters.
pub fn is_host_name(text: &str) -> bool {
    let text = text.strip_suffix('.').unwrap_or(text);
    !text.is_empty()
        && text.len() <= 253
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The monitor types of DESIGN §10.1 (Wi-Fi from S20; speed and bufferbloat from S22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MonitorConfig {
    /// ICMP echo: `count` requests per cycle, 200 ms apart.
    Icmp {
        target: Target,
        #[serde(default = "one")]
        count: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_len: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    },
    /// TCP connect.
    Tcp {
        target: Target,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    },
    /// One DNS query, over UDP unless `protocol` says otherwise (S21: TCP, DoT, DoH, DoQ).
    /// `random_subdomain` asks `<random>.<name>`, which no cache holds. Encrypted transports
    /// check the server's certificate against `tls_name` (or the address without one).
    Dns {
        server: Target,
        name: String,
        #[serde(default = "record_a")]
        record_type: DnsRecordType,
        #[serde(default)]
        random_subdomain: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
        #[serde(default = "udp", skip_serializing_if = "is_udp")]
        protocol: Transport,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        doh_path: Option<String>,
    },
    /// HTTP(S) GET with a timing breakdown. `expect_status`: the status that counts as ok
    /// (any 2xx or 3xx when unset).
    Http {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_status: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    },
    /// One MTR round (ICMP echo with rising TTL) per run.
    Mtr {
        target: Target,
        #[serde(default = "thirty")]
        max_hops: u8,
    },
    /// The flow test (DESIGN §7 D3): `flows` source ports × `repetitions` to `target`, as ICMP
    /// echo (one identifier per flow) or, with `port`, as TCP connects to that port.
    FlowTest {
        target: Target,
        #[serde(default = "eight")]
        flows: u8,
        #[serde(default = "five")]
        repetitions: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
    },
    /// The public address and its AS (ADR 013: Cloudflare `whoami` and Team Cymru). Also runs
    /// after every network change.
    PublicIp {},
    /// The clock's offset against an NTP server (SNTP, RFC 4330).
    Ntp { server: Target },
    /// The Wi-Fi connection (DESIGN §7 B2, B3; S20, ADR 025): RSSI, noise, TX rate, channel and
    /// access point, read from the OS. Sends nothing.
    Wifi {},
    /// The speed test (DESIGN §7 F2–F4; S22, ADR 027): download, upload and latency under load,
    /// on the Settings' server unless `server` names one. Created disabled; needs the consent of
    /// its server and never runs on a metered connection.
    Speed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<ServerChoice>,
        #[serde(default = "ten_seconds")]
        duration_s: u8,
    },
    /// Latency under load (F3): a shorter speed test whose value is the latency it adds.
    Bufferbloat {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<ServerChoice>,
        #[serde(default = "five_seconds")]
        duration_s: u8,
    },
}

fn ten_seconds() -> u8 {
    10
}
fn five_seconds() -> u8 {
    5
}

/// Seconds a speed or bufferbloat monitor may load the connection each way.
pub const LOAD_SECONDS: (u8, u8) = (3, 15);

fn one() -> u8 {
    1
}
fn five() -> u16 {
    5
}
fn eight() -> u8 {
    8
}
fn thirty() -> u8 {
    30
}
fn record_a() -> DnsRecordType {
    DnsRecordType::A
}
fn udp() -> Transport {
    Transport::Udp
}
fn is_udp(t: &Transport) -> bool {
    *t == Transport::Udp
}

/// Why a monitor is refused. Codes are for the UI (`monitors-invalid-<code>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigError {
    /// The configuration does not parse.
    Format,
    Target,
    Port,
    Count,
    Timeout,
    Name,
    Url,
    Hops,
    Flows,
    /// A speed or bufferbloat monitor's load time is outside [`LOAD_SECONDS`].
    Duration,
    /// The interval is outside [`MonitorConfig::min_interval`] … [`MAX_INTERVAL`].
    Interval,
    /// Enabling it would take the monitors over [`BUDGET_PACKETS_PER_SECOND`].
    Budget,
}

impl MonitorConfig {
    /// Parses and validates JSON.
    pub fn from_json(json: &str) -> Result<MonitorConfig, ConfigError> {
        let config: MonitorConfig = serde_json::from_str(json).map_err(|_| ConfigError::Format)?;
        config.validate()?;
        Ok(config)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a monitor config serializes")
    }

    /// The `kind` tag, also stored in `monitor.kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            MonitorConfig::Icmp { .. } => "icmp",
            MonitorConfig::Tcp { .. } => "tcp",
            MonitorConfig::Dns { .. } => "dns",
            MonitorConfig::Http { .. } => "http",
            MonitorConfig::Mtr { .. } => "mtr",
            MonitorConfig::FlowTest { .. } => "flowTest",
            MonitorConfig::PublicIp {} => "publicIp",
            MonitorConfig::Ntp { .. } => "ntp",
            MonitorConfig::Wifi {} => "wifi",
            MonitorConfig::Speed { .. } => "speed",
            MonitorConfig::Bufferbloat { .. } => "bufferbloat",
        }
    }

    /// Checks the parameters (not the interval: [`check_interval`](Self::check_interval)).
    pub fn validate(&self) -> Result<(), ConfigError> {
        let timeout_ok = |t: &Option<u32>| {
            t.is_none_or(|ms| ms > 0 && u64::from(ms) <= MAX_MONITOR_TIMEOUT.as_millis() as u64)
        };
        let address_target = |t: &Target| !matches!(t, Target::System);
        match self {
            MonitorConfig::Icmp {
                target,
                count,
                payload_len,
                timeout_ms,
            } => {
                if !address_target(target) {
                    return Err(ConfigError::Target);
                }
                if *count == 0 || *count > MAX_ICMP_COUNT {
                    return Err(ConfigError::Count);
                }
                if payload_len.is_some_and(|p| p > lagtrail_probe::MAX_ECHO_PAYLOAD) {
                    return Err(ConfigError::Count);
                }
                if !timeout_ok(timeout_ms) {
                    return Err(ConfigError::Timeout);
                }
            }
            MonitorConfig::Tcp {
                target,
                port,
                timeout_ms,
            } => {
                if !address_target(target) {
                    return Err(ConfigError::Target);
                }
                if *port == 0 {
                    return Err(ConfigError::Port);
                }
                if !timeout_ok(timeout_ms) {
                    return Err(ConfigError::Timeout);
                }
            }
            MonitorConfig::Dns {
                server,
                name,
                timeout_ms,
                tls_name,
                doh_path,
                ..
            } => {
                // A resolver is an address, the gateway (a router's forwarder) or the system's.
                if matches!(server, Target::Host(_)) {
                    return Err(ConfigError::Target);
                }
                if !is_host_name(name) || tls_name.as_deref().is_some_and(|n| !is_host_name(n)) {
                    return Err(ConfigError::Name);
                }
                if doh_path
                    .as_deref()
                    .is_some_and(|p| !p.starts_with('/') || p.contains(char::is_whitespace))
                {
                    return Err(ConfigError::Url);
                }
                if !timeout_ok(timeout_ms) {
                    return Err(ConfigError::Timeout);
                }
            }
            MonitorConfig::Http {
                url, timeout_ms, ..
            } => {
                lagtrail_probe::http_timing::parse_url(url).ok_or(ConfigError::Url)?;
                if !timeout_ok(timeout_ms) {
                    return Err(ConfigError::Timeout);
                }
            }
            MonitorConfig::Mtr { target, max_hops } => {
                if !address_target(target) {
                    return Err(ConfigError::Target);
                }
                if *max_hops == 0 || *max_hops > 64 {
                    return Err(ConfigError::Hops);
                }
            }
            MonitorConfig::FlowTest {
                target,
                flows,
                repetitions,
                port,
            } => {
                if !address_target(target) {
                    return Err(ConfigError::Target);
                }
                if *port == Some(0) {
                    return Err(ConfigError::Port);
                }
                if *flows < 2
                    || usize::from(*flows) > lagtrail_probe::flow::MAX_FLOWS
                    || *repetitions < 2
                    || *repetitions > lagtrail_probe::flow::MAX_REPETITIONS
                {
                    return Err(ConfigError::Flows);
                }
            }
            MonitorConfig::PublicIp {} | MonitorConfig::Wifi {} => {}
            MonitorConfig::Ntp { server } => {
                if !matches!(server, Target::Address(_) | Target::Host(_)) {
                    return Err(ConfigError::Target);
                }
            }
            MonitorConfig::Speed { server, duration_s }
            | MonitorConfig::Bufferbloat { server, duration_s } => {
                if let Some(server) = server {
                    server.validate().map_err(|_| ConfigError::Url)?;
                }
                if !(LOAD_SECONDS.0..=LOAD_SECONDS.1).contains(duration_s) {
                    return Err(ConfigError::Duration);
                }
            }
        }
        Ok(())
    }

    /// The default interval of DESIGN §10.1.
    pub fn default_interval(&self) -> Duration {
        Duration::from_millis(match self {
            MonitorConfig::Icmp { .. } => 5 * SECOND,
            MonitorConfig::Tcp { .. } | MonitorConfig::Dns { .. } | MonitorConfig::Wifi {} => {
                10 * SECOND
            }
            MonitorConfig::Http { .. } => MINUTE,
            MonitorConfig::Mtr { .. } => 30 * SECOND,
            MonitorConfig::FlowTest { .. } => 15 * MINUTE,
            MonitorConfig::PublicIp {} | MonitorConfig::Ntp { .. } => HOUR,
            MonitorConfig::Bufferbloat { .. } => 6 * HOUR,
            MonitorConfig::Speed { .. } => 24 * HOUR,
        })
    }

    /// The shortest interval allowed (ADR 019): 1 s for single probes (ADR 006 measured 1 s
    /// timers), longer for heavy or third-party tests.
    pub fn min_interval(&self) -> Duration {
        Duration::from_millis(match self {
            // Several requests 200 ms apart, plus the last one's timeout.
            MonitorConfig::Icmp { count: 1, .. } => SECOND,
            MonitorConfig::Icmp { count, .. } => 200 * u64::from(*count) + 2 * SECOND,
            // A connection (and for DoT, DoH and DoQ a handshake) per query: as HTTP (S21).
            MonitorConfig::Dns { protocol, .. } if *protocol != Transport::Udp => 10 * SECOND,
            MonitorConfig::Tcp { .. } | MonitorConfig::Dns { .. } => SECOND,
            // CoreWLAN answers from the driver's state, which it refreshes about once a second.
            MonitorConfig::Wifi {} => 2 * SECOND,
            MonitorConfig::Http { .. } | MonitorConfig::Mtr { .. } => 10 * SECOND,
            MonitorConfig::FlowTest { .. } => 5 * MINUTE,
            MonitorConfig::PublicIp {} | MonitorConfig::Ntp { .. } => 10 * MINUTE,
            // M-Lab asks automated clients for at most 4 tests a day (ADR 027); a server of the
            // user's own may be tested hourly. Without a server of its own a monitor uses the
            // Settings' server, which may be M-Lab.
            MonitorConfig::Speed { server, .. } | MonitorConfig::Bufferbloat { server, .. } => {
                match server {
                    Some(s) if s.kind() == crate::speed::ServerKind::Own => HOUR,
                    _ => 6 * HOUR,
                }
            }
        })
    }

    pub fn check_interval(&self, interval: Duration) -> Result<(), ConfigError> {
        if interval < self.min_interval() || interval > MAX_INTERVAL {
            Err(ConfigError::Interval)
        } else {
            Ok(())
        }
    }

    /// Packets one run sends at most, for the budget. HTTP(S) is an estimate of a TCP
    /// handshake, a TLS handshake, the request and the close.
    pub fn packets_per_run(&self) -> u32 {
        match self {
            MonitorConfig::Icmp { count, .. } => u32::from(*count),
            MonitorConfig::Tcp { .. } | MonitorConfig::Ntp { .. } => 1,
            MonitorConfig::Dns { .. } => 1,
            MonitorConfig::Http { .. } => 20,
            MonitorConfig::Mtr { max_hops, .. } => u32::from(*max_hops),
            MonitorConfig::FlowTest {
                flows, repetitions, ..
            } => u32::from(*flows) * u32::from(*repetitions),
            // whoami twice, Cymru origin and AS name twice each.
            MonitorConfig::PublicIp {} => 6,
            // Read from the OS; nothing is sent.
            MonitorConfig::Wifi {} => 0,
            // Latency probes (idle, and ten a second under load each way) and the handshakes;
            // the bulk data counts against the daily data limit instead (ADR 027).
            MonitorConfig::Speed { duration_s, .. }
            | MonitorConfig::Bufferbloat { duration_s, .. } => {
                crate::speed::run::IDLE_PROBES * 2 + 20 * u32::from(*duration_s) + 10
            }
        }
    }

    /// The run saturates the connection: other monitors pause meanwhile (DESIGN §8.4).
    pub fn loads_the_connection(&self) -> bool {
        matches!(
            self,
            MonitorConfig::Speed { .. } | MonitorConfig::Bufferbloat { .. }
        )
    }

    /// Samples one run writes (for choosing a chart's resolution).
    pub fn samples_per_run(&self) -> u32 {
        match self {
            MonitorConfig::Icmp { count, .. } => u32::from(*count),
            _ => 1,
        }
    }

    /// Runs again right after the network changes (DESIGN §10.1: public IP "on network change").
    pub fn runs_on_network_change(&self) -> bool {
        matches!(self, MonitorConfig::PublicIp {})
    }

    pub(crate) fn timeout(&self) -> Duration {
        let ms = match self {
            MonitorConfig::Icmp { timeout_ms, .. }
            | MonitorConfig::Tcp { timeout_ms, .. }
            | MonitorConfig::Dns { timeout_ms, .. } => timeout_ms.unwrap_or(2_000),
            MonitorConfig::Http { timeout_ms, .. } => timeout_ms.unwrap_or(10_000),
            _ => 2_000,
        };
        Duration::from_millis(u64::from(ms))
    }
}

/// Average packets per second of a monitor.
pub fn packets_per_second(config: &MonitorConfig, interval: Duration) -> f64 {
    f64::from(config.packets_per_run()) / interval.as_secs_f64().max(0.001)
}

/// Checks that `monitors` (enabled ones, with their intervals) fit the budget together.
pub fn check_budget<'a>(
    monitors: impl IntoIterator<Item = (&'a MonitorConfig, Duration)>,
) -> Result<f64, ConfigError> {
    let total: f64 = monitors
        .into_iter()
        .map(|(c, i)| packets_per_second(c, i))
        .sum();
    if total > BUDGET_PACKETS_PER_SECOND + 1e-9 {
        Err(ConfigError::Budget)
    } else {
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_parse_with_defaults_and_round_trip() {
        let c = MonitorConfig::from_json(r#"{"kind":"icmp","target":"gateway"}"#).unwrap();
        assert_eq!(
            c,
            MonitorConfig::Icmp {
                target: Target::Gateway,
                count: 1,
                payload_len: None,
                timeout_ms: None
            }
        );
        assert_eq!(
            c.to_json(),
            r#"{"kind":"icmp","target":"gateway","count":1}"#
        );
        for json in [
            r#"{"kind":"tcp","target":"example.com","port":443}"#,
            r#"{"kind":"dns","server":"system","name":"example.com","recordType":"AAAA","randomSubdomain":true}"#,
            r#"{"kind":"dns","server":"192.0.2.53","name":"example.com"}"#,
            r#"{"kind":"dns","server":"192.0.2.53","name":"example.com","protocol":"tcp"}"#,
            r#"{"kind":"dns","server":"192.0.2.53","name":"example.com","protocol":"dot","tlsName":"dns.example.com"}"#,
            r#"{"kind":"dns","server":"system","name":"example.com","protocol":"doh","dohPath":"/dns-query"}"#,
            r#"{"kind":"http","url":"https://example.com/","expectStatus":200}"#,
            r#"{"kind":"mtr","target":"198.51.100.1"}"#,
            r#"{"kind":"flowTest","target":"203.0.113.7","flows":8,"repetitions":5}"#,
            r#"{"kind":"publicIp"}"#,
            r#"{"kind":"ntp","server":"time.example.com"}"#,
            r#"{"kind":"wifi"}"#,
            r#"{"kind":"speed","durationS":10}"#,
            r#"{"kind":"bufferbloat","server":{"kind":"http","downloadUrl":"https://speed.example.com/big","streams":4},"durationS":5}"#,
        ] {
            let c = MonitorConfig::from_json(json).unwrap();
            assert_eq!(MonitorConfig::from_json(&c.to_json()).unwrap(), c, "{json}");
        }
    }

    #[test]
    fn a_dns_monitor_without_a_protocol_is_udp_and_stays_so() {
        // Rows written before S21 have no protocol.
        let old = r#"{"kind":"dns","server":"192.0.2.53","name":"example.com"}"#;
        let c = MonitorConfig::from_json(old).unwrap();
        assert!(matches!(
            c,
            MonitorConfig::Dns {
                protocol: Transport::Udp,
                ..
            }
        ));
        assert!(!c.to_json().contains("protocol"), "{}", c.to_json());
        assert_eq!(c.min_interval(), Duration::from_secs(1));
        // A handshake per query: no faster than HTTP.
        let dot = MonitorConfig::from_json(
            r#"{"kind":"dns","server":"192.0.2.53","name":"example.com","protocol":"dot"}"#,
        )
        .unwrap();
        assert_eq!(dot.min_interval(), Duration::from_secs(10));
    }

    #[test]
    fn bad_configs_are_refused_with_a_reason() {
        let e = |json: &str| MonitorConfig::from_json(json).unwrap_err();
        assert_eq!(e(r#"{"kind":"icmp"}"#), ConfigError::Format);
        assert_eq!(
            e(r#"{"kind":"icmp","target":"gateway","x":1}"#),
            ConfigError::Format
        );
        assert_eq!(
            e(r#"{"kind":"icmp","target":"system"}"#),
            ConfigError::Target
        );
        assert_eq!(
            e(r#"{"kind":"icmp","target":"gateway","count":11}"#),
            ConfigError::Count
        );
        assert_eq!(
            e(r#"{"kind":"tcp","target":"example.com","port":0}"#),
            ConfigError::Port
        );
        assert_eq!(
            e(r#"{"kind":"tcp","target":"bad host!","port":1}"#),
            ConfigError::Format
        );
        assert_eq!(
            e(r#"{"kind":"tcp","target":"example.com","port":1,"timeoutMs":60000}"#),
            ConfigError::Timeout
        );
        assert_eq!(
            e(r#"{"kind":"dns","server":"system","name":"a..b"}"#),
            ConfigError::Name
        );
        assert_eq!(
            e(
                r#"{"kind":"dns","server":"192.0.2.53","name":"example.com","protocol":"dot","tlsName":"bad name"}"#
            ),
            ConfigError::Name
        );
        assert_eq!(
            e(
                r#"{"kind":"dns","server":"192.0.2.53","name":"example.com","protocol":"doh","dohPath":"dns-query"}"#
            ),
            ConfigError::Url
        );
        assert_eq!(
            e(r#"{"kind":"http","url":"ftp://example.com/"}"#),
            ConfigError::Url
        );
        assert_eq!(
            e(r#"{"kind":"mtr","target":"gateway","maxHops":0}"#),
            ConfigError::Hops
        );
        assert_eq!(
            e(r#"{"kind":"flowTest","target":"gateway","flows":1}"#),
            ConfigError::Flows
        );
        assert_eq!(
            e(r#"{"kind":"ntp","server":"gateway"}"#),
            ConfigError::Target
        );
        assert_eq!(
            e(r#"{"kind":"wifi","target":"gateway"}"#),
            ConfigError::Format
        );
    }

    #[test]
    fn the_wifi_monitor_sends_nothing() {
        let wifi = MonitorConfig::from_json(r#"{"kind":"wifi"}"#).unwrap();
        assert_eq!(wifi.kind(), "wifi");
        assert_eq!(wifi.packets_per_run(), 0);
        assert_eq!(wifi.default_interval(), Duration::from_secs(10));
        assert_eq!(
            wifi.check_interval(Duration::from_secs(1)),
            Err(ConfigError::Interval)
        );
        assert_eq!(packets_per_second(&wifi, Duration::from_secs(2)), 0.0);
    }

    #[test]
    fn intervals_respect_each_kinds_limits() {
        let icmp = MonitorConfig::from_json(r#"{"kind":"icmp","target":"gateway"}"#).unwrap();
        assert!(icmp.check_interval(Duration::from_secs(1)).is_ok());
        assert_eq!(
            icmp.check_interval(Duration::from_millis(500)),
            Err(ConfigError::Interval)
        );
        assert_eq!(
            icmp.check_interval(Duration::from_secs(25 * 3600)),
            Err(ConfigError::Interval)
        );
        let flow =
            MonitorConfig::from_json(r#"{"kind":"flowTest","target":"203.0.113.7"}"#).unwrap();
        assert_eq!(
            flow.check_interval(Duration::from_secs(60)),
            Err(ConfigError::Interval)
        );
        assert!(flow.check_interval(flow.default_interval()).is_ok());
        assert_eq!(flow.packets_per_run(), 40);
    }

    #[test]
    fn speed_monitors_are_rare_and_checked() {
        let speed = MonitorConfig::from_json(r#"{"kind":"speed"}"#).unwrap();
        assert_eq!(
            speed,
            MonitorConfig::Speed {
                server: None,
                duration_s: 10
            }
        );
        assert!(speed.loads_the_connection());
        assert_eq!(speed.default_interval(), Duration::from_secs(24 * 3600));
        // M-Lab (or the Settings' server): at most four a day.
        assert_eq!(
            speed.check_interval(Duration::from_secs(3600)),
            Err(ConfigError::Interval)
        );
        let own = MonitorConfig::from_json(
            r#"{"kind":"bufferbloat","server":{"kind":"ndt7","url":"ws://192.0.2.10:8080"}}"#,
        )
        .unwrap();
        assert_eq!(own.default_interval(), Duration::from_secs(6 * 3600));
        assert!(own.check_interval(Duration::from_secs(3600)).is_ok());
        assert_eq!(own.packets_per_run(), 40 + 100 + 10);
        let e = |json: &str| MonitorConfig::from_json(json).unwrap_err();
        assert_eq!(
            e(r#"{"kind":"speed","durationS":60}"#),
            ConfigError::Duration
        );
        assert_eq!(
            e(r#"{"kind":"speed","server":{"kind":"ndt7","url":"https://x.example.com"}}"#),
            ConfigError::Url
        );
        assert!(
            !MonitorConfig::from_json(r#"{"kind":"icmp","target":"gateway"}"#)
                .unwrap()
                .loads_the_connection()
        );
    }

    #[test]
    fn the_budget_is_twenty_packets_per_second() {
        let icmp =
            MonitorConfig::from_json(r#"{"kind":"icmp","target":"gateway","count":10}"#).unwrap();
        let one_s = Duration::from_secs(1);
        // 10 packets/s twice fits; a third does not.
        assert!(check_budget([(&icmp, one_s), (&icmp, one_s)]).is_ok());
        assert_eq!(
            check_budget([
                (&icmp, one_s),
                (&icmp, one_s),
                (&icmp, Duration::from_secs(10))
            ]),
            Err(ConfigError::Budget)
        );
    }
}
