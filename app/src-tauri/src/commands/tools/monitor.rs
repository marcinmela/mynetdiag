//! "Turn into a monitor" (DESIGN §7 H): saves a tool's request as a row of the `monitor` table
//! (migration 0001). Scheduling it is S15's job; this only writes the configuration (ADR 018).
//!
//! The row is written in the monitors' own format: `kind` and `config` as S15's
//! `MonitorConfig` reads them (tag `kind`, camelCase fields, its limits). It is saved **paused**
//! (`enabled = 0`): turning a monitor on is where the monitors' packet budget is checked, and
//! this insert must not go around that check. A request a monitor cannot repeat as it is (DNS
//! over TCP, an MTR over UDP, a HEAD request, …) is refused with the reason, rather than saved
//! as something else.
//!
//! The row goes through `Store::create_monitor` (S15) with an empty name: the Monitors tab
//! names it after its type and target until the user renames it (ADR 020). The scheduler starts
//! it once it is turned on with `monitors_set_enabled`.

use std::time::Duration;

use lagtrail_probe::dig::Transport;
use lagtrail_probe::http_timing::HttpMethod;
use lagtrail_store::Store;
use serde_json::{Value, json};

use super::probes::split_server_port;
use super::request::{ToolRequest, TraceProtocol};

/// Shortest and longest monitor interval accepted (DESIGN §10.2: at most one cycle per second).
pub const INTERVAL_MS: (u64, u64) = (1_000, 24 * 3600 * 1000);
/// The longest timeout of a monitor (S15).
const MAX_MONITOR_TIMEOUT_MS: u64 = 30_000;

/// Why a request cannot become a monitor; the UI names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsupported(pub &'static str);

/// The monitor for `request`: its `kind`, `config` and default interval (DESIGN §10.1).
pub fn monitor_for(request: &ToolRequest) -> Result<(&'static str, Value, Duration), Unsupported> {
    let s = Duration::from_secs;
    let timeout = |ms: u64| ms.min(MAX_MONITOR_TIMEOUT_MS);
    Ok(match request {
        // One echo request per cycle: the tool's count is the length of a session, not a
        // cycle's size.
        ToolRequest::Ping {
            target,
            payload,
            timeout_ms,
            ..
        } => (
            "icmp",
            json!({"kind": "icmp", "target": target, "payloadLen": payload,
                "timeoutMs": timeout(*timeout_ms)}),
            s(5),
        ),
        ToolRequest::Tcp {
            target,
            port,
            timeout_ms,
            ..
        } => (
            "tcp",
            json!({"kind": "tcp", "target": target, "port": port,
                "timeoutMs": timeout(*timeout_ms)}),
            s(10),
        ),
        ToolRequest::Dns {
            server,
            protocol,
            name,
            record_type,
            timeout_ms,
            tls_name,
            doh_path,
        } => {
            // The monitor asks an address on the protocol's own port (S21: any protocol).
            let (host, port) = split_server_port(server);
            if port.is_some_and(|p| p != protocol.default_port())
                || host.parse::<std::net::IpAddr>().is_err()
            {
                return Err(Unsupported("dns-server"));
            }
            let mut config = json!({"kind": "dns", "server": host, "name": name,
                "recordType": record_type, "timeoutMs": timeout(*timeout_ms)});
            if *protocol != Transport::Udp {
                config["protocol"] = json!(protocol);
            }
            if let Some(tls_name) = tls_name.as_ref().filter(|_| protocol.encrypted()) {
                config["tlsName"] = json!(tls_name);
            }
            if let Some(path) = doh_path.as_ref().filter(|_| *protocol == Transport::Doh) {
                config["dohPath"] = json!(path);
            }
            ("dns", config, s(10))
        }
        ToolRequest::Http {
            url,
            method,
            timeout_ms,
        } => {
            if *method != HttpMethod::Get {
                return Err(Unsupported("http-method"));
            }
            (
                "http",
                json!({"kind": "http", "url": url, "timeoutMs": timeout(*timeout_ms)}),
                s(60),
            )
        }
        // One MTR round per cycle, over ICMP.
        ToolRequest::Trace {
            target,
            protocol,
            max_hops,
            ..
        } => {
            if *protocol != TraceProtocol::Icmp {
                return Err(Unsupported("trace-protocol"));
            }
            (
                "mtr",
                json!({"kind": "mtr", "target": target, "maxHops": max_hops}),
                s(30),
            )
        }
        // "On network change + 1 h".
        ToolRequest::Whoami => ("publicIp", json!({"kind": "publicIp"}), s(3600)),
        // DESIGN §10.1: once a day, disabled until the user turns it on (saved monitors are).
        ToolRequest::Speed { .. } => ("speed", json!({"kind": "speed"}), s(24 * 3600)),
    })
}

/// Why saving failed.
#[derive(Debug)]
pub enum SaveError {
    Unsupported(Unsupported),
    Storage(lagtrail_store::Error),
}

/// Inserts a paused monitor for `request` and returns its id. `interval` defaults to the
/// kind's.
pub fn save(
    store: &Store,
    request: &ToolRequest,
    interval: Option<Duration>,
) -> Result<i64, SaveError> {
    let (kind, config, default) = monitor_for(request).map_err(SaveError::Unsupported)?;
    let interval = interval.unwrap_or(default);
    let interval_ms = i64::try_from(interval.as_millis()).unwrap_or(i64::MAX);
    let row = store
        .create_monitor(
            &lagtrail_store::NewMonitor {
                name: "",
                kind,
                config: &config.to_string(),
                interval_ms,
                enabled: false,
            },
            crate::monitors::now_ms(),
        )
        .map_err(SaveError::Storage)?;
    Ok(row.id)
}

#[cfg(test)]
mod tests {
    use lagtrail_probe::DnsRecordType;

    use super::*;

    fn dns(server: &str, protocol: Transport) -> ToolRequest {
        ToolRequest::Dns {
            server: server.into(),
            protocol,
            name: "example.com".into(),
            record_type: DnsRecordType::Mx,
            timeout_ms: 2000,
            tls_name: None,
            doh_path: None,
        }
    }

    #[test]
    fn requests_map_to_the_monitor_format() {
        let ping = ToolRequest::Ping {
            target: "example.com".into(),
            count: 100,
            interval_ms: 1000,
            timeout_ms: 2000,
            payload: 56,
        };
        assert_eq!(
            monitor_for(&ping).unwrap(),
            (
                "icmp",
                json!({"kind": "icmp", "target": "example.com", "payloadLen": 56,
                    "timeoutMs": 2000}),
                Duration::from_secs(5)
            )
        );
        assert_eq!(
            monitor_for(&dns("192.0.2.53", Transport::Udp)).unwrap().1,
            json!({"kind": "dns", "server": "192.0.2.53", "name": "example.com",
                "recordType": "MX", "timeoutMs": 2000})
        );
        let http = ToolRequest::Http {
            url: "https://example.com/".into(),
            method: HttpMethod::Get,
            timeout_ms: 60_000,
        };
        assert_eq!(
            monitor_for(&http).unwrap().1,
            json!({"kind": "http", "url": "https://example.com/", "timeoutMs": 30_000}),
            "a monitor's timeout is at most 30 s"
        );
        let mtr = ToolRequest::Trace {
            target: "192.0.2.10".into(),
            protocol: TraceProtocol::Icmp,
            port: 33434,
            max_hops: 20,
            rounds: 60,
            timeout_ms: 1000,
        };
        assert_eq!(
            monitor_for(&mtr).unwrap(),
            (
                "mtr",
                json!({"kind": "mtr", "target": "192.0.2.10", "maxHops": 20}),
                Duration::from_secs(30)
            )
        );
        assert_eq!(
            monitor_for(&ToolRequest::Whoami).unwrap(),
            (
                "publicIp",
                json!({"kind": "publicIp"}),
                Duration::from_secs(3600)
            )
        );
    }

    #[test]
    fn dns_over_every_protocol_becomes_a_monitor() {
        assert_eq!(
            monitor_for(&dns("192.0.2.53", Transport::Tcp)).unwrap().1,
            json!({"kind": "dns", "server": "192.0.2.53", "name": "example.com",
                "recordType": "MX", "timeoutMs": 2000, "protocol": "tcp"})
        );
        let mut dot = dns("192.0.2.53:853", Transport::Dot);
        if let ToolRequest::Dns { tls_name, .. } = &mut dot {
            *tls_name = Some("dns.example.com".into());
        }
        let config = monitor_for(&dot).unwrap().1;
        assert_eq!(config["protocol"], "dot");
        assert_eq!(config["tlsName"], "dns.example.com");
        assert!(
            lagtrail_core::monitor::config::MonitorConfig::from_json(&config.to_string()).is_ok()
        );
        let mut doh = dns("192.0.2.53", Transport::Doh);
        if let ToolRequest::Dns { doh_path, .. } = &mut doh {
            *doh_path = Some("/resolve".into());
        }
        let config = monitor_for(&doh).unwrap().1;
        assert_eq!(config["dohPath"], "/resolve");
        assert!(
            lagtrail_core::monitor::config::MonitorConfig::from_json(&config.to_string()).is_ok()
        );
    }

    #[test]
    fn what_a_monitor_cannot_repeat_is_refused() {
        assert_eq!(
            monitor_for(&dns("192.0.2.53:53", Transport::Dot)),
            Err(Unsupported("dns-server"))
        );
        assert_eq!(
            monitor_for(&dns("192.0.2.53:5353", Transport::Udp)),
            Err(Unsupported("dns-server"))
        );
        assert_eq!(
            monitor_for(&dns("dns.example", Transport::Udp)),
            Err(Unsupported("dns-server"))
        );
        let head = ToolRequest::Http {
            url: "https://example.com/".into(),
            method: HttpMethod::Head,
            timeout_ms: 5000,
        };
        assert_eq!(monitor_for(&head), Err(Unsupported("http-method")));
        let udp = ToolRequest::Trace {
            target: "192.0.2.10".into(),
            protocol: TraceProtocol::Udp,
            port: 33434,
            max_hops: 30,
            rounds: 3,
            timeout_ms: 1000,
        };
        assert_eq!(monitor_for(&udp), Err(Unsupported("trace-protocol")));
    }

    #[test]
    fn a_request_becomes_a_paused_monitor_row() {
        let store = Store::open_in_memory().unwrap();
        let id = save(&store, &dns("192.0.2.53", Transport::Udp), None).unwrap();
        let second = save(&store, &ToolRequest::Whoami, Some(Duration::from_secs(600))).unwrap();
        assert_ne!(id, second);
        let row = |id: i64| -> (String, String, i64, bool) {
            store
                .connection()
                .query_row(
                    "SELECT kind, config, interval_ms, enabled FROM monitor WHERE id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .unwrap()
        };
        let (kind, config, interval, enabled) = row(id);
        assert_eq!((kind.as_str(), interval, enabled), ("dns", 10_000, false));
        let config: Value = serde_json::from_str(&config).unwrap();
        assert_eq!(config["kind"], "dns");
        let (kind, _, interval, _) = row(second);
        assert_eq!((kind.as_str(), interval), ("publicIp", 600_000));
        // The scheduler can read what was saved, with its kind and interval limits (S15).
        for m in store.monitors().unwrap() {
            let config = lagtrail_core::monitor::MonitorConfig::from_json(&m.config).unwrap();
            assert_eq!(config.kind(), m.kind);
            assert!(m.name.is_empty(), "named automatically by the Monitors tab");
            config
                .check_interval(Duration::from_millis(m.interval_ms as u64))
                .unwrap();
        }
        assert!(matches!(
            save(&store, &dns("dns.example", Transport::Tcp), None),
            Err(SaveError::Unsupported(_))
        ));
    }
}
