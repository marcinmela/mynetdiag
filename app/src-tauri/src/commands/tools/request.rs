//! What the UI asks a tool to do, and its limits (ADR 018).

use std::time::Duration;

use lagtrail_probe::DnsRecordType;
use lagtrail_probe::dig::Transport;
use lagtrail_probe::http_timing::HttpMethod;
use serde::{Deserialize, Serialize};

/// The protocol of a traceroute's flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceProtocol {
    Icmp,
    Udp,
    Tcp,
}

/// One run of one tool. Serialized as `{ "tool": "ping", "target": …, … }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "tool",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ToolRequest {
    /// ICMP echo, `count` times, one every `interval_ms`.
    Ping {
        target: String,
        count: u32,
        interval_ms: u64,
        timeout_ms: u64,
        payload: u16,
    },
    /// Traceroute (`rounds` 1–3) or MTR (more rounds), over one fixed flow (ADR 011).
    Trace {
        target: String,
        protocol: TraceProtocol,
        /// Destination port of a UDP or TCP flow; ignored for ICMP.
        port: u16,
        max_hops: u8,
        rounds: u16,
        timeout_ms: u64,
    },
    /// One DNS query to `server` (a port after it overrides the protocol's). Encrypted
    /// protocols (S21) check the certificate against `tls_name`, or the server's name.
    Dns {
        server: String,
        protocol: Transport,
        name: String,
        record_type: DnsRecordType,
        timeout_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        doh_path: Option<String>,
    },
    /// TCP connect to `target:port`, `count` times.
    Tcp {
        target: String,
        port: u16,
        count: u32,
        timeout_ms: u64,
    },
    /// One HTTP(S) request with its timing breakdown.
    Http {
        url: String,
        method: HttpMethod,
        timeout_ms: u64,
    },
    /// "Who is answering me": the public address and its AS.
    Whoami,
    /// The speed test (S22, ADR 027): only through `tools_speed_start`, which checks consent,
    /// the metered connection and the data limit first. `allow_metered`: the user confirmed
    /// this one test on a metered connection.
    Speed {
        #[serde(default)]
        allow_metered: bool,
    },
}

/// A field outside its limits; the UI names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

/// Ping: at most one probe every 200 ms and an hour of probes.
pub const PING_COUNT: (u32, u32) = (1, 3600);
pub const PING_INTERVAL_MS: (u64, u64) = (200, 60_000);
pub const PROBE_TIMEOUT_MS: (u64, u64) = (100, 10_000);
pub const TRACE_TIMEOUT_MS: (u64, u64) = (200, 5_000);
pub const TRACE_HOPS: (u8, u8) = (1, 64);
pub const TRACE_ROUNDS: (u16, u16) = (1, 3600);
pub const TCP_COUNT: (u32, u32) = (1, 100);
pub const HTTP_TIMEOUT_MS: (u64, u64) = (1_000, 60_000);
/// Spacing of TCP connects to one port.
pub const TCP_SPACING: Duration = Duration::from_secs(1);
/// The late window of TTL-limited probes (as the Quick scan's, ADR 011).
pub const TRACE_LATE_WINDOW: Duration = Duration::from_millis(500);
/// Resolving a host name.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// No run lasts longer than this, whatever its settings.
pub const MAX_RUN: Duration = Duration::from_secs(3 * 3600);

fn within<T: PartialOrd>(value: T, (min, max): (T, T), field: &'static str) -> Result<(), Invalid> {
    if value < min || value > max {
        Err(Invalid(field))
    } else {
        Ok(())
    }
}

/// A host name or address: no spaces, at most 253 characters.
fn host(value: &str, field: &'static str) -> Result<(), Invalid> {
    let value = value.trim();
    if value.is_empty() || value.len() > 253 || value.chars().any(char::is_whitespace) {
        Err(Invalid(field))
    } else {
        Ok(())
    }
}

impl ToolRequest {
    /// Checks every field against its limits.
    pub fn validate(&self) -> Result<(), Invalid> {
        match self {
            ToolRequest::Ping {
                target,
                count,
                interval_ms,
                timeout_ms,
                payload,
            } => {
                host(target, "target")?;
                within(*count, PING_COUNT, "count")?;
                within(*interval_ms, PING_INTERVAL_MS, "interval")?;
                within(*timeout_ms, PROBE_TIMEOUT_MS, "timeout")?;
                within(*payload, (0, lagtrail_probe::MAX_ECHO_PAYLOAD), "payload")
            }
            ToolRequest::Trace {
                target,
                port,
                max_hops,
                rounds,
                timeout_ms,
                ..
            } => {
                host(target, "target")?;
                within(*port, (1, u16::MAX), "port")?;
                within(*max_hops, TRACE_HOPS, "maxHops")?;
                within(*rounds, TRACE_ROUNDS, "rounds")?;
                within(*timeout_ms, TRACE_TIMEOUT_MS, "timeout")
            }
            ToolRequest::Dns {
                server,
                name,
                timeout_ms,
                tls_name,
                doh_path,
                ..
            } => {
                host(server, "server")?;
                host(name, "name")?;
                if let Some(tls_name) = tls_name {
                    host(tls_name, "tlsName")?;
                }
                if let Some(path) = doh_path
                    && (!path.starts_with('/') || path.contains(char::is_whitespace))
                {
                    return Err(Invalid("dohPath"));
                }
                within(*timeout_ms, PROBE_TIMEOUT_MS, "timeout")
            }
            ToolRequest::Tcp {
                target,
                port,
                count,
                timeout_ms,
            } => {
                host(target, "target")?;
                within(*port, (1, u16::MAX), "port")?;
                within(*count, TCP_COUNT, "count")?;
                within(*timeout_ms, PROBE_TIMEOUT_MS, "timeout")
            }
            ToolRequest::Http {
                url, timeout_ms, ..
            } => {
                if lagtrail_probe::http_timing::parse_url(&normalize_url(url)).is_none() {
                    return Err(Invalid("url"));
                }
                within(*timeout_ms, HTTP_TIMEOUT_MS, "timeout")
            }
            ToolRequest::Whoami | ToolRequest::Speed { .. } => Ok(()),
        }
    }

    /// The longest the run may take before it is stopped (with what it measured). Generous:
    /// each tool's own timeouts end it sooner.
    pub fn time_limit(&self) -> Duration {
        let ms = Duration::from_millis;
        let slack = RESOLVE_TIMEOUT + Duration::from_secs(5);
        let limit = match self {
            ToolRequest::Ping {
                count,
                interval_ms,
                timeout_ms,
                ..
            } => ms(*interval_ms) * *count + ms(*timeout_ms) + slack,
            ToolRequest::Trace {
                max_hops,
                rounds,
                timeout_ms,
                ..
            } => {
                // Worst case: every TTL waits out its timeout and late window, every round.
                let per_round = (ms(*timeout_ms) + TRACE_LATE_WINDOW) * u32::from(*max_hops);
                per_round.max(Duration::from_secs(1)) * u32::from(*rounds) + slack
            }
            ToolRequest::Dns { timeout_ms, .. } => ms(*timeout_ms) + slack,
            ToolRequest::Tcp {
                count, timeout_ms, ..
            } => (ms(*timeout_ms) + TCP_SPACING) * *count + slack,
            ToolRequest::Http { timeout_ms, .. } => ms(*timeout_ms) + slack,
            // Six DNS queries at most, 2 s each (ADR 013).
            ToolRequest::Whoami => Duration::from_secs(20),
            // The lookup, 2 s idle, two directions of at most 15 s with their handshakes and
            // the closing wait.
            ToolRequest::Speed { .. } => Duration::from_secs(90),
        };
        limit.min(MAX_RUN)
    }

    /// The request with surrounding spaces removed and a scheme added to a bare URL.
    pub fn normalized(mut self) -> Self {
        match &mut self {
            ToolRequest::Ping { target, .. }
            | ToolRequest::Trace { target, .. }
            | ToolRequest::Tcp { target, .. } => *target = target.trim().to_owned(),
            ToolRequest::Dns {
                server,
                name,
                tls_name,
                doh_path,
                ..
            } => {
                *server = server.trim().to_owned();
                *name = name.trim().to_owned();
                for field in [tls_name, doh_path] {
                    *field = field
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_owned);
                }
            }
            ToolRequest::Http { url, .. } => *url = normalize_url(url),
            ToolRequest::Whoami | ToolRequest::Speed { .. } => {}
        }
        self
    }
}

/// `example.com/x` → `https://example.com/x`.
pub fn normalize_url(url: &str) -> String {
    let url = url.trim();
    if url.contains("://") {
        url.to_owned()
    } else {
        format!("https://{url}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ping() -> ToolRequest {
        ToolRequest::Ping {
            target: "example.com".into(),
            count: 10,
            interval_ms: 1000,
            timeout_ms: 2000,
            payload: 24,
        }
    }

    #[test]
    fn requests_have_a_stable_json_shape() {
        let json = serde_json::to_value(ping()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"tool": "ping", "target": "example.com", "count": 10,
                "intervalMs": 1000, "timeoutMs": 2000, "payload": 24})
        );
        let dns: ToolRequest = serde_json::from_value(serde_json::json!({
            "tool": "dns", "server": "192.0.2.53", "protocol": "tcp", "name": "example.com",
            "recordType": "MX", "timeoutMs": 2000
        }))
        .unwrap();
        assert!(matches!(
            dns,
            ToolRequest::Dns {
                protocol: Transport::Tcp,
                record_type: DnsRecordType::Mx,
                ..
            }
        ));
        assert_eq!(
            serde_json::to_value(ToolRequest::Whoami).unwrap(),
            serde_json::json!({"tool": "whoami"})
        );
    }

    #[test]
    fn fields_outside_their_limits_are_named() {
        assert_eq!(ping().validate(), Ok(()));
        let ToolRequest::Ping { .. } = ping() else {
            unreachable!()
        };
        let with = |f: fn(&mut ToolRequest)| {
            let mut r = ping();
            f(&mut r);
            r.validate()
        };
        let set_count = |r: &mut ToolRequest| {
            if let ToolRequest::Ping { count, .. } = r {
                *count = 0;
            }
        };
        assert_eq!(with(set_count), Err(Invalid("count")));
        let set_target = |r: &mut ToolRequest| {
            if let ToolRequest::Ping { target, .. } = r {
                *target = "two words".into();
            }
        };
        assert_eq!(with(set_target), Err(Invalid("target")));
        let set_interval = |r: &mut ToolRequest| {
            if let ToolRequest::Ping { interval_ms, .. } = r {
                *interval_ms = 10;
            }
        };
        assert_eq!(with(set_interval), Err(Invalid("interval")));
        let http = ToolRequest::Http {
            url: "ftp://example.com".into(),
            method: HttpMethod::Get,
            timeout_ms: 5000,
        };
        assert_eq!(http.validate(), Err(Invalid("url")));
        let http = ToolRequest::Http {
            url: "example.com/a".into(),
            method: HttpMethod::Head,
            timeout_ms: 5000,
        };
        assert_eq!(http.validate(), Ok(()));
        assert!(matches!(
            http.normalized(),
            ToolRequest::Http { url, .. } if url == "https://example.com/a"
        ));
    }

    #[test]
    fn every_run_has_a_time_limit() {
        assert_eq!(ping().time_limit(), Duration::from_secs(10 + 2 + 10));
        let mtr = ToolRequest::Trace {
            target: "example.com".into(),
            protocol: TraceProtocol::Icmp,
            port: 33434,
            max_hops: 64,
            rounds: 3600,
            timeout_ms: 5000,
        };
        assert_eq!(mtr.time_limit(), MAX_RUN);
        assert!(ToolRequest::Whoami.time_limit() <= Duration::from_secs(20));
    }
}
