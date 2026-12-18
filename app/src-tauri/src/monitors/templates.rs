//! Ready-made sets of monitors (DESIGN §10.1; S16, ADR 020).
//!
//! A template is a list of S15 monitor configurations with intervals. Applying one creates the
//! monitors that are not there yet, all or nothing: the whole set is checked against the
//! monitors' 20 packets/s budget before the first is stored. Names stay empty, so the UI shows
//! each monitor's automatic, translated name.
//!
//! Parts of DESIGN's templates the monitor types cannot measure are listed in `missing` (the
//! weekly report, S19); the UI names them. "Gaming / video" and "ISP complaint" include the
//! Wi-Fi monitor (S20) where it is supported. S22 added bufferbloat to "Gaming / video": like
//! every monitor that loads the connection, it is created turned off (ADR 027).

use serde::Serialize;
use serde_json::{Value, json};

use lagtrail_core::monitor::config::is_host_name;

/// What a template needs from the user before it can be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TemplateParam {
    /// A host name of the user's company services (`vpn.example.com`).
    Host,
}

/// One monitor of a template.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateMonitor {
    pub config: Value,
    pub interval_ms: u64,
}

/// A template as the UI receives it (`monitors_templates`). With a parameter, `monitors` shows
/// it as `{host}`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub id: &'static str,
    pub param: Option<TemplateParam>,
    pub monitors: Vec<TemplateMonitor>,
    /// Parts of the template this version cannot measure: `bufferbloat`, `weeklyReport`.
    pub missing: Vec<&'static str>,
}

/// Placeholder for the template's parameter in its configurations.
pub const HOST: &str = "{host}";

const S: u64 = 1_000;
const MIN: u64 = 60 * S;
const H: u64 = 60 * MIN;

fn m(config: Value, interval_ms: u64) -> TemplateMonitor {
    TemplateMonitor {
        config,
        interval_ms,
    }
}

/// The Wi-Fi monitor (S20), where the OS supports it: the radio is part of jitter and of a
/// complaint's evidence ("is it the Wi-Fi?").
fn wifi() -> Vec<TemplateMonitor> {
    if lagtrail_core::wifi::SUPPORTED {
        vec![m(json!({"kind": "wifi"}), 10 * S)]
    } else {
        Vec::new()
    }
}

/// The four templates of DESIGN §10.1. Targets are the gateway, the system resolver, public
/// resolvers and `example.com`.
pub fn templates() -> Vec<Template> {
    vec![
        // Gateway + internet + DNS.
        Template {
            id: "basic",
            param: None,
            monitors: vec![
                m(json!({"kind": "icmp", "target": "gateway"}), 5 * S),
                m(json!({"kind": "icmp", "target": "1.1.1.1"}), 5 * S),
                m(json!({"kind": "icmp", "target": "9.9.9.9"}), 5 * S),
                m(
                    json!({"kind": "dns", "server": "system", "name": "example.com",
                        "randomSubdomain": true}),
                    10 * S,
                ),
            ],
            missing: vec![],
        },
        // Jitter (five echo requests per cycle), connection set-up, the flow test (F8), latency
        // under load (F3, created off: it needs the speed test's consent and uses data).
        Template {
            id: "gaming",
            param: None,
            monitors: vec![
                m(
                    json!({"kind": "icmp", "target": "gateway", "count": 5}),
                    5 * S,
                ),
                m(
                    json!({"kind": "icmp", "target": "1.1.1.1", "count": 5}),
                    5 * S,
                ),
                m(
                    json!({"kind": "tcp", "target": "1.1.1.1", "port": 443}),
                    10 * S,
                ),
                m(json!({"kind": "flowTest", "target": "1.1.1.1"}), 15 * MIN),
                m(json!({"kind": "bufferbloat"}), 6 * H),
            ]
            .into_iter()
            .chain(wifi())
            .collect(),
            missing: vec![],
        },
        // The company's services by name: HTTPS, TCP, DNS; the local link.
        Template {
            id: "remoteWork",
            param: Some(TemplateParam::Host),
            monitors: vec![
                m(json!({"kind": "http", "url": "https://{host}/"}), MIN),
                m(
                    json!({"kind": "tcp", "target": "{host}", "port": 443}),
                    10 * S,
                ),
                m(
                    json!({"kind": "dns", "server": "system", "name": "{host}"}),
                    10 * S,
                ),
                m(json!({"kind": "icmp", "target": "gateway"}), 5 * S),
            ],
            missing: vec![],
        },
        // 24/7 with denser sampling: every segment, the path, flows, the public address.
        Template {
            id: "ispComplaint",
            param: None,
            monitors: vec![
                m(json!({"kind": "icmp", "target": "gateway"}), S),
                m(json!({"kind": "icmp", "target": "1.1.1.1"}), S),
                m(json!({"kind": "icmp", "target": "9.9.9.9"}), 2 * S),
                m(
                    json!({"kind": "dns", "server": "1.1.1.1", "name": "example.com",
                        "randomSubdomain": true}),
                    5 * S,
                ),
                m(json!({"kind": "http", "url": "https://example.com/"}), MIN),
                m(json!({"kind": "mtr", "target": "1.1.1.1"}), 30 * S),
                m(json!({"kind": "flowTest", "target": "1.1.1.1"}), 15 * MIN),
                m(json!({"kind": "publicIp"}), H),
            ]
            .into_iter()
            .chain(wifi())
            .collect(),
            missing: vec!["weeklyReport"],
        },
        // The same resolver over every protocol it speaks (S21, ADR 020's "DNS over TCP, DoT and
        // DoH"), next to the system's: one filtered or slow protocol stands out.
        Template {
            id: "dnsProtocols",
            param: None,
            monitors: vec![
                m(
                    json!({"kind": "dns", "server": "system", "name": "example.com"}),
                    30 * S,
                ),
                m(
                    json!({"kind": "dns", "server": "1.1.1.1", "name": "example.com"}),
                    30 * S,
                ),
                m(
                    json!({"kind": "dns", "server": "1.1.1.1", "name": "example.com",
                        "protocol": "tcp"}),
                    30 * S,
                ),
                m(
                    json!({"kind": "dns", "server": "1.1.1.1", "name": "example.com",
                        "protocol": "dot", "tlsName": "cloudflare-dns.com"}),
                    30 * S,
                ),
                m(
                    json!({"kind": "dns", "server": "1.1.1.1", "name": "example.com",
                        "protocol": "doh", "tlsName": "cloudflare-dns.com"}),
                    30 * S,
                ),
            ],
            missing: vec![],
        },
    ]
}

/// Why a template cannot be applied as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateError {
    Unknown,
    /// The template needs a host name and got none, or not a valid one.
    Param,
}

fn substitute(value: &Value, host: &str) -> Value {
    match value {
        Value::String(s) => Value::String(s.replace(HOST, host)),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), substitute(v, host)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The template's monitors with its parameter filled in.
pub fn instantiate(id: &str, param: Option<&str>) -> Result<Vec<TemplateMonitor>, TemplateError> {
    let template = templates()
        .into_iter()
        .find(|t| t.id == id)
        .ok_or(TemplateError::Unknown)?;
    let host = match template.param {
        None => String::new(),
        Some(TemplateParam::Host) => {
            let host = param
                .map(str::trim)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if !is_host_name(&host) || !host.contains('.') {
                return Err(TemplateError::Param);
            }
            host
        }
    };
    Ok(template
        .monitors
        .iter()
        .map(|t| m(substitute(&t.config, &host), t.interval_ms))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use lagtrail_core::monitor::MonitorConfig;
    use lagtrail_core::monitor::config::check_budget;

    use super::*;

    fn parsed(monitors: &[TemplateMonitor]) -> Vec<(MonitorConfig, Duration)> {
        monitors
            .iter()
            .map(|t| {
                let config = MonitorConfig::from_json(&t.config.to_string())
                    .unwrap_or_else(|e| panic!("{}: {e:?}", t.config));
                let interval = Duration::from_millis(t.interval_ms);
                config.check_interval(interval).unwrap();
                (config, interval)
            })
            .collect()
    }

    #[test]
    fn every_template_is_valid_and_fits_the_budget_alone_and_with_the_others() {
        let mut all = Vec::new();
        for t in templates() {
            let monitors = instantiate(t.id, Some("intranet.example.com")).unwrap();
            assert_eq!(monitors.len(), t.monitors.len());
            let set = parsed(&monitors);
            let pps = check_budget(set.iter().map(|(c, i)| (c, *i))).unwrap();
            assert!(pps < 5.0, "{}: {pps} packets/s", t.id);
            all.extend(set);
        }
        // Even all four together stay within the 20 packets/s.
        check_budget(all.iter().map(|(c, i)| (c, *i))).unwrap();
    }

    #[test]
    fn the_host_parameter_is_required_and_checked() {
        assert_eq!(instantiate("remoteWork", None), Err(TemplateError::Param));
        assert_eq!(
            instantiate("remoteWork", Some("not a host")),
            Err(TemplateError::Param)
        );
        assert_eq!(
            instantiate("remoteWork", Some("localhost")),
            Err(TemplateError::Param)
        );
        let monitors = instantiate("remoteWork", Some(" VPN.Example.com ")).unwrap();
        assert_eq!(
            monitors[0].config,
            json!({"kind": "http", "url": "https://vpn.example.com/"})
        );
        assert_eq!(monitors[1].config["target"], "vpn.example.com");
        assert_eq!(instantiate("nope", None), Err(TemplateError::Unknown));
    }
}
