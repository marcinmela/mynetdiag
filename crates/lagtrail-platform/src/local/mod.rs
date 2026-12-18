//! The local connection (DESIGN §7 A1–A5, A7, A10; PLAN S06): interfaces, addresses, default
//! route, routing table, DNS, proxy, VPN, interface counters, UDP/TCP statistics, permissions,
//! and change events ([`events`]).
//!
//! [`snapshot`] reads everything once. Each section is read independently and reports
//! [`Section::Unsupported`] where this OS has no implementation yet, so the JSON has the same
//! shape on every OS. macOS is complete; Windows and Linux get what `netdev` provides
//! (interfaces, default route, the default interface's DNS servers, byte counters, change events
//! by polling), and S23 and S24 fill in the rest.
//!
//! The values are the user's real network identifiers. They are shown to the user and never
//! sent anywhere; reports and fixtures use the redacted forms (ADR 007).

use std::collections::HashMap;
use std::time::SystemTime;

use serde::Serialize;

pub mod counters;
pub mod dhcp;
pub mod dns;
pub mod events;
pub mod interfaces;
pub mod metered;
pub mod proxy;
pub mod routes;
pub mod rtmsg;
pub mod stack;
pub mod vpn;

#[cfg(target_os = "macos")]
mod macos;

use crate::permissions::{self, Notice, PermissionState, local_network};

/// One part of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum Section<T> {
    Ok {
        value: T,
    },
    /// Not implemented on this OS.
    Unsupported,
    /// The OS call failed; the message is for the log, not for the user.
    Failed {
        error: String,
    },
}

impl<T> Section<T> {
    pub fn ok(&self) -> Option<&T> {
        match self {
            Section::Ok { value } => Some(value),
            _ => None,
        }
    }
}

impl<T> From<Result<T, String>> for Section<T> {
    fn from(r: Result<T, String>) -> Self {
        match r {
            Ok(value) => Section::Ok { value },
            Err(error) => Section::Failed { error },
        }
    }
}

/// Permission state for the A10 checks.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Permissions {
    /// Running from an app bundle. On macOS the Location and Local Network decisions belong to
    /// the *responsible* app: for the CLI that is the terminal app, not Lagtrail (ADR 005).
    pub in_app_bundle: bool,
    pub location: PermissionState,
    /// macOS Local Network: the verdict and its evidence; `None` when the check was skipped.
    pub local_network: Option<local_network::Check>,
    pub local_network_state: PermissionState,
    /// Unprivileged ICMP (Linux `ping_group_range`; DESIGN §6, ADR 004).
    pub icmp: PermissionState,
    /// Windows firewall rule for ICMP Time Exceeded (DESIGN §6); not checked yet (S23).
    pub firewall: Section<PermissionState>,
    /// Messages to show, in order (`locales/*/permissions.ftl`).
    pub notices: Vec<Notice>,
}

/// Everything about the local connection at one moment.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LocalSnapshot {
    pub os: &'static str,
    pub os_version: Option<String>,
    pub taken_at_unix_ms: u64,
    pub interfaces: Section<Vec<interfaces::Interface>>,
    /// `Ok(None)`: no default route (offline).
    pub default_route: Section<Option<interfaces::DefaultRoute>>,
    /// Scoped default routes of other interfaces: more than one active connection (A1).
    pub other_default_routes: Section<Vec<routes::Route>>,
    pub routes: Section<Vec<routes::Route>>,
    pub dns: Section<dns::DnsConfig>,
    pub proxy: Section<proxy::ProxyConfig>,
    pub vpn: Section<vpn::VpnState>,
    pub counters: Section<Vec<counters::InterfaceCounters>>,
    pub stack: Section<stack::StackStats>,
    pub permissions: Permissions,
}

/// What [`snapshot`] does besides reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Run the Local Network check (macOS; 1–4 s and a few LAN packets, see
    /// [`local_network::CheckPolicy`] for when to run it).
    pub local_network_check: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            local_network_check: true,
        }
    }
}

/// Reads the whole local connection state. Blocking; without the Local Network check it takes
/// tens of milliseconds on macOS (three `scutil` runs, each limited to
/// [`crate::process::TOOL_TIMEOUT`]).
pub fn snapshot(options: Options) -> LocalSnapshot {
    let (ifaces, default, raw) = interfaces::read();
    let names: HashMap<u32, String> = raw.iter().map(|i| (i.index, i.name.clone())).collect();

    let route_table = read_routes(&names);
    // Every interface with a link has a scoped default route on macOS, including the system's
    // own `utun` interfaces with only a link-local address: keep the ones that carry traffic.
    let carries_traffic = |name: &str| {
        ifaces
            .iter()
            .any(|i| i.name == name && i.has_routable_address() && i.link_up())
    };
    let other_default_routes = match &route_table {
        Section::Ok { value } => Section::Ok {
            value: value
                .iter()
                .filter(|r| {
                    r.default
                        && r.scoped
                        && r.interface.as_deref() != default.as_ref().map(|d| d.interface.as_str())
                        && r.interface.as_deref().is_some_and(carries_traffic)
                })
                .cloned()
                .collect(),
        },
        Section::Unsupported => Section::Unsupported,
        Section::Failed { error } => Section::Failed {
            error: error.clone(),
        },
    };
    let tunnels = vpn::detect(
        &ifaces,
        route_table.ok().map(Vec::as_slice),
        default.as_ref(),
    );
    let vpn = Section::Ok {
        value: vpn::VpnState {
            full_tunnel: tunnels.iter().any(|t| t.full_tunnel),
            tunnels,
            services: vpn::read_services(),
        },
    };

    LocalSnapshot {
        os: std::env::consts::OS,
        os_version: crate::report::os_version(),
        taken_at_unix_ms: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64),
        dns: read_dns(raw.iter().find(|i| i.default)),
        proxy: read_proxy(),
        vpn,
        counters: counters::read(&raw).into(),
        stack: read_stack(),
        permissions: read_permissions(options),
        interfaces: Section::Ok { value: ifaces },
        default_route: Section::Ok { value: default },
        other_default_routes,
        routes: route_table,
    }
}

#[cfg(target_os = "macos")]
fn read_routes(names: &HashMap<u32, String>) -> Section<Vec<routes::Route>> {
    routes::read(names).into()
}

#[cfg(not(target_os = "macos"))]
fn read_routes(_: &HashMap<u32, String>) -> Section<Vec<routes::Route>> {
    Section::Unsupported
}

#[cfg(target_os = "macos")]
fn read_dns(_: Option<&netdev::Interface>) -> Section<dns::DnsConfig> {
    dns::read().into()
}

#[cfg(not(target_os = "macos"))]
fn read_dns(default: Option<&netdev::Interface>) -> Section<dns::DnsConfig> {
    Section::Ok {
        value: dns::from_netdev(default),
    }
}

#[cfg(target_os = "macos")]
fn read_proxy() -> Section<proxy::ProxyConfig> {
    proxy::read().into()
}

#[cfg(not(target_os = "macos"))]
fn read_proxy() -> Section<proxy::ProxyConfig> {
    Section::Unsupported
}

#[cfg(target_os = "macos")]
fn read_stack() -> Section<stack::StackStats> {
    stack::read().into()
}

#[cfg(not(target_os = "macos"))]
fn read_stack() -> Section<stack::StackStats> {
    Section::Unsupported
}

fn read_permissions(options: Options) -> Permissions {
    let in_app_bundle = crate::report::in_app_bundle();
    let location = permissions::location_state();
    let local_network =
        (options.local_network_check && cfg!(target_os = "macos")).then(local_network::check);
    let local_network_state = match &local_network {
        Some(check) => check.verdict.permission_state(),
        None if cfg!(target_os = "macos") => PermissionState::Unknown,
        None => PermissionState::NotRequired,
    };
    let mut notices = Vec::new();
    if cfg!(target_os = "macos") {
        // Only relevant while associated to a Wi-Fi network, whose name may be hidden. Whether
        // the name is visible is what CoreWLAN returns, not the authorization status (ADR 005).
        let wifi = crate::wifi::read_current().ok().flatten();
        if let Some(c) = wifi.filter(|c| c.rssi_dbm.is_some() || c.channel.is_some()) {
            let ssid_visible = c.ssid.as_deref().is_some_and(|s| !s.is_empty());
            notices.extend(permissions::macos_location_notice(
                location,
                in_app_bundle,
                ssid_visible,
            ));
        }
    }
    notices.extend(local_network.as_ref().and_then(|c| c.verdict.notice()));
    Permissions {
        in_app_bundle,
        location,
        local_network,
        local_network_state,
        icmp: permissions::icmp_state(),
        firewall: if cfg!(windows) {
            Section::Unsupported
        } else {
            Section::Ok {
                value: PermissionState::NotRequired,
            }
        },
        notices,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_json_shape() {
        let ok: Section<u32> = Ok(5).into();
        assert_eq!(
            serde_json::to_value(&ok).unwrap(),
            serde_json::json!({"status": "ok", "value": 5})
        );
        let failed: Section<u32> = Err("boom".to_string()).into();
        assert_eq!(
            serde_json::to_value(&failed).unwrap(),
            serde_json::json!({"status": "failed", "error": "boom"})
        );
        assert_eq!(
            serde_json::to_value(Section::<u32>::Unsupported).unwrap(),
            serde_json::json!({"status": "unsupported"})
        );
    }

    #[test]
    fn snapshot_has_the_same_shape_on_every_os() {
        let s = snapshot(Options {
            local_network_check: false,
        });
        let json = serde_json::to_value(&s).unwrap();
        for key in [
            "interfaces",
            "default_route",
            "other_default_routes",
            "routes",
            "dns",
            "proxy",
            "vpn",
            "counters",
            "stack",
        ] {
            assert!(json[key]["status"].is_string(), "{key}: {}", json[key]);
        }
        assert!(json["permissions"]["local_network"].is_null());
        assert!(s.interfaces.ok().is_some());
        if cfg!(target_os = "macos") {
            for key in ["routes", "dns", "proxy", "stack", "counters"] {
                assert_eq!(json[key]["status"], "ok", "{key}: {}", json[key]);
            }
        }
    }
}
