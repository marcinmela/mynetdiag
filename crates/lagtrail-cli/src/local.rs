//! `lagtrail local`: the local connection state (S06), once or as a stream of changes.

use std::process::ExitCode;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant, SystemTime};

use fluent_bundle::FluentArgs;
use lagtrail_i18n::Localizer;
use lagtrail_platform::activity::Activity;
use lagtrail_platform::local::dns::ResolverScope;
use lagtrail_platform::local::events::{
    Change, InterfaceRef, NetworkEvent, TriggerSource, Watcher,
};
use lagtrail_platform::local::interfaces::{Duplex, Interface, InterfaceKind};
use lagtrail_platform::local::{self, LocalSnapshot, Section};
use lagtrail_platform::permissions::PermissionState;
use lagtrail_platform::permissions::local_network::{self, CheckPolicy, Trigger};

/// Options of `lagtrail local`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Args {
    pub json: bool,
    pub watch: bool,
    /// Run the macOS Local Network check (`--no-lan-check` turns it off).
    pub lan_check: bool,
}

impl Default for Args {
    fn default() -> Self {
        Args {
            json: false,
            watch: false,
            lan_check: true,
        }
    }
}

pub fn run(l10n: &Localizer, args: Args) -> ExitCode {
    if args.watch {
        return watch(l10n, args);
    }
    let snapshot = local::snapshot(local::Options {
        local_network_check: args.lan_check,
    });
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&snapshot).expect("snapshot serializes")
        );
    } else {
        for line in render(l10n, &snapshot) {
            println!("{line}");
        }
    }
    ExitCode::SUCCESS
}

/// Formats message `id` with string arguments.
pub(crate) fn msg(l10n: &Localizer, id: &str, args: &[(&str, String)]) -> String {
    if args.is_empty() {
        return l10n.format(id, None);
    }
    let mut fargs = FluentArgs::new();
    for (name, value) in args {
        fargs.set(*name, value.clone());
    }
    l10n.format(id, Some(&fargs))
}

fn kind(l10n: &Localizer, kind: InterfaceKind) -> String {
    let id = match kind {
        InterfaceKind::Ethernet => "cli-kind-ethernet",
        InterfaceKind::WiFi => "cli-kind-wifi",
        InterfaceKind::Cellular => "cli-kind-cellular",
        InterfaceKind::Tunnel => "cli-kind-tunnel",
        InterfaceKind::Ppp => "cli-kind-ppp",
        InterfaceKind::Bridge => "cli-kind-bridge",
        InterfaceKind::Loopback => "cli-kind-loopback",
        InterfaceKind::PeerToPeer => "cli-kind-peer-to-peer",
        InterfaceKind::Other => "cli-kind-other",
    };
    l10n.format(id, None)
}

pub(crate) fn interface(l10n: &Localizer, name: &str, k: InterfaceKind) -> String {
    msg(
        l10n,
        "cli-interface",
        &[("name", name.to_owned()), ("kind", kind(l10n, k))],
    )
}

pub(crate) fn state(l10n: &Localizer, state: PermissionState) -> String {
    let id = match state {
        PermissionState::Granted => "cli-permission-granted",
        PermissionState::Denied => "cli-permission-denied",
        PermissionState::NotDetermined => "cli-permission-not-determined",
        PermissionState::Restricted => "cli-permission-restricted",
        PermissionState::ServiceDisabled => "cli-permission-service-disabled",
        PermissionState::NotRequired => "cli-permission-not-required",
        PermissionState::Unknown => "cli-permission-unknown",
    };
    l10n.format(id, None)
}

/// Lines of a section that is not available, or `None` when it is.
fn unavailable<T>(l10n: &Localizer, section: &Section<T>) -> Option<String> {
    match section {
        Section::Ok { .. } => None,
        Section::Unsupported => Some(format!("  {}", msg(l10n, "cli-local-unsupported", &[]))),
        Section::Failed { error } => Some(format!(
            "  {}",
            msg(l10n, "cli-local-failed", &[("error", error.clone())])
        )),
    }
}

/// Interfaces worth showing in text.
fn shown(i: &Interface) -> bool {
    i.is_relevant()
}

pub(crate) fn join<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    items
        .into_iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The text report.
pub fn render(l10n: &Localizer, s: &LocalSnapshot) -> Vec<String> {
    let mut out = vec![msg(l10n, "cli-local-title", &[]), String::new()];
    let ifaces = s.interfaces.ok().map(Vec::as_slice).unwrap_or_default();
    let kind_of = |name: &str| {
        ifaces
            .iter()
            .find(|i| i.name == name)
            .map_or(InterfaceKind::Other, |i| i.kind)
    };

    // Default route and other active connections (A1).
    match &s.default_route {
        Section::Ok { value: Some(d) } => {
            let gateways = join(
                d.ipv4_gateways
                    .iter()
                    .map(ToString::to_string)
                    .chain(d.ipv6_gateways.iter().map(ToString::to_string)),
            );
            let iface = interface(l10n, &d.interface, d.kind);
            out.push(if gateways.is_empty() {
                msg(
                    l10n,
                    "cli-local-default-route-no-gateway",
                    &[("interface", iface)],
                )
            } else {
                msg(
                    l10n,
                    "cli-local-default-route",
                    &[("interface", iface), ("gateway", gateways)],
                )
            });
        }
        Section::Ok { value: None } => out.push(msg(l10n, "cli-local-no-default-route", &[])),
        other => out.extend(unavailable(l10n, other)),
    }
    for r in s.other_default_routes.ok().into_iter().flatten() {
        let (Some(name), local::routes::NextHop::Address(gw)) = (&r.interface, &r.next_hop) else {
            continue;
        };
        out.push(msg(
            l10n,
            "cli-local-other-route",
            &[
                ("interface", interface(l10n, name, kind_of(name))),
                ("gateway", gw.to_string()),
            ],
        ));
    }
    out.push(String::new());

    // Interfaces and link parameters (A1, A2).
    out.push(msg(l10n, "cli-local-interfaces", &[]));
    out.extend(unavailable(l10n, &s.interfaces));
    for i in ifaces.iter().filter(|i| shown(i)) {
        let name = interface(l10n, &i.name, i.kind);
        let id = if i.link_up() {
            "cli-local-interface-connected"
        } else {
            "cli-local-interface-no-link"
        };
        let mut line = msg(l10n, id, &[("interface", name)]);
        if i.link_up() {
            if let Some(bps) = i.link.transmit_bps {
                line.push_str(", ");
                line.push_str(&msg(
                    l10n,
                    "cli-local-link-speed",
                    &[("speed", (bps / 1_000_000).to_string())],
                ));
            }
            match i.link.duplex {
                Some(Duplex::Full) => {
                    line.push_str(", ");
                    line.push_str(&msg(l10n, "cli-local-duplex-full", &[]));
                }
                Some(Duplex::Half) => {
                    line.push_str(", ");
                    line.push_str(&msg(l10n, "cli-local-duplex-half", &[]));
                }
                None => {}
            }
        }
        out.push(format!("  {line}"));
        for a in &i.ipv4 {
            out.push(format!("    {}/{}", a.address, a.prefix_len));
        }
        for a in i.ipv6.iter().filter(|a| !a.link_local) {
            out.push(format!("    {}/{}", a.address, a.prefix_len));
        }
    }
    out.push(String::new());

    // DNS (A4).
    out.push(msg(l10n, "cli-local-dns", &[]));
    out.extend(unavailable(l10n, &s.dns));
    if let Some(dns) = s.dns.ok() {
        let mut any = false;
        if let Some(r) = dns
            .resolvers
            .iter()
            .find(|r| r.scope == ResolverScope::Default)
        {
            any = true;
            out.push(format!(
                "  {}",
                msg(
                    l10n,
                    "cli-local-dns-default",
                    &[("servers", join(&r.nameservers))]
                )
            ));
            if !r.search_domains.is_empty() {
                out.push(format!(
                    "  {}",
                    msg(
                        l10n,
                        "cli-local-dns-search",
                        &[("domains", join(&r.search_domains))]
                    )
                ));
            }
        }
        for r in dns.resolvers.iter().filter(|r| {
            r.scope == ResolverScope::Supplemental && !r.mdns && !r.nameservers.is_empty()
        }) {
            any = true;
            out.push(format!(
                "  {}",
                msg(
                    l10n,
                    "cli-local-dns-domain",
                    &[
                        ("domain", r.domain.clone().unwrap_or_default()),
                        ("servers", join(&r.nameservers)),
                    ],
                )
            ));
        }
        if !any {
            out.push(format!("  {}", msg(l10n, "cli-local-none", &[])));
        }
    }

    // Proxy and VPN (A5).
    out.push(msg(l10n, "cli-local-proxy", &[]));
    out.extend(unavailable(l10n, &s.proxy));
    if let Some(p) = s.proxy.ok() {
        if !p.any() {
            out.push(format!("  {}", msg(l10n, "cli-local-none", &[])));
        }
        for (protocol, server) in [("HTTP", &p.http), ("HTTPS", &p.https), ("SOCKS", &p.socks)] {
            if let Some(server) = server {
                let address = match server.port {
                    Some(port) => format!("{}:{port}", server.host),
                    None => server.host.clone(),
                };
                out.push(format!(
                    "  {}",
                    msg(
                        l10n,
                        "cli-local-proxy-server",
                        &[("protocol", protocol.to_owned()), ("server", address)],
                    )
                ));
            }
        }
        if let Some(url) = &p.pac_url {
            out.push(format!(
                "  {}",
                msg(l10n, "cli-local-proxy-pac", &[("url", url.clone())])
            ));
        }
        if p.auto_discovery {
            out.push(format!("  {}", msg(l10n, "cli-local-proxy-wpad", &[])));
        }
    }
    out.push(msg(l10n, "cli-local-vpn", &[]));
    out.extend(unavailable(l10n, &s.vpn));
    if let Some(v) = s.vpn.ok() {
        let services = v.services.ok().map(Vec::as_slice).unwrap_or_default();
        if v.tunnels.is_empty() && services.is_empty() {
            out.push(format!("  {}", msg(l10n, "cli-local-none", &[])));
        }
        for t in &v.tunnels {
            let id = if t.full_tunnel {
                "cli-local-vpn-full"
            } else {
                "cli-local-vpn-split"
            };
            out.push(format!(
                "  {}",
                msg(
                    l10n,
                    id,
                    &[
                        (
                            "interface",
                            interface(l10n, &t.interface, kind_of(&t.interface))
                        ),
                        ("addresses", join(&t.addresses)),
                    ],
                )
            ));
        }
        for service in services {
            out.push(format!(
                "  {}",
                msg(
                    l10n,
                    "cli-local-vpn-service",
                    &[
                        ("name", service.name.clone()),
                        ("status", service.status.clone()),
                    ],
                )
            ));
        }
    }

    // Routing table (A1): only the count in text.
    match &s.routes {
        Section::Ok { value } => {
            let mut fargs = FluentArgs::new();
            fargs.set("count", value.len());
            out.push(l10n.format("cli-local-routes", Some(&fargs)));
        }
        other => {
            out.push(msg(l10n, "cli-local-routes", &[("count", "–".into())]));
            out.extend(unavailable(l10n, other));
        }
    }
    out.push(String::new());

    // Counters (A3) of the interfaces shown above that are connected.
    out.push(msg(l10n, "cli-local-counters", &[]));
    out.extend(unavailable(l10n, &s.counters));
    let connected: Vec<&str> = ifaces
        .iter()
        .filter(|i| shown(i) && i.link_up())
        .map(|i| i.name.as_str())
        .collect();
    for c in s
        .counters
        .ok()
        .into_iter()
        .flatten()
        .filter(|c| connected.contains(&c.interface.as_str()))
    {
        let n = |v: Option<u64>| v.map_or_else(|| "–".to_owned(), |v| v.to_string());
        let name = interface(l10n, &c.interface, kind_of(&c.interface));
        let line = if c.rx_packets.is_some() {
            msg(
                l10n,
                "cli-local-counters-full",
                &[
                    ("interface", name),
                    ("rx_packets", n(c.rx_packets)),
                    ("rx_errors", n(c.rx_errors)),
                    ("rx_drops", n(c.rx_drops)),
                    ("tx_packets", n(c.tx_packets)),
                    ("tx_errors", n(c.tx_errors)),
                    ("tx_drops", n(c.tx_drops)),
                    ("collisions", n(c.collisions)),
                ],
            )
        } else {
            msg(
                l10n,
                "cli-local-counters-bytes",
                &[
                    ("interface", name),
                    ("rx_bytes", n(c.rx_bytes)),
                    ("tx_bytes", n(c.tx_bytes)),
                ],
            )
        };
        out.push(format!("  {line}"));
    }

    // UDP/TCP statistics (A7).
    out.push(msg(l10n, "cli-local-stack", &[]));
    out.extend(unavailable(l10n, &s.stack));
    if let Some(st) = s.stack.ok() {
        out.push(format!(
            "  {}",
            msg(
                l10n,
                "cli-local-stack-udp",
                &[
                    ("no_socket", st.udp.no_socket.to_string()),
                    ("full", st.udp.socket_buffer_full.to_string()),
                ],
            )
        ));
        let tcp = match &st.tcp {
            Some(tcp) => msg(
                l10n,
                "cli-local-stack-tcp",
                &[
                    ("sent", tcp.data_segments_sent.to_string()),
                    ("retransmitted", tcp.data_segments_retransmitted.to_string()),
                    ("timeouts", tcp.retransmit_timeouts.to_string()),
                ],
            ),
            None => msg(l10n, "cli-local-stack-tcp-hidden", &[]),
        };
        out.push(format!("  {tcp}"));
    }
    out.push(String::new());

    // Permissions (A10).
    let p = &s.permissions;
    out.push(msg(l10n, "cli-local-permissions", &[]));
    out.push(format!(
        "  {}",
        msg(
            l10n,
            "cli-local-permission-location",
            &[("state", state(l10n, p.location))]
        )
    ));
    let lan = if p.local_network.is_none() && p.local_network_state == PermissionState::Unknown {
        msg(l10n, "cli-permission-not-checked", &[])
    } else {
        state(l10n, p.local_network_state)
    };
    out.push(format!(
        "  {}",
        msg(
            l10n,
            "cli-local-permission-local-network",
            &[("state", lan)]
        )
    ));
    out.push(format!(
        "  {}",
        msg(
            l10n,
            "cli-local-permission-icmp",
            &[("state", state(l10n, p.icmp))]
        )
    ));
    if cfg!(target_os = "macos") && !p.in_app_bundle {
        out.push(format!("  {}", msg(l10n, "cli-local-permission-cli", &[])));
    }
    for notice in &p.notices {
        let id = notice.message_id();
        out.push(String::new());
        out.push(l10n.format(id, None));
        out.push(format!("  {}", l10n.format_attribute(id, "body", None)));
    }
    out
}

fn interface_ref(l10n: &Localizer, r: &InterfaceRef) -> String {
    interface(l10n, &r.name, r.kind)
}

/// One line per event. Only the kind of change and the interfaces are shown, no addresses.
pub fn render_event(l10n: &Localizer, event: &NetworkEvent) -> String {
    render_change(l10n, &event.change)
}

/// One change, without addresses (also used by `lagtrail scan` when a change stops a run).
pub(crate) fn render_change(l10n: &Localizer, change: &Change) -> String {
    match change {
        Change::PrimaryInterface {
            from: Some(from),
            to: Some(to),
        } => msg(
            l10n,
            "cli-event-primary-changed",
            &[
                ("from", interface_ref(l10n, from)),
                ("to", interface_ref(l10n, to)),
            ],
        ),
        Change::PrimaryInterface { to: Some(to), .. } => msg(
            l10n,
            "cli-event-primary-gained",
            &[("to", interface_ref(l10n, to))],
        ),
        Change::PrimaryInterface { to: None, .. } => msg(l10n, "cli-event-primary-lost", &[]),
        Change::Gateway { .. } => msg(l10n, "cli-event-gateway", &[]),
        Change::InterfaceUp { interface } => msg(
            l10n,
            "cli-event-interface-up",
            &[("interface", interface_ref(l10n, interface))],
        ),
        Change::InterfaceDown { interface } => msg(
            l10n,
            "cli-event-interface-down",
            &[("interface", interface_ref(l10n, interface))],
        ),
        Change::Addresses { interface, .. } => msg(
            l10n,
            "cli-event-addresses",
            &[("interface", interface_ref(l10n, interface))],
        ),
        Change::DnsServers { .. } => msg(l10n, "cli-event-dns", &[]),
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Runs the Local Network check if the policy says so, and prints the verdict.
fn maybe_check(l10n: &Localizer, args: Args, policy: &mut CheckPolicy, trigger: Trigger) {
    if !args.lan_check
        || !cfg!(target_os = "macos")
        || !policy.should_check(trigger, Instant::now())
    {
        return;
    }
    let check = local_network::check();
    policy.record(check.verdict, Instant::now());
    if args.json {
        let line = serde_json::json!({
            "at_unix_ms": now_unix_ms(),
            "change": "local-network-check",
            "verdict": check.verdict,
        });
        println!("{line}");
    } else {
        println!(
            "{}",
            msg(
                l10n,
                "cli-event-local-network",
                &[("state", state(l10n, check.verdict.permission_state()))],
            )
        );
    }
}

/// `--watch`: prints network changes until the process is stopped.
fn watch(l10n: &Localizer, args: Args) -> ExitCode {
    // Watching is monitoring: keep App Nap away (ADR 006).
    let _activity = Activity::begin("Lagtrail is watching for network changes", false);
    let watcher = match Watcher::start() {
        Ok(w) => w,
        Err(e) => {
            eprintln!(
                "{}",
                msg(l10n, "cli-local-failed", &[("error", e.to_string())])
            );
            return ExitCode::FAILURE;
        }
    };
    let source = match watcher.source() {
        TriggerSource::RouteSocket => "cli-watch-source-route-socket",
        TriggerSource::Polling => "cli-watch-source-polling",
    };
    eprintln!(
        "{}",
        msg(
            l10n,
            "cli-watch-started",
            &[("source", l10n.format(source, None))]
        )
    );
    let mut policy = CheckPolicy::new();
    maybe_check(l10n, args, &mut policy, Trigger::Startup);
    loop {
        let event = match watcher.recv_timeout(Duration::from_secs(1)) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => continue,
            // The watcher thread ended (its route socket failed): stop instead of spinning.
            Err(RecvTimeoutError::Disconnected) => {
                eprintln!(
                    "{}",
                    msg(
                        l10n,
                        "cli-local-failed",
                        &[("error", "network change watcher stopped".to_owned())]
                    )
                );
                return ExitCode::FAILURE;
            }
        };
        let mut path_changed = false;
        for event in std::iter::once(event).chain(watcher.try_iter()) {
            path_changed |= event.change.affects_path();
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string(&event).expect("event serializes")
                );
            } else {
                println!("{}", render_event(l10n, &event));
            }
        }
        if path_changed {
            maybe_check(l10n, args, &mut policy, Trigger::NetworkChanged);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lagtrail_i18n::Catalog;

    fn l10n(code: &str) -> Localizer {
        Localizer::new(&Catalog::builtin().unwrap(), code)
    }

    #[test]
    fn every_kind_and_state_has_text() {
        for code in ["en", "pl"] {
            let l = l10n(code);
            for k in [
                InterfaceKind::Ethernet,
                InterfaceKind::WiFi,
                InterfaceKind::Cellular,
                InterfaceKind::Tunnel,
                InterfaceKind::Ppp,
                InterfaceKind::Bridge,
                InterfaceKind::Loopback,
                InterfaceKind::PeerToPeer,
                InterfaceKind::Other,
            ] {
                assert!(!kind(&l, k).starts_with("cli-"), "{code} {k:?}");
            }
            for s in [
                PermissionState::Granted,
                PermissionState::Denied,
                PermissionState::NotDetermined,
                PermissionState::Restricted,
                PermissionState::ServiceDisabled,
                PermissionState::NotRequired,
                PermissionState::Unknown,
            ] {
                assert!(!state(&l, s).starts_with("cli-"), "{code} {s:?}");
            }
        }
    }

    #[test]
    fn events_render_without_addresses() {
        let wifi = InterfaceRef {
            name: "en0".into(),
            kind: InterfaceKind::WiFi,
        };
        let cable = InterfaceRef {
            name: "en8".into(),
            kind: InterfaceKind::Ethernet,
        };
        let events = [
            Change::PrimaryInterface {
                from: Some(wifi.clone()),
                to: Some(cable.clone()),
            },
            Change::PrimaryInterface {
                from: None,
                to: Some(cable.clone()),
            },
            Change::PrimaryInterface {
                from: Some(wifi.clone()),
                to: None,
            },
            Change::Gateway {
                from: vec!["192.0.2.1".parse().unwrap()],
                to: vec!["198.51.100.1".parse().unwrap()],
            },
            Change::InterfaceUp {
                interface: cable.clone(),
            },
            Change::InterfaceDown {
                interface: wifi.clone(),
            },
            Change::Addresses {
                interface: wifi.clone(),
                added: vec!["192.0.2.10".parse().unwrap()],
                removed: vec![],
            },
            Change::DnsServers {
                from: vec![],
                to: vec!["192.0.2.53".parse().unwrap()],
            },
        ];
        for code in ["en", "pl"] {
            let l = l10n(code);
            for change in &events {
                let line = render_event(
                    &l,
                    &NetworkEvent {
                        at_unix_ms: 0,
                        change: change.clone(),
                    },
                );
                assert!(!line.contains("cli-"), "{code}: {line}");
                assert!(!line.contains("192.0.2."), "{code}: {line}");
            }
        }
        let line = render_event(
            &l10n("en"),
            &NetworkEvent {
                at_unix_ms: 0,
                change: events[0].clone(),
            },
        );
        assert_eq!(
            line,
            "The connection moved from en0 (Wi-Fi) to en8 (Ethernet)."
        );
    }

    #[test]
    fn renders_a_real_snapshot_in_both_languages() {
        // Content is never asserted: it is this machine's network. Only that every message
        // resolved.
        let snapshot = local::snapshot(local::Options {
            local_network_check: false,
        });
        for code in ["en", "pl"] {
            for line in render(&l10n(code), &snapshot) {
                assert!(!line.contains("cli-"), "{code}: unresolved message");
                assert!(!line.contains("permissions-"), "{code}: unresolved notice");
            }
        }
    }
}
