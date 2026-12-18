//! Network change events (DESIGN §7 G, §10.3; S08 aborts a run on them, S15 pauses monitors).
//!
//! An event is the difference between two [`NetworkState`] readings, computed by the pure
//! [`diff`]. A trigger decides when to read again:
//!
//! - **macOS:** the `PF_ROUTE` socket. Link, address and route changes arrive as routing
//!   messages; ARP/NDP churn is filtered out ([`super::rtmsg::is_relevant_event`]). The burst
//!   that one change causes is debounced, and the state is also re-read every
//!   [`SAFETY_INTERVAL`] in case a change (such as DNS alone) sends no routing message.
//! - **Windows and Linux:** polling `netdev` every [`POLL_INTERVAL`] (S23 and S24 can switch to
//!   `NotifyIpInterfaceChange` and netlink).
//!
//! Switching between Wi-Fi and cable while both stay connected changes no link state, only the
//! default route, so the state includes the primary interface and the gateway.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use super::interfaces::{self, InterfaceKind};

/// Polling period where there is no change notification (Windows, Linux).
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// macOS: re-read the state at least this often even without a routing message.
pub const SAFETY_INTERVAL: Duration = Duration::from_secs(10);
/// A burst of routing messages ends after this much quiet...
pub const DEBOUNCE_QUIET: Duration = Duration::from_millis(400);
/// ...or at the latest after this long.
pub const DEBOUNCE_MAX: Duration = Duration::from_secs(3);

/// An interface named with its kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InterfaceRef {
    pub name: String,
    pub kind: InterfaceKind,
}

/// State of one tracked interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterfaceState {
    pub kind: InterfaceKind,
    pub link_up: bool,
    /// Addresses other than IPv6 link-local.
    pub addresses: BTreeSet<IpAddr>,
}

/// What [`diff`] compares.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NetworkState {
    /// Interface of the default route.
    pub primary: Option<InterfaceRef>,
    pub gateways: Vec<IpAddr>,
    /// Relevant interfaces ([`super::interfaces::Interface::is_relevant`]); loopback, idle ports
    /// and peer-to-peer links are left out because they change without affecting the connection.
    pub interfaces: BTreeMap<String, InterfaceState>,
    /// DNS servers `netdev` reports for the default interface.
    pub dns_servers: Vec<IpAddr>,
}

impl NetworkState {
    /// Reads the current state (`netdev`, every OS).
    pub fn read() -> Self {
        let (ifaces, default, raw) = interfaces::read();
        // An interface that stops being relevant (link lost, address gone) drops out of the map,
        // which `diff` reports as "down".
        let tracked = ifaces
            .iter()
            .filter(|i| i.is_relevant())
            .map(|i| {
                let addresses = i
                    .ipv4
                    .iter()
                    .map(|a| IpAddr::V4(a.address))
                    .chain(
                        i.ipv6
                            .iter()
                            .filter(|a| !a.link_local)
                            .map(|a| IpAddr::V6(a.address)),
                    )
                    .collect();
                (
                    i.name.clone(),
                    InterfaceState {
                        kind: i.kind,
                        link_up: i.link_up(),
                        addresses,
                    },
                )
            })
            .collect();
        NetworkState {
            primary: default.as_ref().map(|d| InterfaceRef {
                name: d.interface.clone(),
                kind: d.kind,
            }),
            gateways: default
                .as_ref()
                .map(|d| {
                    d.ipv4_gateways
                        .iter()
                        .copied()
                        .map(IpAddr::V4)
                        .chain(d.ipv6_gateways.iter().copied().map(IpAddr::V6))
                        .collect()
                })
                .unwrap_or_default(),
            interfaces: tracked,
            dns_servers: raw
                .iter()
                .find(|i| i.default)
                .map(|i| i.dns_servers.clone())
                .unwrap_or_default(),
        }
    }
}

/// One change of the connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "change")]
pub enum Change {
    /// The default route moved to another interface, appeared or disappeared.
    PrimaryInterface {
        from: Option<InterfaceRef>,
        to: Option<InterfaceRef>,
    },
    /// Same primary interface, different gateway.
    Gateway {
        from: Vec<IpAddr>,
        to: Vec<IpAddr>,
    },
    /// A tracked interface got a working link (or appeared with one).
    InterfaceUp {
        interface: InterfaceRef,
    },
    /// A tracked interface lost its link (or disappeared).
    InterfaceDown {
        interface: InterfaceRef,
    },
    Addresses {
        interface: InterfaceRef,
        added: Vec<IpAddr>,
        removed: Vec<IpAddr>,
    },
    DnsServers {
        from: Vec<IpAddr>,
        to: Vec<IpAddr>,
    },
}

impl Change {
    /// The change may mean a different network: fingerprints, the Local Network verdict and
    /// running measurements are no longer valid (S08, S15).
    pub fn affects_path(&self) -> bool {
        matches!(
            self,
            Change::PrimaryInterface { .. } | Change::Gateway { .. }
        )
    }
}

/// A change with the wall-clock time it was noticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkEvent {
    pub at_unix_ms: u64,
    #[serde(flatten)]
    pub change: Change,
}

/// The changes from `old` to `new`, most important first.
pub fn diff(old: &NetworkState, new: &NetworkState) -> Vec<Change> {
    let mut changes = Vec::new();
    if old.primary != new.primary {
        changes.push(Change::PrimaryInterface {
            from: old.primary.clone(),
            to: new.primary.clone(),
        });
    } else if old.gateways != new.gateways {
        changes.push(Change::Gateway {
            from: old.gateways.clone(),
            to: new.gateways.clone(),
        });
    }
    let names: BTreeSet<&String> = old.interfaces.keys().chain(new.interfaces.keys()).collect();
    for name in names {
        let (before, after) = (old.interfaces.get(name), new.interfaces.get(name));
        let Some(kind) = after.or(before).map(|s| s.kind) else {
            continue;
        };
        let interface = InterfaceRef {
            name: name.clone(),
            kind,
        };
        let was_running = before.is_some_and(|s| s.link_up);
        let is_running = after.is_some_and(|s| s.link_up);
        if is_running && !was_running {
            changes.push(Change::InterfaceUp {
                interface: interface.clone(),
            });
        } else if was_running && !is_running {
            changes.push(Change::InterfaceDown {
                interface: interface.clone(),
            });
        }
        let empty = BTreeSet::new();
        let a = before.map_or(&empty, |s| &s.addresses);
        let b = after.map_or(&empty, |s| &s.addresses);
        if a != b {
            changes.push(Change::Addresses {
                interface,
                added: b.difference(a).copied().collect(),
                removed: a.difference(b).copied().collect(),
            });
        }
    }
    if old.dns_servers != new.dns_servers {
        changes.push(Change::DnsServers {
            from: old.dns_servers.clone(),
            to: new.dns_servers.clone(),
        });
    }
    changes
}

/// What tells the watcher to look again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TriggerSource {
    /// macOS `PF_ROUTE` socket.
    RouteSocket,
    /// Polling every [`POLL_INTERVAL`].
    Polling,
}

/// Watches for network changes on a background thread. Dropping it stops the thread.
pub struct Watcher {
    events: Receiver<NetworkEvent>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    source: TriggerSource,
}

impl Watcher {
    /// Starts watching. The first state is read before this returns, so a change right after
    /// it is reported.
    pub fn start() -> std::io::Result<Watcher> {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, events) = mpsc::channel();
        let mut trigger = Trigger::open()?;
        let source = trigger.source();
        let initial = NetworkState::read();
        let thread_stop = stop.clone();
        let thread = std::thread::Builder::new()
            .name("network-events".into())
            .spawn(move || {
                let mut state = initial;
                while trigger.wait(&thread_stop) {
                    let next = NetworkState::read();
                    let at_unix_ms = SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis() as u64);
                    for change in diff(&state, &next) {
                        if tx.send(NetworkEvent { at_unix_ms, change }).is_err() {
                            return;
                        }
                    }
                    state = next;
                }
            })?;
        Ok(Watcher {
            events,
            stop,
            thread: Some(thread),
            source,
        })
    }

    pub fn source(&self) -> TriggerSource {
        self.source
    }

    /// Waits up to `timeout` for the next event.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<NetworkEvent, RecvTimeoutError> {
        self.events.recv_timeout(timeout)
    }

    /// Events already waiting, without blocking.
    pub fn try_iter(&self) -> impl Iterator<Item = NetworkEvent> + '_ {
        self.events.try_iter()
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// How often the stop flag is checked while waiting.
const STOP_CHECK: Duration = Duration::from_millis(200);

#[cfg(target_os = "macos")]
struct Trigger {
    socket: super::macos::RouteSocket,
    buf: Vec<u8>,
}

#[cfg(target_os = "macos")]
impl Trigger {
    fn open() -> std::io::Result<Self> {
        Ok(Trigger {
            socket: super::macos::RouteSocket::open(STOP_CHECK)?,
            buf: vec![0; 8192],
        })
    }

    fn source(&self) -> TriggerSource {
        TriggerSource::RouteSocket
    }

    /// Blocks until a relevant routing message burst has settled or [`SAFETY_INTERVAL`] passed.
    /// `false` when stopped or the socket failed.
    fn wait(&mut self, stop: &AtomicBool) -> bool {
        let started = Instant::now();
        let mut first: Option<Instant> = None;
        let mut last = Instant::now();
        loop {
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            match first {
                Some(f) if last.elapsed() >= DEBOUNCE_QUIET || f.elapsed() >= DEBOUNCE_MAX => {
                    return true;
                }
                None if started.elapsed() >= SAFETY_INTERVAL => return true,
                _ => {}
            }
            match self.socket.recv(&mut self.buf) {
                Ok(Some(msg)) => {
                    if super::rtmsg::is_relevant_event(msg) {
                        last = Instant::now();
                        first.get_or_insert(last);
                    }
                }
                Ok(None) => {}
                Err(_) => return false,
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
struct Trigger;

#[cfg(not(target_os = "macos"))]
impl Trigger {
    fn open() -> std::io::Result<Self> {
        Ok(Trigger)
    }

    fn source(&self) -> TriggerSource {
        TriggerSource::Polling
    }

    fn wait(&mut self, stop: &AtomicBool) -> bool {
        let started = Instant::now();
        while started.elapsed() < POLL_INTERVAL {
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            std::thread::sleep(STOP_CHECK);
        }
        !stop.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn iface(kind: InterfaceKind, link_up: bool, addrs: &[&str]) -> InterfaceState {
        InterfaceState {
            kind,
            link_up,
            addresses: addrs.iter().map(|a| ip(a)).collect(),
        }
    }

    fn primary(name: &str, kind: InterfaceKind) -> Option<InterfaceRef> {
        Some(InterfaceRef {
            name: name.into(),
            kind,
        })
    }

    /// Wi-Fi and cable both connected; only the default route changes.
    fn both_connected(primary_name: &str) -> NetworkState {
        let kind = if primary_name == "en0" {
            InterfaceKind::WiFi
        } else {
            InterfaceKind::Ethernet
        };
        NetworkState {
            primary: primary(primary_name, kind),
            gateways: vec![ip("192.0.2.1")],
            interfaces: BTreeMap::from([
                (
                    "en0".into(),
                    iface(InterfaceKind::WiFi, true, &["192.0.2.10"]),
                ),
                (
                    "en8".into(),
                    iface(InterfaceKind::Ethernet, true, &["192.0.2.11"]),
                ),
            ]),
            dns_servers: vec![ip("192.0.2.53")],
        }
    }

    #[test]
    fn no_change_no_event() {
        let s = both_connected("en0");
        assert!(diff(&s, &s).is_empty());
        assert!(diff(&NetworkState::default(), &NetworkState::default()).is_empty());
    }

    #[test]
    fn wifi_to_cable_with_both_links_up() {
        let changes = diff(&both_connected("en0"), &both_connected("en8"));
        assert_eq!(
            changes,
            [Change::PrimaryInterface {
                from: primary("en0", InterfaceKind::WiFi),
                to: primary("en8", InterfaceKind::Ethernet),
            }]
        );
        assert!(changes[0].affects_path());
    }

    #[test]
    fn wifi_off_cable_takes_over() {
        let before = both_connected("en0");
        let mut after = both_connected("en8");
        after
            .interfaces
            .insert("en0".into(), iface(InterfaceKind::WiFi, false, &[]));
        let changes = diff(&before, &after);
        assert_eq!(changes.len(), 3, "{changes:?}");
        assert!(matches!(changes[0], Change::PrimaryInterface { .. }));
        assert_eq!(
            changes[1],
            Change::InterfaceDown {
                interface: InterfaceRef {
                    name: "en0".into(),
                    kind: InterfaceKind::WiFi
                }
            }
        );
        assert_eq!(
            changes[2],
            Change::Addresses {
                interface: InterfaceRef {
                    name: "en0".into(),
                    kind: InterfaceKind::WiFi
                },
                added: vec![],
                removed: vec![ip("192.0.2.10")],
            }
        );
    }

    #[test]
    fn disconnect_and_gateway_and_dns() {
        let before = both_connected("en0");
        let offline = NetworkState::default();
        let changes = diff(&before, &offline);
        assert_eq!(
            changes[0],
            Change::PrimaryInterface {
                from: primary("en0", InterfaceKind::WiFi),
                to: None
            }
        );
        // Interfaces that vanish are reported down.
        assert!(
            changes.iter().any(
                |c| matches!(c, Change::InterfaceDown { interface } if interface.name == "en8")
            )
        );

        let mut other_gateway = before.clone();
        other_gateway.gateways = vec![ip("198.51.100.1")];
        other_gateway.dns_servers = vec![ip("198.51.100.53")];
        let changes = diff(&before, &other_gateway);
        assert_eq!(
            changes,
            [
                Change::Gateway {
                    from: vec![ip("192.0.2.1")],
                    to: vec![ip("198.51.100.1")]
                },
                Change::DnsServers {
                    from: vec![ip("192.0.2.53")],
                    to: vec![ip("198.51.100.53")]
                }
            ]
        );
        assert!(!changes[1].affects_path());
    }

    #[test]
    fn vpn_comes_up() {
        let before = both_connected("en0");
        let mut after = before.clone();
        after.interfaces.insert(
            "utun4".into(),
            iface(InterfaceKind::Tunnel, true, &["198.51.100.10"]),
        );
        let changes = diff(&before, &after);
        assert_eq!(changes.len(), 2);
        assert!(
            matches!(&changes[0], Change::InterfaceUp { interface } if interface.kind == InterfaceKind::Tunnel)
        );
        assert!(
            matches!(&changes[1], Change::Addresses { added, .. } if added == &[ip("198.51.100.10")])
        );
    }

    #[test]
    fn event_json_shape() {
        let event = NetworkEvent {
            at_unix_ms: 1,
            change: Change::PrimaryInterface {
                from: primary("en0", InterfaceKind::WiFi),
                to: primary("en8", InterfaceKind::Ethernet),
            },
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["change"], "primary-interface");
        assert_eq!(json["from"]["kind"], "wifi");
        assert_eq!(json["to"]["kind"], "ethernet");
        assert_eq!(json["at_unix_ms"], 1);
    }

    #[test]
    fn watcher_starts_and_stops_quickly() {
        let watcher = Watcher::start().unwrap();
        let _ = watcher.recv_timeout(Duration::from_millis(100));
        let started = Instant::now();
        drop(watcher);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn reads_state_without_panicking() {
        let s = NetworkState::read();
        assert!(diff(&s, &s).is_empty());
    }
}
