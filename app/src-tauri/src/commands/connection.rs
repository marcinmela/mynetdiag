//! Commands of the Connection tab (`app/ui/src/tabs/connection/`; ADR 016).
//!
//! - `connection_read`: the local connection (ADR 010) and the network fingerprint (ADR 013).
//!   Reading it sends nothing: the snapshot is taken **without** the Local Network check (that
//!   check sends LAN packets, ADR 010 §5), whose last verdict comes from the app's
//!   [`Permissions`](crate::permissions::Permissions) instead. The public address, its AS and
//!   the first public hop are taken from the newest stored scan made on the same network; the
//!   tab never runs the lookups itself.
//! - `connection_networks`, `connection_name_network`, `connection_rename_network`: networks
//!   the user has named, in the `network` table, recognized with `lagtrail_core::network`.
//!
//! The Overview tab reads the same current state ([`read_current`]).

use std::net::IpAddr;
use std::time::SystemTime;

use lagtrail_core::fingerprint::{Fingerprint, LocalFingerprint, PublicFingerprint};
use lagtrail_core::network;
use lagtrail_platform::local::{self, LocalSnapshot};
use lagtrail_store::{NetworkId, NetworkRow, RunId, Store};
use serde::Serialize;
use tauri::State;

use super::{CommandError, CommandResult};
use crate::scan::persist::unix_ms;
use crate::state::AppState;

/// How many stored runs are searched for the current network's public part.
const RUNS_SEARCHED: u32 = 50;
/// The longest network name kept, in characters.
pub const MAX_LABEL_CHARS: usize = 64;

/// The scan a public part was measured in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Measured {
    pub run_id: RunId,
    /// Unix milliseconds.
    pub at: i64,
}

/// A stored network, as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkView {
    pub id: NetworkId,
    pub label: Option<String>,
    /// Unix milliseconds.
    pub first_seen: i64,
    pub gateway: Option<IpAddr>,
    pub asn: Option<u32>,
    pub as_name: Option<String>,
}

impl NetworkView {
    fn new(row: &NetworkRow, fingerprint: Option<&Fingerprint>) -> NetworkView {
        let origin = fingerprint.and_then(|f| f.public.origin.value());
        NetworkView {
            id: row.id,
            label: row.label.clone(),
            first_seen: row.first_seen,
            gateway: fingerprint.and_then(|f| f.local.gateway()),
            asn: origin.map(|o| o.asn),
            as_name: origin.and_then(|o| o.name.clone()),
        }
    }
}

/// The current connection, read now.
pub struct Current {
    pub snapshot: LocalSnapshot,
    /// The local part read now; the public part from [`Current::public_measured`].
    pub fingerprint: Fingerprint,
    pub public_measured: Option<Measured>,
    /// The stored network it is, if any.
    pub network: Option<NetworkView>,
}

/// What `connection_read` returns. `snapshot` and `fingerprint` keep the JSON of
/// `lagtrail local --json` and `lagtrail scan --json` (snake_case keys).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionView {
    pub snapshot: LocalSnapshot,
    pub fingerprint: Fingerprint,
    pub public_measured: Option<Measured>,
    pub network: Option<NetworkView>,
    /// The network has a gateway, so it can be recognized and named.
    pub recognizable: bool,
}

/// Reads the local connection without sending anything (blocking, tens of milliseconds).
fn read_local() -> (LocalSnapshot, LocalFingerprint) {
    let snapshot = local::snapshot(local::Options {
        local_network_check: false,
    });
    let dhcp = match snapshot.default_route.ok().and_then(Option::as_ref) {
        Some(route) => local::dhcp::server(&route.interface),
        None => local::Section::Ok { value: None },
    };
    let mut fingerprint = LocalFingerprint::from_snapshot(&snapshot, &dhcp);
    fingerprint.add_wifi(lagtrail_core::wifi::read().connection());
    (snapshot, fingerprint)
}

fn parse_fingerprint(json: &str) -> Option<Fingerprint> {
    serde_json::from_str::<Option<Fingerprint>>(json)
        .ok()
        .flatten()
}

/// The fingerprint of `local` with the public part of the newest stored scan made on the same
/// network, and the stored network it matches.
pub fn identify(
    store: &Store,
    local: LocalFingerprint,
) -> lagtrail_store::Result<(Fingerprint, Option<Measured>, Option<NetworkView>)> {
    let mut fingerprint = Fingerprint {
        local,
        public: PublicFingerprint::default(),
    };
    let mut measured = None;
    for run in store.run_fingerprints(RUNS_SEARCHED)? {
        if let Some(stored) = parse_fingerprint(&run.fingerprint)
            && network::same_network(&fingerprint, &stored)
        {
            fingerprint.public = stored.public;
            measured = Some(Measured {
                run_id: run.run_id,
                at: run.started,
            });
            break;
        }
    }
    let network = matching_network(store, &fingerprint)?.map(|(row, stored)| {
        let merged = network::merge(&stored, &fingerprint);
        NetworkView::new(&row, Some(&merged))
    });
    Ok((fingerprint, measured, network))
}

/// The stored network `fingerprint` belongs to, with its stored fingerprint.
fn matching_network(
    store: &Store,
    fingerprint: &Fingerprint,
) -> lagtrail_store::Result<Option<(NetworkRow, Fingerprint)>> {
    let rows: Vec<(NetworkRow, Fingerprint)> = store
        .networks()?
        .into_iter()
        .filter_map(|row| {
            let stored = parse_fingerprint(&row.fingerprint)?;
            Some((row, stored))
        })
        .collect();
    let best = network::best_match(
        fingerprint,
        rows.iter().enumerate().map(|(i, (_, stored))| (i, stored)),
    );
    Ok(best.map(|i| rows[i].clone()))
}

/// Gives the network of `fingerprint` the name `label`, recording the network if it is new.
pub fn name_network(
    store: &mut Store,
    fingerprint: &Fingerprint,
    label: &str,
    now: i64,
) -> lagtrail_store::Result<Option<NetworkView>> {
    if gateway(fingerprint).is_none() {
        return Ok(None);
    }
    let label = clean_label(label);
    let (id, kept) = match matching_network(store, fingerprint)? {
        Some((row, stored)) => {
            let merged = network::merge(&stored, fingerprint);
            store.set_network_label(row.id, Some(&label))?;
            store.set_network_fingerprint(row.id, &to_json(&merged))?;
            (row.id, merged)
        }
        None => (
            store.add_network(Some(&label), &to_json(fingerprint), now)?,
            fingerprint.clone(),
        ),
    };
    Ok(store
        .network(id)?
        .map(|row| NetworkView::new(&row, Some(&kept))))
}

/// The gateway that identifies the network (`None`: it cannot be recognized).
pub fn gateway(f: &Fingerprint) -> Option<IpAddr> {
    f.local.gateway()
}

fn to_json(fingerprint: &Fingerprint) -> String {
    serde_json::to_string(fingerprint).expect("a fingerprint serializes")
}

/// Trimmed and at most [`MAX_LABEL_CHARS`] characters.
fn clean_label(label: &str) -> String {
    label.trim().chars().take(MAX_LABEL_CHARS).collect()
}

/// Reads the current connection and recognizes its network (for this tab and Overview).
pub async fn read_current(state: &AppState) -> CommandResult<Current> {
    let (snapshot, mut local) = tauri::async_runtime::spawn_blocking(read_local)
        .await
        .map_err(|e| CommandError::with_detail("not-supported", e))?;
    // The snapshot skipped the Local Network check; use the session's last verdict.
    if let Some(status) = state.permissions.local_network() {
        local.local_network = status.state;
    }
    let (fingerprint, public_measured, network) = identify(&state.db.lock(), local)
        .map_err(|e| CommandError::with_detail("storage-failed", e))?;
    Ok(Current {
        snapshot,
        fingerprint,
        public_measured,
        network,
    })
}

/// The local connection and the network fingerprint. Sends nothing.
#[tauri::command]
pub async fn connection_read(state: State<'_, AppState>) -> CommandResult<ConnectionView> {
    let current = read_current(&state).await?;
    Ok(ConnectionView {
        recognizable: gateway(&current.fingerprint).is_some(),
        snapshot: current.snapshot,
        fingerprint: current.fingerprint,
        public_measured: current.public_measured,
        network: current.network,
    })
}

/// Every stored network, oldest first.
#[tauri::command]
pub fn connection_networks(state: State<'_, AppState>) -> CommandResult<Vec<NetworkView>> {
    let rows = state
        .db
        .lock()
        .networks()
        .map_err(|e| CommandError::with_detail("storage-failed", e))?;
    Ok(rows
        .iter()
        .map(|row| NetworkView::new(row, parse_fingerprint(&row.fingerprint).as_ref()))
        .collect())
}

/// Names the network the computer is on now. Fails with `not-supported` when it has no
/// gateway (offline, or a tunnel without a next hop) and so cannot be recognized.
#[tauri::command]
pub async fn connection_name_network(
    state: State<'_, AppState>,
    label: String,
) -> CommandResult<NetworkView> {
    let current = read_current(&state).await?;
    let now = unix_ms(SystemTime::now());
    name_network(&mut state.db.lock(), &current.fingerprint, &label, now)
        .map_err(|e| CommandError::with_detail("storage-failed", e))?
        .ok_or_else(|| CommandError::new("not-supported"))
}

/// Renames a stored network; an empty name removes it. `false` if there is no such network.
#[tauri::command]
pub fn connection_rename_network(
    state: State<'_, AppState>,
    id: NetworkId,
    label: String,
) -> CommandResult<bool> {
    state
        .db
        .lock()
        .set_network_label(id, Some(&clean_label(&label)))
        .map_err(|e| CommandError::with_detail("storage-failed", e))
}

#[cfg(test)]
mod tests {
    use lagtrail_core::fingerprint::{Dhcp, Lookup};
    use lagtrail_platform::local::events::InterfaceRef;
    use lagtrail_platform::local::interfaces::InterfaceKind;
    use lagtrail_platform::permissions::PermissionState;
    use lagtrail_store::{FinishedRun, NewRun, ResultRow};

    use super::*;

    // Synthetic values only (ADR 007).
    fn local(kind: InterfaceKind, mac: Option<&str>) -> LocalFingerprint {
        LocalFingerprint {
            interface: Some(InterfaceRef {
                name: "en0".into(),
                kind,
            }),
            gateways: vec!["192.168.50.1".parse().unwrap()],
            gateway_mac: mac.map(Into::into),
            dhcp: Dhcp::Unknown,
            dns_servers: vec!["192.0.2.1".into()],
            vpn: None,
            proxy: None,
            local_network: PermissionState::Unknown,
            ssids: Vec::new(),
            bssid: None,
        }
    }

    /// The S10 fixture's fingerprint: 192.168.50.1, AS 64500.
    fn fixture_fingerprint() -> Fingerprint {
        let json = include_str!("../../../../fixtures/original-session.json");
        let report: serde_json::Value = serde_json::from_str(json).unwrap();
        serde_json::from_value(report["fingerprint"].clone()).unwrap()
    }

    fn store_run(store: &mut Store, started: i64, fingerprint: &Fingerprint) -> RunId {
        let id = store
            .start_run(&NewRun {
                suite: "quick_scan",
                started,
                label: None,
            })
            .unwrap();
        store
            .finish_run(
                id,
                &FinishedRun {
                    started,
                    outcome: "{\"outcome\":\"completed\"}".into(),
                    finished: started,
                    duration_ms: 0,
                    watchdog_overruns: None,
                    results: vec![ResultRow {
                        test_id: "fingerprint".into(),
                        data: to_json(fingerprint),
                    }],
                    findings: Vec::new(),
                },
            )
            .unwrap();
        id
    }

    #[test]
    fn the_public_part_comes_from_the_newest_scan_on_this_network() {
        let mut store = Store::open_in_memory().unwrap();
        let on_this = fixture_fingerprint();
        let mut elsewhere = fixture_fingerprint();
        let e = &mut elsewhere;
        e.local.gateways = vec!["10.44.0.1".parse().unwrap()];
        let run = store_run(&mut store, 1_000, &on_this);
        store_run(&mut store, 2_000, &elsewhere);

        // Cable now, Wi-Fi in the scan, MAC not visible now: still the same network.
        let (fingerprint, measured, network) =
            identify(&store, local(InterfaceKind::Ethernet, None)).unwrap();
        assert_eq!(
            measured,
            Some(Measured {
                run_id: run,
                at: 1_000
            })
        );
        let f = fingerprint;
        assert_eq!(f.public, on_this.public);
        assert_eq!(f.local.interface.unwrap().kind, InterfaceKind::Ethernet);
        assert_eq!(network, None, "not named yet");

        let mut offline = local(InterfaceKind::Ethernet, None);
        offline.gateways.clear();
        let (fingerprint, measured, _) = identify(&store, offline).unwrap();
        assert_eq!(measured, None);
        assert_eq!(fingerprint.public.origin, Lookup::Skipped);
    }

    #[test]
    fn naming_records_the_network_once_and_recognizes_it_later() {
        let mut store = Store::open_in_memory().unwrap();
        store_run(&mut store, 1_000, &fixture_fingerprint());
        let (wifi, _, _) = identify(
            &store,
            local(InterfaceKind::WiFi, Some("00:00:5e:00:53:01")),
        )
        .unwrap();

        let home = name_network(&mut store, &wifi, "  Home  ", 5_000)
            .unwrap()
            .unwrap();
        assert_eq!(home.label.as_deref(), Some("Home"));
        assert_eq!(home.first_seen, 5_000);
        assert_eq!(home.gateway, Some("192.168.50.1".parse().unwrap()));
        assert_eq!(home.asn, Some(64500));
        assert_eq!(home.as_name.as_deref(), Some("ExampleNet"));

        // Seen again over cable without the MAC: the same row, renamed, MAC kept.
        let (cable, _, network) = identify(&store, local(InterfaceKind::Ethernet, None)).unwrap();
        assert_eq!(network.as_ref().map(|n| n.id), Some(home.id));
        let renamed = name_network(&mut store, &cable, "Flat", 6_000)
            .unwrap()
            .unwrap();
        assert_eq!(renamed.id, home.id);
        assert_eq!(renamed.label.as_deref(), Some("Flat"));
        assert_eq!(renamed.first_seen, 5_000);
        let rows = store.networks().unwrap();
        assert_eq!(rows.len(), 1);
        let kept = parse_fingerprint(&rows[0].fingerprint).unwrap();
        let Fingerprint { local: k, .. } = kept;
        assert_eq!(k.gateway_mac.as_deref(), Some("00:00:5e:00:53:01"));

        // A router with another MAC behind the same address is another network.
        let (other, _, network) = identify(
            &store,
            local(InterfaceKind::WiFi, Some("00:00:5e:00:53:02")),
        )
        .unwrap();
        assert_eq!(network, None);
        let office = name_network(&mut store, &other, "Office", 7_000)
            .unwrap()
            .unwrap();
        assert_ne!(office.id, home.id);
        assert_eq!(store.networks().unwrap().len(), 2);
    }

    #[test]
    fn a_network_without_a_gateway_cannot_be_named() {
        let mut store = Store::open_in_memory().unwrap();
        let mut offline = local(InterfaceKind::WiFi, None);
        offline.gateways.clear();
        let fingerprint = Fingerprint {
            local: offline,
            public: PublicFingerprint::default(),
        };
        assert_eq!(
            name_network(&mut store, &fingerprint, "Home", 0).unwrap(),
            None
        );
        assert!(store.networks().unwrap().is_empty());
    }

    #[test]
    fn labels_are_trimmed_and_limited() {
        assert_eq!(clean_label("  Home "), "Home");
        let long = "ż".repeat(MAX_LABEL_CHARS + 10);
        assert_eq!(clean_label(&long).chars().count(), MAX_LABEL_CHARS);
    }
}
