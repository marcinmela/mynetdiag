//! Which network the monitors measure on (DESIGN §10.2 "samples get a new `network_id`"; ADR 019,
//! decision 7).
//!
//! A network is recognized by comparing fingerprints, with the rule S12 set for naming networks
//! (ADR 016 §1), so a network the user named is the one its samples point to:
//!
//! - the gateway address must be the same (no gateway: no network);
//! - the interface does not count: cable and Wi-Fi to one router are one network (DESIGN §9.2);
//! - the gateway MAC, the DHCP server and the origin AS must agree when both sides know them; a
//!   value missing on one side (the macOS neighbor table often hides the MAC, ADR 005) neither
//!   confirms nor contradicts;
//! - DNS, proxy, VPN and the public address do not count.
//!
//! Of the stored networks that match, the one with the most agreeing values wins (the oldest on
//! a tie). No match: a new row. A match: its fingerprint is merged (values known before stay)
//! and `last_seen` moves on.
//!
//! The rule itself is [`crate::network`] (S12, ADR 016); this module applies it to the stored
//! networks.

use lagtrail_store::{NetworkId, Store};

use super::scheduler::NetworkContext;
use crate::fingerprint::{Fingerprint, LocalFingerprint, PublicFingerprint};
use crate::network::{best_match, merge};

/// The id of the network `local` describes: the best stored match (updated) or a new row.
/// `None` when offline (no gateway).
pub fn resolve(
    store: &Store,
    local: &LocalFingerprint,
    now: i64,
) -> lagtrail_store::Result<Option<NetworkId>> {
    let current = Fingerprint {
        local: local.clone(),
        public: PublicFingerprint::default(),
    };
    if local.gateway().is_none() {
        return Ok(None);
    }
    let stored: Vec<(NetworkId, Fingerprint)> = store
        .network_fingerprints()?
        .into_iter()
        .filter_map(|(id, json)| Some((id, serde_json::from_str(&json).ok()?)))
        .collect();
    let json = |f: &Fingerprint| serde_json::to_string(f).expect("a fingerprint serializes");
    match best_match(&current, stored.iter().map(|(id, f)| (*id, f))) {
        Some(id) => {
            let old = &stored.iter().find(|(i, _)| *i == id).expect("matched").1;
            store.network_seen(id, &json(&merge(old, &current)), now)?;
            Ok(Some(id))
        }
        None => Ok(Some(store.insert_seen_network(&json(&current), now)?)),
    }
}

/// The context for the scheduler.
pub fn context(
    local: &LocalFingerprint,
    network_id: Option<NetworkId>,
    metered: bool,
) -> NetworkContext {
    NetworkContext {
        network_id,
        gateway: local.gateway(),
        dns: local.dns_addresses(),
        online: local.gateway().is_some(),
        metered,
    }
}

#[cfg(test)]
mod tests {
    use lagtrail_platform::local::interfaces::InterfaceKind;
    use lagtrail_platform::permissions::PermissionState;

    use super::*;
    use crate::fingerprint::Dhcp;

    fn home() -> LocalFingerprint {
        crate::testnet::local(PermissionState::Granted)
    }

    #[test]
    fn cable_and_wifi_to_one_router_are_one_network() {
        let store = Store::open_in_memory().unwrap();
        let cable = home();
        let id = resolve(&store, &cable, 1).unwrap().unwrap();
        let mut wifi = cable.clone();
        wifi.interface.as_mut().unwrap().kind = InterfaceKind::WiFi;
        wifi.interface.as_mut().unwrap().name = "en0".into();
        assert_eq!(resolve(&store, &wifi, 2).unwrap(), Some(id));
        assert_eq!(store.counts().unwrap().networks, 1);
    }

    #[test]
    fn a_missing_mac_neither_confirms_nor_splits_and_is_kept() {
        let store = Store::open_in_memory().unwrap();
        let with_mac = home();
        let id = resolve(&store, &with_mac, 1).unwrap().unwrap();
        let mut hidden = with_mac.clone();
        hidden.gateway_mac = None;
        assert_eq!(resolve(&store, &hidden, 2).unwrap(), Some(id));
        // The MAC known before is kept in the stored fingerprint.
        let (_, json) = store.network_fingerprints().unwrap().remove(0);
        let Fingerprint { local: stored, .. } = serde_json::from_str(&json).unwrap();
        assert_eq!(stored.gateway_mac, with_mac.gateway_mac);
        // Another router at the same address (other MAC) is another network.
        let mut other = with_mac.clone();
        other.gateway_mac = Some("00:00:5e:00:53:02".into());
        let other_id = resolve(&store, &other, 3).unwrap().unwrap();
        assert_ne!(other_id, id);
        // A fingerprint without a MAC now matches both; the oldest wins on a tie.
        assert_eq!(resolve(&store, &hidden, 4).unwrap(), Some(id));
    }

    #[test]
    fn offline_is_no_network_and_a_new_gateway_is_a_new_network() {
        let store = Store::open_in_memory().unwrap();
        let mut offline = home();
        offline.gateways.clear();
        assert_eq!(resolve(&store, &offline, 1).unwrap(), None);
        let a = resolve(&store, &home(), 2).unwrap();
        let mut elsewhere = home();
        elsewhere.gateways = vec!["10.44.0.1".parse().unwrap()];
        elsewhere.gateway_mac = None;
        elsewhere.dhcp = Dhcp::Unknown;
        assert_ne!(resolve(&store, &elsewhere, 3).unwrap(), a);
        let ctx = context(&offline, None, true);
        assert!(!ctx.online && ctx.metered && ctx.gateway.is_none());
    }

    #[test]
    fn a_named_row_written_by_another_part_of_the_app_is_found() {
        // S12 stores the merged `Fingerprint` JSON when the user names a network.
        let store = Store::open_in_memory().unwrap();
        let named = Fingerprint {
            local: home(),
            public: PublicFingerprint::default(),
        };
        let id = store
            .insert_seen_network(&serde_json::to_string(&named).unwrap(), 1)
            .unwrap();
        assert_eq!(resolve(&store, &home(), 2).unwrap(), Some(id));
    }
}
