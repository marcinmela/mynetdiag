//! Recognizing a network again (DESIGN §9.1; ADR 016).
//!
//! Networks get names ("Home", "Office"), so the app must tell from a fingerprint whether it has
//! seen the network before. [`agreement`] compares two fingerprints:
//!
//! - **The gateway address must be the same.** Without a gateway (offline, or a tunnel without a
//!   next hop) a network cannot be recognized.
//! - **The interface does not count.** Cable and Wi-Fi to the same router are the same network
//!   (DESIGN §9.2, "Cable ↔ Wi-Fi"). This is the difference from
//!   [`crate::fingerprint::compare`], which invalidates a run when the interface changes.
//! - **Values known on both sides must agree:** the gateway MAC, the DHCP server and the public
//!   origin AS. A value missing on one side (the neighbor table often hides the MAC on macOS,
//!   ADR 005; the AS needs a scan) neither confirms nor contradicts.
//! - DNS servers, the proxy, the VPN state and the public address do not count: they change
//!   while the network stays the same (ADR 010, ADR 013).
//! - **Wi-Fi names** (S20, ADR 025): a shared name counts as agreement. Names known on both
//!   sides with none in common are different networks, unless the gateway MAC is known on both
//!   sides and the same: then it is one router with several names (its 2.4 and 5 GHz bands, a
//!   guest network), and [`merge`] remembers every name. The access point (BSSID) never
//!   decides anything: roaming changes it.
//!
//! Two different networks with the same private gateway address, and no MAC, DHCP server or AS
//! known on one side, look the same. [`best_match`] then prefers the stored network whose known
//! values agree most.

use std::net::IpAddr;

use crate::fingerprint::{Dhcp, Fingerprint, Lookup};

/// How well two fingerprints agree: `None` when they are different networks (or either has no
/// gateway), else the number of values beyond the gateway that are known on both sides and equal.
pub fn agreement(a: &Fingerprint, b: &Fingerprint) -> Option<u8> {
    let gateway = a.local.gateway()?;
    if b.local.gateway()? != gateway {
        return None;
    }
    let mut score = 0;
    if let (Some(x), Some(y)) = (&a.local.gateway_mac, &b.local.gateway_mac) {
        if !x.eq_ignore_ascii_case(y) {
            return None;
        }
        score += 1;
    }
    if let (Some(x), Some(y)) = (dhcp_server(a), dhcp_server(b)) {
        if x != y {
            return None;
        }
        score += 1;
    }
    if let (Some(x), Some(y)) = (asn(a), asn(b)) {
        if x != y {
            return None;
        }
        score += 1;
    }
    let (x, y) = (&a.local.ssids, &b.local.ssids);
    if !x.is_empty() && !y.is_empty() {
        if x.iter().any(|s| y.contains(s)) {
            score += 1;
        } else if !same_router(a, b) {
            return None;
        }
    }
    Some(score)
}

/// The gateway MAC is known on both sides and the same.
fn same_router(a: &Fingerprint, b: &Fingerprint) -> bool {
    matches!((&a.local.gateway_mac, &b.local.gateway_mac), (Some(x), Some(y)) if x.eq_ignore_ascii_case(y))
}

/// Whether `a` and `b` are the same network.
pub fn same_network(a: &Fingerprint, b: &Fingerprint) -> bool {
    agreement(a, b).is_some()
}

/// The candidate that is the same network as `current` with the most agreeing values; on a tie,
/// the first one (callers pass the oldest first).
pub fn best_match<'a, K: Copy>(
    current: &Fingerprint,
    candidates: impl IntoIterator<Item = (K, &'a Fingerprint)>,
) -> Option<K> {
    let mut best: Option<(K, u8)> = None;
    for (key, candidate) in candidates {
        if let Some(score) = agreement(current, candidate)
            && best.is_none_or(|(_, s)| score > s)
        {
            best = Some((key, score));
        }
    }
    best.map(|(key, _)| key)
}

/// Most Wi-Fi names a stored network keeps.
const MAX_SSIDS: usize = 8;

/// The fingerprint to keep for a network seen again: `new`, with the gateway MAC, the DHCP
/// server and the public part taken from `old` where `new` does not know them.
pub fn merge(old: &Fingerprint, new: &Fingerprint) -> Fingerprint {
    let mut merged = new.clone();
    let Fingerprint { local: m, .. } = &mut merged;
    let Fingerprint { local: o, .. } = old;
    if m.gateway_mac.is_none() {
        m.gateway_mac.clone_from(&o.gateway_mac);
    }
    // Every Wi-Fi name seen on the network, the current one first; a cable visit keeps them.
    for ssid in &o.ssids {
        if !m.ssids.contains(ssid) && m.ssids.len() < MAX_SSIDS {
            m.ssids.push(ssid.clone());
        }
    }
    if dhcp_server(new).is_none() && dhcp_server(old).is_some() {
        m.dhcp = o.dhcp;
    }
    if merged.public.address.value().is_none() && old.public.address.value().is_some() {
        merged.public.address = old.public.address.clone();
    }
    if asn(&merged).is_none() && asn(old).is_some() {
        merged.public.origin = old.public.origin.clone();
    }
    if merged.public.first_public_hop.is_none() {
        merged.public.first_public_hop = old.public.first_public_hop;
    }
    merged
}

fn dhcp_server(f: &Fingerprint) -> Option<IpAddr> {
    match f.local.dhcp {
        Dhcp::Server { address } => Some(address),
        Dhcp::NoLease | Dhcp::Unknown => None,
    }
}

fn asn(f: &Fingerprint) -> Option<u32> {
    match &f.public.origin {
        Lookup::Found { value } => Some(value.asn),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use lagtrail_platform::local::events::InterfaceRef;
    use lagtrail_platform::local::interfaces::InterfaceKind;
    use lagtrail_platform::permissions::PermissionState;

    use super::*;
    use crate::fingerprint::{AsOrigin, LocalFingerprint, PublicFingerprint};

    // Synthetic values only (ADR 007): documentation ranges and the allowlisted LAN placeholders.
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn home(kind: InterfaceKind) -> Fingerprint {
        Fingerprint {
            local: LocalFingerprint {
                interface: Some(InterfaceRef {
                    name: match kind {
                        InterfaceKind::WiFi => "en0".into(),
                        _ => "en9".into(),
                    },
                    kind,
                }),
                gateways: vec![ip("192.168.50.1"), ip("2001:db8::1")],
                gateway_mac: Some("00:00:5e:00:53:01".into()),
                dhcp: Dhcp::Server {
                    address: ip("192.168.50.1"),
                },
                dns_servers: vec!["192.168.50.1".into()],
                vpn: None,
                proxy: Some(false),
                local_network: PermissionState::Granted,
                ssids: Vec::new(),
                bssid: None,
            },
            public: PublicFingerprint {
                address: Lookup::Found {
                    value: ip("198.51.100.17"),
                },
                origin: Lookup::Found {
                    value: AsOrigin {
                        asn: 64500,
                        other_asns: vec![],
                        prefix: "198.51.100.0/24".into(),
                        country: "ZZ".into(),
                        registry: "example".into(),
                        name: Some("ExampleNet".into()),
                    },
                },
                first_public_hop: Some(ip("203.0.113.1")),
            },
        }
    }

    /// `f` with a change to its local part.
    fn with(f: &Fingerprint, change: impl FnOnce(&mut LocalFingerprint)) -> Fingerprint {
        let mut c = f.clone();
        change(&mut c.local);
        c
    }

    fn unknown_extras(mut f: Fingerprint) -> Fingerprint {
        f.local.gateway_mac = None;
        f.local.dhcp = Dhcp::Unknown;
        f.public = PublicFingerprint::default();
        f
    }

    #[test]
    fn cable_and_wifi_to_one_router_are_one_network() {
        let cable = home(InterfaceKind::Ethernet);
        let wifi = home(InterfaceKind::WiFi);
        assert_eq!(agreement(&cable, &wifi), Some(3));
        assert!(same_network(&wifi, &cable));
    }

    #[test]
    fn unknown_values_neither_confirm_nor_contradict() {
        let full = home(InterfaceKind::Ethernet);
        let bare = unknown_extras(home(InterfaceKind::WiFi));
        assert_eq!(agreement(&full, &bare), Some(0));

        // The MAC case is ignored (the neighbor table prints it in either case).
        let upper = with(&full, |l| l.gateway_mac = Some("00:00:5E:00:53:01".into()));
        assert_eq!(agreement(&full, &upper), Some(3));
    }

    #[test]
    fn a_known_difference_means_another_network() {
        let a = home(InterfaceKind::Ethernet);

        let gateway = with(&a, |l| l.gateways = vec![ip("10.44.0.1")]);
        assert_eq!(agreement(&a, &gateway), None);

        let mac = with(&a, |l| l.gateway_mac = Some("00:00:5e:00:53:02".into()));
        assert_eq!(agreement(&a, &mac), None);

        let dhcp = with(&a, |l| {
            l.dhcp = Dhcp::Server {
                address: ip("192.168.50.2"),
            }
        });
        assert_eq!(agreement(&a, &dhcp), None);

        let mut asn = a.clone();
        if let Lookup::Found { value } = &mut asn.public.origin {
            value.asn = 64501;
        }
        assert_eq!(agreement(&a, &asn), None);

        // The public address, DNS servers and proxy do not count.
        let mut moved = with(&a, |l| {
            l.dns_servers = vec!["1.1.1.1".into()];
            l.proxy = Some(true);
        });
        moved.public.address = Lookup::Found {
            value: ip("198.51.100.99"),
        };
        assert_eq!(agreement(&a, &moved), Some(3));
    }

    /// `f` on Wi-Fi with network `ssid` through access point `bssid`.
    fn on_wifi(f: &Fingerprint, ssid: &str, bssid: &str) -> Fingerprint {
        with(f, |l| {
            l.interface = Some(InterfaceRef {
                name: "en0".into(),
                kind: InterfaceKind::WiFi,
            });
            l.ssids = vec![ssid.into()];
            l.bssid = Some(bssid.into());
        })
    }

    /// The Wi-Fi cases of ADR 025, with and without the gateway MAC.
    #[test]
    fn wifi_names_join_the_identity() {
        let home = home(InterfaceKind::Ethernet);
        let bare = unknown_extras(home.clone());
        let wifi = on_wifi(&home, "ExampleNet", "00:00:5e:00:53:10");

        // Cable and Wi-Fi: a name known on one side only neither confirms nor contradicts.
        assert_eq!(agreement(&home, &wifi), Some(3));
        assert_eq!(
            agreement(&bare, &on_wifi(&bare, "ExampleNet", "00:00:5e:00:53:10")),
            Some(0)
        );
        // Location denied on one visit: no name, no change.
        let hidden = with(&wifi, |l| l.ssids.clear());
        assert_eq!(agreement(&wifi, &hidden), Some(3));

        // A shared name agrees; roaming to another access point changes nothing.
        let roamed = on_wifi(&home, "ExampleNet", "00:00:5e:00:53:11");
        assert_eq!(agreement(&wifi, &roamed), Some(4));
        let bare_wifi = on_wifi(&bare, "ExampleNet", "00:00:5e:00:53:10");
        let bare_roamed = on_wifi(&bare, "ExampleNet", "00:00:5e:00:53:11");
        assert_eq!(agreement(&bare_wifi, &bare_roamed), Some(1));

        // One router, two names (its 5 GHz band): the same MAC says it is one network.
        let band = on_wifi(&home, "ExampleNet-5G", "00:00:5e:00:53:12");
        assert_eq!(agreement(&wifi, &band), Some(3));
        // Two homes behind the same router address, the MAC hidden: the names tell them apart.
        let neighbour = on_wifi(&bare, "Neighbour-1", "00:00:5e:00:53:20");
        assert_eq!(agreement(&bare_wifi, &neighbour), None);
        // Different names and different MACs: different networks anyway.
        let other_router = with(&on_wifi(&home, "Neighbour-1", "00:00:5e:00:53:20"), |l| {
            l.gateway_mac = Some("00:00:5e:00:53:02".into())
        });
        assert_eq!(agreement(&wifi, &other_router), None);
    }

    #[test]
    fn merge_collects_wifi_names_and_a_cable_visit_keeps_them() {
        let names = |f: &Fingerprint| f.local.ssids.clone();
        let home = home(InterfaceKind::Ethernet);
        let wifi = on_wifi(&home, "ExampleNet", "00:00:5e:00:53:10");
        let band = on_wifi(&home, "ExampleNet-5G", "00:00:5e:00:53:12");
        let merged = merge(&wifi, &band);
        assert_eq!(names(&merged), ["ExampleNet-5G", "ExampleNet"]);
        let Fingerprint { local: current, .. } = &merged;
        assert_eq!(current.bssid.as_deref(), Some("00:00:5e:00:53:12"));
        // Later, without the MAC: the 5 GHz name alone is now recognized.
        let bare = on_wifi(
            &unknown_extras(home.clone()),
            "ExampleNet-5G",
            "00:00:5e:00:53:12",
        );
        assert!(same_network(&merged, &bare));
        // A cable visit keeps the names.
        let wired = merge(&merged, &home);
        assert_eq!(names(&wired), ["ExampleNet-5G", "ExampleNet"]);
        assert_eq!(names(&merge(&wired, &wired)).len(), 2);
    }

    #[test]
    fn old_fingerprints_without_wifi_fields_still_parse() {
        let mut json = serde_json::to_value(home(InterfaceKind::Ethernet)).unwrap();
        assert!(json["local"].get("ssids").is_none(), "skipped when empty");
        json["local"].as_object_mut().unwrap().remove("bssid");
        let f: Fingerprint = serde_json::from_value(json).unwrap();
        assert!(f.local.ssids.is_empty());
        assert_eq!(f.local.bssid, None);
    }

    #[test]
    fn no_gateway_no_network() {
        let a = home(InterfaceKind::Ethernet);
        let offline = with(&a, |l| l.gateways.clear());
        assert_eq!(agreement(&a, &offline), None);
        assert_eq!(agreement(&offline, &offline), None);
    }

    #[test]
    fn the_best_match_has_the_most_agreeing_values() {
        let current = home(InterfaceKind::WiFi);
        let bare = unknown_extras(home(InterfaceKind::Ethernet));
        let full = home(InterfaceKind::Ethernet);
        let other = with(&full, |l| l.gateway_mac = Some("00:00:5e:00:53:09".into()));

        assert_eq!(
            best_match(&current, [(1, &bare), (2, &other), (3, &full)]),
            Some(3)
        );
        // A tie goes to the first candidate.
        assert_eq!(best_match(&current, [(1, &full), (2, &full)]), Some(1));
        assert_eq!(best_match(&current, [(2, &other)]), None);
        assert_eq!(best_match::<i32>(&current, []), None);
    }

    #[test]
    fn merge_keeps_what_was_known() {
        let old = home(InterfaceKind::Ethernet);
        let new = unknown_extras(home(InterfaceKind::WiFi));
        let merged = merge(&old, &new);
        let (
            Fingerprint { local: m, .. },
            Fingerprint { local: n, .. },
            Fingerprint { local: o, .. },
        ) = (&merged, &new, &old);
        assert_eq!(m.interface, n.interface);
        assert_eq!(m.gateway_mac, o.gateway_mac);
        assert_eq!(m.dhcp, o.dhcp);
        assert_eq!(merged.public, old.public);

        // Newer known values win.
        let mut newer = home(InterfaceKind::WiFi);
        newer.public.address = Lookup::Found {
            value: ip("198.51.100.99"),
        };
        assert_eq!(merge(&old, &newer).public.address, newer.public.address);
    }
}
