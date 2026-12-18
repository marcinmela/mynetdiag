//! Interface counters (DESIGN §7 A3): packets, bytes, errors, drops and collisions since the
//! interface came up. Growth over time is computed by whoever keeps two snapshots (S07, S15).
//!
//! macOS: 64-bit counters from `sysctl(NET_RT_IFLIST2)` (`struct if_data64`). `netdev`'s byte
//! counters on macOS come from the 32-bit `if_data` and wrap at 4 GiB, so they are not used
//! there. Windows and Linux: `netdev` provides bytes only; the other counters are `None`.

use serde::Serialize;

/// Counters of one interface. `None`: this OS does not provide the counter (yet).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterfaceCounters {
    pub interface: String,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_packets: Option<u64>,
    pub tx_packets: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    /// Received packets dropped by the interface's input queue.
    pub rx_drops: Option<u64>,
    /// Packets dropped because the send queue was full.
    pub tx_drops: Option<u64>,
    pub collisions: Option<u64>,
    /// Received packets for an unsupported protocol.
    pub rx_unknown_protocol: Option<u64>,
}

impl InterfaceCounters {
    fn bytes_only(interface: String, rx: u64, tx: u64) -> Self {
        InterfaceCounters {
            interface,
            rx_bytes: Some(rx),
            tx_bytes: Some(tx),
            rx_packets: None,
            tx_packets: None,
            rx_errors: None,
            tx_errors: None,
            rx_drops: None,
            tx_drops: None,
            collisions: None,
            rx_unknown_protocol: None,
        }
    }
}

impl From<super::rtmsg::RawCounters> for InterfaceCounters {
    fn from(c: super::rtmsg::RawCounters) -> Self {
        InterfaceCounters {
            interface: c.name,
            rx_bytes: Some(c.rx_bytes),
            tx_bytes: Some(c.tx_bytes),
            rx_packets: Some(c.rx_packets),
            tx_packets: Some(c.tx_packets),
            rx_errors: Some(c.rx_errors),
            tx_errors: Some(c.tx_errors),
            rx_drops: Some(c.rx_drops),
            tx_drops: Some(c.tx_drops),
            collisions: Some(c.collisions),
            rx_unknown_protocol: Some(c.no_proto),
        }
    }
}

/// Reads the counters of every interface (macOS).
#[cfg(target_os = "macos")]
pub fn read(_raw: &[netdev::Interface]) -> Result<Vec<InterfaceCounters>, String> {
    let buf = super::macos::iflist2().map_err(|e| format!("sysctl NET_RT_IFLIST2: {e}"))?;
    Ok(super::rtmsg::parse_iflist2(&buf)
        .into_iter()
        .filter(|c| !c.name.is_empty())
        .map(InterfaceCounters::from)
        .collect())
}

/// Reads the byte counters `netdev` collected with the interfaces (Windows, Linux).
#[cfg(not(target_os = "macos"))]
pub fn read(raw: &[netdev::Interface]) -> Result<Vec<InterfaceCounters>, String> {
    Ok(from_netdev(raw))
}

/// Byte counters from `netdev`; interfaces without statistics are left out.
pub fn from_netdev(raw: &[netdev::Interface]) -> Vec<InterfaceCounters> {
    raw.iter()
        .filter_map(|i| {
            let s = i.stats.as_ref()?;
            Some(InterfaceCounters::bytes_only(
                i.name.clone(),
                s.rx_bytes,
                s.tx_bytes,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::rtmsg::{build::ifinfo2, parse_iflist2};
    use super::*;

    #[test]
    fn full_counters_from_iflist2() {
        let raw = parse_iflist2(&ifinfo2(7, "en0", [10, 1, 20, 2, 3, 1000, 2000, 4, 5], 6));
        let c = InterfaceCounters::from(raw[0].clone());
        assert_eq!(c.interface, "en0");
        assert_eq!(c.rx_packets, Some(10));
        assert_eq!(c.rx_errors, Some(1));
        assert_eq!(c.tx_errors, Some(2));
        assert_eq!(c.collisions, Some(3));
        assert_eq!(c.rx_drops, Some(4));
        assert_eq!(c.tx_drops, Some(6));
        assert_eq!(c.rx_unknown_protocol, Some(5));
    }

    #[test]
    fn bytes_only_leaves_the_rest_unknown() {
        let c = InterfaceCounters::bytes_only("eth0".into(), 5, 6);
        assert_eq!((c.rx_bytes, c.tx_bytes), (Some(5), Some(6)));
        assert_eq!(c.rx_errors, None);
        assert_eq!(c.collisions, None);
    }

    #[test]
    fn reads_without_panicking() {
        let raw = netdev::get_interfaces();
        let counters = read(&raw).unwrap();
        // Loopback has counters on every OS that reports any.
        if cfg!(target_os = "macos") {
            assert!(counters.iter().any(|c| c.interface == "lo0"));
        }
    }
}
