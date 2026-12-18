//! UDP and TCP stack statistics (DESIGN §7 A7): counters since boot, for example UDP datagrams
//! "dropped due to no socket" (replies that arrived after the probe gave up) and TCP
//! retransmissions.
//!
//! macOS: `sysctl net.inet.udp.stats` and `net.inet.tcp.stats` return `struct udpstat` and
//! `struct tcpstat` (`<netinet/udp_var.h>`, `<netinet/tcp_var.h>`). Only the leading fields are
//! read; their offsets were checked against the macOS 27 SDK with `offsetof`, and that prefix of
//! both structs has been stable for many releases. Windows and Linux: not implemented (S23, S24).
//!
//! macOS 27 hides the TCP counters from unprivileged processes: with
//! `net.inet.tcp.disable_access_to_stats = 1` (the default) the kernel returns zeros, and
//! `netstat -s -p tcp` shows zeros too. The UDP counters are not affected. Hidden TCP counters
//! are reported as `None`, not as zeros.

use serde::Serialize;

/// UDP counters since boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UdpStats {
    pub datagrams_received: u64,
    pub datagrams_sent: u64,
    /// Datagrams for a port with no socket: typically late replies (`udps_noport`).
    pub no_socket: u64,
    /// Of `no_socket`, arrived as broadcast (`udps_noportbcast`).
    pub no_socket_broadcast: u64,
    /// Not delivered because the receive buffer was full (`udps_fullsock`).
    pub socket_buffer_full: u64,
    /// Header too short or length mismatch (`udps_hdrops + udps_badlen`).
    pub header_errors: u64,
    pub bad_checksum: u64,
}

/// TCP counters since boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TcpStats {
    pub connection_attempts: u64,
    pub connections_established: u64,
    /// Established connections dropped (`tcps_drops`).
    pub connections_dropped: u64,
    /// Connections dropped before they were established (`tcps_conndrops`).
    pub embryonic_dropped: u64,
    pub retransmit_timeouts: u64,
    /// Connections dropped after too many retransmissions (`tcps_timeoutdrop`).
    pub timeout_drops: u64,
    pub segments_sent: u64,
    pub data_segments_sent: u64,
    pub data_segments_retransmitted: u64,
    pub segments_received: u64,
    pub duplicate_segments: u64,
    pub out_of_order_segments: u64,
    pub bad_checksum: u64,
    /// Dropped for lack of memory (`tcps_rcvmemdrop`).
    pub memory_drops: u64,
}

/// Both protocols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StackStats {
    pub udp: UdpStats,
    /// `None`: the OS hides the TCP counters from this process (see the module docs).
    pub tcp: Option<TcpStats>,
}

impl TcpStats {
    fn all_zero(&self) -> bool {
        [
            self.connection_attempts,
            self.connections_established,
            self.segments_sent,
            self.segments_received,
            self.data_segments_sent,
        ]
        .iter()
        .all(|v| *v == 0)
    }
}

/// The TCP counters, or `None` when the kernel withholds them: access is disabled and every
/// counter reads zero (a root process would see real values).
pub fn visible_tcp(tcp: TcpStats, access_disabled: bool) -> Option<TcpStats> {
    (!(access_disabled && tcp.all_zero())).then_some(tcp)
}

fn field(buf: &[u8], offset: usize) -> Option<u64> {
    let bytes = buf.get(offset..offset + 4)?;
    Some(u64::from(u32::from_ne_bytes(bytes.try_into().ok()?)))
}

/// Parses `struct udpstat` (macOS). `None` when the buffer is shorter than the fields read.
pub fn parse_udpstat(buf: &[u8]) -> Option<UdpStats> {
    Some(UdpStats {
        datagrams_received: field(buf, 0)?,
        header_errors: field(buf, 4)? + field(buf, 12)?,
        bad_checksum: field(buf, 8)?,
        no_socket: field(buf, 16)?,
        no_socket_broadcast: field(buf, 20)?,
        socket_buffer_full: field(buf, 24)?,
        datagrams_sent: field(buf, 36)?,
    })
}

/// Parses `struct tcpstat` (macOS). `None` when the buffer is shorter than the fields read.
pub fn parse_tcpstat(buf: &[u8]) -> Option<TcpStats> {
    Some(TcpStats {
        connection_attempts: field(buf, 0)?,
        connections_established: field(buf, 8)?,
        connections_dropped: field(buf, 12)?,
        embryonic_dropped: field(buf, 16)?,
        timeout_drops: field(buf, 36)?,
        retransmit_timeouts: field(buf, 40)?,
        segments_sent: field(buf, 60)?,
        data_segments_sent: field(buf, 64)?,
        data_segments_retransmitted: field(buf, 72)?,
        segments_received: field(buf, 100)?,
        bad_checksum: field(buf, 112)?,
        memory_drops: field(buf, 120)?,
        duplicate_segments: field(buf, 128)?,
        out_of_order_segments: field(buf, 144)?,
    })
}

/// Reads both from the kernel.
#[cfg(target_os = "macos")]
pub fn read() -> Result<StackStats, String> {
    use super::macos::sysctl_by_name;
    let udp = sysctl_by_name("net.inet.udp.stats").map_err(|e| format!("udp.stats: {e}"))?;
    let tcp = sysctl_by_name("net.inet.tcp.stats").map_err(|e| format!("tcp.stats: {e}"))?;
    let access_disabled = sysctl_by_name("net.inet.tcp.disable_access_to_stats")
        .ok()
        .and_then(|b| Some(i32::from_ne_bytes(b.get(..4)?.try_into().ok()?)))
        .is_some_and(|v| v != 0);
    Ok(StackStats {
        udp: parse_udpstat(&udp).ok_or("udp.stats: too short")?,
        tcp: visible_tcp(
            parse_tcpstat(&tcp).ok_or("tcp.stats: too short")?,
            access_disabled,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A buffer of `n` u32 fields where field `i` holds `i + 1`.
    fn numbered(n: usize) -> Vec<u8> {
        (1..=n as u32).flat_map(u32::to_ne_bytes).collect()
    }

    #[test]
    fn udp_fields_come_from_the_right_offsets() {
        let s = parse_udpstat(&numbered(26)).unwrap();
        assert_eq!(s.datagrams_received, 1); // udps_ipackets, field 0
        assert_eq!(s.header_errors, 2 + 4); // udps_hdrops (1) + udps_badlen (3)
        assert_eq!(s.bad_checksum, 3); // udps_badsum, field 2
        assert_eq!(s.no_socket, 5); // udps_noport, field 4
        assert_eq!(s.no_socket_broadcast, 6);
        assert_eq!(s.socket_buffer_full, 7); // udps_fullsock, field 6
        assert_eq!(s.datagrams_sent, 10); // udps_opackets, field 9
        assert_eq!(parse_udpstat(&numbered(9)), None);
    }

    #[test]
    fn tcp_fields_come_from_the_right_offsets() {
        let s = parse_tcpstat(&numbered(228)).unwrap();
        assert_eq!(s.connection_attempts, 1); // field 0
        assert_eq!(s.connections_established, 3); // tcps_connects, field 2
        assert_eq!(s.connections_dropped, 4);
        assert_eq!(s.embryonic_dropped, 5);
        assert_eq!(s.timeout_drops, 10); // field 9
        assert_eq!(s.retransmit_timeouts, 11); // field 10
        assert_eq!(s.segments_sent, 16); // tcps_sndtotal, field 15
        assert_eq!(s.data_segments_sent, 17);
        assert_eq!(s.data_segments_retransmitted, 19); // field 18
        assert_eq!(s.segments_received, 26); // tcps_rcvtotal, field 25
        assert_eq!(s.bad_checksum, 29); // field 28
        assert_eq!(s.memory_drops, 31); // field 30
        assert_eq!(s.duplicate_segments, 33); // field 32
        assert_eq!(s.out_of_order_segments, 37); // field 36
        assert_eq!(parse_tcpstat(&numbered(36)), None);
    }

    #[test]
    fn hidden_tcp_counters_are_none() {
        let zero = parse_tcpstat(&[0; 912]).unwrap();
        assert_eq!(visible_tcp(zero.clone(), true), None);
        // Access allowed: zeros are real zeros.
        assert_eq!(visible_tcp(zero.clone(), false), Some(zero));
        // Access disabled but values present (a root process): shown.
        let some = parse_tcpstat(&numbered(228)).unwrap();
        assert_eq!(visible_tcp(some.clone(), true), Some(some));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_from_the_kernel() {
        let s = read().unwrap();
        if let Some(tcp) = s.tcp {
            assert!(tcp.segments_sent >= tcp.data_segments_sent);
        }
    }
}
