//! One SNTP query (RFC 4330): the clock's offset against a server and the round trip
//! (DESIGN §10.1 "Clock (NTP)"; S15, ADR 019).
//!
//! The request carries our transmit time; the answer must echo it as its originate time, so a
//! stray or old datagram is never taken for the answer. The offset is
//! `((T2 − T1) + (T3 − T4)) / 2` from the four timestamps; the round trip is measured on the
//! monotonic clock minus the server's own processing time `T3 − T2`.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::engine::Prober;

/// Seconds from 1900 (NTP era 0) to 1970.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// How the query ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NtpStatus {
    Ok,
    Timeout,
    /// The socket failed (no route, refused).
    Error,
    /// The server answered "kiss-o'-death" (stratum 0): it wants fewer queries.
    KissOfDeath,
    Cancelled,
}

/// The outcome of a query.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NtpResult {
    pub status: NtpStatus,
    /// Round trip without the server's processing time.
    pub rtt: Option<Duration>,
    /// Server time minus local time, in milliseconds (positive: the local clock is behind).
    pub offset_ms: Option<f64>,
    pub stratum: Option<u8>,
    pub started_at: SystemTime,
}

fn to_ntp(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() + NTP_UNIX_OFFSET;
    let frac = (u64::from(d.subsec_nanos()) << 32) / 1_000_000_000;
    (secs << 32) | frac
}

/// NTP timestamp → seconds since 1970 (era 0; good until 2036).
fn ntp_to_unix_secs(ts: u64) -> f64 {
    (ts >> 32) as f64 - NTP_UNIX_OFFSET as f64 + (ts & 0xffff_ffff) as f64 / 4_294_967_296.0
}

fn unix_secs(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// The request: version 4, mode 3 (client), our transmit time.
pub fn request(transmit: u64) -> [u8; 48] {
    let mut packet = [0u8; 48];
    packet[0] = 0x23;
    packet[40..48].copy_from_slice(&transmit.to_be_bytes());
    packet
}

/// What a server's answer says, if it answers `transmit`: stratum, receive time `T2` and
/// transmit time `T3`.
pub fn parse_reply(packet: &[u8], transmit: u64) -> Option<(u8, u64, u64)> {
    if packet.len() < 48 || packet[0] & 0x07 != 4 {
        return None;
    }
    let word = |i: usize| u64::from_be_bytes(packet[i..i + 8].try_into().expect("8 bytes"));
    if word(24) != transmit {
        return None;
    }
    Some((packet[1], word(32), word(40)))
}

/// Queries `server` once. Never takes longer than `timeout` (plus the wait for the budget).
pub async fn query(
    prober: &Prober,
    server: SocketAddr,
    timeout: Duration,
    cancel: &CancellationToken,
) -> NtpResult {
    let mut result = NtpResult {
        status: NtpStatus::Cancelled,
        rtt: None,
        offset_ms: None,
        stratum: None,
        started_at: SystemTime::now(),
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => return result,
        _ = prober.limiter().acquire() => {}
    }
    let outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        r = tokio::time::timeout(timeout, exchange(server, &mut result)) => Some(r),
    };
    result.status = match outcome {
        None => NtpStatus::Cancelled,
        Some(Err(_)) => NtpStatus::Timeout,
        Some(Ok(status)) => status,
    };
    result
}

async fn exchange(server: SocketAddr, result: &mut NtpResult) -> NtpStatus {
    let local: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().expect("address")
    } else {
        "[::]:0".parse().expect("address")
    };
    let Ok(socket) = UdpSocket::bind(local).await else {
        return NtpStatus::Error;
    };
    if socket.connect(server).await.is_err() {
        return NtpStatus::Error;
    }
    let t1_wall = SystemTime::now();
    let transmit = to_ntp(t1_wall);
    let sent = Instant::now();
    result.started_at = t1_wall;
    if socket.send(&request(transmit)).await.is_err() {
        return NtpStatus::Error;
    }
    let mut buf = [0u8; 512];
    loop {
        let Ok(n) = socket.recv(&mut buf).await else {
            return NtpStatus::Error;
        };
        let elapsed = sent.elapsed();
        let t4_wall = SystemTime::now();
        let Some((stratum, t2, t3)) = parse_reply(&buf[..n], transmit) else {
            continue;
        };
        result.stratum = Some(stratum);
        if stratum == 0 {
            return NtpStatus::KissOfDeath;
        }
        let (t1, t2, t3, t4) = (
            unix_secs(t1_wall),
            ntp_to_unix_secs(t2),
            ntp_to_unix_secs(t3),
            unix_secs(t4_wall),
        );
        result.offset_ms = Some(((t2 - t1) + (t3 - t4)) / 2.0 * 1000.0);
        let processing = Duration::from_secs_f64((t3 - t2).max(0.0));
        result.rtt = Some(elapsed.saturating_sub(processing));
        return NtpStatus::Ok;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_convert_both_ways() {
        let t = UNIX_EPOCH + Duration::from_millis(1_700_000_000_250);
        let back = ntp_to_unix_secs(to_ntp(t));
        assert!((back - 1_700_000_000.25).abs() < 1e-6);
    }

    #[test]
    fn a_reply_must_echo_our_transmit_time() {
        let transmit = to_ntp(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let mut reply = [0u8; 48];
        reply[0] = 0x24; // version 4, mode 4 (server)
        reply[1] = 2;
        reply[24..32].copy_from_slice(&transmit.to_be_bytes());
        reply[32..40].copy_from_slice(&(transmit + 1).to_be_bytes());
        reply[40..48].copy_from_slice(&(transmit + 2).to_be_bytes());
        assert_eq!(
            parse_reply(&reply, transmit),
            Some((2, transmit + 1, transmit + 2))
        );
        assert_eq!(parse_reply(&reply, transmit + 5), None);
        reply[0] = 0x23; // a client packet
        assert_eq!(parse_reply(&reply, transmit), None);
        assert_eq!(request(transmit)[0], 0x23);
    }

    /// A server on loopback whose clock runs 500 ms ahead.
    #[tokio::test]
    async fn a_query_measures_the_offset() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 48];
            let (_, from) = server.recv_from(&mut buf).await.unwrap();
            let now = to_ntp(SystemTime::now() + Duration::from_millis(500));
            let mut reply = [0u8; 48];
            reply[0] = 0x24;
            reply[1] = 1;
            reply[24..32].copy_from_slice(&buf[40..48]);
            reply[32..40].copy_from_slice(&now.to_be_bytes());
            reply[40..48].copy_from_slice(&now.to_be_bytes());
            server.send_to(&reply, from).await.unwrap();
        });
        let r = query(
            &Prober::default(),
            address,
            Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(r.status, NtpStatus::Ok);
        let offset = r.offset_ms.unwrap();
        assert!((offset - 500.0).abs() < 50.0, "{offset}");
        assert!(r.rtt.is_some());
    }

    #[tokio::test]
    async fn silence_is_a_timeout() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = query(
            &Prober::default(),
            server.local_addr().unwrap(),
            Duration::from_millis(100),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(r.status, NtpStatus::Timeout);
    }
}
