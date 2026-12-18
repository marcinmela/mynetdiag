//! Wi-Fi in the core (DESIGN §7 B1–B4; S20, ADR 025).
//!
//! - [`read`]: the current connection, as a [`WifiRead`] that says *why* there is nothing to
//!   measure (no interface, radio off, not associated, unsupported OS). Readers are injected
//!   ([`WifiReader`]), so no test ever reads the real radio.
//! - [`Radio`]: the radio part of a reading, **without identifiers** (no SSID, no BSSID). It is
//!   what a run's report keeps ([`RunWifi`]); the network's name and access point live in the
//!   fingerprint only, where the report's anonymiser looks for them (ADR 023).
//! - [`measurement`]: one sample of the Wi-Fi monitor. The value is the RSSI in dBm; `meta` has
//!   the rest. Nothing to measure is `skipped`, never `error`: no measurement ≠ loss.
//! - [`history`]: signal points, roaming and disconnects from the monitor's samples (B2, B3).
//! - [`channels`]: the radio environment from a scan, and a better channel if there is one (B4).
//!
//! macOS only for now: Windows and Linux return [`WifiRead::Unsupported`] until stage 7
//! (PLAN.md), although the S03 spike can read them.

use std::sync::Arc;

use lagtrail_platform::wifi::{
    self as platform, Band, NearbyNetwork, Standard, WifiConnection, WifiError,
};
use lagtrail_store::SampleStatus;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::monitor::Measurement;

/// The Wi-Fi features run on this OS.
pub const SUPPORTED: bool = cfg!(target_os = "macos");

/// Below this RSSI the signal is weak (DESIGN §10.3's example alert, "RSSI < −75 dBm").
pub const WEAK_RSSI_DBM: i32 = -75;
/// Below this RSSI the signal is only fair (the usual figure for calls and video).
pub const FAIR_RSSI_DBM: i32 = -67;
/// Below this SNR the signal is weak.
pub const WEAK_SNR_DB: i32 = 15;
/// Below this SNR the signal is only fair.
pub const FAIR_SNR_DB: i32 = 25;

/// What reading the Wi-Fi gave.
#[derive(Debug, Clone, PartialEq)]
pub enum WifiRead {
    /// Not on this OS yet (stage 7).
    Unsupported,
    /// The computer has no Wi-Fi interface.
    NoInterface,
    /// The radio is switched off.
    Off,
    /// Powered on, not associated with any network: a disconnect (B3).
    NotAssociated,
    Associated(WifiConnection),
    /// The OS call failed as a whole.
    Failed,
}

impl WifiRead {
    pub fn from_result(result: Result<Option<WifiConnection>, WifiError>) -> WifiRead {
        match result {
            Err(_) => WifiRead::Failed,
            Ok(None) => WifiRead::NoInterface,
            Ok(Some(c)) if c.powered_on == Some(false) => WifiRead::Off,
            Ok(Some(c)) if c.associated() => WifiRead::Associated(c),
            Ok(Some(_)) => WifiRead::NotAssociated,
        }
    }

    pub fn connection(&self) -> Option<&WifiConnection> {
        match self {
            WifiRead::Associated(c) => Some(c),
            _ => None,
        }
    }

    /// Why there is nothing to measure, as stored in a sample's `meta` (`None` when associated).
    pub fn reason(&self) -> Option<&'static str> {
        Some(match self {
            WifiRead::Unsupported => "not-supported",
            WifiRead::NoInterface => "no-wifi",
            WifiRead::Off => "wifi-off",
            WifiRead::NotAssociated => "not-associated",
            WifiRead::Failed => "read-failed",
            WifiRead::Associated(_) => return None,
        })
    }
}

/// Reads the system's Wi-Fi (blocking, a few milliseconds: CoreWLAN answers from the driver's
/// state). Never call it on the engine thread.
pub fn read() -> WifiRead {
    if SUPPORTED {
        WifiRead::from_result(platform::read_current())
    } else {
        WifiRead::Unsupported
    }
}

/// Reads the Wi-Fi: [`read`] in the app, a fake in tests.
pub type WifiReader = Arc<dyn Fn() -> WifiRead + Send + Sync>;

/// The system's reader.
pub fn system_reader() -> WifiReader {
    Arc::new(read)
}

/// How good a signal is (DESIGN §7 B2 "good/weak thresholds").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Quality {
    Good,
    Fair,
    Weak,
}

/// The quality of a signal: the worse of what the RSSI and the SNR say. `None` without an RSSI.
pub fn quality(rssi_dbm: Option<i32>, snr_db: Option<i32>) -> Option<Quality> {
    let by_rssi = match rssi_dbm? {
        r if r < WEAK_RSSI_DBM => Quality::Weak,
        r if r < FAIR_RSSI_DBM => Quality::Fair,
        _ => Quality::Good,
    };
    let by_snr = match snr_db {
        Some(s) if s < WEAK_SNR_DB => Quality::Weak,
        Some(s) if s < FAIR_SNR_DB => Quality::Fair,
        _ => Quality::Good,
    };
    Some(by_rssi.max(by_snr))
}

/// The radio part of a reading, without the network's name or access point.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Radio {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noise_dbm: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_rate_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub band: Option<Band>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_width_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard: Option<Standard>,
}

impl Radio {
    pub fn of(c: &WifiConnection) -> Radio {
        Radio {
            rssi_dbm: c.rssi_dbm,
            noise_dbm: c.noise_dbm,
            tx_rate_mbps: c.tx_rate_mbps,
            channel: c.channel,
            band: c.band,
            channel_width_mhz: c.channel_width_mhz,
            standard: c.standard,
        }
    }

    pub fn snr_db(&self) -> Option<i32> {
        Some(self.rssi_dbm? - self.noise_dbm?)
    }

    pub fn quality(&self) -> Option<Quality> {
        quality(self.rssi_dbm, self.snr_db())
    }
}

/// The Wi-Fi of a run (`ScanReport::wifi`): recorded only when the run went over Wi-Fi.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RunWifi {
    /// The radio when the run started.
    pub start: Radio,
    /// The radio at the end-of-run check; `None` if it was not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Radio>,
    /// The computer moved to another access point during the run (compared by BSSID, which the
    /// fingerprint holds). `None`: unknown, because the BSSID is hidden (no Location) or the end
    /// was not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roamed: Option<bool>,
}

impl RunWifi {
    /// The weaker of the two readings' RSSI.
    pub fn worst_rssi(&self) -> Option<i32> {
        let end = self.end.and_then(|e| e.rssi_dbm);
        match (self.start.rssi_dbm, end) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The lower of the two readings' SNR.
    pub fn worst_snr(&self) -> Option<i32> {
        let end = self.end.and_then(|e| e.snr_db());
        match (self.start.snr_db(), end) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

// ---- The monitor ------------------------------------------------------------------------------

/// One sample of the Wi-Fi monitor read at `t` (Unix ms). Associated with a signal: `ok`, the RSSI
/// as the value, the rest in `meta`. Otherwise `skipped` with the reason: a radio that is off, a
/// computer without Wi-Fi or an OS without support is not an outage, and a disconnect shows in
/// the Wi-Fi tab, not as failures (ADR 025).
pub fn measurement(read: &WifiRead, t: i64) -> Measurement {
    let skipped = |reason: &str| Measurement {
        t,
        seq: 0,
        value_ms: None,
        status: SampleStatus::Skipped,
        meta: Some(json!({ "reason": reason }).to_string()),
    };
    let Some(c) = read.connection() else {
        return skipped(read.reason().unwrap_or("read-failed"));
    };
    let Some(rssi) = c.rssi_dbm else {
        return skipped("no-signal");
    };
    let mut meta = json!({});
    if let Some(v) = c.noise_dbm {
        meta["noise"] = json!(v);
    }
    if let Some(v) = c.tx_rate_mbps {
        meta["rate"] = json!((v * 10.0).round() / 10.0);
    }
    if let Some(v) = c.channel {
        meta["ch"] = json!(v);
    }
    if let Some(v) = c.band {
        meta["band"] = json!(v);
    }
    if let Some(v) = c.channel_width_mhz {
        meta["width"] = json!(v);
    }
    if let Some(v) = c.standard {
        meta["std"] = json!(v);
    }
    if let Some(v) = c.bssid {
        meta["bssid"] = json!(platform::format_mac(v));
    }
    Measurement {
        t,
        seq: 0,
        value_ms: Some(f64::from(rssi)),
        status: SampleStatus::Ok,
        meta: Some(meta.to_string()),
    }
}

/// A stored sample's `meta`, as [`measurement`] writes it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct SampleMeta {
    pub noise: Option<i32>,
    pub rate: Option<f64>,
    pub ch: Option<u32>,
    pub band: Option<Band>,
    pub width: Option<u32>,
    pub std: Option<Standard>,
    pub bssid: Option<String>,
    pub reason: Option<String>,
}

impl SampleMeta {
    pub fn parse(meta: Option<&str>) -> SampleMeta {
        meta.and_then(|m| serde_json::from_str(m).ok())
            .unwrap_or_default()
    }
}

// ---- History: signal, roaming, disconnects (B2, B3) -------------------------------------------

/// Two samples further apart than this are not compared: the computer slept, or measurements
/// were paused, so a new access point is a reconnection, not roaming.
pub const MAX_GAP_MS: i64 = 5 * 60_000;

/// A sample of the Wi-Fi monitor, as read from the store.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredSample {
    pub t: i64,
    pub status: SampleStatus,
    pub value: Option<f64>,
    pub meta: Option<String>,
}

/// One point of the signal chart.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalPoint {
    pub t: i64,
    pub rssi_dbm: i32,
    pub noise_dbm: Option<i32>,
    pub tx_rate_mbps: Option<f64>,
    pub channel: Option<u32>,
    pub band: Option<Band>,
}

/// What happened to the connection.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum WifiEvent {
    /// Another access point of the network (B3): a mesh node, a repeater, the other band.
    Roamed {
        t: i64,
        from_bssid: String,
        to_bssid: String,
        from_channel: Option<u32>,
        to_channel: Option<u32>,
        from_rssi_dbm: Option<i32>,
        to_rssi_dbm: Option<i32>,
    },
    /// Not associated from `t` until `end` (`None`: still at the end of the range). `duration_ms`
    /// is the time to reconnect, from the first sample without a network to the first with one.
    Disconnected {
        t: i64,
        end: Option<i64>,
        duration_ms: Option<i64>,
    },
    /// The access point moved to another channel (without roaming).
    ChannelChanged {
        t: i64,
        from_channel: u32,
        to_channel: u32,
    },
}

impl WifiEvent {
    pub fn t(&self) -> i64 {
        match self {
            WifiEvent::Roamed { t, .. }
            | WifiEvent::Disconnected { t, .. }
            | WifiEvent::ChannelChanged { t, .. } => *t,
        }
    }
}

/// The signal and the events of samples in time order.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct History {
    pub points: Vec<SignalPoint>,
    pub events: Vec<WifiEvent>,
}

/// Builds the history of `samples` (in time order).
pub fn history(samples: &[StoredSample]) -> History {
    let mut out = History::default();
    // The last associated sample: (t, meta, rssi).
    let mut last: Option<(i64, SampleMeta, Option<i32>)> = None;
    // The open disconnect: when it started.
    let mut down: Option<i64> = None;
    // The last sample of any kind, to tell a gap.
    let mut previous_t: Option<i64> = None;
    for s in samples {
        let gap = previous_t.is_some_and(|p| s.t - p > MAX_GAP_MS);
        previous_t = Some(s.t);
        let meta = SampleMeta::parse(s.meta.as_deref());
        if gap {
            // A disconnect cut by a gap ends where the samples stop: its length is unknown.
            if let Some(start) = down.take() {
                out.events.push(WifiEvent::Disconnected {
                    t: start,
                    end: None,
                    duration_ms: None,
                });
            }
            last = None;
        }
        let associated = s.status == SampleStatus::Ok;
        if !associated {
            if meta.reason.as_deref() == Some("not-associated") && down.is_none() && last.is_some()
            {
                down = Some(s.t);
            }
            continue;
        }
        let rssi = s.value.map(|v| v.round() as i32);
        if let Some(rssi) = rssi {
            out.points.push(SignalPoint {
                t: s.t,
                rssi_dbm: rssi,
                noise_dbm: meta.noise,
                tx_rate_mbps: meta.rate,
                channel: meta.ch,
                band: meta.band,
            });
        }
        if let Some(start) = down.take() {
            out.events.push(WifiEvent::Disconnected {
                t: start,
                end: Some(s.t),
                duration_ms: Some(s.t - start),
            });
        }
        if let Some((_, before, before_rssi)) = &last {
            match (&before.bssid, &meta.bssid) {
                (Some(a), Some(b)) if a != b => out.events.push(WifiEvent::Roamed {
                    t: s.t,
                    from_bssid: a.clone(),
                    to_bssid: b.clone(),
                    from_channel: before.ch,
                    to_channel: meta.ch,
                    from_rssi_dbm: *before_rssi,
                    to_rssi_dbm: rssi,
                }),
                _ => {
                    if let (Some(a), Some(b)) = (before.ch, meta.ch)
                        && a != b
                    {
                        // Without BSSIDs (no Location), another channel is all that is seen.
                        out.events.push(WifiEvent::ChannelChanged {
                            t: s.t,
                            from_channel: a,
                            to_channel: b,
                        });
                    }
                }
            }
        }
        last = Some((s.t, meta, rssi));
    }
    if let Some(start) = down {
        out.events.push(WifiEvent::Disconnected {
            t: start,
            end: None,
            duration_ms: None,
        });
    }
    out
}

// ---- The radio environment (B4) ---------------------------------------------------------------

/// A network of a scan, as the UI receives it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Neighbour {
    /// `None`: hidden (no Location, or a hidden network).
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub channel: Option<u32>,
    pub band: Option<Band>,
    pub channel_width_mhz: Option<u32>,
    /// The access point the computer is connected to (by BSSID, or by channel and signal when
    /// the BSSIDs are hidden).
    pub current: bool,
}

/// How busy a channel is.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelLoad {
    pub band: Band,
    pub channel: u32,
    /// Networks that overlap the channel, the computer's own access point left out.
    pub networks: u32,
    /// Overlapping networks weighted by their strength (a strong neighbour on the same channel
    /// counts 1, a faint or partly overlapping one less).
    pub load: f64,
}

/// The radio environment and the advice.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    pub networks: Vec<Neighbour>,
    /// Candidate channels of each band, with their load.
    pub channels: Vec<ChannelLoad>,
    /// The current channel's load, when connected.
    pub current: Option<ChannelLoad>,
    /// A channel of the same band that is clearly less busy than the current one.
    pub suggestion: Option<ChannelLoad>,
}

/// How much less load a suggested channel must have (one strong neighbour's worth).
pub const SUGGESTION_MARGIN: f64 = 1.0;

/// The channels a router is usually set to: 1, 6 and 11 on 2.4 GHz (the ones that do not
/// overlap), the non-DFS channels on 5 GHz, the preferred scanning channels on 6 GHz.
fn candidates(band: Band) -> &'static [u32] {
    match band {
        Band::Ghz2_4 => &[1, 6, 11],
        Band::Ghz5 => &[36, 40, 44, 48, 149, 153, 157, 161],
        Band::Ghz6 => &[
            5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229,
        ],
    }
}

/// The 20 MHz channels a network occupies on 5 or 6 GHz: the aligned block of `width` that
/// contains its primary channel.
fn block(band: Band, primary: u32, width: u32) -> Vec<u32> {
    let n = (width / 20).max(1);
    let step = 4 * n;
    let base = match band {
        Band::Ghz5 if primary >= 149 => 149,
        Band::Ghz5 => 36,
        _ => 1,
    };
    if primary < base {
        return vec![primary];
    }
    let start = base + (primary - base) / step * step;
    (0..n).map(|i| start + 4 * i).collect()
}

/// How much a network on `channel` (`width` MHz) overlaps `candidate` (20 MHz), 0–1.
fn overlap(band: Band, channel: u32, width: u32, candidate: u32) -> f64 {
    match band {
        Band::Ghz2_4 => {
            // 5 MHz between channel numbers; a 20 MHz channel spans 4 of them. A 40 MHz network's
            // secondary channel is not reported, so it is taken as spanning both sides.
            let half = f64::from(width.max(20)) / 10.0;
            let (lo, hi) = (f64::from(channel) - half, f64::from(channel) + half);
            let (clo, chi) = (f64::from(candidate) - 2.0, f64::from(candidate) + 2.0);
            ((hi.min(chi) - lo.max(clo)) / 4.0).clamp(0.0, 1.0)
        }
        Band::Ghz5 | Band::Ghz6 => {
            if block(band, channel, width.max(20)).contains(&candidate) {
                1.0
            } else {
                0.0
            }
        }
    }
}

/// A neighbour's weight by its strength: −60 dBm or stronger counts fully, −95 dBm hardly.
fn weight(rssi: Option<i32>) -> f64 {
    let rssi = f64::from(rssi.unwrap_or(-90));
    ((rssi + 95.0) / 35.0).clamp(0.05, 1.0)
}

/// Analyses a scan. `current` is the connection, if any (its access point is not interference).
pub fn channels(scan: &[NearbyNetwork], current: Option<&WifiConnection>) -> Environment {
    let current_bssid = current.and_then(|c| c.bssid);
    // Without BSSIDs, the own access point is the network on the current channel and band whose
    // signal is closest to the connection's, within 6 dB.
    let own_by_signal = if current_bssid.is_some() {
        None
    } else {
        current.and_then(|c| {
            scan.iter()
                .enumerate()
                .filter(|(_, n)| n.channel == c.channel && n.band == c.band)
                .filter_map(|(i, n)| Some((i, (n.rssi_dbm? - c.rssi_dbm?).abs())))
                .filter(|(_, d)| *d <= 6)
                .min_by_key(|(_, d)| *d)
                .map(|(i, _)| i)
        })
    };
    let networks: Vec<Neighbour> = scan
        .iter()
        .enumerate()
        .map(|(i, n)| Neighbour {
            ssid: platform::ssid_text(n.ssid.as_deref()),
            bssid: n.bssid.map(platform::format_mac),
            rssi_dbm: n.rssi_dbm,
            channel: n.channel,
            band: n.band,
            channel_width_mhz: n.channel_width_mhz,
            current: match current_bssid {
                Some(b) => n.bssid == Some(b),
                None => own_by_signal == Some(i),
            },
        })
        .collect();
    let load_of = |band: Band, candidate: u32| {
        let mut count = 0;
        let mut load = 0.0;
        for n in networks
            .iter()
            .filter(|n| !n.current && n.band == Some(band))
        {
            let Some(ch) = n.channel else { continue };
            let o = overlap(band, ch, n.channel_width_mhz.unwrap_or(20), candidate);
            if o > 0.0 {
                count += 1;
                load += o * weight(n.rssi_dbm);
            }
        }
        ChannelLoad {
            band,
            channel: candidate,
            networks: count,
            load: (load * 100.0).round() / 100.0,
        }
    };
    let mut bands: Vec<Band> = Vec::new();
    for b in networks.iter().filter_map(|n| n.band) {
        if !bands.contains(&b) {
            bands.push(b);
        }
    }
    let current_ch = current.and_then(|c| Some((c.band?, c.channel?)));
    if let Some((b, _)) = current_ch
        && !bands.contains(&b)
    {
        bands.push(b);
    }
    bands.sort_by_key(|b| match b {
        Band::Ghz2_4 => 0,
        Band::Ghz5 => 1,
        Band::Ghz6 => 2,
    });
    let channels: Vec<ChannelLoad> = bands
        .iter()
        .flat_map(|&b| candidates(b).iter().map(move |&c| (b, c)))
        .map(|(b, c)| load_of(b, c))
        .collect();
    let current_load = current_ch.map(|(b, c)| load_of(b, c));
    let suggestion = current_load.and_then(|now| {
        channels
            .iter()
            .filter(|c| c.band == now.band && c.channel != now.channel)
            .min_by(|a, b| a.load.total_cmp(&b.load))
            .filter(|best| now.load - best.load >= SUGGESTION_MARGIN)
            .copied()
    });
    Environment {
        networks,
        channels,
        current: current_load,
        suggestion,
    }
}

#[cfg(test)]
mod tests;
